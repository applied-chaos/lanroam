package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/applied-chaos/lanroam/internal/private"
)

type manager struct {
	t        *testing.T
	requests chan svc.ChangeRequest
	status   chan svc.Status
	exit     chan uint32
}

func start(t *testing.T, run func(context.Context, func()) error) *manager {
	m := &manager{t, make(chan svc.ChangeRequest), make(chan svc.Status, 100), make(chan uint32, 1)}
	go func() {
		_, code := (&winService{run: run}).Execute(nil, m.requests, m.status)
		m.exit <- code
	}()
	m.expect(svc.StartPending)
	return m
}

func (m *manager) expect(want svc.State) {
	m.t.Helper()
	select {
	case s := <-m.status:
		if s.State != want {
			m.t.Fatalf("state %d, want %d", s.State, want)
		}
	case <-time.After(5 * time.Second):
		m.t.Fatalf("no status, want %d", want)
	}
}

func (m *manager) exits(want uint32) {
	m.t.Helper()
	select {
	case got := <-m.exit:
		if got != want {
			m.t.Fatalf("exit code %d, want %d", got, want)
		}
	case <-time.After(5 * time.Second):
		m.t.Fatal("did not exit")
	}
}

func untilDone(ctx context.Context, ready func()) error {
	ready()
	<-ctx.Done()
	return nil
}

func TestServiceStopsCleanly(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.PreShutdown, svc.Shutdown} {
		m := start(t, untilDone)
		m.expect(svc.Running)
		m.requests <- svc.ChangeRequest{Cmd: cmd}
		m.expect(svc.StopPending)
		m.exits(0)
	}
}

func TestServiceStoppedWhileStartingNeverReportsRunning(t *testing.T) {
	cancelled := make(chan struct{})
	m := start(t, func(ctx context.Context, ready func()) error {
		<-ctx.Done()
		close(cancelled)
		return untilDone(ctx, ready)
	})
	m.requests <- svc.ChangeRequest{Cmd: svc.Stop}
	m.expect(svc.StopPending)
	<-cancelled
	m.exits(0)
	if len(m.status) != 0 {
		t.Fatalf("unexpected status %+v", <-m.status)
	}
}

func TestServiceFailureIsAnErrorExitSoWindowsRestartsIt(t *testing.T) {
	m := start(t, func(context.Context, func()) error { return errors.New("replay journal") })
	m.exits(1)
}

func TestLogIsPrivateKeptAcrossRestartsAndRotated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lanroamd.log")
	for _, s := range []string{"one\n", "two\n"} {
		l, err := openLog(path, 10)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
		_ = l.Close()
	}
	if b, _ := os.ReadFile(path); string(b) != "one\ntwo\n" {
		t.Fatalf("%q", b)
	}
	l, err := openLog(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	for _, s := range []string{"three\n", "fourth\n"} {
		if _, err := l.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	cur, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".old")
	if string(cur) != "fourth\n" || string(old) != "three\n" {
		t.Fatalf("current %q old %q", cur, old)
	}
	if err := errors.Join(private.Check(path), private.Check(path+".old")); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyFilesOrdinaryUsersCannotReplaceAreTrusted(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(sys, "svchost.exe")
	if err := onlyAdminsCanReplace(good); err != nil {
		t.Fatalf("%s: %v", good, err)
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "lanroamd.exe")
	if err := os.WriteFile(bad, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := onlyAdminsCanReplace(bad); err == nil || !strings.Contains(err.Error(), "Program Files") {
		t.Fatalf("err = %v", err)
	}
	if _, err := driverPackage(dir); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("no driver: %v", err)
	}
	for _, name := range []string{"tap0901.cat", "tap0901.sys", "OemVista.inf"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := driverPackage(dir); err == nil || !strings.Contains(err.Error(), "Program Files") {
		t.Fatalf("replaceable driver: %v", err)
	}
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, sys).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if got, err := realPath(filepath.Join(link, "svchost.exe")); err != nil || !strings.EqualFold(got, good) {
		t.Fatalf("%q %v, want %q", got, err, good)
	}
}

func TestServicePathIsQuoted(t *testing.T) {
	if got := serviceConfig(`C:\Program Files\LANRoam\lanroamd.exe`).BinaryPathName; got != `"C:\Program Files\LANRoam\lanroamd.exe"` {
		t.Fatal(got)
	}
}

func TestInstallAndUninstallNeedElevation(t *testing.T) {
	if elevated() == nil {
		t.Skip("needs an unelevated process")
	}
	for _, args := range [][]string{{"install"}, {"install", "--session-user"}, {"stop"}, {"uninstall"}} {
		if handled, err := osMain(args); !handled || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("%v: %v %v", args, handled, err)
		}
	}
	if handled, err := osMain([]string{"nonsense"}); !handled || err == nil {
		t.Fatal("unknown command accepted")
	}
}

func TestEachCommandTakesOnlyItsOwnFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"install"}, true},
		{[]string{"install", "--user", "pat"}, true},
		{[]string{"install", "--session-user"}, true},
		{[]string{"install", "--purge"}, false},
		{[]string{"stop"}, true},
		{[]string{"stop", "--purge"}, false},
		{[]string{"stop", "--user", "pat"}, false},
		{[]string{"uninstall", "--purge"}, true},
		{[]string{"uninstall", "--session-user"}, false},
		{[]string{"uninstall", "now"}, false},
		{[]string{"check-folder", `C:\`}, true},
		{[]string{"check-folder"}, false},
		{[]string{"check-folder", "--purge", `C:\`}, false},
		{[]string{"nonsense"}, false},
	} {
		if run, err := command(tc.args[0], tc.args[1:]); (err == nil) != tc.ok || (run != nil) != tc.ok {
			t.Errorf("%v: %v, want ok %v", tc.args, err, tc.ok)
		}
	}
}

func TestMachinePathEditsKeepEverythingElse(t *testing.T) {
	const dir = `C:\Program Files\LANRoam\cli`
	for _, tc := range []struct{ before, with, without string }{
		{"", dir, ""},
		{`%SystemRoot%\system32;C:\Go\bin`, `%SystemRoot%\system32;C:\Go\bin;` + dir, `%SystemRoot%\system32;C:\Go\bin`},
		{`C:\a;`, `C:\a;` + dir, `C:\a;`},
		{`C:\a;"c:\program files\lanroam\CLI\";C:\b`, `C:\a;"c:\program files\lanroam\CLI\";C:\b`, `C:\a;C:\b`},
	} {
		if got := withPath(tc.before, dir); got != tc.with || withPath(got, dir) != got {
			t.Errorf("with %q: %q", tc.before, got)
		}
		if got := withoutPath(tc.before, dir); got != tc.without {
			t.Errorf("without %q: %q", tc.before, got)
		}
	}
}

func TestSessionUserIsAnAccount(t *testing.T) {
	name, err := sessionUser()
	if err != nil {
		t.Fatal(err)
	}
	if name == "" {
		t.Skip("nobody is signed in to this session")
	}
	if _, _, _, err := windows.LookupSID("", name); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func TestRestartNeededHasItsOwnExitCode(t *testing.T) {
	if got := exitCode(fmt.Errorf("install: %w", errRestart)); got != 3010 {
		t.Fatal(got)
	}
	if got := exitCode(os.ErrPermission); got != 1 {
		t.Fatal(got)
	}
}

func TestRestartsStartAtOnceThenSlowDownAndNeverStop(t *testing.T) {
	as := restarts()
	if as[0].Delay != 0 {
		t.Errorf("first restart after %v", as[0].Delay)
	}
	for i, a := range as {
		if a.Type != mgr.ServiceRestart || (i > 0 && a.Delay <= as[i-1].Delay) {
			t.Errorf("action %d: %+v", i, a)
		}
	}
	if last := as[len(as)-1].Delay; failuresForgottenAfter <= last {
		t.Errorf("failures forgotten after %v, before the %v restart", failuresForgottenAfter, last)
	}
}
