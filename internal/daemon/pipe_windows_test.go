package daemon

import (
	"errors"
	"fmt"
	"net"
	"os/user"
	"strings"
	"testing"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/testsock"
)

func accept(t *testing.T, ln net.Listener) <-chan net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			ch <- c
		}
		close(ch)
	}()
	return ch
}

func TestCallerIsIdentifiedBeforeItSendsAnything(t *testing.T) {
	path := testsock.Path(t)
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conn := accept(t, ln)
	c, err := ipc.DialConn(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	cred, err := connCred(<-conn)
	if err != nil {
		t.Fatal(err)
	}
	me, _ := user.Current()
	self, _ := private.Current()
	if cred.SID != me.Uid || cred.privileged() != self.Trusted || len(cred.Groups) == 0 {
		t.Fatalf("%+v, want %s trusted=%v", cred, me.Uid, self.Trusted)
	}
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); !errors.Is(err, windows.ERROR_NO_TOKEN) {
		t.Fatalf("still acting as the caller: %v", err)
	}
}

func TestCallerThatHidesItsIdentityIsRefused(t *testing.T) {
	path := testsock.Path(t)
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conn := accept(t, ln)
	c, err := winio.DialPipeAccessImpLevel(t.Context(), path, ipc.PipeAccess, winio.PipeImpLevelAnonymous)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if cred, err := connCred(<-conn); err == nil && (cred.privileged() || cred.SID != "S-1-5-7") {
		t.Fatalf("anonymous caller taken for %+v", cred)
	}
}

func TestSecondListenerOnTheSamePipeFails(t *testing.T) {
	path := testsock.Path(t)
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if ln2, err := Listen(path); err == nil {
		_ = ln2.Close()
		t.Fatal("two servers on one pipe name")
	}
}

func TestOrdinaryUserCanConnectButNotServeThePipe(t *testing.T) {
	self, err := private.Current()
	if err != nil {
		t.Fatal(err)
	}
	if self.Trusted {
		t.Skip("needs an unelevated process")
	}
	// The installed service's access list, under which this process is an ordinary user.
	service := pipeAccess(private.Self{SID: systemSID, Trusted: true})
	generic := strings.Replace(service, fmt.Sprintf("0x%x", ipc.PipeAccess), "GRGW", 1)
	for _, tc := range []struct {
		name, access string
		want         error
	}{
		{"service", service, windows.ERROR_ACCESS_DENIED},
		{"control: GENERIC_WRITE", generic, nil},
	} {
		path := testsock.Path(t)
		sd, err := windows.SecurityDescriptorFromString(tc.access)
		if err != nil {
			t.Fatal(err)
		}
		sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(*sa))
		serve := func(flags uint32, sa *windows.SecurityAttributes) error {
			p, _ := windows.UTF16PtrFromString(path)
			h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX|flags, windows.PIPE_TYPE_BYTE, windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, sa)
			if err == nil {
				t.Cleanup(func() { _ = windows.CloseHandle(h) })
			}
			return err
		}
		if err := serve(windows.FILE_FLAG_FIRST_PIPE_INSTANCE, sa); err != nil {
			t.Fatal(err)
		}
		c, err := ipc.DialConn(t.Context(), path)
		if err != nil {
			t.Fatalf("%s: connect: %v", tc.name, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if err := serve(0, nil); !errors.Is(err, tc.want) {
			t.Fatalf("%s: add an instance: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestTokenGroupsDecideOnlyWhenTheLookupFails(t *testing.T) {
	c := Cred{SID: "S-1-5-21-1-1-1-1001", Groups: []string{"g"}}
	for _, tc := range []struct {
		name string
		gids []string
		err  error
		want bool
	}{
		{"database says member", []string{"g"}, nil, true},
		{"database says not a member", nil, nil, false},
		{"lookup failed, token says member", nil, errors.New("no domain controller"), true},
	} {
		if got := memberOf(c, "g", func(string) ([]string, error) { return tc.gids, tc.err }); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	c.Groups = nil
	if memberOf(c, "g", func(string) ([]string, error) { return nil, errors.New("x") }) {
		t.Error("allowed with neither lookup nor token")
	}
}

func TestNobodyIsAMemberOfAMissingGroup(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if SystemIsMember(Cred{SID: me.Uid}, "no-such-lanroam-group") {
		t.Fatal("member of a missing group")
	}
}

func TestOnlyAnUnelevatedDaemonAcceptsItsOwnUser(t *testing.T) {
	nobody := func(Cred) bool { return false }
	me := Cred{SID: "S-1-5-21-1-1-1-1001"}
	if !allowedBy(private.Self{SID: me.SID}, true, nobody)(me) {
		t.Error("development daemon refused its own user")
	}
	if allowedBy(private.Self{SID: me.SID, Trusted: true}, true, nobody)(me) {
		t.Error("elevated daemon accepted its user's unelevated process")
	}
	service := allowedBy(private.Self{SID: systemSID, Trusted: true}, true, nobody)
	if service(me) || service(Cred{SID: systemSID}) {
		t.Error("the installed service skipped the group check")
	}
	if allowedBy(private.Self{}, false, nobody)(Cred{}) {
		t.Error("unknown identity accepted")
	}
}
