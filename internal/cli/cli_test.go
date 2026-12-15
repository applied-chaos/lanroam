package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/cli"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

type noopOS struct{}

func (noopOS) Undo(context.Context, journal.Op) error { return nil }
func (noopOS) Connect(context.Context, daemon.Spec) (daemon.Session, error) {
	return noopSession{}, nil
}

type noopSession struct{}

func (noopSession) Health(context.Context) daemon.Health {
	return daemon.Health{State: daemon.SessionConnected, Lease: "192.168.161.50"}
}
func (noopSession) Close() {}

type rig struct {
	t     *testing.T
	sock  string
	admin *testadmin.Admin
}

func newRig(t *testing.T) *rig {
	t.Helper()
	a := testadmin.New()
	t.Cleanup(a.Close)
	d, err := daemon.New(context.Background(), daemon.Config{
		StateDir: t.TempDir(), AdminURL: a.URL, OS: noopOS{}, Version: "9.9.9",
		Cred:    func(net.Conn) (daemon.Cred, error) { return daemon.Cred{}, nil },
		Allowed: func(daemon.Cred) bool { return true },
		Sleep:   func(context.Context, time.Duration) error { a.Approve(); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	sd, _ := os.MkdirTemp("/tmp", "lr")
	t.Cleanup(func() { _ = os.RemoveAll(sd) })
	sock := filepath.Join(sd, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return &rig{t: t, sock: sock, admin: a}
}

func (r *rig) run(args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = cli.Run(context.Background(), args, &o, &e, cli.Env{Socket: r.sock, Hostname: "box", OS: "linux"})
	return code, o.String(), e.String()
}

func TestLoginShowsCodeThenNetworksStatusAndLogout(t *testing.T) {
	r := newRig(t)

	code, out, errs := r.run("login")
	if code != 0 || !strings.Contains(out, "BCDF-GHJK") || !strings.Contains(out, "/approve?code=BCDF-GHJK") || !strings.Contains(out, "Home") {
		t.Fatalf("login %d\n%s\n%s", code, out, errs)
	}

	code, out, _ = r.run("networks")
	if code != 0 || !strings.Contains(out, "Home") || !strings.Contains(out, "100.96.0.2") {
		t.Fatalf("networks %d %s", code, out)
	}

	code, out, _ = r.run("status", "--json")
	var st struct {
		Version  string
		Networks []struct {
			Network   string `json:"network"`
			Connected bool   `json:"connected"`
		}
	}
	if code != 0 || json.Unmarshal([]byte(out), &st) != nil || st.Version != "9.9.9" || len(st.Networks) != 1 || st.Networks[0].Connected {
		t.Fatalf("status %d %s", code, out)
	}

	if code, _, errs = r.run("logout", "Home"); code != 0 {
		t.Fatal(errs)
	}
	_, out, _ = r.run("networks", "--json")
	if strings.TrimSpace(out) != "[]" {
		t.Fatalf("networks after logout: %s", out)
	}
}

func TestDiagWritesRedactedBundleToFile(t *testing.T) {
	r := newRig(t)
	r.run("login")
	path := filepath.Join(t.TempDir(), "bundle.json")
	if code, _, errs := r.run("diag", "-o", path); code != 0 {
		t.Fatal(errs)
	}
	b, _ := os.ReadFile(path)
	if !json.Valid(b) || strings.Contains(string(b), "203.0.113.9") {
		t.Fatalf("bundle: %s", b)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
}

func TestErrorsExitNonZero(t *testing.T) {
	r := newRig(t)
	if code, _, errs := r.run("logout", "nope"); code != 1 || !strings.Contains(errs, "no such network") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := r.run("bogus"); code != 2 {
		t.Fatal(code)
	}
	if code, out, _ := r.run("version"); code != 0 || out == "" {
		t.Fatal(code)
	}
	var o, e bytes.Buffer
	if code := cli.Run(context.Background(), []string{"status"}, &o, &e, cli.Env{Socket: "/nonexistent/sock"}); code != 1 || !strings.Contains(e.String(), "cannot reach lanroamd") {
		t.Fatalf("%d %s", code, e.String())
	}
}

func TestUpSetModeAndDown(t *testing.T) {
	r := newRig(t)
	r.run("login")

	code, out, errs := r.run("up")
	if code != 0 || !strings.Contains(out, "Connected to Home") || !strings.Contains(out, "192.168.161.50") {
		t.Fatalf("up %d\n%s\n%s", code, out, errs)
	}
	_, out, _ = r.run("networks")
	if !strings.Contains(out, "connected") || !strings.Contains(out, "full") {
		t.Fatalf("networks: %s", out)
	}

	code, out, errs = r.run("set", "mode", "subnet", "--routes", "10.20.0.0/16,10.30.0.0/16")
	if code != 0 || !strings.Contains(out, "subnet") {
		t.Fatalf("set mode %d\n%s\n%s", code, out, errs)
	}
	_, out, _ = r.run("status", "--json")
	var st struct {
		Networks []struct {
			State  string
			Mode   string
			Routes []string
		}
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil || st.Networks[0].State != "connected" || st.Networks[0].Mode != "subnet" || len(st.Networks[0].Routes) != 2 {
		t.Fatalf("status %s", out)
	}

	if code, out, errs = r.run("down"); code != 0 || !strings.Contains(out, "Disconnected") {
		t.Fatalf("down %d\n%s\n%s", code, out, errs)
	}
	_, out, _ = r.run("networks")
	if !strings.Contains(out, "disconnected") {
		t.Fatalf("networks: %s", out)
	}
}

func TestUpWithoutNetworksSaysSo(t *testing.T) {
	r := newRig(t)
	if code, _, errs := r.run("up"); code != 1 || !strings.Contains(errs, "lanroam login") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := r.run("set", "mode", "sideways"); code != 1 {
		t.Fatal(code)
	}
	if code, _, _ := r.run("set"); code != 2 {
		t.Fatal(code)
	}
}

func TestUpdateRequiredAndAvailable(t *testing.T) {
	r := newRig(t)
	r.run("login")
	r.admin.Gate("1.0.0", "10.0.0")
	if code, out, _ := r.run("up"); code != 0 || !strings.Contains(out, "update available: 10.0.0") {
		t.Fatalf("up: %d %s", code, out)
	}
	if _, out, _ := r.run("status"); !strings.Contains(out, "update available: 10.0.0") {
		t.Fatalf("status: %s", out)
	}
	r.run("down")
	r.admin.Gate("10.0.0", "10.0.0")
	code, _, errs := r.run("up")
	if code != 1 || !strings.Contains(errs, "update required") {
		t.Fatalf("up %d %s", code, errs)
	}
	if _, out, _ := r.run("status"); !strings.Contains(out, "update required") {
		t.Fatalf("status: %s", out)
	}
}
