package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/cli"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/testadmin"
	"github.com/applied-chaos/lanroam/internal/testsock"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

type noopOS struct {
	lease               string
	localDNS, contested bool
	connErr             error
	refused             string
}

func (*noopOS) Hold(context.Context, daemon.Hold, *journal.Journal) error { return nil }

func (*noopOS) Release(context.Context) error { return nil }

func (*noopOS) Nameservers(context.Context) []netip.AddrPort { return nil }

func (*noopOS) Undo(context.Context, journal.Op) error { return nil }

func (o *noopOS) Connect(_ context.Context, spec daemon.Spec) (daemon.Session, error) {
	if o.connErr != nil {
		return nil, o.connErr
	}
	_, err := spec.Journal.Record(journal.Op{Kind: "iface", Network: spec.Network})
	return noopSession{lease: o.lease, localDNS: o.localDNS, contested: o.contested, refused: o.refused}, err
}

type noopSession struct {
	lease               string
	localDNS, contested bool
	refused             string
}

func (s noopSession) Health(context.Context) daemon.Health {
	return daemon.Health{State: daemon.SessionConnected, LocalDNS: s.localDNS, DNSContested: s.contested, Lease: s.lease, IPv6: "2001:db8:1::57", RefusedDomain: s.refused, Routes: []plan.Route{
		{Dest: netip.MustParsePrefix("192.168.160.0/22"), Via: plan.NextHop{Interface: "feth100"}},
		{Dest: netip.MustParsePrefix("0.0.0.0/1"), Via: plan.NextHop{Gateway: netip.MustParseAddr("192.168.160.1")}},
	}, PendingRoutes: []netip.Prefix{netip.MustParsePrefix("2001:db8:5::/48")}}
}
func (noopSession) Close() {}

type rig struct {
	t     *testing.T
	sock  string
	admin *testadmin.Admin
	os    *noopOS
}

func newRig(t *testing.T) *rig {
	t.Helper()
	a := testadmin.NewWith(testadmin.Contract(t))
	t.Cleanup(a.Close)
	os := &noopOS{lease: "192.168.161.50"}
	d, err := daemon.New(context.Background(), daemon.Config{
		StateDir: t.TempDir(), AdminURL: a.URL, OS: os, Version: "9.9.9",
		Cred:    func(net.Conn) (daemon.Cred, error) { return daemon.Cred{}, nil },
		Allowed: func(daemon.Cred) bool { return true },
		Sleep:   func(context.Context, time.Duration) error { a.Approve(); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	sock := testsock.Path(t)
	ln, err := daemon.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done; _ = d.Journal().Close() })
	return &rig{t: t, sock: sock, admin: a, os: os}
}

// run answers yes to the sign-in confirmation.
func (r *rig) run(args ...string) (code int, stdout, stderr string) {
	return r.runEnv(cli.Env{Stdin: strings.NewReader("y\n")}, args...)
}

func (r *rig) runEnv(env cli.Env, args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	env.Socket, env.Hostname, env.OS = r.sock, "box", "linux"
	code = cli.Run(context.Background(), args, &o, &e, env)
	return code, o.String(), e.String()
}

func TestLoginShowsCodeThenNetworksStatusAndLogout(t *testing.T) {
	r := newRig(t)

	code, out, errs := r.run("login")
	if code != 0 || !strings.Contains(out, "BCDF-GHJK") || !strings.Contains(out, "/approve?code=BCDF-GHJK") || !strings.Contains(out, "Home") {
		t.Fatalf("login %d\n%s\n%s", code, out, errs)
	}

	code, out, _ = r.run("networks")
	if code != 0 || !strings.Contains(out, "Home") || !strings.Contains(out, "disconnected") || strings.Contains(out, "100.96.0.2") {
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

func TestLoginNamesTheApproverBeforeAddingTheNetwork(t *testing.T) {
	for _, tc := range []struct{ email, want string }{
		{"pat@example.com", "Approved by pat@example.com\n"},
		{"pat\x1b[2K\r\u202e@example.com\n", "Approved by pat[2K@example.com\n"},
		{"", "The server did not name the approver.\n"},
		{"\u202e\n ", "The server did not name the approver.\n"},
	} {
		r := newRig(t)
		r.admin.ApproverEmail = tc.email
		code, out, errs := r.run("login")
		if code != 0 || !strings.Contains(out, tc.want+"Join Home") || !strings.Contains(out, "Logged in to Home\n") {
			t.Errorf("%q: login %d %q %q", tc.email, code, out, errs)
		}
	}
}

func TestLoginAddsNothingUnlessConfirmed(t *testing.T) {
	for _, answer := range []string{"n\n", "\n", ""} {
		r := newRig(t)
		r.admin.ApproverEmail = "mallory@example.com"
		code, out, errs := r.runEnv(cli.Env{Stdin: strings.NewReader(answer)}, "login")
		if code == 0 || !strings.Contains(out, "mallory@example.com") || strings.Contains(out, "Logged in") || !strings.Contains(errs, "nothing was added") || !strings.Contains(errs, "echo y | lanroam login") {
			t.Errorf("%q: login %d %q %q", answer, code, out, errs)
		}
		if _, nets, _ := r.run("networks", "--json"); strings.TrimSpace(nets) != "[]" {
			t.Errorf("%q: stored %s", answer, nets)
		}
		if _, revoked, _ := r.admin.Snapshot(); len(revoked) != 1 {
			t.Errorf("%q: registered Device not revoked: %v", answer, revoked)
		}
	}
}

func TestLoginThatCannotBeStoredLeavesNoDeviceInAdmin(t *testing.T) {
	r := newRig(t)
	r.run("login")
	if code, _, errs := r.run("up", "Home"); code != 0 {
		t.Fatal(errs)
	}
	code, _, errs := r.run("login")
	if code == 0 || !strings.Contains(errs, "is connected") {
		t.Fatalf("login %d %q", code, errs)
	}
	if _, revoked, _ := r.admin.Snapshot(); len(revoked) != 1 {
		t.Fatalf("revoked %v, want the Device that could not be stored", revoked)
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
	if err := private.CheckOwn(path); err != nil {
		t.Fatal(err)
	}
}

func TestErrorsExitNonZero(t *testing.T) {
	r := newRig(t)
	if code, _, errs := r.run("logout", "nope"); code != 1 || !strings.Contains(errs, "no such network") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, errs := r.run("bogus"); code != 2 || !strings.Contains(errs, "usage: lanroam") {
		t.Fatal(code, errs)
	}
	if code, out, _ := r.run("version"); code != 0 || out == "" {
		t.Fatal(code)
	}
	var o, e bytes.Buffer
	if code := cli.Run(context.Background(), []string{"status"}, &o, &e, cli.Env{Socket: "/nonexistent/sock"}); code != 1 || !strings.Contains(e.String(), "cannot reach lanroamd") {
		t.Fatalf("%d %s", code, e.String())
	}
}

func TestUpDownAndSetMode(t *testing.T) {
	r := newRig(t)
	r.run("login")
	if code, out, errs := r.run("up"); code != 0 || !strings.Contains(out, "Connected to Home") {
		t.Fatalf("up %d %s %s", code, out, errs)
	}
	_, out, _ := r.run("status")
	if !strings.Contains(out, "connected") || !strings.Contains(out, "full") {
		t.Fatalf("status %s", out)
	}
	if code, out, errs := r.run("set", "mode", "Home", "subnet"); code != 0 || !strings.Contains(out, "subnet") {
		t.Fatalf("set mode %d %s %s", code, out, errs)
	}
	if code, _, errs := r.run("set", "mode", "Home", "weird"); code != 1 || !strings.Contains(errs, "mode must be") {
		t.Fatalf("bad mode %d %s", code, errs)
	}
	if code, out, errs := r.run("down"); code != 0 || !strings.Contains(out, "Disconnected") {
		t.Fatalf("down %d %s %s", code, out, errs)
	}
	if _, out, _ = r.run("status"); strings.Contains(out, "connected") && !strings.Contains(out, "disconnected") {
		t.Fatalf("still connected: %s", out)
	}
}

func TestStatusShowsTheLiveAddressesAndRoutes(t *testing.T) {
	r := newRig(t)
	r.run("login")
	r.run("up")
	_, out, _ := r.run("status")
	for _, want := range []string{"Home\n", "LAN IPv4     192.168.161.50\n  LAN IPv6     2001:db8:1::57\n  MAC address  " + vxlan.MAC(testadmin.DefaultDeviceID).String() + "\n",
		"Routes       192.168.160.0/22 dev feth100", "0.0.0.0/1 via 192.168.160.1", "2001:db8:5::/48 pending: no IPv6 router on the home LAN yet"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	_, out, _ = r.run("status", "--json")
	if !strings.Contains(out, `"lan_ipv4": "192.168.161.50"`) || !strings.Contains(out, `"active_routes"`) || !strings.Contains(out, `"mac_address": "`) {
		t.Errorf("json:\n%s", out)
	}
	r.run("down")
	if _, out, _ = r.run("status"); strings.Contains(out, "LAN IPv4") {
		t.Errorf("details after down:\n%s", out)
	}
}

func TestUpAndStatusWarnWhenTheHomeGivesNoDNS(t *testing.T) {
	const warning = "No home DNS server: lookups use this computer's usual DNS."
	r := newRig(t)
	r.run("login")
	r.os.localDNS = true
	if _, out, _ := r.run("up"); !strings.Contains(out, "Warning: "+warning) {
		t.Errorf("up:\n%s", out)
	}
	if _, out, _ := r.run("status"); !strings.Contains(out, "Warning      "+warning) {
		t.Errorf("status:\n%s", out)
	}
}

func TestStatusSaysWhenAnotherProgramKeepsChangingDNS(t *testing.T) {
	const warning = "Another program keeps changing the DNS settings: names may not resolve."
	r := newRig(t)
	r.run("login")
	r.os.contested = true
	r.run("up")
	if _, out, _ := r.run("status"); !strings.Contains(out, "Warning      "+warning) {
		t.Errorf("status:\n%s", out)
	}
}

func TestStatusSaysThatTrafficIsBlockedAndHowToDisconnect(t *testing.T) {
	const warning = "Warning      Traffic is blocked: run lanroam down to go online without LANRoam."
	r := newRig(t)
	r.admin.SetBlockReconnecting(true)
	r.run("login")
	r.run("up")
	r.os.connErr = errors.New("no route")
	r.run("set", "local-ipv6", "Home", "allow")
	if _, out, _ := r.run("status"); !strings.Contains(out, "reconnecting") || !strings.Contains(out, warning) {
		t.Errorf("status:\n%s", out)
	}
	r.run("down")
	if _, out, _ := r.run("status"); strings.Contains(out, "Traffic is blocked") {
		t.Errorf("status after down:\n%s", out)
	}
}

func TestUpAndStatusSayWhyHomeNamesDoNotResolve(t *testing.T) {
	const warning = `Home names may not resolve: the home network uses the public domain "co.uk". Change it on the home router.`
	r := newRig(t)
	r.run("login")
	r.os.refused = "co.uk"
	if _, out, _ := r.run("up"); !strings.Contains(out, "Warning: "+warning) {
		t.Errorf("up:\n%s", out)
	}
	if _, out, _ := r.run("status"); !strings.Contains(out, "Warning      "+warning) {
		t.Errorf("status:\n%s", out)
	}
}

func TestStatusSaysWhenAnUpdateIsAvailable(t *testing.T) {
	r := newRig(t)
	r.admin.Lock()
	r.admin.RecClient = "10.0.0"
	r.admin.Unlock()
	r.run("login")
	if _, out, _ := r.run("status"); !strings.Contains(out, "Update available: 10.0.0") {
		t.Fatalf("status: %s", out)
	}
}

func TestSetModeWithRoutes(t *testing.T) {
	r := newRig(t)
	r.run("login")
	code, out, errs := r.run("set", "mode", "Home", "subnet", "--routes", "10.20.0.0/16,2001:db8:5::/48")
	if code != 0 || !strings.Contains(out, "(10.20.0.0/16, 2001:db8:5::/48)") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if code, _, errs := r.run("set", "mode", "Home", "subnet", "--routes", "nonsense"); code != 1 || !strings.Contains(errs, "--routes") {
		t.Fatal(code, errs)
	}
	if code, _, errs := r.run("set", "mode", "Home", "subnet", "--routes", "::/0"); code != 1 || !strings.Contains(errs, "routes:") {
		t.Fatal(code, errs)
	}
}

func TestUpdateRunsTheInstalledUpdaterWithoutTheDaemon(t *testing.T) {
	var o, e bytes.Buffer
	env := cli.Env{Socket: "/nonexistent/sock", Update: func(_ context.Context, w io.Writer, _ bool, _ string) error {
		fmt.Fprintln(w, "Updated")
		return nil
	}}
	if code := cli.Run(context.Background(), []string{"update"}, &o, &e, env); code != 0 || o.String() != "Updated\n" {
		t.Fatalf("code=%d out=%q err=%q", code, o.String(), e.String())
	}
	env.Update = func(context.Context, io.Writer, bool, string) error { return errors.New("boom") }
	if code := cli.Run(context.Background(), []string{"update"}, &o, &e, env); code != 1 || !strings.Contains(e.String(), "boom") {
		t.Fatalf("code=%d err=%q", code, e.String())
	}
}

func TestUpdateFlags(t *testing.T) {
	type call struct {
		rc      bool
		version string
	}
	var got []call
	env := cli.Env{Socket: "/nonexistent/sock", Update: func(_ context.Context, _ io.Writer, rc bool, version string) error {
		got = append(got, call{rc, version})
		return nil
	}}
	var o, e bytes.Buffer
	for _, a := range [][]string{{"update"}, {"update", "--rc"}, {"update", "--version", "1.2.3"}} {
		if code := cli.Run(context.Background(), a, &o, &e, env); code != 0 {
			t.Fatalf("%v: code=%d err=%q", a, code, e.String())
		}
	}
	want := []call{{}, {rc: true}, {version: "1.2.3"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, a := range [][]string{{"update", "--bogus"}, {"update", "--version"}, {"update", "--version", ""}, {"update", "--rc", "--version", "1.2.3"}} {
		if code := cli.Run(context.Background(), a, &o, &e, env); code != 1 || len(got) != len(want) {
			t.Fatalf("%v: code=%d calls=%d", a, code, len(got))
		}
	}
}

func TestLoginTokenIsHeadless(t *testing.T) {
	r := newRig(t)
	r.admin.AddToken("lre_abc", 1)
	code, out, errs := r.run("login", "--token", "lre_abc")
	if code != 0 || !strings.Contains(out, "Logged in to Home\n") || strings.Contains(out, "100.96.0.2") {
		t.Fatalf("login %d\n%s\n%s", code, out, errs)
	}
	if strings.Contains(out, "Open ") || strings.Contains(out, "lre_abc") {
		t.Fatalf("output: %s", out)
	}
	f := r.admin.Enrolments()
	if len(f) != 1 || f[0].Get("name") != "box" || f[0].Get("os") != "linux" {
		t.Fatalf("%v", f)
	}
	code, _, errs = r.run("login", "--token", "lre_abc")
	if code != 1 || !strings.Contains(errs, "expired, used or revoked") {
		t.Fatalf("reuse %d %s", code, errs)
	}
}

func TestLoginTokenFromStdinOrEnv(t *testing.T) {
	r := newRig(t)
	r.admin.AddToken("lre_stdin", 1)
	r.admin.AddToken("lre_env", 1)
	for _, env := range []cli.Env{{Stdin: strings.NewReader("lre_stdin\n")}, {Token: "lre_env"}} {
		args := []string{"login"}
		if env.Stdin != nil {
			args = append(args, "--token", "-")
		}
		if code, out, errs := r.runEnv(env, args...); code != 0 || !strings.Contains(out, "Logged in to Home") {
			t.Fatalf("login %d\n%s\n%s", code, out, errs)
		}
	}
}

func TestPlainUpAndLoginHideWireGuardAddressWhileJSONPreservesIt(t *testing.T) {
	r := newRig(t)

	code, out, errs := r.run("login")
	if code != 0 || !strings.Contains(out, "Logged in to Home\n") || strings.Contains(out, "100.96.0.2") {
		t.Fatalf("login %d\n%s\n%s", code, out, errs)
	}

	code, out, errs = r.run("up")
	if code != 0 || out != "Connected to Home (192.168.161.50, full mode)\n" || strings.Contains(out, "100.96.0.2") {
		t.Fatalf("up with LAN IPv4: %d %q %q", code, out, errs)
	}

	_, jsonStatus, _ := r.run("status", "--json")
	if !strings.Contains(jsonStatus, `"address": "100.96.0.2"`) {
		t.Fatalf("status --json missing WireGuard address:\n%s", jsonStatus)
	}
	_, jsonNets, _ := r.run("networks", "--json")
	if !strings.Contains(jsonNets, `"address": "100.96.0.2"`) {
		t.Fatalf("networks --json missing WireGuard address:\n%s", jsonNets)
	}

	r.run("down")
	r.os.lease = ""
	code, out, errs = r.run("up")
	if code != 0 || out != "Connected to Home (full mode)\n" || strings.Contains(out, "100.96.0.2") {
		t.Fatalf("up without LAN IPv4: %d %q %q", code, out, errs)
	}
}

func TestSetLocalIPv6DisplaysUpdatesAndRefusesOffline(t *testing.T) {
	r := newRig(t)
	r.run("login")

	code, out, errs := r.run("networks")
	if code != 0 || !strings.Contains(out, "LOCAL IPV6") || !strings.Contains(out, "block") {
		t.Fatalf("networks %d\n%s\n%s", code, out, errs)
	}
	_, jsonOut, _ := r.run("status", "--json")
	if !strings.Contains(jsonOut, `"local_ipv6": "block"`) {
		t.Fatalf("status --json missing local_ipv6:\n%s", jsonOut)
	}

	code, out, errs = r.run("set", "local-ipv6", "Home", "allow")
	if code != 0 || !strings.Contains(out, "Home") || !strings.Contains(out, "allow") {
		t.Fatalf("set local-ipv6 allow: %d %q %q", code, out, errs)
	}
	_, out, _ = r.run("status")
	if !strings.Contains(out, "allow") {
		t.Fatalf("status after allow:\n%s", out)
	}

	code, out, errs = r.run("set", "mode", "Home", "full", "--local-ipv6", "block")
	if code != 0 || !strings.Contains(out, "full") || !strings.Contains(out, "block") {
		t.Fatalf("set mode --local-ipv6 block: %d %q %q", code, out, errs)
	}

	if code, _, errs = r.run("set", "local-ipv6", "Home", "bogus"); code != 1 || !strings.Contains(errs, "local_ipv6") {
		t.Fatalf("invalid local-ipv6: %d %q", code, errs)
	}

	r.admin.Close()
	if code, _, errs = r.run("set", "local-ipv6", "Home", "allow"); code != 1 || !strings.Contains(errs, "cannot reach Admin") {
		t.Fatalf("offline set local-ipv6: %d %q", code, errs)
	}
	_, jsonOut, _ = r.run("networks", "--json")
	if !strings.Contains(jsonOut, `"local_ipv6": "block"`) {
		t.Fatalf("offline refusal mutated setting:\n%s", jsonOut)
	}
}

func TestSetBlockReconnectingDisplaysUpdatesAndRefusesOffline(t *testing.T) {
	r := newRig(t)
	r.run("login")

	_, out, _ := r.run("networks")
	if !strings.Contains(out, "BLOCKING") || !strings.Contains(out, "off") {
		t.Fatalf("networks:\n%s", out)
	}
	code, out, errs := r.run("set", "block-reconnecting", "Home", "on")
	if code != 0 || out != "Home blocking while reconnecting is on\n" {
		t.Fatalf("set on: %d %q %q", code, out, errs)
	}
	_, jsonOut, _ := r.run("status", "--json")
	if !strings.Contains(jsonOut, `"block_reconnecting": true`) {
		t.Fatalf("status --json:\n%s", jsonOut)
	}
	code, out, errs = r.run("set", "mode", "Home", "full", "--block-reconnecting", "off")
	if code != 0 || !strings.Contains(out, "blocking while reconnecting: off") {
		t.Fatalf("set mode: %d %q %q", code, out, errs)
	}
	if code, _, errs = r.run("set", "block-reconnecting", "Home", "yes"); code != 1 || !strings.Contains(errs, `"on" or "off"`) {
		t.Fatalf("invalid value: %d %q", code, errs)
	}
	r.run("set", "mode", "Home", "subnet")
	if _, out, _ = r.run("set", "block-reconnecting", "Home", "on"); out != "Home blocking while reconnecting is on, but only applies in full mode\n" {
		t.Fatalf("subnet mode: %q", out)
	}
	r.admin.Close()
	if code, _, errs = r.run("set", "block-reconnecting", "Home", "on"); code != 1 || !strings.Contains(errs, "cannot reach Admin") {
		t.Fatalf("offline: %d %q", code, errs)
	}
}

func TestManagedSettingsAreLockedAndMarked(t *testing.T) {
	r := newRig(t)
	r.run("login")
	r.admin.Change(func() { r.admin.ManagedSettings = []string{"route_mode", "block_reconnecting"} })
	if code, _, errs := r.run("set", "mode", "Home", "subnet"); code != 1 || errs != "lanroam: Managed by your organisation: route mode is full\n" {
		t.Fatalf("set mode: %d %q", code, errs)
	}
	_, jsonOut, _ := r.run("status", "--json")
	if !strings.Contains(jsonOut, `"managed_settings": [`) || !strings.Contains(jsonOut, `"route_mode",`) {
		t.Fatalf("status --json:\n%s", jsonOut)
	}
	_, out, _ := r.run("status")
	if !strings.Contains(out, "Managed by your organisation: route mode, blocking while reconnecting\n") {
		t.Fatalf("status:\n%s", out)
	}
}

func TestStatusShowsLocalLANAccessTurnedOffByTheOrganisation(t *testing.T) {
	r := newRig(t)
	r.run("login")
	off := false
	r.admin.Change(func() { r.admin.LocalLANAccess, r.admin.ManagedSettings = &off, []string{"local_lan_access"} })
	r.run("up", "Home")
	_, out, _ := r.run("status")
	for _, want := range []string{"Managed by your organisation: local LAN access\n", "Local LAN    Off while connected: "} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in status:\n%s", want, out)
		}
	}
	if _, out, _ = r.run("status", "--json"); !strings.Contains(out, `"local_lan_blocked": true`) {
		t.Errorf("status --json:\n%s", out)
	}
}
