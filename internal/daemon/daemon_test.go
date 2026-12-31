package daemon_test

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/testadmin"
	"github.com/applied-chaos/lanroam/internal/testsock"
)

type fakeOS struct {
	mu                 sync.Mutex
	undos              []string
	fail               bool
	specs              []daemon.Spec
	connErr            error
	failOnce           error // the next Connect fails with this, then it clears
	health             daemon.SessionState
	stayLost           bool
	healthAfterConnect daemon.SessionState
	handshakeAge       time.Duration
	hangingCheck       chan struct{} // signalled by a Health that then hangs until cancelled
	latency            *time.Duration
	closed             int
	connects           int
	stuck              chan struct{} // when set, Connect ignores its context and waits for it to close
	gate               chan struct{} // when set, Connect reports a phase and waits for it to close
	routes             []plan.Route
	events             []string      // what happened to the traffic, in order
	holds              []daemon.Hold // every block asked for
	holdErr            error
	// subnet, when valid, is the lease Connect gets and checks as a backend does.
	subnet        netip.Prefix
	onConnect     func()
	healthGate    chan struct{}
	healthWaiting int
}

func (f *fakeOS) Hold(_ context.Context, h daemon.Hold, _ *journal.Journal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.holdErr != nil {
		return f.holdErr
	}
	f.events, f.holds = append(f.events, "block"), append(f.holds, h)
	return nil
}

func (f *fakeOS) Release(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "unblock")
	return nil
}

func (f *fakeOS) Nameservers(context.Context) []netip.AddrPort { return nil }

func (f *fakeOS) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	f.mu.Lock()
	f.connects++
	f.events = append(f.events, "connect")
	f.specs = append(f.specs, spec)
	gate, stuck, onConnect := f.gate, f.stuck, f.onConnect
	f.mu.Unlock()
	if stuck != nil {
		<-stuck
	}
	if onConnect != nil {
		onConnect()
	}
	if gate != nil {
		spec.Report("waiting for the WireGuard handshake")
		select {
		case <-gate:
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := spec.Journal.Record(journal.Op{Kind: "iface", Network: spec.Network}); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", daemon.ErrNoHandshake, err)
	}
	if f.failOnce != nil {
		err := f.failOnce
		f.failOnce = nil
		return nil, err
	}
	if f.connErr != nil {
		return nil, f.connErr
	}
	if f.subnet.IsValid() {
		if err := plan.CheckLease(f.subnet, spec.LANs); err != nil {
			return nil, err
		}
	}
	if f.healthAfterConnect != "" {
		f.health = f.healthAfterConnect
	}
	return &fakeSession{f}, nil
}

type fakeSession struct{ f *fakeOS }

func (s *fakeSession) Health(ctx context.Context) daemon.Health {
	s.f.mu.Lock()
	if wait := s.f.healthGate; wait != nil {
		s.f.healthWaiting++
		s.f.mu.Unlock()
		<-wait
		s.f.mu.Lock()
	}
	checking := s.f.hangingCheck
	s.f.mu.Unlock()
	if checking != nil {
		checking <- struct{}{}
		<-ctx.Done()
		return daemon.Health{State: daemon.SessionLost, Reason: ctx.Err().Error()}
	}
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	st := s.f.health
	if st == "" {
		st = daemon.SessionConnected
	}
	if st == daemon.SessionLost && !s.f.stayLost {
		s.f.health = daemon.SessionConnected
	}
	h := daemon.Health{State: st, HandshakeAge: s.f.handshakeAge, Lease: "192.168.161.50", IPv6: "2001:db8:1::57", Routes: []plan.Route{
		{Dest: netip.MustParsePrefix("192.168.160.0/22"), Via: plan.NextHop{Interface: "feth100"}},
		{Dest: netip.MustParsePrefix("0.0.0.0/1"), Via: plan.NextHop{Gateway: netip.MustParseAddr("192.168.160.1")}},
	}, PendingRoutes: []netip.Prefix{netip.MustParsePrefix("2001:db8:5::/48")}}
	h.Routes = append(h.Routes, s.f.routes...)
	if s.f.latency != nil {
		d := *s.f.latency
		h.Latency = &d
	}
	if st == daemon.SessionLost {
		h.Reason = "lease changed"
	}
	return h
}

func (s *fakeSession) Close() {
	s.f.mu.Lock()
	s.f.closed++
	s.f.events = append(s.f.events, "close")
	s.f.mu.Unlock()
}

func (f *fakeOS) Undo(ctx context.Context, op journal.Op) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return os.ErrPermission
	}
	f.undos = append(f.undos, op.Kind)
	return nil
}

func (f *fakeOS) Undone() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.undos) }

type env struct {
	t      *testing.T
	dir    string
	admin  *testadmin.Admin
	os     *fakeOS
	d      *daemon.Daemon
	client *ipc.Client
	sock   string
	sleeps []time.Duration
	stop   func() // ends the daemon as the service manager does, and waits
}

func rootCred(net.Conn) (daemon.Cred, error) { return daemon.Cred{UID: 0}, nil }

func newEnv(t *testing.T, mod func(*daemon.Config)) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), admin: testadmin.NewWith(testadmin.Contract(t)), os: &fakeOS{}}
	t.Cleanup(e.admin.Close)
	e.start(mod)
	return e
}

func (e *env) start(mod func(*daemon.Config)) {
	e.t.Helper()
	cfg := daemon.Config{
		StateDir: filepath.Join(e.dir, "state"),
		AdminURL: e.admin.URL,
		OS:       e.os,
		Cred:     rootCred,
		Allowed:  func(daemon.Cred) bool { return true },
		Sleep:    func(_ context.Context, d time.Duration) error { e.sleeps = append(e.sleeps, d); return nil },
		Version:  "1.2.3",
		LANIP:    func(netip.Addr) netip.Addr { return netip.MustParseAddr("192.168.1.23") },
	}
	if mod != nil {
		mod(&cfg)
	}
	if e.d != nil {
		_ = e.d.Journal().Close() // a restart: the old process no longer holds the file
	}
	d, err := daemon.New(context.Background(), cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	e.d = d
	sock := testsock.Path(e.t)
	ln, err := daemon.Listen(sock)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Serve(ctx, ln); close(done) }()
	e.stop = func() { cancel(); <-done }
	e.t.Cleanup(func() { cancel(); <-done; _ = d.Journal().Close() })
	e.sock = sock
	e.client = ipc.Dial(sock)
}

func (e *env) login() ipc.NetworkInfo {
	e.t.Helper()
	ctx := context.Background()
	st, err := e.client.LoginStart(ctx, ipc.LoginRequest{Name: "laptop", OS: "linux"})
	if err != nil {
		e.t.Fatal(err)
	}
	if st.UserCode != "BCDF-GHJK" {
		e.t.Fatalf("code %q", st.UserCode)
	}
	e.admin.Approve()
	pv, err := e.client.LoginWait(ctx, st.LoginID)
	if err != nil {
		e.t.Fatal(err)
	}
	n, err := e.client.LoginConfirm(ctx, pv.ConfirmID)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) store() *state.Store {
	s, err := state.Open(filepath.Join(e.dir, "state"))
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func TestLoginEnrolsDeviceWithGeneratedKeyAndStoresSecretsRootOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	n := e.login()
	if n.Network != "Home" || n.NetworkID != testadmin.DefaultNetworkID || n.Address != "100.96.0.2" || n.DeviceID != testadmin.DefaultDeviceID {
		t.Fatalf("%+v", n)
	}

	devs, _ := e.store().List()
	if len(devs) != 1 || devs[0].RefreshToken != "lrr_refresh2" || devs[0].Profile.Endpoint != "203.0.113.9:51820" {
		t.Fatalf("%+v", devs)
	}
	priv, err := base64.StdEncoding.DecodeString(devs[0].PrivateKey)
	if err != nil || len(priv) != 32 {
		t.Fatalf("private key: %v", err)
	}
	k, _ := ecdh.X25519().NewPrivateKey(priv)
	regs, _, _ := e.admin.Snapshot()
	if want := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()); len(regs) != 1 || regs[0] != want {
		t.Fatalf("registered %v, want %s", regs, want)
	}
	if err := private.Check(filepath.Join(e.dir, "state", "devices", testadmin.DefaultNetworkID+".json")); err != nil {
		t.Fatal(err)
	}
}

func TestLoginPollsUntilApprovedAndBacksOffOnSlowDown(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.SlowOnce = true
	ctx := context.Background()
	st, _ := e.client.LoginStart(ctx, ipc.LoginRequest{Name: "laptop", OS: "linux"})
	go func() {
		time.Sleep(50 * time.Millisecond)
		e.admin.Approve()
	}()
	if _, err := e.client.LoginWait(ctx, st.LoginID); err != nil {
		t.Fatal(err)
	}
	if len(e.sleeps) < 2 || e.sleeps[0] != 5*time.Second || e.sleeps[1] != 10*time.Second {
		t.Fatalf("sleeps %v", e.sleeps)
	}
}

func TestLoginDeniedLeavesNoState(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.Denied = true
	st, _ := e.client.LoginStart(context.Background(), ipc.LoginRequest{Name: "laptop", OS: "linux"})
	if _, err := e.client.LoginWait(context.Background(), st.LoginID); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err %v", err)
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatal(devs)
	}
}

func TestSocketRejectsPeersOutsideRootOrGroup(t *testing.T) {
	t.Parallel()
	member := daemon.Cred{UID: 1001, SID: "S-1-5-21-1-1-1-1001"}
	isMember := func(c daemon.Cred, _ string) bool { return c.SID == member.SID }
	for _, tc := range []struct {
		cred daemon.Cred
		want bool
	}{{privileged, true}, {member, true}, {daemon.Cred{UID: 1000, SID: "S-1-5-21-1-1-1-1000"}, false}} {
		e := newEnv(t, func(c *daemon.Config) {
			c.Cred = func(net.Conn) (daemon.Cred, error) { return tc.cred, nil }
			c.Allowed = daemon.RootOrGroup("lanroam", isMember)
		})
		_, err := e.client.Status(context.Background())
		if (err == nil) != tc.want {
			t.Fatalf("%+v: err %v", tc.cred, err)
		}
	}
}

func TestPeerOutsideTheGroupIsToldHowToJoin(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.Allowed = func(daemon.Cred) bool { return false } })
	_, err := e.client.Status(context.Background())
	if err == nil || !strings.Contains(err.Error(), "join the lanroam group") {
		t.Fatalf("err %v", err)
	}
}

func TestRefusalWaitsForThePeersRequest(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.Allowed = func(daemon.Cred) bool { return false } })
	c, err := ipc.DialConn(context.Background(), e.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _ := c.Read(make([]byte, 1)); n != 0 {
		t.Fatal("refusal sent before the request")
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("GET /v1/status HTTP/1.1\r\nHost: lanroamd\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(c)
	if err != nil || !strings.HasPrefix(string(resp), "HTTP/1.1 403") {
		t.Fatalf("%q %v", resp, err)
	}
}

func TestSocketRejectsWhenPeerCredentialsUnavailable(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) {
		c.Cred = func(net.Conn) (daemon.Cred, error) { return daemon.Cred{}, os.ErrInvalid }
	})
	if _, err := e.client.Status(context.Background()); err == nil {
		t.Fatal("want rejection")
	}
}

func TestRealPeerCredentialsAreReadFromTheSocket(t *testing.T) {
	t.Parallel()
	if runningPrivileged(t) {
		t.Skip("running as root or elevated")
	}
	e := newEnv(t, func(c *daemon.Config) {
		c.Cred = nil
		c.Allowed = daemon.RootOrGroup("lanroam", func(daemon.Cred, string) bool { return false })
	})
	if _, err := e.client.Status(context.Background()); err == nil {
		t.Fatal("non-root peer outside the group must be rejected")
	}
	e2 := newEnv(t, func(c *daemon.Config) {
		c.Cred = nil
		c.Allowed = daemon.RootOrGroup("lanroam", func(daemon.Cred, string) bool { return true })
	})
	if _, err := e2.client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestStartReplaysJournalNewestFirstAndRetriesAfterFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := private.Dir(filepath.Join(dir, "state")); err != nil {
		t.Fatal(err)
	}
	j, _ := journal.Open(filepath.Join(dir, "state", "journal"))
	_, _ = j.Record(journal.Op{Kind: "iface", Network: testadmin.DefaultNetworkID})
	_, _ = j.Record(journal.Op{Kind: "route", Network: testadmin.DefaultNetworkID})
	_, _ = j.Record(journal.Op{Kind: "dns", Network: testadmin.DefaultNetworkID})
	_ = j.Close()

	f := &fakeOS{fail: true}
	if _, err := daemon.New(context.Background(), daemon.Config{StateDir: filepath.Join(dir, "state"), OS: f}); err == nil {
		t.Fatal("want replay failure")
	}
	f.fail = false
	d, err := daemon.New(context.Background(), daemon.Config{StateDir: filepath.Join(dir, "state"), OS: f})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Journal().Close()
	if got := f.Undone(); !slices.Equal(got, []string{"dns", "route", "iface"}) {
		t.Fatalf("undone %v", got)
	}
	j2, err := journal.Open(filepath.Join(dir, "state", "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j2.Close() })
	if len(j2.Pending()) != 0 {
		t.Fatal("journal not cleared")
	}
}

type brokenRouteOS struct{ *fakeOS }

func (b brokenRouteOS) Undo(ctx context.Context, op journal.Op) error {
	if op.Kind == "route" {
		return errors.New("cannot remove the route")
	}
	return b.fakeOS.Undo(ctx, op)
}

func TestUnblockUndoesAllItCan(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "journal")
	j, err := journal.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"iface", "route", "dns"} {
		if _, err := j.Record(journal.Op{Kind: kind}); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()

	f := &fakeOS{}
	if err := daemon.Unblock(t.Context(), dir, brokenRouteOS{f}); err == nil {
		t.Error("the failed undo was not reported")
	}
	if got := f.Undone(); !slices.Equal(got, []string{"dns", "iface"}) || !slices.Equal(f.events, []string{"unblock"}) {
		t.Errorf("undone %v, events %v", got, f.events)
	}
	if j, err = journal.Open(path); err != nil {
		t.Fatal(err)
	}
	left := j.Pending()
	_ = j.Close()
	if len(left) != 1 || left[0].Kind != "route" {
		t.Errorf("left for the next start: %+v", left)
	}
}

func TestUnblockWorksWithoutAReadableJournal(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		journal string
		fails   bool
	}{"never connected": {"", false}, "damaged": {"damaged\n{}\n", true}} {
		dir, f := t.TempDir(), &fakeOS{}
		if tc.journal != "" {
			if err := os.WriteFile(filepath.Join(dir, "journal"), []byte(tc.journal), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := daemon.Unblock(t.Context(), dir, f); (err != nil) != tc.fails {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(f.events, []string{"unblock"}) {
			t.Errorf("%s: events %v", name, f.events)
		}
	}
}

func TestStatusAndNetworksListDevicesWithConnectedState(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	st, err := e.client.Status(context.Background())
	if err != nil || st.Version != "1.2.3" || len(st.Networks) != 1 || !st.Networks[0].Connected || st.Networks[0].Degraded {
		t.Fatalf("%+v %v", st, err)
	}
	ns, _ := e.client.Networks(context.Background())
	if len(ns) != 1 || ns[0].Network != "Home" {
		t.Fatalf("%+v", ns)
	}
}

func TestNetworksCarryTheirAccountNameAndFollowARename(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_acct", 1)
	n, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_acct", Name: "box", OS: "linux"})
	if err != nil || n.Account != "Pat Lee" || n.AccountID != testadmin.DefaultAccountID {
		t.Fatalf("%+v %v", n, err)
	}
	e.admin.AccountName = "Lee Family"
	n, err = e.client.Refresh(context.Background(), "Home")
	if err != nil || n.Account != "Lee Family" {
		t.Fatalf("%+v %v", n, err)
	}
	ns, _ := e.client.Networks(context.Background())
	if len(ns) != 1 || ns[0].Account != "Lee Family" {
		t.Fatalf("%+v", ns)
	}
}

func TestAmbiguousNetworkNameNamesTheAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	for _, d := range []state.Device{
		{NetworkID: "net_aaaaaaaa", NetworkName: "Home", DeviceID: "dev_1", Profile: state.Profile{AccountName: "Pat Lee", AccountID: "acc_aaaaaaaa"}},
		{NetworkID: "net_bbbbbbbb", NetworkName: "Home", DeviceID: "dev_2", Profile: state.Profile{AccountName: "Sam Roe", AccountID: "acc_bbbbbbbb"}},
		{NetworkID: "net_cccccccc", NetworkName: "Home", DeviceID: "dev_3"},
	} {
		if err := e.store().Save(d); err != nil {
			t.Fatal(err)
		}
	}
	_, err := e.client.SetMode(context.Background(), "Home", "full")
	if err == nil {
		t.Fatal("ambiguous name accepted")
	}
	for _, want := range []string{"ambiguous", "Pat Lee", "net_aaaaaaaa", "Sam Roe", "net_bbbbbbbb", "net_cccccccc in an unknown account"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

func TestRefreshRotatesTokenBeforeUseAndUpdatesProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Refresh(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	devs, _ := e.store().List()
	if devs[0].RefreshToken != "lrr_refresh3" {
		t.Fatalf("token %q", devs[0].RefreshToken)
	}
	_, _, refreshes := e.admin.Snapshot()
	if !slices.Equal(refreshes, []string{"lrr_refresh1", "lrr_refresh2"}) {
		t.Fatal(refreshes)
	}
}

func TestRefreshRejectedMarksDeviceRevoked(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.RejectAll = true
	if _, err := e.client.Refresh(context.Background(), testadmin.DefaultNetworkID); err == nil {
		t.Fatal("want error")
	}
	st, _ := e.client.Status(context.Background())
	if !st.Networks[0].Revoked {
		t.Fatalf("%+v", st)
	}
}

func TestLogoutTearsDownRevokesAndForgets(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	_, _ = e.d.Journal().Record(journal.Op{Kind: "route", Network: testadmin.DefaultNetworkID})
	_, _ = e.d.Journal().Record(journal.Op{Kind: "other", Network: testadmin.OtherNetworkID})

	if err := e.client.Logout(context.Background(), "home"); err != nil {
		t.Fatal(err)
	}
	if got := e.os.Undone(); !slices.Equal(got, []string{"route"}) {
		t.Fatalf("undone %v", got)
	}
	_, revoked, _ := e.admin.Snapshot()
	if len(revoked) != 1 || revoked[0] != "lra_access3" {
		t.Fatalf("revoked %v", revoked)
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatal("state kept")
	}
}

func TestLogoutStillForgetsWhenAdminAlreadyRevokedTheDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.RejectAll = true
	if err := e.client.Logout(context.Background(), testadmin.DefaultNetworkID); err != nil {
		t.Fatal(err)
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatal("state kept")
	}
}

func TestLogoutKeepsStateWhenAdminUnreachableSoItCanBeRetried(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.Close()
	if err := e.client.Logout(context.Background(), testadmin.DefaultNetworkID); err == nil {
		t.Fatal("want error")
	}
	if devs, _ := e.store().List(); len(devs) != 1 {
		t.Fatal("state lost")
	}
}

// blockDelete makes deleting path fail until the returned func is called.
func blockDelete(t *testing.T, path string) func() {
	t.Helper()
	if runtime.GOOS == "windows" {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return func() { _ = f.Close() }
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	return func() { _ = os.Chmod(dir, 0o700) }
}

func TestLogoutReportsStateItCouldNotDeleteAndCanBeRetried(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	release := blockDelete(t, filepath.Join(e.dir, "state", "devices", testadmin.DefaultNetworkID+".json"))
	err := e.client.Logout(context.Background(), testadmin.DefaultNetworkID)
	release()
	if err == nil {
		t.Fatal("want error: the keys are still on disk")
	}
	if devs, _ := e.store().List(); len(devs) != 1 {
		t.Fatalf("devices %+v", devs)
	}
	if err := e.client.Logout(context.Background(), testadmin.DefaultNetworkID); err != nil {
		t.Fatal(err)
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatal("state kept")
	}
}

func TestDiagBundleHasNoSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	b, err := e.client.Diag(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	devs, _ := e.store().List()
	d := devs[0]
	for _, secret := range []string{d.PrivateKey, d.RefreshToken, "lra_", "203.0.113.9"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("bundle leaks %q: %s", secret, b)
		}
	}
	for _, want := range []string{"Home", "1.2.3", "100.96.0.2"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("bundle missing %q: %s", want, b)
		}
	}
}

func TestServerURLDefaultsToHostedAdminAndIsOverridable(t *testing.T) {
	t.Parallel()
	if got := daemon.ServerURL(""); got != "https://admin.lanroam.com" {
		t.Fatal(got)
	}
	if got := daemon.ServerURL("http://localhost:8080"); got != "http://localhost:8080" {
		t.Fatal(got)
	}
}

func TestTokenLoginEnrolsWithoutApprovalAndSendsMachineID(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_single", 1)
	n, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_single", Name: "box", OS: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if n.Network != "Home" || n.Address != "100.96.0.2" {
		t.Fatalf("%+v", n)
	}
	devs, _ := e.store().List()
	if len(devs) != 1 || devs[0].RefreshToken != "lrr_refresh1" {
		t.Fatalf("%+v", devs)
	}
	regs, _, _ := e.admin.Snapshot()
	f := e.admin.Enrolments()
	if len(f) != 1 || f[0].Get("public_key") != devs[0].PublicKey || regs[0] != devs[0].PublicKey ||
		f[0].Get("name") != "box" || f[0].Get("os") != "linux" || f[0].Get("app_version") != "1.2.3" || f[0].Get("enrolment_token") != "lre_single" {
		t.Fatalf("%v", f)
	}
	id := f[0].Get("machine_id")
	if len(id) < 16 {
		t.Fatalf("machine id %q", id)
	}
	if v := e.admin.Versions; len(v) == 0 || v[0] != "1.2.3" {
		t.Fatalf("X-Client-Version %v", v)
	}

	e.admin.AddToken("lre_two", 1)
	e.admin.SwitchNetwork(testadmin.OtherNetworkID, "Office")
	if _, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_two", Name: "box", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	if got := e.admin.Enrolments()[1].Get("machine_id"); got != id {
		t.Fatalf("machine id changed: %q vs %q", got, id)
	}
	ns, _ := e.client.Networks(context.Background())
	if len(ns) != 2 {
		t.Fatalf("networks %+v", ns)
	}

	e.start(nil)
	e.admin.AddToken("lre_three", 1)
	if _, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_three", Name: "box", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	if got := e.admin.Enrolments()[2].Get("machine_id"); got != id {
		t.Fatalf("machine id lost across restart: %q", got)
	}
}

func TestReusableTokenEnrolsSeveralMachines(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_fleet", 2)
	for range 2 {
		if _, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_fleet", Name: "box", OS: "linux"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTokenLoginRejectsUsedUnknownAndBadInput(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_once", 1)
	ctx := context.Background()
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_once", Name: "box", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"lre_once", "lre_nope"} {
		_, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: tok, Name: "box", OS: "linux"})
		if err == nil || !strings.Contains(err.Error(), "expired, used or revoked") || strings.Contains(err.Error(), tok) {
			t.Fatalf("%s: %v", tok, err)
		}
	}
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "", Name: "box", OS: "linux"}); err == nil {
		t.Fatal("empty token accepted")
	}
	if devs, _ := e.store().List(); len(devs) != 1 {
		t.Fatalf("%d devices", len(devs))
	}
}

func TestLeftoverJournalOpsShowAsDegradedNotConnected(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.d.Journal().Record(journal.Op{Kind: "iface", Network: testadmin.DefaultNetworkID}); err != nil {
		t.Fatal(err)
	}
	ns, err := e.client.Networks(context.Background())
	if err != nil || len(ns) != 1 || ns[0].Connected || !ns[0].Degraded {
		t.Fatalf("%+v %v", ns, err)
	}
}

func TestTokenEnrolmentResumesWithTheSameKeyAfterAFailure(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_single", 1)
	e.admin.Lock()
	e.admin.FailRegister = 1
	e.admin.Unlock()
	ctx := context.Background()
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_single", Name: "box", OS: "linux"}); err == nil {
		t.Fatal("want the first attempt to fail")
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatalf("saved a Device before registration: %+v", devs)
	}
	e.start(nil) // the daemon restarts between attempts
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_single", Name: "box", OS: "linux"}); err != nil {
		t.Fatalf("retry of a single-use token: %v", err)
	}
	devs, _ := e.store().List()
	regs, _, _ := e.admin.Snapshot()
	if len(devs) != 1 || len(e.admin.Enrolments()) != 1 || len(regs) != 1 || regs[0] != devs[0].PublicKey {
		t.Fatalf("devs %+v enrolments %d registers %v", devs, len(e.admin.Enrolments()), regs)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.dir, "state", "pending")); len(ents) != 0 {
		t.Fatalf("pending record left behind: %v", ents)
	}
}

func TestQuotaRefusalIsOneClearLine(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_q", 1)
	e.admin.Lock()
	e.admin.QuotaFull = true
	e.admin.Unlock()
	_, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_q", Name: "box", OS: "linux"})
	if err == nil || !strings.Contains(err.Error(), "Admin refused this device:") || !strings.Contains(err.Error(), "limit of 3 Devices") || strings.Contains(err.Error(), "admin: 403") {
		t.Fatalf("err %v", err)
	}
}

func TestLoginToAConnectedNetworkIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.AddToken("lre_again", 1)
	_, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_again", Name: "box", OS: "linux"})
	if err == nil || !strings.Contains(err.Error(), "run lanroam down") {
		t.Fatalf("err %v", err)
	}
}

// Admin moves a reused Device to the new keys when their secret arrives, which would cut off the connected install.
func TestLoginToAConnectedNetworkSubmitsNoSecret(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	submissions := func() int {
		e.admin.Lock()
		defer e.admin.Unlock()
		return len(e.admin.PSKSubmissions)
	}
	before := submissions()
	e.admin.AddToken("lre_again", 1)
	if _, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_again", Name: "box", OS: "linux"}); err == nil {
		t.Fatal("signed in over a connected network")
	}
	if got := submissions(); before == 0 || got != before {
		t.Fatalf("%d secrets submitted before, %d after", before, got)
	}
}

func TestMachineIDFromTheSystemIsSentOnSignInAndRefresh(t *testing.T) {
	t.Parallel()
	const id = "11112222333344445555666677778888"
	e := newEnv(t, func(c *daemon.Config) { c.MachineID = func() string { return id } })
	e.admin.AddToken("lre_single", 1)
	if _, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_single", Name: "box", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	if got := e.admin.Enrolments()[0].Get("machine_id"); got != id {
		t.Fatalf("enrolled as %q", got)
	}
	if _, err := e.client.Refresh(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.Lock()
	defer e.admin.Unlock()
	if n := len(e.admin.RefreshMachines); n == 0 || e.admin.RefreshMachines[n-1] != id {
		t.Fatalf("refreshed as %q", e.admin.RefreshMachines)
	}
}

func TestDiagLeavesOutJournalArguments(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	_, err := e.d.Journal().Record(journal.Op{Kind: "route", Network: testadmin.DefaultNetworkID, Args: map[string]string{"dst": "203.0.113.9/32", "gw": "192.168.1.1", "dev": "eth0"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.client.Diag(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"203.0.113.9", "192.168.1.1", "eth0"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("bundle leaks %q: %s", leak, b)
		}
	}
	if !strings.Contains(string(b), `"kind":"route"`) {
		t.Fatalf("op kind missing: %s", b)
	}
}

func TestReusingARotatedRefreshTokenRevokesTheSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	dev, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	stale := dev.RefreshToken
	if _, err := e.client.Refresh(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	// An old copy of the state (a failed save, a restored backup) presents the rotated token.
	dev.RefreshToken = stale
	if err := e.store().Save(dev); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.Refresh(context.Background(), "Home"); err == nil {
		t.Fatal("stale token accepted")
	}
}

func TestBrowserLoginAuthorizeURLCarriesMachineAndPKCE(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	out, err := e.client.LoginAuthorize(context.Background(), ipc.AuthorizeRequest{
		Name: "box", OS: "darwin", RedirectURI: "http://127.0.0.1:5555/callback",
		CodeChallenge: "chal", State: "st", Nonce: "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(out.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{
		"response_type": "code", "redirect_uri": "http://127.0.0.1:5555/callback", "code_challenge": "chal", "code_challenge_method": "S256",
		"state": "st", "nonce": "no", "name": "box", "os": "darwin", "app_version": "1.2.3",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if len(q.Get("machine_id")) < 16 || u.Path != "/oauth/authorize" || u.Host != strings.TrimPrefix(e.admin.URL, "http://") {
		t.Fatalf("url %s", out.URL)
	}
}

func TestBrowserLoginAuthorizeRejectsNonLoopbackRedirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	for _, r := range []string{"https://evil.example/callback", "http://127.0.0.1:5555/other", "http://localhost:5555/callback", ""} {
		_, err := e.client.LoginAuthorize(context.Background(), ipc.AuthorizeRequest{Name: "b", OS: "linux", RedirectURI: r, CodeChallenge: "c", State: "s", Nonce: "n"})
		if err == nil {
			t.Errorf("accepted redirect %q", r)
		}
	}
}

func TestBrowserLoginCodeStoresNothingUntilConfirmed(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.CodeNonce = "no"
	e.authorize("no")
	pv, err := e.client.LoginCode(context.Background(), ipc.CodeLogin{Code: "c1", CodeVerifier: verifier, RedirectURI: "http://127.0.0.1:5555/callback", Nonce: "no"})
	if err != nil {
		t.Fatal(err)
	}
	if pv.Network != "Home" || pv.Account != "Pat Lee" || pv.ConfirmID == "" {
		t.Fatalf("%+v", pv)
	}
	f := e.admin.CodeExchanges()
	if len(f) != 1 || f[0].Get("grant_type") != "authorization_code" || f[0].Get("code") != "c1" ||
		f[0].Get("code_verifier") != verifier || f[0].Get("redirect_uri") != "http://127.0.0.1:5555/callback" {
		t.Fatalf("%v", f)
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatalf("stored before confirmation: %+v", devs)
	}
	n, err := e.client.LoginConfirm(context.Background(), pv.ConfirmID)
	if err != nil {
		t.Fatal(err)
	}
	if n.Network != "Home" {
		t.Fatalf("%+v", n)
	}
	devs, _ := e.store().List()
	if len(devs) != 1 || devs[0].NetworkName != "Home" || devs[0].RefreshToken == "" {
		t.Fatalf("%+v", devs)
	}
	if _, err := e.client.LoginConfirm(context.Background(), pv.ConfirmID); err == nil {
		t.Fatal("a sign-in was confirmed twice")
	}
}

func TestDecliningABrowserLoginStoresNothingAndRevokesTheDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.CodeNonce = "no"
	e.authorize("no")
	pv, err := e.client.LoginCode(context.Background(), ipc.CodeLogin{Code: "c1", CodeVerifier: verifier, RedirectURI: "http://127.0.0.1:5555/callback", Nonce: "no"})
	if err != nil {
		t.Fatal(err)
	}
	e.admin.Lock()
	sent := len(e.admin.PSKSubmissions)
	e.admin.Unlock()
	if sent != 0 {
		t.Fatal("submitted a secret before the user confirmed, which is when Admin hands over a reused Device")
	}
	if err := e.client.LoginDecline(context.Background(), pv.ConfirmID); err != nil {
		t.Fatal(err)
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatalf("stored %+v", devs)
	}
	if _, revoked, _ := e.admin.Snapshot(); len(revoked) != 1 {
		t.Fatalf("revoked %v", revoked)
	}
	if _, err := e.client.LoginConfirm(context.Background(), pv.ConfirmID); err == nil {
		t.Fatal("a declined sign-in was confirmed")
	}
}

func TestSignInPreviewNamesTheApprover(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	e.admin.ApproverEmail = "pat@example.com"
	e.admin.CodeNonce = "no"
	e.authorize("no")
	pv, err := e.client.LoginCode(ctx, ipc.CodeLogin{Code: "c1", CodeVerifier: verifier, RedirectURI: "http://127.0.0.1:5555/callback", Nonce: "no"})
	if err != nil || pv.ApproverEmail != "pat@example.com" {
		t.Fatalf("browser: %+v %v", pv, err)
	}
}

func TestResumedSignInStillNamesTheApprover(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	e.admin.ApproverEmail = "pat@example.com"
	e.admin.FailRegister = 1
	e.admin.Approve()
	st, err := e.client.LoginStart(ctx, ipc.LoginRequest{Name: "b", OS: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.LoginWait(ctx, st.LoginID); err == nil {
		t.Fatal("registration was meant to fail")
	}
	pv, err := e.client.LoginWait(ctx, st.LoginID)
	if err != nil || pv.ApproverEmail != "pat@example.com" {
		t.Fatalf("%+v %v", pv, err)
	}
}

func TestConfirmingAnUnknownSignInStoresNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	if _, err := e.client.LoginConfirm(context.Background(), "forged"); err == nil {
		t.Fatal("accepted")
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatalf("stored %+v", devs)
	}
}

func TestBrowserLoginCodeRefusesWrongNonceAndStoresNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.CodeNonce = "other"
	e.authorize("no")
	_, err := e.client.LoginCode(context.Background(), ipc.CodeLogin{Code: "c1", CodeVerifier: verifier, RedirectURI: "http://127.0.0.1:5555/callback", Nonce: "no"})
	if err == nil {
		t.Fatal("nonce mismatch accepted")
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatalf("stored %+v", devs)
	}
}

func TestBrowserLoginCodeReportsExpiredCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.CodeError = "invalid_grant"
	e.authorize("no")
	_, err := e.client.LoginCode(context.Background(), ipc.CodeLogin{Code: "c1", CodeVerifier: verifier, RedirectURI: "http://127.0.0.1:5555/callback", Nonce: "no"})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("%v", err)
	}
}

const verifier = "0123456789012345678901234567890123456789012"

type driverOS struct {
	*fakeOS
	err error
}

func (d driverOS) NetworkDriver() (string, bool, error) { return "9.27.0.0", d.err == nil, d.err }

func TestDiagNamesTheNetworkDriverOnlyWhereThereIsOne(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		os   daemon.OS
		want string
	}{
		"driver":    {driverOS{&fakeOS{}, nil}, `"network_driver":{"version":"9.27.0.0","tested":true}`},
		"missing":   {driverOS{&fakeOS{}, os.ErrNotExist}, `"error":"file does not exist"`},
		"no driver": {&fakeOS{}, ""},
	} {
		e := newEnv(t, func(c *daemon.Config) { c.OS = tc.os })
		b, err := e.client.Diag(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(b), "network_driver"); got != (tc.want != "") || !strings.Contains(string(b), tc.want) {
			t.Errorf("%s: %s", name, b)
		}
	}
}

func TestSuspendedIsDistinctFromRevokedAndRecovers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()

	e.admin.Lock()
	e.admin.Suspended = true
	e.admin.Unlock()
	if _, err := e.client.Up(ctx, "Home"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "suspend") {
		t.Fatalf("up while suspended: %v", err)
	}
	st, err := e.client.Status(ctx)
	if err != nil || len(st.Networks) != 1 || !st.Networks[0].Suspended || st.Networks[0].Revoked || st.Networks[0].Connected {
		t.Fatalf("status while suspended: %+v %v", st, err)
	}

	e.admin.Lock()
	e.admin.Suspended = false
	e.admin.Unlock()
	n, err := e.client.Up(ctx, "Home")
	if err != nil || n.Suspended || n.Revoked || !n.Connected {
		t.Fatalf("up after unsuspending: %+v %v", n, err)
	}
}

func TestProfileForbiddenMarksSuspendedNotRevoked(t *testing.T) {
	t.Parallel()
	e := &env{t: t, dir: t.TempDir(), admin: testadmin.New(), os: &fakeOS{}}
	t.Cleanup(e.admin.Close)
	e.start(nil)
	e.login()
	ctx := context.Background()

	e.admin.Lock()
	e.admin.ProfileSuspended = true
	e.admin.Unlock()
	if _, err := e.client.Refresh(ctx, "Home"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "suspend") {
		t.Fatalf("refresh while suspended: %v", err)
	}
	st, _ := e.client.Status(ctx)
	if !st.Networks[0].Suspended || st.Networks[0].Revoked {
		t.Fatalf("expected suspended=true revoked=false, got %+v", st.Networks[0])
	}

	e.admin.Lock()
	e.admin.ProfileSuspended = false
	e.admin.Unlock()
	n, err := e.client.Refresh(ctx, "Home")
	if err != nil || n.Suspended || n.Revoked {
		t.Fatalf("refresh after unsuspending: %+v %v", n, err)
	}

	e.admin.Lock()
	e.admin.RejectAll = true
	e.admin.Unlock()
	if _, err := e.client.Refresh(ctx, "Home"); err == nil {
		t.Fatal("expected refresh failure when revoked")
	}
	st, _ = e.client.Status(ctx)
	if !st.Networks[0].Revoked || st.Networks[0].Suspended {
		t.Fatalf("expected revoked=true suspended=false, got %+v", st.Networks[0])
	}
}

func TestSuspendedDeviceCannotConnectOfflineAndCanStillLogout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()

	e.admin.Lock()
	e.admin.Suspended = true
	e.admin.Unlock()
	if _, err := e.client.Refresh(ctx, "Home"); err == nil {
		t.Fatal("expected refresh error")
	}
	if err := e.client.Logout(ctx, "Home"); err != nil {
		t.Fatalf("logout while suspended: %v", err)
	}
	if devs, _ := e.store().List(); len(devs) != 0 {
		t.Fatalf("device kept after logout: %+v", devs)
	}

	e.admin.Lock()
	e.admin.Suspended = false
	e.admin.Unlock()
	e.login()
	e.admin.Lock()
	e.admin.Suspended = true
	e.admin.Unlock()
	_, _ = e.client.Refresh(ctx, "Home")
	e.admin.Close()
	if _, err := e.client.Up(ctx, "Home"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "suspend") {
		t.Fatalf("offline up while suspended: %v", err)
	}
}

func TestStatusCarriesSignedInUserIdentity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("from profile and updated on refresh", func(t *testing.T) {
		e := newEnv(t, nil)
		st, err := e.client.Status(ctx)
		if err != nil || st.UserName != "" || st.UserEmail != "" {
			t.Fatalf("signed-out status: %+v %v", st, err)
		}
		e.admin.Lock()
		e.admin.UserName, e.admin.UserEmail = "Pat Lee", "pat@example.com"
		e.admin.Unlock()
		e.login()

		st, err = e.client.Status(ctx)
		if err != nil || st.UserName != "Pat Lee" || st.UserEmail != "pat@example.com" {
			t.Fatalf("status after login: %+v %v", st, err)
		}

		e.admin.Lock()
		e.admin.UserName, e.admin.UserEmail = "Patrick Lee", "patrick@example.com"
		e.admin.Unlock()
		if _, err := e.client.Refresh(ctx, "Home"); err != nil {
			t.Fatal(err)
		}
		st, err = e.client.Status(ctx)
		if err != nil || st.UserName != "Patrick Lee" || st.UserEmail != "patrick@example.com" {
			t.Fatalf("status after refresh: %+v %v", st, err)
		}

		if err := e.client.Logout(ctx, "Home"); err != nil {
			t.Fatal(err)
		}
		st, err = e.client.Status(ctx)
		if err != nil || st.UserName != "" || st.UserEmail != "" {
			t.Fatalf("status after logout: %+v %v", st, err)
		}
	})

	t.Run("falls back to device owner email when profile omits user", func(t *testing.T) {
		e := newEnv(t, nil)
		e.login()
		st, err := e.client.Status(ctx)
		if err != nil || st.UserName != "" || st.UserEmail != "owner@example.com" {
			t.Fatalf("status: %+v %v", st, err)
		}
		if _, err := e.client.Refresh(ctx, "Home"); err != nil {
			t.Fatal(err)
		}
		st, err = e.client.Status(ctx)
		if err != nil || st.UserEmail != "owner@example.com" {
			t.Fatalf("email lost after refresh: %+v %v", st, err)
		}
	})

	t.Run("does not splice name from a different user across stored devices", func(t *testing.T) {
		e := newEnv(t, nil)
		e.login()
		if err := e.store().Save(state.Device{
			NetworkID:   "net_other",
			NetworkName: "Office",
			DeviceID:    "dev_other",
			Profile:     state.Profile{UserName: "Alice Other", UserEmail: "alice@example.com"},
		}); err != nil {
			t.Fatal(err)
		}

		st, err := e.client.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st.UserEmail == "owner@example.com" && st.UserName != "" {
			t.Fatalf("spliced different user's name onto owner@example.com: %+v", st)
		}

		if _, err := e.client.Up(ctx, "Home"); err != nil {
			t.Fatal(err)
		}
		st, err = e.client.Status(ctx)
		if err != nil || st.UserEmail != "owner@example.com" || st.UserName != "" {
			t.Fatalf("connected status spliced another user's name: %+v %v", st, err)
		}

		if err := e.store().Save(state.Device{
			NetworkID:   "net_same_user",
			NetworkName: "Lab",
			DeviceID:    "dev_same_user",
			Profile:     state.Profile{UserName: "Owner Name", UserEmail: "OWNER@example.com"},
		}); err != nil {
			t.Fatal(err)
		}
		st, err = e.client.Status(ctx)
		if err != nil || st.UserEmail != "owner@example.com" || st.UserName != "Owner Name" {
			t.Fatalf("did not borrow name from case-insensitive matching email: %+v %v", st, err)
		}
	})
}
