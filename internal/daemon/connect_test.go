package daemon_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

// tick runs one monitor check and returns once it has finished and the monitor is waiting again.
func (e *env) tick() {
	e.t.Helper()
	before := e.waits.Load()
	select {
	case e.ticks <- struct{}{}:
	case <-time.After(2 * time.Second):
		e.t.Fatal("monitor is not waiting")
	}
	for e.waits.Load() == before {
		time.Sleep(time.Millisecond)
	}
}

func (e *env) info() ipc.NetworkInfo {
	e.t.Helper()
	ns, err := e.client.Networks(context.Background())
	if err != nil || len(ns) == 0 {
		e.t.Fatalf("networks %v %v", ns, err)
	}
	return ns[0]
}

func (e *env) up(ref string) error {
	_, err := e.client.Up(context.Background(), ref)
	return err
}

func TestUpConnectsThroughTheBackendWithTheDevicesProfile(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	n, err := e.client.Up(context.Background(), "home")
	if err != nil {
		t.Fatal(err)
	}
	if n.State != "connected" || !n.Connected || n.Lease != "192.168.161.50" || n.Mode != "full" {
		t.Fatalf("%+v", n)
	}
	spec := e.os.specs[0]
	if spec.Network != "n1" || spec.Mode != plan.Full || spec.Device.Profile.Endpoint != "203.0.113.9:51820" || spec.Device.PrivateKey == "" || spec.Journal != e.d.Journal() {
		t.Fatalf("%+v", spec)
	}
	if got := e.info(); got.State != "connected" || got.RxBytes != 7 {
		t.Fatalf("%+v", got)
	}
}

func TestEveryAdminCallCarriesTheBareClientVersion(t *testing.T) {
	e := newEnv(t, func(c *daemon.Config) { c.Version = "v2.0.1" })
	e.login()
	if err := e.up("n1"); err != nil {
		t.Fatal(err)
	}
	seen := e.admin.SeenVersions()
	if len(seen) < 4 {
		t.Fatalf("seen %v", seen)
	}
	for _, v := range seen {
		if v != "2.0.1" {
			t.Fatalf("seen %v", seen)
		}
	}
}

func TestUpDisconnectsTheOtherNetwork(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	second := e.store()
	d, _, _ := second.Get("n1")
	d.NetworkID, d.NetworkName, d.DeviceID = "n2", "Office", "dev-2"
	if err := second.Save(d); err != nil {
		t.Fatal(err)
	}
	if err := e.up("n1"); err != nil {
		t.Fatal(err)
	}
	if err := e.up("Office"); err != nil {
		t.Fatal(err)
	}
	if !e.os.session(0).Closed() {
		t.Error("first session left running")
	}
	if got := e.os.Undone(); len(got) != 1 || got[0] != "iface" {
		t.Errorf("first Network's changes not undone: %v", got)
	}
	ns, _ := e.client.Networks(context.Background())
	for _, n := range ns {
		if want := n.Network == "Office"; n.Connected != want {
			t.Errorf("%s connected=%v", n.Network, n.Connected)
		}
	}
}

func TestDownRestoresEverything(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if err := e.up("n1"); err != nil {
		t.Fatal(err)
	}
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !e.os.session(0).Closed() || len(e.os.Undone()) != 1 || len(e.d.Journal().Pending()) != 0 {
		t.Fatalf("closed=%v undone=%v pending=%v", e.os.session(0).Closed(), e.os.Undone(), e.d.Journal().Pending())
	}
	if got := e.info(); got.State != "disconnected" || got.Connected {
		t.Fatalf("%+v", got)
	}
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatalf("down while down: %v", err)
	}
}

func TestFailedUpUndoesWhatItChanged(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.os.connectErr = context.DeadlineExceeded
	if err := e.up("n1"); err == nil {
		t.Fatal("want error")
	}
	if got := e.os.Undone(); len(got) != 1 || got[0] != "partial" {
		t.Fatalf("undone %v", got)
	}
	if got := e.info(); got.State != "disconnected" {
		t.Fatalf("%+v", got)
	}
}

func TestSetModeIsSavedAndAppliedToALiveConnection(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if err := e.up("n1"); err != nil {
		t.Fatal(err)
	}
	n, err := e.client.SetMode(context.Background(), "n1", "subnet", []string{"10.20.1.5/16"})
	if err != nil {
		t.Fatal(err)
	}
	if n.Mode != "subnet" || len(n.Routes) != 1 || n.Routes[0] != "10.20.0.0/16" || n.State != "connected" {
		t.Fatalf("%+v", n)
	}
	if !e.os.session(0).Closed() || e.os.connects() != 2 {
		t.Fatal("connection not rebuilt")
	}
	spec := e.os.specs[1]
	if spec.Mode != plan.Subnet || len(spec.Routes) != 1 || spec.Routes[0].String() != "10.20.0.0/16" {
		t.Fatalf("%+v", spec)
	}
	d, _, _ := e.store().Get("n1")
	if d.Mode != "subnet" {
		t.Fatalf("not persisted: %+v", d)
	}
}

func TestSetModeWhileDisconnectedOnlySaves(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.SetMode(context.Background(), "n1", "subnet", nil); err != nil {
		t.Fatal(err)
	}
	if e.os.connects() != 0 {
		t.Fatal("connected")
	}
}

func TestSetModeRejectsBadInput(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	for _, c := range []struct {
		mode   string
		routes []string
	}{{"tunnel", nil}, {"subnet", []string{"nonsense"}}, {"subnet", []string{"::/0"}}, {"full", []string{"10.0.0.0/8"}}} {
		if _, err := e.client.SetMode(context.Background(), "n1", c.mode, c.routes); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if _, err := e.client.SetMode(context.Background(), "nope", "full", nil); err == nil {
		t.Error("unknown network accepted")
	}
}

func TestLostSessionIsRebuiltAndFailuresBackOff(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if err := e.up("n1"); err != nil {
		t.Fatal(err)
	}
	e.os.session(0).set(daemon.SessionLost)
	e.os.connectErr = context.DeadlineExceeded
	e.tick()
	if !e.os.session(0).Closed() || len(e.os.Undone()) != 2 {
		t.Fatalf("old session not torn down: undone %v", e.os.Undone())
	}
	got := e.info()
	if got.State != "reconnecting" || got.Error == "" || got.RetryAt == nil || !got.RetryAt.Equal(time.Unix(0, e.now.Load()).Add(5*time.Second)) {
		t.Fatalf("%+v", got)
	}
	n := e.os.connects()
	e.tick() // too early
	if e.os.connects() != n {
		t.Fatal("retried before the backoff elapsed")
	}
	e.now.Add(int64(6 * time.Second))
	e.tick()
	if e.os.connects() != n+1 || e.info().RetryAt.Sub(time.Unix(0, e.now.Load())) != 10*time.Second {
		t.Fatalf("connects %d, %+v", e.os.connects(), e.info())
	}
	e.os.connectErr = nil
	e.now.Add(int64(11 * time.Second))
	e.tick()
	if got := e.info(); got.State != "connected" || got.Error != "" {
		t.Fatalf("%+v", got)
	}
}

func TestUnderlayDownIsReportedAndRecovers(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if err := e.up("n1"); err != nil {
		t.Fatal(err)
	}
	e.os.session(0).set(daemon.SessionUnderlayDown)
	e.tick()
	if got := e.info(); got.State != "underlay_down" || !got.Connected {
		t.Fatalf("%+v", got)
	}
	if e.os.connects() != 1 {
		t.Fatal("rebuilt for an underlay outage")
	}
	e.os.session(0).set(daemon.SessionConnected)
	e.tick()
	if got := e.info(); got.State != "connected" {
		t.Fatalf("%+v", got)
	}
}

func TestLogoutDisconnectsFirst(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if err := e.up("n1"); err != nil {
		t.Fatal(err)
	}
	if err := e.client.Logout(context.Background(), "n1"); err != nil {
		t.Fatal(err)
	}
	if !e.os.session(0).Closed() || len(e.os.Undone()) != 1 {
		t.Fatalf("closed=%v undone=%v", e.os.session(0).Closed(), e.os.Undone())
	}
}

func TestUpRefusedWhenRevoked(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.admin.RejectAll = true
	if err := e.up("n1"); err == nil {
		t.Fatal("want error")
	}
	if got := e.info(); got.State != "revoked" {
		t.Fatalf("%+v", got)
	}
	if err := e.up("n1"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("err %v", err)
	}
	if e.os.connects() != 0 {
		t.Fatal("connected a revoked Device")
	}
}

func TestUpdateRequiredFromAdmin(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.admin.Gate("1.3.0", "1.4.0")
	err := e.up("n1")
	if err == nil || !strings.Contains(err.Error(), "update required") || !strings.Contains(err.Error(), "1.3.0") {
		t.Fatalf("err %v", err)
	}
	if e.os.connects() != 0 {
		t.Fatal("connected below the minimum version")
	}
	got := e.info()
	if !got.UpdateRequired || got.MinClientVersion != "1.3.0" {
		t.Fatalf("%+v", got)
	}
	if _, err := e.client.Refresh(context.Background(), "n1"); err == nil || !strings.Contains(err.Error(), "update required") {
		t.Fatalf("refresh err %v", err)
	}
}

func TestProfileVersionsDriveUpdateAvailable(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.admin.Gate("1.0.0", "1.4.0")
	n, err := e.client.Refresh(context.Background(), "n1")
	if err != nil {
		t.Fatal(err)
	}
	if n.UpdateRequired || !n.UpdateAvailable || n.RecommendedClientVersion != "1.4.0" {
		t.Fatalf("%+v", n)
	}
	e.admin.Gate("1.0.0", "1.2.3")
	n, _ = e.client.Refresh(context.Background(), "n1")
	if n.UpdateAvailable {
		t.Fatalf("%+v", n)
	}
}

func TestDevBuildNeverClaimsAnUpdateIsRequired(t *testing.T) {
	e := newEnv(t, func(c *daemon.Config) { c.Version = "dev" })
	e.login()
	e.admin.Gate("", "9.9.9")
	n, _ := e.client.Refresh(context.Background(), "n1")
	if n.UpdateRequired || n.UpdateAvailable {
		t.Fatalf("%+v", n)
	}
}

var _ = state.Device{}
