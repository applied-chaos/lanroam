package daemon_test

import (
	"context"
	"errors"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func TestUpConnectsWithTheDeviceAndDownTearsDown(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()
	n, err := e.client.Up(ctx, "Home")
	if err != nil || !n.Connected || n.Mode != plan.Full {
		t.Fatalf("%+v %v", n, err)
	}
	if len(e.os.specs) != 1 || e.os.specs[0].Network != testadmin.DefaultNetworkID || e.os.specs[0].Mode != plan.Full ||
		e.os.specs[0].Conn.Endpoint.String() != "203.0.113.9:51820" || e.os.specs[0].MACSeed == "" {
		t.Fatalf("%+v", e.os.specs)
	}
	if err := e.client.Down(ctx); err != nil {
		t.Fatal(err)
	}
	ns, _ := e.client.Networks(ctx)
	if ns[0].Connected || !slices.Equal(e.os.Undone(), []string{"iface"}) || e.os.closed != 1 {
		t.Fatalf("%+v undone=%v closed=%d", ns, e.os.Undone(), e.os.closed)
	}
	if err := e.client.Down(ctx); err != nil {
		t.Fatalf("down when already down: %v", err)
	}
}

func TestUpWithoutNetworkPicksTheOnlyDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
}

func secondDevice(e *env) {
	e.admin.AddToken("lre_second", 1)
	e.admin.SwitchNetwork(testadmin.OtherNetworkID, "Office")
	if _, err := e.client.LoginToken(context.Background(), ipc.TokenLogin{Token: "lre_second", Name: "box", OS: "linux"}); err != nil {
		e.t.Fatal(err)
	}
	e.admin.SwitchNetwork(testadmin.DefaultNetworkID, "Home")
}

func TestUpSwitchesNetworks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	secondDevice(e)
	ctx := context.Background()
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatal(err)
	}
	n, err := e.client.Up(ctx, "Office")
	if err != nil || n.Network != "Office" || !n.Connected {
		t.Fatalf("%+v %v", n, err)
	}
	ns, _ := e.client.Networks(ctx)
	var connected []string
	for _, x := range ns {
		if x.Connected {
			connected = append(connected, x.Network)
		}
	}
	if !slices.Equal(connected, []string{"Office"}) || e.os.connects != 2 || !slices.Equal(e.os.Undone(), []string{"iface"}) {
		t.Fatalf("connected %v connects %d undone %v", connected, e.os.connects, e.os.Undone())
	}
}

func TestUpOnTheConnectedNetworkIsANoOp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	secondDevice(e)
	ctx := context.Background()
	if _, err := e.client.Up(ctx, ""); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("ambiguous up: %v", err)
	}
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatalf("up again on the connected Network: %v", err)
	}
	if e.os.connects != 1 {
		t.Fatalf("reconnected an already connected Network: %d", e.os.connects)
	}
}

func TestFailedUpRollsBackWhatItChanged(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.os.connErr = errors.New("no handshake")
	if _, err := e.client.Up(context.Background(), "Home"); err == nil || !strings.Contains(err.Error(), "no handshake") {
		t.Fatalf("err %v", err)
	}
	if !slices.Equal(e.os.Undone(), []string{"iface"}) {
		t.Fatalf("undone %v", e.os.Undone())
	}
	ns, _ := e.client.Networks(context.Background())
	if ns[0].Connected {
		t.Fatal("still connected")
	}
}

func TestUpRefusesARevokedDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	d, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	d.Revoked = true
	_ = e.store().Save(d)
	if _, err := e.client.Up(context.Background(), "Home"); err == nil || !strings.Contains(err.Error(), "this device was revoked") {
		t.Fatalf("err %v", err)
	}
}

func TestUpUsesCachedProfileWhenAdminIsUnreachable(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.Close()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
}

func TestSetModeIsKeptAndAppliedToAConnectedNetwork(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()
	if _, err := e.client.SetMode(ctx, "Home", plan.Mode("bogus")); err == nil {
		t.Fatal("accepted a bad mode")
	}
	if n, err := e.client.SetMode(ctx, "Home", plan.Subnet); err != nil || n.Mode != plan.Subnet || n.Connected {
		t.Fatalf("%+v %v", n, err)
	}
	if _, err := e.client.Up(ctx, "Home"); err != nil || e.os.specs[0].Mode != plan.Subnet {
		t.Fatalf("%v %+v", err, e.os.specs)
	}
	n, err := e.client.SetMode(ctx, "Home", plan.Full)
	if err != nil || n.Mode != plan.Full || !n.Connected {
		t.Fatalf("%+v %v", n, err)
	}
	if len(e.os.specs) != 2 || e.os.specs[1].Mode != plan.Full || !slices.Equal(e.os.Undone(), []string{"iface"}) {
		t.Fatalf("specs=%+v undone=%v", e.os.specs, e.os.Undone())
	}
	var dev state.Device
	dev, _, _ = e.store().Get(testadmin.DefaultNetworkID)
	if dev.Profile.RouteMode != plan.Full || dev.PendingRouting != nil {
		t.Fatalf("stored %q / pending %v", dev.Profile.RouteMode, dev.PendingRouting)
	}
	if e.admin.RouteMode != "full" {
		t.Fatalf("Admin holds %q", e.admin.RouteMode)
	}
}

func TestLogoutDisconnectsFirst(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	_, _ = e.client.Up(context.Background(), "Home")
	if err := e.client.Logout(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if e.os.closed != 1 || !slices.Equal(e.os.Undone(), []string{"iface"}) {
		t.Fatalf("closed=%d undone=%v", e.os.closed, e.os.Undone())
	}
}

func TestLostSessionIsRebuilt(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	e.os.health = "lost"
	e.os.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		e.os.mu.Lock()
		n := e.os.connects
		e.os.mu.Unlock()
		if n >= 2 {
			ns, _ := e.client.Networks(context.Background())
			if !ns[0].Connected {
				t.Fatal("not connected after rebuild")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("session was not rebuilt")
}

func TestSubnetRoutesAreNormalisedKeptAndPassedToTheBackend(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()
	for _, bad := range []netip.Prefix{netip.MustParsePrefix("::/0"), netip.MustParsePrefix("::ffff:10.0.0.0/104"), {}} {
		if _, err := e.client.SetMode(ctx, "Home", plan.Subnet, bad); err == nil || !strings.Contains(err.Error(), "routes:") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := e.client.SetMode(ctx, "Home", plan.Full, netip.MustParsePrefix("10.0.0.0/8")); err == nil {
		t.Error("accepted routes in full mode")
	}
	if _, err := e.client.SetMode(ctx, "Home", plan.Subnet, netip.MustParsePrefix("10.20.1.5/16"), netip.MustParsePrefix("10.30.0.0/16"), netip.MustParsePrefix("2001:db8:5::1/48")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatal(err)
	}
	got := e.os.specs[0].Routes
	if len(got) != 3 || got[0].String() != "10.20.0.0/16" || got[1].String() != "10.30.0.0/16" || got[2].String() != "2001:db8:5::/48" {
		t.Fatalf("routes %v", got)
	}
	// Back to full mode drops them.
	if _, err := e.client.SetMode(ctx, "Home", plan.Full); err != nil {
		t.Fatal(err)
	}
	if dev, _, _ := e.store().Get(testadmin.DefaultNetworkID); len(dev.Profile.Routes) != 0 || len(e.os.specs[1].Routes) != 0 {
		t.Fatalf("routes kept in full mode: %v / %v", dev.Profile.Routes, e.os.specs[1].Routes)
	}
}

func TestFailedRebuildsBackOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond; c.RetryBase = 100 * time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	e.os.health, e.os.connErr = "lost", context.DeadlineExceeded
	e.os.mu.Unlock()
	time.Sleep(450 * time.Millisecond)
	e.os.mu.Lock()
	n := e.os.connects
	e.os.mu.Unlock()
	// Without backoff this would be around 90 attempts; with 100ms doubling, a handful.
	if n < 2 || n > 6 {
		t.Fatalf("%d connects in 450ms", n)
	}
	e.os.mu.Lock()
	e.os.connErr = nil
	e.os.mu.Unlock()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ns, _ := e.client.Networks(context.Background()); len(ns) == 1 && ns[0].Connected {
			e.os.mu.Lock()
			c := e.os.connects
			e.os.mu.Unlock()
			if c > n {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never reconnected")
}

func TestUpAfterAFailedDownRetriesTheTeardownAndReconnects(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	e.os.fail = true
	e.os.mu.Unlock()
	if err := e.client.Down(ctx); err == nil {
		t.Fatal("want teardown error")
	}
	e.os.mu.Lock()
	e.os.fail = false
	e.os.mu.Unlock()
	n, err := e.client.Up(ctx, "Home")
	if err != nil || !n.Connected || e.os.connects != 2 {
		t.Fatalf("%+v %v connects=%d", n, err, e.os.connects)
	}
}

func TestUpConnectsToAnIPv6Endpoint(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.Lock()
	e.admin.Endpoint = "[2001:db8:113::1]:51820"
	e.admin.Unlock()
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if got := e.os.specs[0].Conn.Endpoint.String(); got != "[2001:db8:113::1]:51820" {
		t.Fatalf("endpoint %s", got)
	}
}

func TestSetModeRefusesOfflineAndChangesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.Close()
	_, err := e.client.SetMode(context.Background(), "Home", plan.Subnet)
	if err == nil || !strings.Contains(err.Error(), "cannot reach Admin") {
		t.Fatalf("%v", err)
	}
	dev, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	if dev.Profile.RouteMode != plan.Full || dev.PendingRouting != nil {
		t.Fatalf("stored %q / %v", dev.Profile.RouteMode, dev.PendingRouting)
	}
}

func TestModeComesFromTheProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.SetRouting("subnet", "10.20.0.0/16")
	e.login()
	n, err := e.client.Up(context.Background(), "Home")
	if err != nil || n.Mode != plan.Subnet || len(n.Routes) != 1 || e.os.specs[0].Mode != plan.Subnet {
		t.Fatalf("%+v %v %+v", n, err, e.os.specs)
	}
}

func TestPendingRoutingIsUploadedOnceOnTheNextSync(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	dev, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	dev.PendingRouting = &state.Routing{Mode: plan.Subnet, Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}
	if err := e.store().Save(dev); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := e.client.Refresh(context.Background(), "Home"); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.admin.RoutingPuts) != 1 || e.admin.RouteMode != "subnet" {
		t.Fatalf("puts %v mode %q", e.admin.RoutingPuts, e.admin.RouteMode)
	}
	dev, _, _ = e.store().Get(testadmin.DefaultNetworkID)
	if dev.PendingRouting != nil || dev.Profile.RouteMode != plan.Subnet || len(dev.Profile.Routes) != 1 {
		t.Fatalf("%+v", dev)
	}
}

func TestPendingRoutingWaitsForAnAdminThatPredatesRouteMode(t *testing.T) {
	t.Parallel()
	e := &env{t: t, dir: t.TempDir(), admin: testadmin.New(), os: &fakeOS{}}
	t.Cleanup(e.admin.Close)
	e.start(nil)
	e.login()
	e.admin.SetRouting("")
	e.admin.NoRouteMode = true
	dev, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	dev.PendingRouting = &state.Routing{Mode: plan.Subnet, Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}
	if err := e.store().Save(dev); err != nil {
		t.Fatal(err)
	}
	n, err := e.client.Refresh(context.Background(), "Home")
	if err != nil || n.Mode != plan.Subnet || len(n.Routes) != 1 {
		t.Fatalf("%+v %v", n, err)
	}
	if dev, _, _ = e.store().Get(testadmin.DefaultNetworkID); dev.PendingRouting == nil {
		t.Fatalf("dropped the local mode: %+v", dev)
	}
}

func TestPendingRoutingKeepsAModeAlreadySetInAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.SetRouting("subnet", "10.30.0.0/16")
	dev, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	dev.PendingRouting = &state.Routing{Mode: plan.Subnet, Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}
	if err := e.store().Save(dev); err != nil {
		t.Fatal(err)
	}
	n, err := e.client.Refresh(context.Background(), "Home")
	if err != nil || len(e.admin.RoutingPuts) != 0 || len(n.Routes) != 1 || n.Routes[0].String() != "10.30.0.0/16" {
		t.Fatalf("%+v %v puts %v", n, err, e.admin.RoutingPuts)
	}
	if dev, _, _ = e.store().Get(testadmin.DefaultNetworkID); dev.PendingRouting != nil {
		t.Fatalf("kept the local mode: %+v", dev)
	}
}

func TestPendingRoutingWaitsWhileAdminIsUnreachableAndAppliesMeanwhile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	dev, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	dev.PendingRouting = &state.Routing{Mode: plan.Subnet}
	if err := e.store().Save(dev); err != nil {
		t.Fatal(err)
	}
	e.admin.Close()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil || e.os.specs[0].Mode != plan.Subnet {
		t.Fatalf("%v %+v", err, e.os.specs)
	}
	if dev, _, _ = e.store().Get(testadmin.DefaultNetworkID); dev.PendingRouting == nil {
		t.Fatalf("dropped the local mode: %+v", dev)
	}
}

func TestAdminChangingTheModeRebuildsTheSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval, c.ProfileInterval = 5*time.Millisecond, 5*time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.SetRouting("subnet", "10.20.0.0/16")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.os.mu.Lock()
		rebuilt := len(e.os.specs) >= 2 && e.os.specs[1].Mode == plan.Subnet && len(e.os.specs[1].Routes) == 1
		e.os.mu.Unlock()
		if rebuilt {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("session was not rebuilt with Admin's mode")
}

func TestLocalIPv6FromProfileAndSetViaIPC(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()

	n, err := e.client.Up(ctx, "Home")
	if err != nil || n.LocalIPv6 != plan.BlockIPv6 || e.os.specs[0].LocalIPv6 != plan.BlockIPv6 {
		t.Fatalf("default local_ipv6: %+v %v specs=%+v", n, err, e.os.specs)
	}

	if _, err := e.client.SetRouting(ctx, "Home", ipc.ModeRequest{LocalIPv6: plan.LocalIPv6("bogus")}); err == nil {
		t.Fatal("accepted invalid local_ipv6")
	}

	n, err = e.client.SetLocalIPv6(ctx, "Home", plan.AllowIPv6)
	if err != nil || n.Mode != plan.Full || n.LocalIPv6 != plan.AllowIPv6 {
		t.Fatalf("set allow: %+v %v", n, err)
	}
	if len(e.os.specs) != 2 || e.os.specs[1].LocalIPv6 != plan.AllowIPv6 || e.admin.LocalIPv6 != "allow" {
		t.Fatalf("specs=%+v admin=%q", e.os.specs, e.admin.LocalIPv6)
	}

	n, err = e.client.SetMode(ctx, "Home", plan.Subnet, netip.MustParsePrefix("10.20.0.0/16"))
	if err != nil || n.Mode != plan.Subnet || n.LocalIPv6 != plan.AllowIPv6 {
		t.Fatalf("switch to subnet: %+v %v", n, err)
	}
	n, err = e.client.SetMode(ctx, "Home", plan.Full)
	if err != nil || n.Mode != plan.Full || n.LocalIPv6 != plan.AllowIPv6 {
		t.Fatalf("switch back to full: %+v %v", n, err)
	}
	if e.os.specs[len(e.os.specs)-1].LocalIPv6 != plan.AllowIPv6 {
		t.Fatalf("last spec lost local_ipv6: %+v", e.os.specs[len(e.os.specs)-1])
	}
}

func TestSetLocalIPv6RefusesOfflineAndChangesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.Close()
	if _, err := e.client.SetLocalIPv6(context.Background(), "Home", plan.AllowIPv6); err == nil || !strings.Contains(err.Error(), "local IPv6 setting was not changed") || strings.Contains(err.Error(), "route mode") {
		t.Fatalf("offline set local_ipv6: %v", err)
	}
	dev, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	if dev.Profile.LocalIPv6 != plan.BlockIPv6 {
		t.Fatalf("stored %q", dev.Profile.LocalIPv6)
	}
}

func TestRoutingErrorsMatchWhatChanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("refused by Admin", func(t *testing.T) {
		e := &env{t: t, dir: t.TempDir(), admin: testadmin.New(), os: &fakeOS{}}
		t.Cleanup(e.admin.Close)
		e.start(nil)
		e.login()
		e.admin.Lock()
		e.admin.NoRouteMode = true
		e.admin.Unlock()

		if _, err := e.client.SetMode(ctx, "Home", plan.Subnet); err == nil || !strings.Contains(err.Error(), "Admin refused the route mode change") {
			t.Fatalf("route mode refused: %v", err)
		}
		if _, err := e.client.SetLocalIPv6(ctx, "Home", plan.AllowIPv6); err == nil || !strings.Contains(err.Error(), "Admin refused the local IPv6 setting change") || strings.Contains(err.Error(), "route mode") {
			t.Fatalf("local_ipv6 refused: %v", err)
		}
		if _, err := e.client.SetRouting(ctx, "Home", ipc.ModeRequest{Mode: plan.Full, LocalIPv6: plan.AllowIPv6}); err == nil || !strings.Contains(err.Error(), "Admin refused the routing settings change") {
			t.Fatalf("combined routing refused: %v", err)
		}
	})

	t.Run("offline", func(t *testing.T) {
		e := newEnv(t, nil)
		e.login()
		e.admin.Close()

		if _, err := e.client.SetMode(ctx, "Home", plan.Subnet); err == nil || !strings.Contains(err.Error(), "route mode was not changed") {
			t.Fatalf("route mode offline: %v", err)
		}
		if _, err := e.client.SetLocalIPv6(ctx, "Home", plan.AllowIPv6); err == nil || !strings.Contains(err.Error(), "local IPv6 setting was not changed") {
			t.Fatalf("local_ipv6 offline: %v", err)
		}
		if _, err := e.client.SetRouting(ctx, "Home", ipc.ModeRequest{Mode: plan.Full, LocalIPv6: plan.AllowIPv6}); err == nil || !strings.Contains(err.Error(), "routing settings were not changed") {
			t.Fatalf("combined routing offline: %v", err)
		}
	})
}

func TestAdminChangingLocalIPv6RebuildsTheSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval, c.ProfileInterval = 5*time.Millisecond, 5*time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.SetLocalIPv6("allow")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.os.mu.Lock()
		rebuilt := len(e.os.specs) >= 2 && e.os.specs[1].LocalIPv6 == plan.AllowIPv6
		e.os.mu.Unlock()
		if rebuilt {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("session was not rebuilt with Admin's local_ipv6")
}
