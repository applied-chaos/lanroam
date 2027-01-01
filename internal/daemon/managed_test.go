package daemon_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

const managedBy = "Managed by your organisation"

func manage(e *env, edit func()) {
	e.admin.Change(edit)
	if _, err := e.client.Refresh(context.Background(), "Home"); err != nil {
		e.t.Fatal(err)
	}
}

func TestManagedSettingsAreRefusedWhileAdminCannotBeReached(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	manage(e, func() {
		e.admin.RouteMode, e.admin.Routes = "subnet", []string{"10.1.0.0/16", "10.2.0.0/16"}
		e.admin.ManagedSettings = []string{"route_mode", "local_ipv6", "block_reconnecting"}
	})
	if got := e.only().ManagedSettings; !slices.Equal(got, []plan.ManagedSetting{plan.ManagedRouteMode, plan.ManagedLocalIPv6, plan.ManagedBlockReconnecting}) {
		t.Fatalf("status marks %v", got)
	}
	e.admin.Close()

	on := true
	for name, tc := range map[string]struct {
		req  ipc.ModeRequest
		want string
	}{
		"mode":     {ipc.ModeRequest{Mode: plan.Full}, "route mode is subnet (10.1.0.0/16, 10.2.0.0/16)"},
		"routes":   {ipc.ModeRequest{Mode: plan.Subnet, Routes: []string{"10.1.0.0/16"}}, "route mode is subnet"},
		"ipv6":     {ipc.ModeRequest{LocalIPv6: plan.AllowIPv6}, "local IPv6 is block"},
		"blocking": {ipc.ModeRequest{BlockReconnecting: &on}, "blocking while reconnecting is off"},
	} {
		_, err := e.client.SetRouting(context.Background(), "Home", tc.req)
		if err == nil || !strings.HasPrefix(err.Error(), managedBy) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeepingAManagedValueIsNotAChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	manage(e, func() {
		e.admin.RouteMode, e.admin.Routes = "subnet", []string{"10.1.0.0/16", "10.2.0.0/16"}
		e.admin.ManagedSettings = []string{"route_mode"}
	})
	n, err := e.client.SetRouting(context.Background(), "Home", ipc.ModeRequest{Mode: plan.Subnet, Routes: []string{"10.2.0.0/16", "10.1.0.0/16"}, LocalIPv6: plan.AllowIPv6})
	if err != nil || n.LocalIPv6 != plan.AllowIPv6 {
		t.Fatal(n.LocalIPv6, err)
	}
}

func TestAPolicyChangeTheClientHasNotSeenIsExplained(t *testing.T) {
	t.Parallel()
	for _, connected := range []bool{true, false} {
		t.Run(map[bool]string{true: "connected", false: "disconnected"}[connected], func(t *testing.T) {
			e := newEnv(t, nil)
			e.login()
			if connected {
				if _, err := e.client.Up(context.Background(), "Home"); err != nil {
					t.Fatal(err)
				}
			}
			e.admin.Change(func() { e.admin.RouteMode, e.admin.ManagedSettings = "subnet", []string{"route_mode"} })

			// The request leaves the mode alone, but the Client sends the one it still believes in.
			_, err := e.client.SetLocalIPv6(context.Background(), "Home", plan.AllowIPv6)
			if err == nil || !strings.HasPrefix(err.Error(), managedBy) || !strings.Contains(err.Error(), "route mode is subnet") {
				t.Fatal(err)
			}
			e.waitStatus("locked in Subnet mode", func(n ipc.NetworkInfo) bool {
				return n.Mode == plan.Subnet && slices.Contains(n.ManagedSettings, plan.ManagedRouteMode) && n.Connected == connected
			})
			if connected {
				e.eventually("the tunnel to be rebuilt", func() bool { return e.connectCount() > 1 })
			}
		})
	}
}

func TestAnAdminWithoutManagedSettingsManagesNothingAndUnknownNamesAreKept(t *testing.T) {
	t.Parallel()
	// Not newEnv: the pinned contract refuses the unknown name a newer Admin would send.
	e := &env{t: t, dir: t.TempDir(), admin: testadmin.New(), os: &fakeOS{}}
	t.Cleanup(e.admin.Close)
	e.start(nil)
	e.login()
	if got := e.only().ManagedSettings; len(got) != 0 {
		t.Fatal(got)
	}
	manage(e, func() { e.admin.ManagedSettings = []string{"something_new"} })
	if _, err := e.client.SetLocalIPv6(context.Background(), "Home", plan.AllowIPv6); err != nil {
		t.Fatal(err)
	}
	if got := e.only().ManagedSettings; !slices.Equal(got, []plan.ManagedSetting{"something_new"}) {
		t.Fatal(got)
	}
}

func TestAPolicyTurningBlockingOffEndsTheBlockAtOnceAndDisconnectStillWorks(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	e.connectBlockingIn(plan.Full)
	e.os.loseSession(context.DeadlineExceeded)
	e.eventually("blocked", func() bool { return e.only().TrafficBlocked })

	e.admin.Change(func() {
		e.admin.BlockReconnecting, e.admin.ManagedSettings = false, []string{"route_mode", "local_ipv6", "block_reconnecting"}
	})
	e.eventually("the block to end", func() bool { return !e.only().TrafficBlocked })
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := e.only(); n.Connected || n.Reconnecting {
		t.Fatalf("%+v", n)
	}
}

func (e *env) setLocalLANAccess(allowed *bool) {
	e.admin.Change(func() {
		e.admin.LocalLANAccess, e.admin.ManagedSettings = allowed, nil
		if allowed != nil {
			e.admin.ManagedSettings = []string{"local_lan_access"}
		}
	})
}

func (e *env) sessionBlocksLocalLAN() bool {
	e.os.mu.Lock()
	defer e.os.mu.Unlock()
	return e.os.specs[len(e.os.specs)-1].BlockLocalLAN
}

func TestLocalLANAccessFollowsThePolicyWhileConnected(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if e.sessionBlocksLocalLAN() || e.only().LocalLANBlocked {
		t.Fatal("blocked without a policy")
	}
	off, on := false, true
	e.setLocalLANAccess(&off)
	e.waitStatus("local LAN access off", func(n ipc.NetworkInfo) bool {
		return n.Connected && n.LocalLANBlocked && slices.Contains(n.ManagedSettings, plan.ManagedLocalLANAccess)
	})
	e.eventually("a session that blocks the local LAN", e.sessionBlocksLocalLAN)

	e.setLocalLANAccess(&on)
	e.eventually("a session that allows the local LAN", func() bool { return !e.sessionBlocksLocalLAN() })
	if e.only().LocalLANBlocked {
		t.Fatal("status still says off")
	}
}

func TestLocalLANAccessLeavesASubnetModeSessionAlone(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	e.admin.Change(func() { e.admin.RouteMode = "subnet" })
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	before := e.connectCount()
	off := false
	e.setLocalLANAccess(&off)
	e.waitStatus("the policy", func(n ipc.NetworkInfo) bool { return slices.Contains(n.ManagedSettings, plan.ManagedLocalLANAccess) })
	if e.connectCount() != before || e.only().LocalLANBlocked {
		t.Fatalf("%d connects, %+v", e.connectCount()-before, e.only())
	}
}

func TestALiftedPolicyStopsRefusingChangesToADisconnectedNetwork(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	manage(e, func() { e.admin.RouteMode, e.admin.ManagedSettings = "subnet", []string{"route_mode"} })
	e.admin.Change(func() { e.admin.ManagedSettings = nil })

	n, err := e.client.SetMode(context.Background(), "Home", plan.Full)
	if err != nil || n.Mode != plan.Full || len(n.ManagedSettings) != 0 {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestAPolicyIsAppliedOnceTheBridgeNameCanBeLookedUpAgain(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	var broken atomic.Bool
	e.d.SetSystemLookup(func(context.Context, string) ([]netip.Addr, error) {
		if broken.Load() {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	})
	e.admin.Change(func() { e.admin.Endpoint = "bridge.example.com:51820" })
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	connects := e.connectCount()

	broken.Store(true)
	off := false
	e.setLocalLANAccess(&off)
	e.waitStatus("the policy", func(n ipc.NetworkInfo) bool { return slices.Contains(n.ManagedSettings, plan.ManagedLocalLANAccess) })
	time.Sleep(100 * time.Millisecond) // several health checks
	if n := e.only(); !n.Connected || n.LocalLANBlocked || e.connectCount() != connects {
		t.Fatalf("%d connects, %+v", e.connectCount()-connects, n)
	}

	broken.Store(false)
	e.eventually("a session that blocks the local LAN", e.sessionBlocksLocalLAN)
	e.waitStatus("local LAN blocked", func(n ipc.NetworkInfo) bool { return n.Connected && n.LocalLANBlocked })
}
