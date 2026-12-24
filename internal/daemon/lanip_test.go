package daemon_test

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func (e *env) lanIPs() []string {
	e.admin.Lock()
	defer e.admin.Unlock()
	return slices.Clone(e.admin.LanIPs)
}

func TestLoginReportsTheLANIP(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if got := e.lanIPs(); !slices.Equal(got, []string{"192.168.1.23"}) {
		t.Fatalf("reported %v", got)
	}
}

func TestNoLANIPMeansNoReport(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.LANIP = func(netip.Addr) netip.Addr { return netip.Addr{} } })
	e.login()
	if got := e.lanIPs(); len(got) != 0 {
		t.Fatalf("reported %v", got)
	}
}

func TestNotRegisteredIsRetriedAfterRegistering(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.Lock()
	e.admin.NotRegistered = 1
	e.admin.Unlock()
	e.login()
	regs, _, _ := e.admin.Snapshot()
	if got := e.lanIPs(); !slices.Equal(got, []string{"192.168.1.23"}) || len(regs) != 2 {
		t.Fatalf("reported %v registers %d", got, len(regs))
	}
}

func TestLANIPChangeIsReportedWhileConnected(t *testing.T) {
	t.Parallel()
	var ip atomic.Value
	ip.Store(netip.MustParseAddr("192.168.1.23"))
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = 5 * time.Millisecond
		c.LANIP = func(netip.Addr) netip.Addr { return ip.Load().(netip.Addr) }
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	ip.Store(netip.MustParseAddr("10.0.0.7"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := e.lanIPs(); got[len(got)-1] == "10.0.0.7" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("not reported: %v", e.lanIPs())
}

// In Full mode the default route runs through the tunnel; the local address must come from the route to the Bridge.
func TestLANIPWhileConnectedIsAskedViaTheBridge(t *testing.T) {
	t.Parallel()
	var asked atomic.Value
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = 5 * time.Millisecond
		c.LANIP = func(bridge netip.Addr) netip.Addr {
			if bridge.IsValid() {
				asked.Store(bridge)
			}
			return netip.MustParseAddr("192.168.1.23")
		}
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, _ := asked.Load().(netip.Addr); b == netip.MustParseAddr("203.0.113.9") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("LANIP was never asked via the Bridge: %v", asked.Load())
}

func TestDefaultLANIPViaABridgeUsesThatRoute(t *testing.T) {
	t.Parallel()
	if got := daemon.DefaultLANIP(netip.MustParseAddr("127.0.0.1")); got != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("got %v, want the loopback source for a loopback Bridge", got)
	}
}

// A rate-limited report is not a delivered one: it must reach Admin once the window passes.
func TestRateLimitedLANIPReportIsRetried(t *testing.T) {
	t.Parallel()
	var ip atomic.Value
	ip.Store(netip.MustParseAddr("192.168.1.23"))
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = 5 * time.Millisecond
		c.LANIP = func(netip.Addr) netip.Addr { return ip.Load().(netip.Addr) }
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.Lock()
	e.admin.LanIPLimited = 1
	e.admin.Unlock()
	ip.Store(netip.MustParseAddr("10.0.0.7"))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := e.lanIPs(); got[len(got)-1] == "10.0.0.7" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("limited report never reached Admin: %v", e.lanIPs())
}

func TestLANIPChangeReportsWithoutRefreshingProfile(t *testing.T) {
	t.Parallel()
	var ip atomic.Value
	ip.Store(netip.MustParseAddr("192.168.1.23"))
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = 5 * time.Millisecond
		c.ProfileInterval = time.Hour
		c.LANIP = func(netip.Addr) netip.Addr { return ip.Load().(netip.Addr) }
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.SwitchNetwork(testadmin.OtherNetworkID, "Office")
	ip.Store(netip.MustParseAddr("10.0.0.7"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := e.lanIPs(); got[len(got)-1] == "10.0.0.7" {
			ns, err := e.client.Networks(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(ns) != 1 || ns[0].NetworkID != testadmin.DefaultNetworkID {
				t.Fatalf("LAN IP change refreshed profile and rekeyed network: %+v", ns)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("not reported: %v", e.lanIPs())
}
