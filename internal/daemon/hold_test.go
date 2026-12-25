package daemon_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func fastRetries(c *daemon.Config) {
	c.HealthInterval, c.RetryBase = 5*time.Millisecond, time.Millisecond
}

func (f *fakeOS) loseSession(connErr error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events, f.connErr, f.health = nil, connErr, daemon.SessionLost
}

func (f *fakeOS) seen() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.events) }

func (e *env) eventually(what string, ok func() bool) {
	e.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	e.t.Fatalf("never happened: %s; events %v", what, e.os.seen())
}

func (e *env) only() ipc.NetworkInfo {
	e.t.Helper()
	ns, err := e.client.Networks(context.Background())
	if err != nil || len(ns) != 1 {
		e.t.Fatalf("networks %+v, %v", ns, err)
	}
	return ns[0]
}

func (e *env) connectIn(m plan.Mode) {
	e.t.Helper()
	e.login()
	if _, err := e.client.SetMode(context.Background(), "Home", m); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		e.t.Fatal(err)
	}
}

func count(events []string, what string) (n int) {
	for _, e := range events {
		if e == what {
			n++
		}
	}
	return n
}

func TestLostFullModeSessionStaysBlockedUntilItReconnects(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectIn(plan.Full)
	e.os.loseSession(errors.New("no route"))
	e.eventually("three failed reconnects", func() bool { return count(e.os.seen(), "connect") >= 3 })

	ev := e.os.seen()
	if ev[0] != "block" || slices.Index(ev, "close") < 1 {
		t.Fatalf("the session was torn down before the block: %v", ev)
	}
	if slices.Contains(ev, "unblock") {
		t.Fatalf("unblocked while reconnecting: %v", ev)
	}
	if n := e.only(); !n.TrafficBlocked || !n.Reconnecting {
		t.Fatalf("status hides the block: %+v", n)
	}
	e.os.mu.Lock()
	last := e.os.holds[len(e.os.holds)-1]
	e.os.connErr = nil
	e.os.mu.Unlock()
	if want := netip.MustParseAddrPort("203.0.113.9:51820"); last.Bridge != want {
		t.Fatalf("Bridge %s is not let through: %+v", want, last)
	}
	if !slices.ContainsFunc(last.Admin, func(a netip.AddrPort) bool { return a.Addr().IsLoopback() }) {
		t.Fatalf("Admin is not let through: %+v", last)
	}

	e.eventually("unblock", func() bool { return slices.Contains(e.os.seen(), "unblock") })
	ev = e.os.seen()
	if ev[slices.Index(ev, "unblock")-1] != "connect" {
		t.Fatalf("unblocked before the new session: %v", ev)
	}
	if n := e.only(); n.TrafficBlocked || !n.Connected {
		t.Fatalf("%+v", n)
	}
}

func TestARefusedLeaseKeepsTheBlock(t *testing.T) {
	t.Parallel()
	e := lanEnv(t, oldLAN, []string{oldLAN}, fastRetries)
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	e.os.subnet = netip.MustParsePrefix(newLAN)
	e.os.mu.Unlock()
	e.os.loseSession(nil)
	e.eventually("three refused leases", func() bool { return count(e.os.seen(), "connect") >= 3 })
	if ev := e.os.seen(); slices.Contains(ev, "unblock") || !e.only().TrafficBlocked {
		t.Fatalf("a refused lease ended the block: %v", ev)
	}
	e.admin.SetLANPrefixes(newLAN)
	e.eventually("unblock", func() bool { return slices.Contains(e.os.seen(), "unblock") })
	if ev := e.os.seen(); ev[slices.Index(ev, "unblock")-1] != "connect" {
		t.Fatalf("unblocked before the new session: %v", ev)
	}
}

func TestDisconnectingEndsTheBlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectIn(plan.Full)
	e.os.loseSession(errors.New("no route"))
	e.eventually("block", func() bool { return e.only().TrafficBlocked })
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ev := e.os.seen(); count(ev, "unblock") == 0 || slices.Contains(ev[slices.Index(ev, "unblock"):], "block") {
		t.Fatalf("still blocked: %v", ev)
	}
	if e.only().TrafficBlocked {
		t.Fatal("status still says blocked")
	}
}

func TestDisconnectingDoesNotWaitForAReconnectInProgress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectIn(plan.Full)
	gate := make(chan struct{})
	defer close(gate)
	e.os.mu.Lock()
	e.os.gate = gate
	e.os.mu.Unlock()
	e.os.loseSession(errors.New("no route"))
	e.eventually("a reconnect in progress", func() bool { return slices.Contains(e.os.seen(), "connect") })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := e.client.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if ev := e.os.seen(); !slices.Contains(ev, "unblock") {
		t.Fatalf("still blocked: %v", ev)
	}
}

func TestStoppingTheServiceUnblocksBeforeAReconnectEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectIn(plan.Full)
	stuck := make(chan struct{})
	defer close(stuck)
	e.os.mu.Lock()
	e.os.stuck = stuck
	e.os.mu.Unlock()
	e.os.loseSession(errors.New("no route"))
	e.eventually("a reconnect in progress", func() bool { return slices.Contains(e.os.seen(), "connect") })
	go e.stop()
	e.eventually("unblock", func() bool { return slices.Contains(e.os.seen(), "unblock") })
}

func TestASuspendedDeviceStaysBlockedAndSaysWhy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectIn(plan.Full)
	e.admin.Lock()
	e.admin.Suspended = true
	e.admin.Unlock()
	e.os.loseSession(errors.New("no handshake"))
	e.eventually("blocked and suspended", func() bool { n := e.only(); return n.TrafficBlocked && n.Suspended })
}

func TestSwitchingToSubnetModeEndsTheBlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectIn(plan.Full)
	e.os.loseSession(errors.New("no route"))
	e.eventually("block", func() bool { return e.only().TrafficBlocked })
	if _, err := e.client.SetMode(context.Background(), "Home", plan.Subnet); err == nil {
		t.Fatal("the rebuild was meant to fail")
	}
	if e.only().TrafficBlocked {
		t.Fatal("still blocked in Subnet mode")
	}
}

func TestTrafficIsNotBlockedWithoutAFullModeSession(t *testing.T) {
	t.Parallel()
	t.Run("Subnet mode", func(t *testing.T) {
		e := newEnv(t, fastRetries)
		e.connectIn(plan.Subnet)
		e.os.loseSession(errors.New("no route"))
		e.eventually("three failed reconnects", func() bool { return count(e.os.seen(), "connect") >= 3 })
		if ev := e.os.seen(); slices.Contains(ev, "block") {
			t.Fatalf("%v", ev)
		}
	})
	t.Run("after a restart", func(t *testing.T) {
		e := newEnv(t, fastRetries)
		e.connectIn(plan.Full)
		e.os.loseSession(errors.New("no route"))
		e.start(fastRetries)
		if ev := e.os.seen(); !slices.Contains(ev, "unblock") {
			t.Fatalf("a restart left the block: %v", ev)
		}
		before := count(e.os.seen(), "connect")
		e.os.mu.Lock()
		e.os.holds = nil
		e.os.mu.Unlock()
		e.eventually("failed reconnects", func() bool { return count(e.os.seen(), "connect") >= before+3 })
		if e.only().TrafficBlocked {
			t.Fatal("blocked before connecting")
		}
	})
}

func TestStatusDoesNotClaimABlockThatFailed(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectIn(plan.Full)
	e.os.mu.Lock()
	e.os.holdErr = errors.New("no firewall")
	e.os.mu.Unlock()
	e.os.loseSession(errors.New("no route"))
	e.eventually("two failed reconnects", func() bool { return count(e.os.seen(), "connect") >= 2 })
	if n := e.only(); n.TrafficBlocked {
		t.Fatalf("%+v", n)
	}
}
