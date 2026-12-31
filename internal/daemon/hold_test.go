package daemon_test

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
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

func (e *env) connectBlockingIn(m plan.Mode) {
	e.t.Helper()
	e.admin.SetBlockReconnecting(true)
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
	e.connectBlockingIn(plan.Full)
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
	// The status turns connected a moment after the unblock.
	e.waitStatus("connected and unblocked", func(n ipc.NetworkInfo) bool { return n.Connected && !n.TrafficBlocked })
}

func TestARefusedLeaseKeepsTheBlock(t *testing.T) {
	t.Parallel()
	e := lanEnv(t, oldLAN, []string{oldLAN}, fastRetries)
	e.admin.SetBlockReconnecting(true)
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
	e.connectBlockingIn(plan.Full)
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
	e.connectBlockingIn(plan.Full)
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
	e.connectBlockingIn(plan.Full)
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
	e.connectBlockingIn(plan.Full)
	e.admin.Lock()
	e.admin.Suspended = true
	e.admin.Unlock()
	e.os.loseSession(errors.New("no handshake"))
	e.eventually("blocked and suspended", func() bool { n := e.only(); return n.TrafficBlocked && n.Suspended })
}

func TestSwitchingToSubnetModeEndsTheBlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectBlockingIn(plan.Full)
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
		e.connectBlockingIn(plan.Subnet)
		e.os.loseSession(errors.New("no route"))
		e.eventually("three failed reconnects", func() bool { return count(e.os.seen(), "connect") >= 3 })
		if ev := e.os.seen(); slices.Contains(ev, "block") {
			t.Fatalf("%v", ev)
		}
	})
	t.Run("after a restart", func(t *testing.T) {
		e := newEnv(t, fastRetries)
		e.connectBlockingIn(plan.Full)
		e.stop()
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
	e.connectBlockingIn(plan.Full)
	e.os.mu.Lock()
	e.os.holdErr = errors.New("no firewall")
	e.os.mu.Unlock()
	e.os.loseSession(errors.New("no route"))
	e.eventually("two failed reconnects", func() bool { return count(e.os.seen(), "connect") >= 2 })
	if n := e.only(); n.TrafficBlocked {
		t.Fatalf("%+v", n)
	}
}

func TestAFullModeBridgeThatStopsAnsweringCountsAsLost(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { fastRetries(c); c.BridgeSilence = 50 * time.Millisecond })
	e.connectBlockingIn(plan.Full)
	e.os.loseSession(errors.New("no handshake"))
	e.setHealth(daemon.SessionUnderlayDown, errors.New("no handshake"))
	e.eventually("a reconnect", func() bool { return slices.Contains(e.os.seen(), "connect") })
	if ev := e.os.seen(); ev[0] != "block" || slices.Contains(ev, "unblock") {
		t.Fatalf("%v", ev)
	}
	if n := e.only(); !n.TrafficBlocked || !n.Reconnecting {
		t.Fatalf("status hides the block: %+v", n)
	}
}

func TestAShortSilenceKeepsTheSession(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mode    plan.Mode
		silence time.Duration
	}{
		"Full mode":                 {plan.Full, 0},
		"Subnet mode, however long": {plan.Subnet, time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *daemon.Config) { fastRetries(c); c.BridgeSilence = tc.silence })
			e.connectBlockingIn(tc.mode)
			e.os.loseSession(nil)
			e.setHealth(daemon.SessionUnderlayDown, nil)
			e.waitStatus("reconnecting", func(n ipc.NetworkInfo) bool { return n.Reconnecting })
			time.Sleep(100 * time.Millisecond)
			e.setHealth(daemon.SessionConnected, nil)
			e.waitStatus("connected again", func(n ipc.NetworkInfo) bool { return n.Connected && !n.Reconnecting })
			if ev := e.os.seen(); len(ev) != 0 {
				t.Fatalf("%v", ev)
			}
		})
	}
}

func TestAModeReadDuringAReconnectDecidesTheNextBlock(t *testing.T) {
	t.Parallel()
	e := lanEnv(t, oldLAN, []string{oldLAN}, fastRetries)
	e.admin.SetBlockReconnecting(true)
	if _, err := e.client.SetMode(context.Background(), "Home", plan.Subnet); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.SetLANPrefixes(newLAN)
	e.admin.SetRouting(string(plan.Full))
	e.os.mu.Lock()
	e.os.subnet = netip.MustParsePrefix(newLAN)
	e.os.mu.Unlock()
	e.os.loseSession(nil)
	e.waitStatus("reconnected", func(n ipc.NetworkInfo) bool { return n.Connected && !n.Reconnecting && e.connects() == 3 })
	e.os.mu.Lock()
	e.os.stayLost = true
	e.os.mu.Unlock()
	e.os.loseSession(errors.New("no route"))
	e.eventually("a reconnect", func() bool { return slices.Contains(e.os.seen(), "connect") })
	if ev := e.os.seen(); ev[0] != "block" {
		t.Fatalf("the Full mode session ended without a block: %v", ev)
	}
}

// onLog runs f as a message is logged, on the goroutine that logs it.
type onLog struct {
	slog.Handler
	msg string
	f   func()
}

func (onLog) Enabled(context.Context, slog.Level) bool { return true }

func (h onLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.f()
	}
	return nil
}

func TestANetworkChangeDoesNotStopTheBlock(t *testing.T) {
	t.Parallel()
	changes := make(chan daemon.Underlay, 1)
	var e *env
	unlock := make(chan func(), 1)
	lockOnce := sync.OnceFunc(func() { unlock <- e.d.LockHold() })
	e = newEnv(t, func(c *daemon.Config) {
		c.HealthInterval, c.RetryBase, c.ProfileInterval = time.Hour, time.Hour, time.Nanosecond
		c.Watch = func(context.Context) <-chan daemon.Underlay { return changes }
		c.Log = slog.New(onLog{slog.DiscardHandler, "profile changed; reconnecting", lockOnce})
	})
	e.connectBlockingIn(plan.Full)
	e.os.loseSession(nil) // clears the events
	e.setHealth(daemon.SessionConnected, nil)
	e.admin.SetLocalIPv6(string(plan.AllowIPv6))
	changes <- homeWiFi
	var release func()
	select {
	case release = <-unlock:
	case <-time.After(5 * time.Second):
		t.Fatal("the changed Profile was not noticed")
	}
	changes <- hotspot
	time.Sleep(20 * time.Millisecond) // for the move to cancel the rebuild
	release()
	e.eventually("a teardown", func() bool { return slices.Contains(e.os.seen(), "close") })
	if ev := e.os.seen(); ev[0] != "block" {
		t.Fatalf("torn down before the block: %v", ev)
	}
}

func (e *env) connectWithoutBlocking() {
	e.t.Helper()
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) setBlock(ctx context.Context, on bool) {
	e.t.Helper()
	n, err := e.client.SetBlockReconnecting(ctx, "Home", on)
	if err != nil || n.BlockReconnecting != on {
		e.t.Fatalf("set blocking %v: %+v, %v", on, n, err)
	}
}

func (e *env) loseAndAwaitRetry() {
	e.t.Helper()
	e.os.loseSession(errors.New("no route"))
	e.waitStatus("a failed reconnect", func(n ipc.NetworkInfo) bool { return n.Reconnecting && n.NextAttempt != "" })
}

func slowRetries(c *daemon.Config) {
	c.HealthInterval, c.RetryBase = 5*time.Millisecond, time.Hour
}

func TestALostSessionIsNotBlockedWhenTheProfileHasNoSetting(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectWithoutBlocking()
	if e.only().BlockReconnecting {
		t.Fatal("on by default")
	}
	e.os.loseSession(errors.New("no route"))
	e.eventually("three failed reconnects", func() bool { return count(e.os.seen(), "connect") >= 3 })
	if ev := e.os.seen(); slices.Contains(ev, "block") {
		t.Fatalf("%v", ev)
	}
	if n := e.only(); n.TrafficBlocked || !n.Reconnecting {
		t.Fatalf("%+v", n)
	}
}

func TestTurningBlockingOffRemovesTheBlockAtOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t, slowRetries)
	e.connectBlockingIn(plan.Full)
	e.loseAndAwaitRetry()
	before := count(e.os.seen(), "connect")
	e.setBlock(context.Background(), false)
	ev := e.os.seen()
	if !slices.Contains(ev, "unblock") || e.only().TrafficBlocked {
		t.Fatalf("still blocked: %v", ev)
	}
	if i := slices.Index(ev, "unblock"); count(ev[:i], "connect") != before {
		t.Fatalf("waited for another attempt: %v", ev)
	}
}

func TestTurningBlockingOffDoesNotWaitForAReconnectInProgress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectBlockingIn(plan.Full)
	gate := make(chan struct{})
	defer close(gate)
	e.os.mu.Lock()
	e.os.gate = gate
	e.os.mu.Unlock()
	e.os.loseSession(errors.New("no route"))
	e.eventually("a reconnect in progress", func() bool { return slices.Contains(e.os.seen(), "connect") })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	e.setBlock(ctx, false)
	if ev := e.os.seen(); !slices.Contains(ev, "unblock") || e.only().TrafficBlocked {
		t.Fatalf("still blocked: %v", ev)
	}
}

func TestAdminTurningBlockingOffBehindAnEarlierChangeRemovesTheBlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { fastRetries(c); c.Follow, c.FollowRetry = true, time.Millisecond })
	e.connectBlockingIn(plan.Full)
	e.eventually("the event stream", func() bool { return e.admin.Streams() > 0 })
	check, gate := make(chan struct{}), make(chan struct{})
	defer close(gate)
	e.os.mu.Lock()
	e.os.healthGate = check
	e.os.mu.Unlock()
	e.eventually("a health check in progress", func() bool { e.os.mu.Lock(); defer e.os.mu.Unlock(); return e.os.healthWaiting > 0 })
	e.admin.Change(func() {})
	time.Sleep(50 * time.Millisecond) // lets the daemon start applying it, behind the check
	e.os.loseSession(errors.New("no route"))
	e.os.mu.Lock()
	e.os.gate, e.os.healthGate = gate, nil
	e.os.mu.Unlock()
	close(check)
	e.eventually("a reconnect in progress", func() bool { return slices.Contains(e.os.seen(), "connect") })
	e.admin.Change(func() { e.admin.BlockReconnecting = false })
	e.eventually("unblock", func() bool { return slices.Contains(e.os.seen(), "unblock") })
}

func TestAdminTurningBlockingOffMidReconnectRemovesTheBlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { fastRetries(c); c.Follow, c.FollowRetry = true, time.Millisecond })
	e.connectBlockingIn(plan.Full)
	e.eventually("the event stream", func() bool { return e.admin.Streams() > 0 })
	gate := make(chan struct{})
	defer close(gate)
	e.os.mu.Lock()
	e.os.gate = gate
	e.os.mu.Unlock()
	e.os.loseSession(errors.New("no route"))
	e.eventually("a reconnect in progress", func() bool { return slices.Contains(e.os.seen(), "connect") })
	e.admin.Change(func() { e.admin.BlockReconnecting = false })
	e.eventually("unblock", func() bool { return slices.Contains(e.os.seen(), "unblock") })
}

func TestTurningBlockingOnWhileReconnectingBlocksAtOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t, slowRetries)
	e.connectWithoutBlocking()
	e.loseAndAwaitRetry()
	e.setBlock(context.Background(), true)
	if !e.only().TrafficBlocked {
		t.Fatalf("not blocked: %v", e.os.seen())
	}
}

func TestChangingBlockingKeepsAConnectedSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectWithoutBlocking()
	connects := e.connects()
	e.setBlock(context.Background(), true)
	off := false
	appRequest := ipc.ModeRequest{Mode: plan.Full, BlockReconnecting: &off}
	if _, err := e.client.SetRouting(context.Background(), "Home", appRequest); err != nil {
		t.Fatal(err)
	}
	if ev := e.os.seen(); e.connects() != connects || slices.Contains(ev, "block") || slices.Contains(ev, "close") {
		t.Fatalf("%v", ev)
	}
}

func TestBlockingCannotBeChangedWhileAdminCannotBeReached(t *testing.T) {
	t.Parallel()
	e := newEnv(t, slowRetries)
	e.connectBlockingIn(plan.Full)
	e.loseAndAwaitRetry()
	e.admin.Close()
	_, err := e.client.SetBlockReconnecting(context.Background(), "Home", false)
	if err == nil || !strings.Contains(err.Error(), "blocking while reconnecting setting was not changed") {
		t.Fatalf("%v", err)
	}
	if n := e.only(); !n.TrafficBlocked || !n.BlockReconnecting {
		t.Fatalf("%+v", n)
	}
}

func TestAnAdminWithoutTheSettingCannotTurnItOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.NoBlockReconnecting = true
	e.login()
	_, err := e.client.SetBlockReconnecting(context.Background(), "Home", true)
	if err == nil || !strings.Contains(err.Error(), "does not support") || e.only().BlockReconnecting {
		t.Fatalf("%v, %+v", err, e.only())
	}
}
