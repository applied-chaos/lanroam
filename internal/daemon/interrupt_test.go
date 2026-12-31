package daemon_test

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func (e *env) holdConnectsUntilCancelled() {
	e.t.Helper()
	gate := make(chan struct{})
	e.t.Cleanup(func() { close(gate) })
	e.os.mu.Lock()
	e.os.gate, e.os.events = gate, nil
	e.os.mu.Unlock()
}

func (e *env) awaitBlockedAttempt() {
	e.t.Helper()
	e.eventually("a blocked reconnect in progress", func() bool {
		ev := e.os.seen()
		return slices.Contains(ev, "block") && slices.Contains(ev, "connect")
	})
}

// turnBlockingOff times out only if the request waits for something the test holds up.
func (e *env) turnBlockingOff() {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e.setBlock(ctx, false)
	if ev := e.os.seen(); !slices.Contains(ev, "unblock") || e.only().TrafficBlocked {
		e.t.Fatalf("still blocked: %v", ev)
	}
}

func TestTurningBlockingOffInterruptsARebuildForASettingsChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectBlockingIn(plan.Full)
	e.holdConnectsUntilCancelled()
	changed := make(chan error, 1)
	go func() {
		_, err := e.client.SetLocalIPv6(context.Background(), "Home", plan.AllowIPv6)
		changed <- err
	}()
	e.awaitBlockedAttempt()
	e.turnBlockingOff()
	if err := <-changed; err != nil {
		t.Fatalf("the saved local IPv6 change was reported as failed: %v", err)
	}
	if n := e.only(); n.LocalIPv6 != plan.AllowIPv6 {
		t.Fatalf("%+v", n)
	}
}

func TestAdminTurningBlockingOffInterruptsARebuildForAProfileChange(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	e.connectBlockingIn(plan.Full)
	e.holdConnectsUntilCancelled()
	e.admin.Change(func() { e.admin.LocalIPv6 = string(plan.AllowIPv6) })
	e.awaitBlockedAttempt()
	e.admin.Change(func() { e.admin.BlockReconnecting = false })
	e.eventually("unblock", func() bool { return slices.Contains(e.os.seen(), "unblock") })
}

func TestALossAfterAMoveLogsTheInterfaceThatLastWorked(t *testing.T) {
	t.Parallel()
	logs, logger := captureLog()
	var current atomic.Pointer[daemon.Underlay]
	current.Store(&homeWiFi)
	changes := make(chan daemon.Underlay)
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval, c.Log = time.Hour, logger
		c.Watch = func(context.Context) <-chan daemon.Underlay { return changes }
		c.Underlay = func(context.Context) daemon.Underlay { return *current.Load() }
	})
	e.connectWithoutBlocking()
	changes <- homeWiFi
	e.os.mu.Lock()
	e.os.handshakeAge = time.Minute // recent enough to count as connected, but from before the move
	e.os.mu.Unlock()
	phone := underlay("en7", "10.0.0.1", "10.0.0.2")
	current.Store(&phone)
	changes <- phone
	changes <- phone // taken once the check after the move is over
	e.setHealth(daemon.SessionLost, nil)
	changes <- phone
	e.waitStatus("rebuilt", func(n ipc.NetworkInfo) bool { return n.Connected && e.connectCount() == 2 })
	for _, r := range logs.records() {
		if r["msg"] == "session lost; rebuilding" {
			if r["default_before"] != "en0" || r["default_after"] != "en7" {
				t.Fatalf("logged %v", r)
			}
			return
		}
	}
	t.Fatalf("loss not logged:\n%s", logs.String())
}

func TestAnAdminEventDoesNotInterruptAnUnblockedReconnect(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	e.connectWithoutBlocking()
	e.holdConnectsUntilCancelled()
	e.setHealth(daemon.SessionLost, nil)
	e.eventually("a reconnect in progress", func() bool { return slices.Contains(e.os.seen(), "connect") })
	for range 5 {
		e.admin.Change(func() {})
		time.Sleep(20 * time.Millisecond) // long enough for the interrupt this must not cause
	}
	if n := count(e.os.seen(), "connect"); n != 1 {
		t.Fatalf("%d attempts", n)
	}
}

func TestAnInterruptedReconnectLogsItsLossOnce(t *testing.T) {
	t.Parallel()
	logs, logger := captureLog()
	e := followingEnvWith(t, func(c *daemon.Config) { c.Log = logger })
	e.connectBlockingIn(plan.Full)
	e.holdConnectsUntilCancelled()
	e.setHealth(daemon.SessionLost, nil)
	e.awaitBlockedAttempt()
	for i := 2; i <= 4; i++ {
		e.admin.Change(func() {})
		e.eventually("another attempt", func() bool { return count(e.os.seen(), "connect") >= i })
	}
	if n := strings.Count(logs.String(), "session lost; rebuilding"); n != 1 {
		t.Fatalf("logged %d losses:\n%s", n, logs.String())
	}
}

func TestAdminTurningBlockingOffUnblocksASilentSession(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	e.connectBlockingIn(plan.Full)
	e.os.mu.Lock()
	e.os.events, e.os.health, e.os.healthAfterConnect = nil, daemon.SessionLost, daemon.SessionUnderlayDown
	e.os.mu.Unlock()
	e.eventually("a silent new session", func() bool {
		return count(e.os.seen(), "connect") == 1 && e.only().TrafficBlocked && e.only().ConnectPhase == ""
	})
	e.admin.Change(func() { e.admin.BlockReconnecting = false })
	e.eventually("unblock", func() bool { return slices.Contains(e.os.seen(), "unblock") })
	if n := count(e.os.seen(), "connect"); n != 1 {
		t.Fatalf("%d connects: the session was rebuilt for a setting that does not need it", n)
	}
}

func TestTurningBlockingOffDoesNotWaitForTheCheckAfterARebuild(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fastRetries)
	e.connectBlockingIn(plan.Full)
	checking := make(chan struct{})
	e.os.mu.Lock()
	e.os.events, e.os.health = nil, daemon.SessionLost
	e.os.onConnect = func() {
		e.os.mu.Lock()
		defer e.os.mu.Unlock()
		e.os.hangingCheck = checking
	}
	e.os.mu.Unlock()
	<-checking
	e.os.mu.Lock()
	e.os.hangingCheck = nil
	e.os.mu.Unlock()
	e.turnBlockingOff()
}

func TestAFailedChangeOfBlockingResumesTheReconnectItInterrupted(t *testing.T) {
	t.Parallel()
	changes := make(chan daemon.Underlay)
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval, c.RetryBase = time.Hour, time.Hour
		c.Watch = func(context.Context) <-chan daemon.Underlay { return changes }
	})
	e.connectBlockingIn(plan.Full)
	e.holdConnectsUntilCancelled()
	e.setHealth(daemon.SessionLost, nil)
	changes <- homeWiFi
	e.awaitBlockedAttempt()
	if _, err := e.client.SetBlockReconnecting(context.Background(), "Elsewhere", false); err == nil {
		t.Fatal("changed an unknown Network")
	}
	e.eventually("the reconnect to resume", func() bool { return count(e.os.seen(), "connect") == 2 })
	if ev := e.os.seen(); slices.Contains(ev, "unblock") {
		t.Fatalf("unblocked: %v", ev)
	}
}
