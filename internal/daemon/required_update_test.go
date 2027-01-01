package daemon_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/version"
)

var deadline = time.Date(2030, 1, 5, 12, 0, 0, 0, time.UTC)

func required(blocked bool) *version.Requirement {
	return &version.Requirement{MinimumVersion: "1.4.0", Deadline: deadline, Blocked: blocked}
}

func quickProfile(c *daemon.Config) {
	fastRetries(c)
	c.ProfileInterval = 5 * time.Millisecond
}

func (e *env) home() ipc.NetworkInfo {
	e.t.Helper()
	st, err := e.client.Status(context.Background())
	if err != nil || len(st.Networks) != 1 {
		e.t.Fatalf("status %+v %v", st, err)
	}
	return st.Networks[0]
}

func (e *env) up() {
	e.t.Helper()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		e.t.Fatal(err)
	}
}

func (f *fakeOS) connectCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.connects }

func TestARequiredUpdateIsReportedDuringTheGracePeriod(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.SetUpdateRequired(required(false))
	e.login()
	e.up()
	n := e.home()
	if !n.Connected || n.UpdateRequired == nil || n.UpdateRequired.MinimumVersion != "1.4.0" || !n.UpdateRequired.Deadline.Equal(deadline) || n.UpdateRequired.Blocked || n.LastError != "" {
		t.Fatalf("%+v %+v", n, n.UpdateRequired)
	}
	st, _ := e.client.Status(context.Background())
	if st.UpdateRequired {
		t.Fatal("the Account's minimum is not the global one")
	}
}

func TestNoRequirementForABuildThatMeetsItOrADevelopmentBuild(t *testing.T) {
	t.Parallel()
	for _, build := range []string{"1.4.0", "2.0.0", "dev"} {
		e := newEnv(t, func(c *daemon.Config) { c.Version = build })
		e.admin.SetUpdateRequired(required(true))
		e.login()
		e.up()
		if n := e.home(); !n.Connected || n.UpdateRequired != nil {
			t.Fatalf("%s: %+v", build, n)
		}
	}
}

func TestUpSaysUpdateRequiredOnceBlocked(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.SetUpdateRequired(required(true))
	_, err := e.client.Up(context.Background(), "Home")
	if err == nil || !strings.Contains(err.Error(), "update required") || !strings.Contains(err.Error(), "1.4.0") || !strings.Contains(err.Error(), "choose Check now") {
		t.Fatalf("err %v", err)
	}
	if e.os.connectCount() != 0 {
		t.Fatal("tried to connect")
	}
}

func (e *env) waitForTraffic(what string, blocked bool) {
	e.t.Helper()
	e.eventually(what, func() bool {
		n := e.home()
		ev := e.os.seen()
		return !n.Connected && !n.Reconnecting && n.TrafficBlocked == blocked && strings.Contains(n.LastError, "update required") &&
			strings.Contains(n.LastError, `"lanroam down"`) == blocked && (slices.Contains(ev, "block") && ev[len(ev)-1] != "unblock") == blocked
	})
}

func (e *env) blockedWhileConnected() {
	e.t.Helper()
	e.admin.SetBlockReconnecting(true)
	e.login()
	e.up()
	e.admin.SetUpdateRequired(required(true))
	e.waitForTraffic("held blocked", true)
}

func TestBlockedForItsVersionWithBlockingOnKeepsTrafficBlockedUntilLifted(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.blockedWhileConnected()
	was := e.os.connectCount()
	time.Sleep(50 * time.Millisecond)
	if got := e.os.connectCount(); got != was {
		t.Fatalf("kept trying to connect: %d then %d", was, got)
	}
	if _, err := e.client.Up(context.Background(), "Home"); err == nil || !strings.Contains(err.Error(), `"lanroam down"`) {
		t.Fatalf("up %v", err)
	}
	e.waitForTraffic("still blocked after up", true)

	e.admin.SetUpdateRequired(nil)
	e.eventually("reconnected", func() bool { n := e.home(); return n.Connected && !n.TrafficBlocked })
}

func TestTurningBlockingOffWhileBlockedForItsVersionUnblocksAtOnce(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*env) error{
		"blocking off": func(e *env) error {
			_, err := e.client.SetBlockReconnecting(context.Background(), "Home", false)
			return err
		},
		"subnet mode": func(e *env) error {
			_, err := e.client.SetMode(context.Background(), "Home", plan.Subnet)
			return err
		},
		"disconnect": func(e *env) error { return e.client.Down(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, quickProfile)
			e.blockedWhileConnected()
			if err := change(e); err != nil {
				t.Fatal(err)
			}
			if ev := e.os.seen(); ev[len(ev)-1] != "unblock" || e.home().TrafficBlocked {
				t.Fatalf("still blocked: %v", ev)
			}
		})
	}
}

func TestBlockedForItsVersionWithBlockingOffLeavesTrafficAlone(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.login()
	e.up()
	e.admin.SetUpdateRequired(required(true))
	e.waitForTraffic("disconnected, not blocked", false)
}

func TestARestartWhileBlockedForItsVersionDoesNotBlockTraffic(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.blockedWhileConnected()
	e.stop()
	e.os.mu.Lock()
	e.os.events = nil
	e.os.mu.Unlock()
	e.start(quickProfile)
	e.waitForTraffic("disconnected, not blocked", false)
}

func TestAnUpdatedClientConnectsAgainByItself(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.login()
	e.up()
	e.admin.SetUpdateRequired(required(true))
	e.waitForTraffic("waiting for an update", false)
	e.stop()
	// Admin has not yet seen the new version, so the Profile may still say blocked.
	e.start(func(c *daemon.Config) { quickProfile(c); c.Version = "1.4.0" })
	e.eventually("reconnected", func() bool { return e.home().Connected })
}

func TestASilentBridgeInSubnetModeAsksAdminWhy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) {
		fastRetries(c)
		c.ProfileInterval, c.BridgeSilence = time.Hour, 30*time.Millisecond
	})
	e.admin.RouteMode = "subnet"
	e.login()
	e.up()
	e.admin.SetUpdateRequired(required(true))
	e.os.mu.Lock()
	e.os.health = daemon.SessionUnderlayDown
	e.os.mu.Unlock()
	e.waitForTraffic("waiting for an update", false)
}

func TestARequiredUpdateSaysWhetherTheNetworkConnectsAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.blockedWhileConnected()
	if !e.home().ConnectsAgain {
		t.Fatal("a Network left connected must say it connects again")
	}
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.home().ConnectsAgain {
		t.Fatal("a disconnected Network does not connect again")
	}
	e.admin.SetUpdateRequired(nil)
	was := e.os.connectCount()
	time.Sleep(50 * time.Millisecond)
	if n := e.home(); n.Connected || e.os.connectCount() != was {
		t.Fatalf("%+v", n)
	}
}
