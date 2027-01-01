package daemon_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/signin"
	"github.com/applied-chaos/lanroam/internal/version"
)

func (e *env) signIn(due time.Duration, blocked bool) *signin.Deadline {
	return &signin.Deadline{DueAt: time.Now().Add(due).UTC().Truncate(time.Second), Blocked: blocked, EveryDays: 7, URL: e.admin.SignInURL()}
}

func (e *env) setSignIn(d *signin.Deadline) { e.admin.Change(func() { e.admin.SignIn = d }) }

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

func (e *env) waitSignedOut() {
	e.t.Helper()
	e.eventually("signed out of the company", func() bool {
		n := e.home()
		return !n.Connected && !n.Reconnecting && !n.Revoked && n.SignIn != nil && n.SignIn.Blocked &&
			strings.Contains(n.LastError, "sign in to reconnect") && n.NextAttempt == ""
	})
}

func (e *env) waitSignedBackIn() {
	e.t.Helper()
	e.eventually("connected again", func() bool {
		n := e.home()
		return n.Connected && !n.TrafficBlocked && n.LastError == ""
	})
}

func TestTheSignInWarningStartsADayBeforeAndIsLoggedOncePerDeadline(t *testing.T) {
	t.Parallel()
	log := &logBuffer{}
	e := newEnv(t, func(c *daemon.Config) { quickProfile(c); c.Log = slog.New(slog.NewTextHandler(log, nil)) })
	e.admin.SetSignIn(e.signIn(25*time.Hour, false))
	e.login()
	e.up()
	if n := e.home(); !n.Connected || n.SignIn == nil || n.SignIn.DueSoon || n.SignIn.URL != e.admin.SignInURL() {
		t.Fatalf("%+v %+v", n, n.SignIn)
	}
	const warned = "sign in again"
	if log.count(warned) != 0 {
		t.Fatal("warned too early")
	}
	for _, due := range []time.Duration{23 * time.Hour, 2 * time.Hour} {
		before := log.count(warned)
		e.setSignIn(e.signIn(due, false))
		e.eventually("warned", func() bool { return e.home().SignIn.DueSoon && log.count(warned) > before })
		time.Sleep(50 * time.Millisecond)
		if got := log.count(warned); got != before+1 {
			t.Fatalf("warned %d times for one deadline", got-before)
		}
	}
	if !e.home().Connected {
		t.Fatal("a warning must not disconnect")
	}
}

func streamOnly(c *daemon.Config) {
	fastRetries(c)
	c.Follow, c.ProfileInterval, c.SignInPoll = true, time.Hour, time.Hour
	c.Sleep = func(ctx context.Context, d time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(d, 5*time.Millisecond)):
			return nil
		}
	}
}

func TestADroppedDeviceWaitsAndReturnsAfterTheSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, streamOnly)
	e.login()
	e.up()
	e.eventually("the stream is open", func() bool { return e.admin.Streams() > 0 })
	e.setSignIn(e.signIn(-time.Minute, true))
	e.waitSignedOut()
	if !e.home().ConnectsAgain {
		t.Fatal("a Network left connected must say it connects again")
	}
	if n := e.home(); n.TrafficBlocked || strings.Contains(n.LastError, "lanroam down") || !strings.Contains(n.LastError, "lanroam login Home") {
		t.Fatalf("%+v", n)
	}
	was := e.os.connectCount()
	time.Sleep(50 * time.Millisecond)
	if got := e.os.connectCount(); got != was {
		t.Fatalf("kept trying to connect: %d then %d", was, got)
	}
	if _, err := e.client.Up(context.Background(), "Home"); err == nil || !strings.Contains(err.Error(), "sign in to reconnect") {
		t.Fatalf("up %v", err)
	}

	e.setSignIn(e.signIn(7*24*time.Hour, false))
	e.waitSignedBackIn()
	if got := len(e.admin.CodeExchanges()) + len(e.admin.Enrolments()); got != 0 || e.home().Revoked {
		t.Fatalf("enrolled again: %d", got)
	}
}

func TestBeingDroppedWithBlockingOnSaysToDisconnectFirst(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.admin.SetBlockReconnecting(true)
	e.login()
	e.up()
	e.setSignIn(e.signIn(-time.Minute, true))
	e.waitSignedOut()
	e.eventually("blocked", func() bool {
		n := e.home()
		return n.TrafficBlocked && strings.Contains(n.LastError, `"lanroam down"`)
	})
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := e.home(); n.TrafficBlocked || n.ConnectsAgain || !n.SignIn.Blocked || n.SignIn.URL == "" || strings.Contains(n.LastError, "lanroam down") {
		t.Fatalf("%+v", n)
	}
}

func TestWithTheStreamDownADroppedDeviceIsFoundAndPolledBack(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) {
		fastRetries(c)
		c.Follow, c.ProfileInterval, c.SignInPoll, c.BridgeSilence = true, time.Hour, 5*time.Millisecond, 30*time.Millisecond
	})
	e.admin.SilentEvents, e.admin.RouteMode = true, "subnet"
	e.login()
	e.up()
	e.admin.SetSignIn(e.signIn(-time.Minute, true))
	e.os.mu.Lock()
	e.os.health = daemon.SessionUnderlayDown
	e.os.mu.Unlock()
	e.waitSignedOut()
	e.os.mu.Lock()
	e.os.health = daemon.SessionConnected
	e.os.mu.Unlock()
	e.admin.SetSignIn(e.signIn(7*24*time.Hour, false))
	e.waitSignedBackIn()
}

// deadlines sets either kind of deadline Admin can put on a Device, telling the event streams.
var deadlines = map[string]struct {
	set     func(e *env, at time.Time, blocked bool)
	refused string
}{
	"sign-in": {func(e *env, at time.Time, blocked bool) {
		e.admin.SignIn = &signin.Deadline{DueAt: at.UTC(), Blocked: blocked, EveryDays: 7, URL: e.admin.SignInURL()}
	}, "sign in to reconnect"},
	"update": {func(e *env, at time.Time, blocked bool) {
		e.admin.UpdateRequired = &version.Requirement{MinimumVersion: "1.4.0", Deadline: at.UTC(), Blocked: blocked}
	}, "update required"},
}

func (e *env) waitRefused(why string) {
	e.t.Helper()
	e.eventually(why, func() bool { n := e.home(); return !n.Connected && strings.Contains(n.LastError, why) })
}

// connectedWithEvents connects with no periodic read soon enough to matter, so only a deadline or an event causes one.
func connectedWithEvents(t *testing.T, poll time.Duration) *env {
	e := newEnv(t, func(c *daemon.Config) {
		fastRetries(c)
		c.Follow, c.ProfileInterval, c.SignInPoll = true, time.Hour, poll
	})
	e.login()
	e.up()
	e.eventually("the stream is open", func() bool { return e.admin.Streams() > 0 })
	return e
}

func TestADeadlinePassingReadsTheProfileWithoutWaiting(t *testing.T) {
	t.Parallel()
	for name, d := range deadlines {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := connectedWithEvents(t, time.Hour)
			e.admin.Change(func() {
				e.admin.BlockWhenDue = true
				d.set(e, time.Now().Add(2*time.Second), false)
			})
			e.waitRefused(d.refused)
		})
	}
}

func TestAFastClockReadsAgainUntilTheServerAgrees(t *testing.T) {
	t.Parallel()
	for name, d := range deadlines {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := connectedWithEvents(t, 5*time.Millisecond)
			due := time.Now()
			e.admin.Change(func() { d.set(e, due, false) })
			e.eventually("the deadline has arrived", func() bool {
				n := e.home()
				return n.SignIn != nil || n.UpdateRequired != nil
			})
			time.Sleep(50 * time.Millisecond)
			if !e.home().Connected {
				t.Fatal("only the server decides")
			}
			// The server's clock reaches the deadline later, and it sends no event.
			e.admin.Quietly(func() { d.set(e, due, true) })
			e.waitRefused(d.refused)
		})
	}
}

func TestTheServerDecidesWhenTheLocalClockIsWrong(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		due     time.Duration
		blocked bool
	}{
		"clock ahead":  {-48 * time.Hour, false},
		"clock behind": {48 * time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, quickProfile)
			e.login()
			e.up()
			e.setSignIn(e.signIn(tc.due, tc.blocked))
			if tc.blocked {
				e.waitSignedOut()
				return
			}
			e.eventually("warned", func() bool { n := e.home(); return n.SignIn != nil && n.SignIn.DueSoon })
			time.Sleep(50 * time.Millisecond)
			if n := e.home(); !n.Connected || n.LastError != "" {
				t.Fatalf("%+v", n)
			}
		})
	}
}

func TestARestartWhileSignedOutReturnsAfterTheSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.login()
	e.up()
	e.setSignIn(e.signIn(-time.Minute, true))
	e.waitSignedOut()
	e.stop()
	e.start(quickProfile)
	e.waitSignedOut()
	e.eventually("still connects again", func() bool { return e.home().ConnectsAgain })
	e.setSignIn(e.signIn(7*24*time.Hour, false))
	e.waitSignedBackIn()
}

func TestAProfileCannotOfferAnyOtherAddressToOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	d := e.signIn(time.Hour, false)
	d.URL = "https://evil.example.com/auth"
	e.admin.SetSignIn(d)
	e.login()
	e.up()
	if n := e.home(); n.SignIn == nil || n.SignIn.URL != "" {
		t.Fatalf("%+v", n.SignIn)
	}
}

func TestAnAdminThatSendsNoSignInChangesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, quickProfile)
	e.login()
	e.up()
	if n := e.home(); !n.Connected || n.SignIn != nil || n.LastError != "" {
		t.Fatalf("%+v", n)
	}
}

func TestADisconnectedNetworkStaysDisconnectedAfterTheSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, streamOnly)
	e.login()
	e.up()
	e.eventually("the stream is open", func() bool { return e.admin.Streams() > 0 })
	e.setSignIn(e.signIn(-time.Minute, true))
	e.waitSignedOut()
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	was := e.os.connectCount()
	e.setSignIn(e.signIn(7*24*time.Hour, false))
	e.eventually("signed in", func() bool { n := e.home(); return n.SignIn != nil && !n.SignIn.Blocked })
	time.Sleep(50 * time.Millisecond)
	if n := e.home(); n.Connected || n.ConnectsAgain || e.os.connectCount() != was {
		t.Fatalf("%+v", n)
	}
}
