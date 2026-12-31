package daemon_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func (e *env) setHealth(h daemon.SessionState, connErr error) {
	e.os.mu.Lock()
	defer e.os.mu.Unlock()
	e.os.health, e.os.connErr = h, connErr
}

func (e *env) waitStatus(what string, ok func(ipc.NetworkInfo) bool) {
	e.t.Helper()
	var ns []ipc.NetworkInfo
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if ns, _ = e.client.Networks(context.Background()); len(ns) == 1 && ok(ns[0]) {
			return
		}
	}
	e.t.Fatalf("never %s: %+v", what, ns)
}

func watchedEnv(t *testing.T, onToken func(*http.Request), mod func(*daemon.Config)) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), os: &fakeOS{}, admin: testadmin.NewWith(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/oauth/token") {
				onToken(r)
			}
			next.ServeHTTP(w, r)
		})
	})}
	t.Cleanup(e.admin.Close)
	e.start(mod)
	return e
}

func TestLostSessionIsRebuiltWithoutWaitingForAdmin(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var hold chan struct{}
	e := watchedEnv(t, func(*http.Request) {
		mu.Lock()
		c := hold
		mu.Unlock()
		if c != nil {
			<-c
		}
	}, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	defer close(release)
	mu.Lock()
	hold = release
	mu.Unlock()
	e.setHealth(daemon.SessionLost, nil)
	e.waitStatus("rebuilt while Admin hangs", func(n ipc.NetworkInfo) bool { return n.Connected && e.connectCount() == 2 })
}

func TestRevocationIsStillNoticedAfterALostSession(t *testing.T) {
	t.Parallel()
	for name, stayLost := range map[string]bool{"lost once": false, "lost at every check": true} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
			e.login()
			if _, err := e.client.Up(context.Background(), "Home"); err != nil {
				t.Fatal(err)
			}
			e.admin.Lock()
			e.admin.RejectAll = true
			e.admin.Unlock()
			e.os.mu.Lock()
			e.os.stayLost = stayLost
			e.os.mu.Unlock()
			e.setHealth(daemon.SessionLost, nil)
			e.waitStatus("revoked", func(n ipc.NetworkInfo) bool { return n.Revoked })
		})
	}
}

func TestAdminIsAskedOnANewConnectionAfterConnecting(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var peers []string
	e := watchedEnv(t, func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		peers = append(peers, r.RemoteAddr)
	}, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := len(peers); n < 2 || peers[n-1] == peers[n-2] {
		t.Fatalf("token requests before and after connecting came from %v", peers)
	}
}

func TestStatusSaysReconnectingUntilTheSessionRecovers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval, c.RetryBase = 5*time.Millisecond, time.Hour })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.setHealth(daemon.SessionUnderlayDown, nil)
	e.waitStatus("reconnecting on a dead underlay", func(n ipc.NetworkInfo) bool { return n.Reconnecting && !n.Connected })
	e.setHealth(daemon.SessionConnected, nil)
	e.waitStatus("connected again", func(n ipc.NetworkInfo) bool { return n.Connected && !n.Reconnecting })
	e.setHealth(daemon.SessionLost, errors.New("no route"))
	e.waitStatus("reconnecting after a failed rebuild", func(n ipc.NetworkInfo) bool {
		return n.Reconnecting && !n.Connected && n.LastError == "no route" && n.NextAttempt != ""
	})
}

func TestUpReportsAPhaseWhileAdminHangsAndTheErrorAfterwards(t *testing.T) {
	t.Parallel()
	var hold atomic.Pointer[chan struct{}]
	e := watchedEnv(t, func(*http.Request) {
		if c := hold.Load(); c != nil {
			<-*c
		}
	}, nil)
	e.login()
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	defer free()
	hold.Store(&release)
	e.admin.Lock()
	e.admin.RejectAll = true
	e.admin.Unlock()
	failed := make(chan error, 1)
	go func() { _, err := e.client.Up(context.Background(), "Home"); failed <- err }()
	e.waitStatus("starting", func(n ipc.NetworkInfo) bool { return n.ConnectPhase == "starting" && !n.Connected })
	free()
	if err := <-failed; err == nil {
		t.Fatal("connected a revoked Device")
	}
	e.waitStatus("showing the error", func(n ipc.NetworkInfo) bool {
		return n.ConnectPhase == "" && strings.Contains(n.LastError, "signed out")
	})
}

func TestFailedDisconnectIsFinishedInTheBackground(t *testing.T) {
	t.Parallel()
	e := watchedEnv(t, func(*http.Request) {}, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	failing := func(v bool) { e.os.mu.Lock(); e.os.fail = v; e.os.mu.Unlock() }
	failing(true)
	if err := e.client.Down(context.Background()); err == nil {
		t.Fatal("want the failed cleanup reported")
	}
	e.waitStatus("cleanup pending", func(n ipc.NetworkInfo) bool { return !n.Connected && n.Degraded })
	failing(false)
	e.waitStatus("cleaned up without another command", func(n ipc.NetworkInfo) bool { return !n.Connected && !n.Degraded })
}

func TestALossLogsTheDefaultRouteBeforeAndAfter(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		now    daemon.Underlay
		before string
		after  string
	}{
		"same interface":  {homeWiFi, "en0", "en0"},
		"another one":     {underlay("en7", "10.0.0.1", "10.0.0.2"), "en0", "en7"},
		"no default left": {offline, "en0", "none"},
	} {
		t.Run(name, func(t *testing.T) {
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
			e.login()
			if _, err := e.client.Up(t.Context(), "Home"); err != nil {
				t.Fatal(err)
			}
			current.Store(&tc.now)
			e.setHealth(daemon.SessionLost, nil)
			changes <- tc.now
			e.waitStatus("rebuilt", func(n ipc.NetworkInfo) bool { return n.Connected && e.connectCount() == 2 })
			for _, r := range logs.records() {
				if r["msg"] == "session lost; rebuilding" {
					if r["reason"] != "lease changed" || r["default_before"] != tc.before || r["default_after"] != tc.after {
						t.Errorf("logged %v", r)
					}
					return
				}
			}
			t.Fatalf("loss not logged:\n%s", logs.String())
		})
	}
}

func TestDisconnectingDuringACheckIsNotALoss(t *testing.T) {
	t.Parallel()
	logs, logger := captureLog()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval, c.Log = 5*time.Millisecond, logger })
	e.login()
	if _, err := e.client.Up(t.Context(), "Home"); err != nil {
		t.Fatal(err)
	}
	checking := make(chan struct{})
	e.os.mu.Lock()
	e.os.hangingCheck = checking
	e.os.mu.Unlock()
	<-checking
	if err := e.client.Down(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "session lost") || e.connectCount() != 1 {
		t.Fatalf("connects = %d:\n%s", e.connectCount(), logs.String())
	}
}
