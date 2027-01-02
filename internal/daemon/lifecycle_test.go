package daemon_test

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func (e *env) mustBeStopped() {
	e.t.Helper()
	if ops := e.d.Journal().Pending(); len(ops) != 0 {
		e.t.Errorf("changes left in place: %+v", ops)
	}
	if _, err := e.d.Journal().Record(journal.Op{Kind: "late"}); err == nil {
		e.t.Error("the journal is still open")
	}
}

func TestStoppingEndsARestoreInProgress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.up()
	e.stop()
	connecting := make(chan struct{}, 1)
	e.os.mu.Lock()
	e.os.gate = make(chan struct{}) // only cancelling ends the attempt
	e.os.onConnect = func() { connecting <- struct{}{} }
	e.os.mu.Unlock()
	e.start(nil)
	<-connecting
	e.stop()
	e.mustBeStopped()
}

func TestStoppingEndsAnUpInProgress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	connecting := make(chan struct{}, 1)
	e.os.mu.Lock()
	e.os.gate = make(chan struct{})
	e.os.onConnect = func() { connecting <- struct{}{} }
	e.os.mu.Unlock()
	failed := make(chan error, 1)
	go func() { _, err := e.client.Up(context.Background(), "Home"); failed <- err }()
	<-connecting
	e.stop()
	if err := <-failed; err == nil {
		t.Error("the up succeeded")
	}
	e.mustBeStopped()
}

func TestNothingConnectsOnceStopped(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.up()
	e.stop()
	before := e.connectCount()
	e.d.Restore()
	if _, err := e.d.Up(context.Background(), "Home"); err == nil {
		t.Error("connected after stopping")
	}
	if n := e.connectCount(); n != before {
		t.Errorf("connects = %d, want %d", n, before)
	}
	e.mustBeStopped()
}

func TestStoppingWaitsForBackgroundWork(t *testing.T) {
	t.Parallel()
	ended := false // unguarded, so the race detector sees a goroutine that is not waited for
	sleeping := make(chan struct{}, 1)
	e := newEnv(t, func(c *daemon.Config) {
		c.Follow, c.HealthInterval = true, 5*time.Millisecond
		c.Sleep = func(ctx context.Context, _ time.Duration) error {
			if len(sleeping) == 0 {
				return ctx.Err()
			}
			<-ctx.Done()
			time.Sleep(50 * time.Millisecond) // slow to end
			ended = true
			return ctx.Err()
		}
	})
	e.login()
	e.eventually("the stream to open", func() bool { return e.admin.Streams() == 1 })
	sleeping <- struct{}{}
	e.stop()
	if !ended {
		t.Fatal("returned before the stream's retry ended")
	}
}

func TestStoppingEndsTheRetriesOfAFailedDisconnect(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = time.Hour })
	e.login()
	e.up()
	failing := func(v bool) { e.os.mu.Lock(); e.os.fail = v; e.os.mu.Unlock() }
	failing(true)
	if err := e.client.Down(context.Background()); err == nil {
		t.Fatal("want the failed cleanup reported")
	}
	failing(false)
	e.stop() // hangs while a retry sleeps
	e.mustBeStopped()
}

func TestANetworkAllowedAgainWhileStoppedReconnects(t *testing.T) {
	t.Parallel()
	for name, block := range map[string]func(*env) (undo func()){
		"enabled":     func(e *env) func() { e.admin.Disabled = true; return func() { e.admin.Disabled = false } },
		"unsuspended": func(e *env) func() { e.admin.Suspended = true; return func() { e.admin.Suspended = false } },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.login()
			e.up()
			e.admin.Lock()
			undo := block(e)
			e.admin.Unlock()
			if _, err := e.client.Refresh(context.Background(), "Home"); err == nil {
				t.Fatal("Admin did not refuse the Device")
			}
			e.stop()
			e.admin.Lock()
			undo()
			e.admin.Unlock()
			e.start(func(c *daemon.Config) { c.Follow, c.HealthInterval = true, time.Hour })
			e.waitStatus("connected again", func(n ipc.NetworkInfo) bool {
				return n.Connected && !n.Disabled && !n.Suspended && e.connectCount() == 2
			})
		})
	}
}

func TestAManualRefreshThatRekeysRebuildsAtOnce(t *testing.T) {
	t.Parallel()
	var e *env
	var left atomic.Int32
	left.Store(-1)
	e = newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = time.Hour
		c.Log = slog.New(onLog{slog.DiscardHandler, "Admin renamed network ID", func() {
			left.Store(int32(len(e.d.Journal().PendingFor(testadmin.DefaultNetworkID))))
		}})
	})
	e.login()
	e.up()
	e.renameInAdmin()
	if _, err := e.client.Refresh(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if n := left.Load(); n != 0 {
		t.Errorf("%d journal entries still under the old ID once moved", n)
	}
	e.waitStatus("rebuilt", func(n ipc.NetworkInfo) bool {
		return n.NetworkID == newNet && n.Connected && e.connectCount() == 2
	})
}

func TestSettingTheSameRouteModeKeepsTheTunnel(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = time.Hour })
	e.login()
	e.up()
	if _, err := e.client.SetMode(context.Background(), "Home", plan.Full); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	defer e.os.mu.Unlock()
	if e.os.connects != 1 || e.os.closed != 0 {
		t.Fatalf("connects = %d, closed = %d", e.os.connects, e.os.closed)
	}
}

func TestAnAccessTokenRefusedOnceIsNotASignOut(t *testing.T) {
	t.Parallel()
	var refuse atomic.Bool
	e := &env{t: t, dir: t.TempDir(), os: &fakeOS{}, admin: testadmin.NewWith(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/client/route-mode") && refuse.CompareAndSwap(true, false) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	})}
	t.Cleanup(e.admin.Close)
	e.start(nil)
	e.login()
	refuse.Store(true)
	_, err := e.client.SetMode(context.Background(), "Home", plan.Subnet)
	if err == nil || strings.Contains(err.Error(), "signed out") || !strings.Contains(err.Error(), "try again") {
		t.Fatalf("err %v", err)
	}
	if n := e.only(); n.Revoked {
		t.Fatal("marked as signed out")
	}
	if n, err := e.client.SetMode(context.Background(), "Home", plan.Subnet); err != nil || n.Mode != plan.Subnet {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestChangingTheAdminServerForgetsTheOldOnesVersions(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.Lock()
	e.admin.MinClient, e.admin.RecClient = "2.0.0", "2.1.0"
	e.admin.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err == nil {
		t.Fatal("connected an outdated Client")
	}
	e.admin.Lock()
	e.admin.MinClient, e.admin.RecClient = "", ""
	e.admin.Unlock()
	if err := e.client.Logout(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(context.Background(), "https://other.example.com"); err != nil {
		t.Fatal(err)
	}
	st, err := e.client.Status(context.Background())
	if err != nil || st.UpdateRequired || st.UpdateAvailable || st.MinVersion != "" || st.RecommendedVersion != "" {
		t.Fatalf("%+v %v", st, err)
	}
}
