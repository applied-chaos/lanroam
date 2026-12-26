package daemon_test

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func TestSigningInAgainWorksWhileTheOldTunnelIsUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.Lock()
	e.admin.RejectAll = true
	e.admin.Unlock()
	if _, err := e.client.Refresh(ctx, testadmin.DefaultNetworkID); err == nil {
		t.Fatal("refresh worked after the sign-in ended")
	}
	if n := e.only(); !n.Revoked || !n.Connected {
		t.Fatalf("want a signed-out Network that is still connected: %+v", n)
	}
	e.admin.Lock()
	e.admin.RejectAll = false
	e.admin.Unlock()

	e.login()
	if n := e.only(); n.Revoked || n.Connected {
		t.Fatalf("after signing in again: %+v", n)
	}
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatalf("connect after signing in again: %v", err)
	}
}

func TestAFailedRefreshWhileConnectingIsLogged(t *testing.T) {
	t.Parallel()
	var drop, logged atomic.Bool
	e := watchedEnv(t, func(*http.Request) {
		if drop.Load() {
			panic(http.ErrAbortHandler)
		}
	}, func(c *daemon.Config) {
		c.Log = slog.New(onLog{slog.DiscardHandler, "could not refresh from Admin; using the saved profile", func() { logged.Store(true) }})
	})
	e.login()
	drop.Store(true)
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if !logged.Load() {
		t.Fatal("no log line about the failed refresh")
	}
}

func TestUpdateCheckAsksAdminEvenWhenSignedOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.Version = "1.1.0" })
	ctx := context.Background()
	recommend := func(v string) {
		e.admin.Lock()
		defer e.admin.Unlock()
		e.admin.RecClient = v
	}
	check := func(want string, available bool) {
		t.Helper()
		st, err := e.client.CheckUpdate(ctx)
		if err != nil || st.RecommendedVersion != want || st.UpdateAvailable != available {
			t.Fatalf("want %q available=%v, got %+v %v", want, available, st, err)
		}
	}
	recommend("1.1.0")
	check("1.1.0", false)
	e.login()
	recommend("1.1.1")
	var st ipc.Status
	if st, _ = e.client.Status(ctx); st.UpdateAvailable {
		t.Fatal("the saved profile should still be the old one")
	}
	check("1.1.1", true)
	if st, _ = e.client.Status(ctx); !st.UpdateAvailable {
		t.Fatal("status forgot what the check found")
	}
}
