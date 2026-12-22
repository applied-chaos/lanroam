package daemon_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func TestServerSettingPersistsAndIsUsedByLogin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, func(c *daemon.Config) { c.AdminURL = "http://127.0.0.1:1" })
	st, _ := e.client.Status(ctx)
	if st.Server != "http://127.0.0.1:1" {
		t.Fatalf("default %q", st.Server)
	}
	if err := e.client.SetServer(ctx, e.admin.URL+"/"); err != nil {
		t.Fatal(err)
	}
	e.admin.AddToken("lre_srv", 1)
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_srv", Name: "box", OS: "linux"}); err != nil {
		t.Fatalf("login must use the saved server: %v", err)
	}

	e.start(func(c *daemon.Config) { c.AdminURL = "http://127.0.0.1:1" })
	st, _ = e.client.Status(ctx)
	if st.Server != e.admin.URL {
		t.Fatalf("after restart %q, want %q", st.Server, e.admin.URL)
	}
}

func TestServerSettingIsRefusedWhileSignedIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_in", 1)
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_in", Name: "box", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(ctx, "https://admin.lanroam.dev"); err == nil {
		t.Fatal("changing the server with a network enrolled must be refused")
	}
}

func TestServerSettingRejectsOddURLsAndEmptyResets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	for _, bad := range []string{"ftp://x", "https://x y", "https://x;rm", "admin.lanroam.dev", "https://"} {
		if err := e.client.SetServer(ctx, bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := e.client.SetServer(ctx, "https://admin.lanroam.dev"); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.client.Status(ctx); st.Server != e.admin.URL {
		t.Fatalf("reset gave %q, want the configured default %q", st.Server, e.admin.URL)
	}
}

func TestServerSettingIsRefusedWhileLoginInFlight(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	polling, release := make(chan struct{}, 1), make(chan struct{})
	e := newEnv(t, func(c *daemon.Config) {
		c.Sleep = func(ctx context.Context, _ time.Duration) error {
			select {
			case polling <- struct{}{}:
			default:
			}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	})
	b := testadmin.NewWith(testadmin.Contract(t))
	t.Cleanup(b.Close)

	st, err := e.client.LoginStart(ctx, ipc.LoginRequest{Name: "laptop", OS: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { _, err := e.client.LoginWait(ctx, st.LoginID); waited <- err }()
	<-polling

	err = e.client.SetServer(ctx, b.URL)
	if err == nil || !strings.Contains(err.Error(), "finish or wait out the sign-in in progress") {
		t.Fatalf("switching Admin mid-login must be refused with a conflict, got %v", err)
	}
	e.admin.Approve()
	close(release)
	if err := <-waited; err != nil {
		t.Fatalf("login must finish against the Admin it started with: %v", err)
	}
	if n := len(b.CodeExchanges()); n != 0 {
		t.Fatalf("the other Admin received %d device code exchanges", n)
	}
}

func TestServerSettingIsRefusedWhilePendingEnrolmentExists(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	if err := e.store().SavePending(state.Pending{Key: "token_x", PublicKey: "p", RefreshToken: "lrr_dummy", Created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(ctx, "https://admin.lanroam.dev"); err == nil {
		t.Fatal("switching Admin with an enrolment pending must be refused")
	}
}
