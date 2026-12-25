package daemon_test

import (
	"context"
	"net/http"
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
	if err := e.client.SetServer(ctx, "https://admin.example.net"); err == nil {
		t.Fatal("changing the server with a network enrolled must be refused")
	}
}

func TestServerSettingRejectsOddURLsAndEmptyResets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	for _, bad := range []string{"ftp://x", "https://x y", "https://x;rm", "admin.example.net", "https://"} {
		if err := e.client.SetServer(ctx, bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := e.client.SetServer(ctx, "https://admin.example.net"); err != nil {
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
	if err := e.client.SetServer(ctx, "https://admin.example.net"); err == nil {
		t.Fatal("switching Admin with an enrolment pending must be refused")
	}
}

const otherServer = "https://other.example.net"

func (e *env) authorize(nonce string) {
	e.t.Helper()
	_, err := e.client.LoginAuthorize(context.Background(), ipc.AuthorizeRequest{Name: "box", OS: "linux", RedirectURI: "http://127.0.0.1:5555/callback", CodeChallenge: "c", State: "s", Nonce: nonce})
	if err != nil {
		e.t.Fatal(err)
	}
}

func browserCode(nonce string) ipc.CodeLogin {
	return ipc.CodeLogin{Code: "c1", CodeVerifier: verifier, RedirectURI: "http://127.0.0.1:5555/callback", Nonce: nonce}
}

func TestServerSettingIsRefusedDuringBrowserSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.authorize("no")
	err := e.client.SetServer(context.Background(), otherServer)
	if err == nil || !strings.Contains(err.Error(), "sign-in in progress") {
		t.Fatalf("got %v", err)
	}
}

func TestBrowserCodeForAnUnknownSignInIsNotSent(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.CodeNonce = "no"
	if _, err := e.client.LoginCode(context.Background(), browserCode("no")); err == nil {
		t.Fatal("a code with no sign-in behind it must be refused")
	}
	if got := e.admin.CodeExchanges(); len(got) != 0 {
		t.Fatalf("code sent to Admin: %v", got)
	}
}

func TestCancelledBrowserSignInReleasesTheServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	e.authorize("no")
	if err := e.client.LoginCancel(ctx, "no"); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(ctx, otherServer); err != nil {
		t.Fatal(err)
	}
}

func TestExpiredBrowserSignInReleasesTheServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.authorize("no")
	e.d.ExpireSignIns()
	if err := e.client.SetServer(context.Background(), otherServer); err != nil {
		t.Fatal(err)
	}
}

func TestUnconfirmedBrowserSignInHoldsTheServerUntilItExpires(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	e.admin.CodeNonce = "no"
	e.authorize("no")
	if _, err := e.client.LoginCode(ctx, browserCode("no")); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(ctx, otherServer); err == nil {
		t.Fatal("an unconfirmed sign-in must hold the server")
	}
	e.d.ExpireSignIns()
	if err := e.client.SetServer(ctx, otherServer); err != nil {
		t.Fatal(err)
	}
}

func TestServerSettingIsRefusedWhileADeviceCodeIsRequested(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	asked, release := make(chan struct{}), make(chan struct{})
	a := testadmin.NewWith(func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/oauth/device_authorization") {
				close(asked)
				<-release
			}
			h.ServeHTTP(w, r)
		})
	})
	t.Cleanup(a.Close)
	e := &env{t: t, dir: t.TempDir(), admin: a, os: &fakeOS{}}
	e.start(nil)
	started := make(chan error, 1)
	go func() {
		_, err := e.client.LoginStart(ctx, ipc.LoginRequest{Name: "box", OS: "linux"})
		started <- err
	}()
	<-asked
	err := e.client.SetServer(ctx, otherServer)
	close(release)
	if err == nil {
		t.Error("changing the server while a sign-in starts must be refused")
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
}
