package daemon_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

type intercept struct {
	mu sync.Mutex
	f  func(http.ResponseWriter, *http.Request) (handled bool)
}

func (i *intercept) set(f func(http.ResponseWriter, *http.Request) bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.f = f
}

func (i *intercept) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		f := i.f
		i.mu.Unlock()
		if f == nil || !f(w, r) {
			h.ServeHTTP(w, r)
		}
	})
}

func newInterceptedEnv(t *testing.T) (*env, *intercept) {
	t.Helper()
	i := &intercept{}
	e := &env{t: t, dir: t.TempDir(), admin: testadmin.NewWith(i.wrap), os: &fakeOS{}}
	t.Cleanup(e.admin.Close)
	e.start(nil)
	return e, i
}

func proxyPage(status int) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "<h1>Sign in to the Wi-Fi</h1>")
		return true
	}
}

func (e *env) preview(nonce string) ipc.SignInPreview {
	e.t.Helper()
	e.admin.Quietly(func() { e.admin.CodeNonce = nonce })
	e.authorize(nonce)
	pv, err := e.client.LoginCode(context.Background(), browserCode(nonce))
	if err != nil {
		e.t.Fatal(err)
	}
	return pv
}

func (e *env) noPending() {
	e.t.Helper()
	if ents, err := os.ReadDir(filepath.Join(e.dir, "state", "pending")); err != nil || len(ents) != 0 {
		e.t.Fatalf("pending records left: %v %v", ents, err)
	}
}

func TestAConfirmationRefusedWhileConnectedCanBeRetried(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	e.login()
	e.up()
	pv := e.preview("no")
	for range 2 {
		if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err == nil || !strings.Contains(err.Error(), "run lanroam down") {
			t.Fatalf("confirmed while connected: %v", err)
		}
	}
	if err := e.client.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err != nil {
		t.Fatalf("retry after disconnecting: %v", err)
	}
	e.noPending()
	e.up()
}

func TestAConfirmationRefusedWhileConnectedCanBeDeclined(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	e.login()
	e.up()
	pv := e.preview("no")
	if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err == nil {
		t.Fatal("confirmed while connected")
	}
	if err := e.client.LoginDecline(ctx, pv.ConfirmID); err != nil {
		t.Fatal(err)
	}
	if _, revoked, _ := e.admin.Snapshot(); len(revoked) != 1 {
		t.Fatalf("revoked %v", revoked)
	}
	e.noPending()
}

func TestAConfirmationThatDidNotReachAdminCanBeRetried(t *testing.T) {
	t.Parallel()
	for name, status := range map[string]int{"Admin down": 503, "captive portal": 403} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			e, i := newInterceptedEnv(t)
			pv := e.preview("no")
			i.set(proxyPage(status))
			if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err == nil {
				t.Fatal("confirmed without Admin")
			}
			i.set(nil)
			if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err != nil {
				t.Fatalf("retry: %v", err)
			}
			e.noPending()
		})
	}
}

func TestAConfirmationAdminNoLongerHonoursIsForgotten(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	pv := e.preview("no")
	e.admin.Quietly(func() { e.admin.RejectAll = true })
	if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err == nil || !strings.Contains(err.Error(), "sign in again") {
		t.Fatalf("got %v", err)
	}
	e.noPending()
	if err := e.client.SetServer(ctx, otherServer); err != nil {
		t.Fatalf("the server is still held: %v", err)
	}
}

func TestDecliningRevokesTheDeviceAfterTheCallerHasGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	pv := e.preview("no")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.d.LoginDecline(ctx, pv.ConfirmID); err != nil {
		t.Fatal(err)
	}
	if _, revoked, _ := e.admin.Snapshot(); len(revoked) != 1 {
		t.Fatalf("revoked %v", revoked)
	}
}

func TestAnEnrolmentLeftByACrashReleasesTheServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, restart := range map[string]bool{"on start": true, "while running": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			left := state.Pending{Key: "token_x", PublicKey: "p", RefreshToken: "lrr_dummy", Created: time.Now().Add(-2 * state.PendingTTL)}
			if err := e.store().SavePending(left); err != nil {
				t.Fatal(err)
			}
			if restart {
				e.stop()
				e.start(nil)
				e.noPending()
			}
			if err := e.client.SetServer(ctx, otherServer); err != nil {
				t.Fatal(err)
			}
			e.noPending()
		})
	}
}

// overlap holds token exchanges of one grant type until released, and counts how many are held at once.
type overlap struct {
	entered, release chan struct{}
	mu               sync.Mutex
	inside, most     int
}

func holdExchanges(i *intercept, grant string) *overlap {
	o := &overlap{entered: make(chan struct{}, 8), release: make(chan struct{})}
	i.set(func(_ http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/oauth/token") {
			return false
		}
		_ = r.ParseForm() // keeps the form for the handler behind
		if r.Form.Get("grant_type") != grant {
			return false
		}
		o.mu.Lock()
		o.inside++
		o.most = max(o.most, o.inside)
		o.mu.Unlock()
		o.entered <- struct{}{}
		<-o.release
		o.mu.Lock()
		o.inside--
		o.mu.Unlock()
		return false
	})
	return o
}

// together runs both calls at once, the second starting once the first has reached Admin.
func (e *env) together(o *overlap, first, second func() error) []error {
	e.t.Helper()
	errs := make(chan error, 2)
	go func() { errs <- first() }()
	<-o.entered
	go func() { errs <- second() }()
	e.eventually("the second waiting or at Admin", func() bool { return e.d.SignInWaiting() || len(o.entered) > 0 })
	close(o.release)
	return []error{<-errs, <-errs}
}

func (o *overlap) check(t *testing.T) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.most != 1 {
		t.Errorf("%d exchanges of one grant at once", o.most)
	}
}

func countFailures(errs []error) int {
	return len(slices.DeleteFunc(slices.Clone(errs), func(err error) bool { return err == nil }))
}

func TestTheSameEnrolmentTokenIsRedeemedOneAtATime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, i := newInterceptedEnv(t)
	e.admin.AddToken("lre_single", 1)
	o := holdExchanges(i, "urn:lanroam:params:oauth:grant-type:enrolment_token")
	login := func() error {
		_, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_single", Name: "box", OS: "linux"})
		return err
	}
	if errs := e.together(o, login, login); countFailures(errs) != 1 {
		t.Fatalf("want one sign-in and one refusal, got %v", errs)
	}
	o.check(t)
	devs, err := e.store().List()
	regs, _, _ := e.admin.Snapshot()
	if err != nil || len(devs) != 1 || len(regs) != 1 || devs[0].PublicKey != regs[0] || e.admin.Enrolments()[0].Get("public_key") != regs[0] {
		t.Fatalf("devices %+v, registered %v, %v", devs, regs, err)
	}
	e.noPending()
}

func TestARepeatedBrowserCallbackIsServedOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, second := range map[string]ipc.CodeLogin{
		"same code":    browserCode("no"),
		"another code": {Code: "c2", CodeVerifier: verifier, RedirectURI: "http://127.0.0.1:5555/callback", Nonce: "no"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, i := newInterceptedEnv(t)
			e.admin.Quietly(func() { e.admin.CodeNonce = "no" })
			e.authorize("no")
			o := holdExchanges(i, "authorization_code")
			var pv ipc.SignInPreview
			errs := e.together(o,
				func() (err error) { pv, err = e.client.LoginCode(ctx, browserCode("no")); return err },
				func() error { _, err := e.client.LoginCode(ctx, second); return err })
			if countFailures(errs) != 1 || pv.ConfirmID == "" {
				t.Fatalf("want one preview and one refusal, got %v", errs)
			}
			o.check(t)
			if n := len(e.admin.CodeExchanges()); n != 1 {
				t.Fatalf("%d codes sent", n)
			}
			if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err != nil {
				t.Fatal(err)
			}
			e.noPending()
		})
	}
}

func TestACodeAwaitingConfirmationIsNotRedeemedAgain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	pv := e.preview("no")
	e.authorize("again")
	if _, err := e.client.LoginCode(ctx, browserCode("again")); err == nil {
		t.Fatal("one code gave two sign-ins")
	}
	if _, err := e.client.LoginConfirm(ctx, pv.ConfirmID); err != nil {
		t.Fatalf("the first sign-in was spoilt: %v", err)
	}
}

func TestAWaitingSignInEndsWithItsRequest(t *testing.T) {
	t.Parallel()
	e, i := newInterceptedEnv(t)
	e.admin.AddToken("lre_single", 1)
	o := holdExchanges(i, "urn:lanroam:params:oauth:grant-type:enrolment_token")
	login := func(ctx context.Context) error {
		_, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_single", Name: "box", OS: "linux"})
		return err
	}
	first := make(chan error, 1)
	go func() { first <- login(context.Background()) }()
	<-o.entered
	ctx, cancel := context.WithCancel(context.Background())
	second := make(chan error, 1)
	go func() { second <- login(ctx) }()
	e.eventually("the second waiting", e.d.SignInWaiting)
	cancel()
	if err := <-second; err == nil {
		t.Error("signed in after giving up")
	}
	e.eventually("the waiting request ends", func() bool { return e.d.SignInRequests() == 1 })
	close(o.release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

func TestAnEnrolmentAnsweredByAProxyKeepsItsKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, i := newInterceptedEnv(t)
	e.admin.AddToken("lre_single", 1)
	var sent []string
	i.set(func(w http.ResponseWriter, r *http.Request) bool {
		_ = r.ParseForm()
		sent = append(sent, r.Form.Get("public_key"))
		return proxyPage(http.StatusForbidden)(w, r)
	})
	in := ipc.TokenLogin{Token: "lre_single", Name: "box", OS: "linux"}
	if _, err := e.client.LoginToken(ctx, in); err == nil {
		t.Fatal("signed in through a proxy page")
	}
	i.set(nil)
	if _, err := e.client.LoginToken(ctx, in); err != nil {
		t.Fatal(err)
	}
	if got := e.admin.Enrolments()[0].Get("public_key"); len(sent) != 1 || got != sent[0] {
		t.Fatalf("sent %v, then %s", sent, got)
	}
}

func TestAProxyPageDoesNotSuspendTheDevice(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, i := newInterceptedEnv(t)
	e.login()
	i.set(proxyPage(http.StatusForbidden))
	if _, err := e.client.Refresh(ctx, "Home"); err == nil {
		t.Fatal("refreshed through a proxy page")
	}
	i.set(nil)
	if n := e.home(); n.Suspended || n.Revoked || n.Disabled {
		t.Fatalf("%+v", n)
	}
}

func TestAnUnansweredSignInIsDeclinedOnceItExpires(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = 20 * time.Millisecond })
	e.preview("no")
	e.d.ExpireSignIns()
	e.eventually("the Device to be revoked", func() bool {
		_, revoked, _ := e.admin.Snapshot()
		return len(revoked) == 1
	})
}
