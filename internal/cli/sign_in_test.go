package cli_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/cli"
	"github.com/applied-chaos/lanroam/internal/signin"
)

type browser struct {
	opened []string
	err    error
}

func (b *browser) open(u string) error {
	b.opened = append(b.opened, u)
	return b.err
}

func (r *rig) login(b *browser, args ...string) (int, string, string) {
	env := cli.Env{}
	if b != nil {
		env.OpenURL = b.open
	}
	return r.runEnv(env, append([]string{"login"}, args...)...)
}

func (r *rig) setSignIn(due time.Time, blocked bool, url string) {
	r.admin.SetSignIn(&signin.Deadline{DueAt: due, Blocked: blocked, EveryDays: 7, URL: url})
	r.simulateAdminChange()
}

func joined(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.run("login")
	r.run("up")
	return r
}

func TestUpAndStatusWarnADayBeforeTheSignInIsDue(t *testing.T) {
	r := joined(t)
	due := time.Now().Add(3 * time.Hour)
	r.setSignIn(due, false, r.admin.SignInURL())
	want := []string{"Sign in again by " + due.Local().Format("2 Jan 2006 15:04"), "run lanroam login Home", "while you are connected needs nothing else"}
	for _, cmd := range []string{"up", "status"} {
		code, out, errs := r.run(cmd)
		for _, w := range want {
			if code != 0 || !strings.Contains(out, w) {
				t.Fatalf("%s %d, no %q\n%s\n%s", cmd, code, w, out, errs)
			}
		}
	}
	if _, out, _ := r.run("status", "--json"); !strings.Contains(out, `"due_soon": true`) || !strings.Contains(out, `"sign_in": {`) {
		t.Fatal(out)
	}
}

func TestStatusSaysSignInRequiredAndLoginOpensTheBrowser(t *testing.T) {
	r := joined(t)
	r.setSignIn(time.Now().Add(-time.Minute), true, r.admin.SignInURL())
	code, out, errs := r.run("status")
	for _, w := range []string{"sign-in required", "signed out of Pat Lee: sign in to reconnect"} {
		if code != 0 || !strings.Contains(out, w) {
			t.Fatalf("status %d, no %q\n%s\n%s", code, w, out, errs)
		}
	}
	b := &browser{}
	code, out, errs = r.login(b, "Home")
	if code != 0 || len(b.opened) != 1 || b.opened[0] != r.admin.SignInURL() || !strings.Contains(out, r.admin.SignInURL()) {
		t.Fatalf("login %d %v\n%s\n%s", code, b.opened, out, errs)
	}
	if !strings.Contains(out, "Home connects again by itself after you sign in.") || strings.Contains(out, "lanroam up") {
		t.Fatal(out)
	}
	if len(r.admin.Enrolments())+len(r.admin.CodeExchanges()) != 0 {
		t.Fatal("enrolled again")
	}
}

func TestLoginForADisconnectedNetworkSaysToConnectAgain(t *testing.T) {
	r := joined(t)
	r.setSignIn(time.Now().Add(-time.Minute), true, r.admin.SignInURL())
	r.run("down")
	code, out, errs := r.login(&browser{}, "Home")
	if code != 0 || !strings.Contains(out, `Connect again after you sign in: run "lanroam up Home".`) || strings.Contains(out, "by itself") {
		t.Fatalf("login %d\n%s\n%s", code, out, errs)
	}
}

func TestLoginPrintsTheAddressWhereItCannotOpenABrowser(t *testing.T) {
	r := joined(t)
	r.setSignIn(time.Now().Add(time.Hour), false, r.admin.SignInURL())
	for _, b := range []*browser{nil, {err: errors.New("no browser")}} {
		if code, out, errs := r.login(b, "Home"); code != 0 || !strings.Contains(out, "Open "+r.admin.SignInURL()) || strings.Contains(out, "Opened") {
			t.Fatalf("login %d\n%s\n%s", code, out, errs)
		}
	}
}

func TestLoginOpensNothingOffTheAdminHostOrOverPlainHTTP(t *testing.T) {
	r := joined(t)
	for _, u := range []string{"https://evil.example.com/auth", strings.Replace(r.admin.SignInURL(), "https:", "http:", 1)} {
		r.setSignIn(time.Now().Add(time.Hour), false, u)
		b := &browser{}
		code, out, errs := r.login(b, "Home")
		if code == 0 || len(b.opened) != 0 || strings.Contains(out+errs, u) || !strings.Contains(errs, "not opened") {
			t.Fatalf("%s: %d %v\n%s\n%s", u, code, b.opened, out, errs)
		}
	}
}

func TestLoginWhileTrafficIsBlockedSaysToDisconnectFirst(t *testing.T) {
	r := newRig(t)
	r.admin.SetBlockReconnecting(true)
	r.run("login")
	r.run("up")
	r.setSignIn(time.Now().Add(-time.Minute), true, r.admin.SignInURL())
	b := &browser{}
	code, out, errs := r.login(b, "Home")
	if code != 0 || len(b.opened) != 0 || !strings.Contains(out, r.admin.SignInURL()) || !strings.Contains(out, "lanroam down") {
		t.Fatalf("login %d %v\n%s\n%s", code, b.opened, out, errs)
	}
}

func TestLoginForANetworkThatNeedsNoSignIn(t *testing.T) {
	r := joined(t)
	b := &browser{}
	if code, out, errs := r.login(b, "home"); code != 0 || len(b.opened) != 0 || !strings.Contains(out, "does not ask you to sign in again") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if code, _, errs := r.login(b, "Office"); code == 0 || !strings.Contains(errs, "no such network") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, errs := r.login(b, "Home", "--token", "x"); code == 0 || !strings.Contains(errs, "usage") {
		t.Fatalf("%d %s", code, errs)
	}
}
