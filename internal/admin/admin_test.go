package admin_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
)

func answering(t *testing.T, status int, header map[string]string, body string) *admin.Client {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return admin.New(s.URL, nil)
}

var calls = map[string]func(context.Context, *admin.Client) error{
	"profile": func(ctx context.Context, c *admin.Client) error { _, err := c.Profile(ctx, "lra_x"); return err },
	"follow":  func(ctx context.Context, c *admin.Client) error { return c.Follow(ctx, "lra_x", func() {}) },
	"refresh": func(ctx context.Context, c *admin.Client) error { _, err := c.Refresh(ctx, "lrr_x", ""); return err },
	"enrol": func(ctx context.Context, c *admin.Client) error {
		_, err := c.ExchangeEnrolmentToken(ctx, "lre_x", "pub", "kem", "box", "linux", "1.2.3", "")
		return err
	},
}

func TestEveryCallReadsTheErrorAnswer(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		status int
		header map[string]string
		body   string
		want   admin.Error
	}{
		"rate limited": {429, map[string]string{"Retry-After": "7"}, `{"code":"rate_limited","message":"slow down"}`,
			admin.Error{Status: 429, Code: "rate_limited", Description: "slow down", RetryAfter: 7 * time.Second}},
		"update required": {426, nil, `{"code":"client_update_required","message":"update","min_client_version":"2.0.0","recommended_client_version":"2.1.0"}`,
			admin.Error{Status: 426, Code: "client_update_required", Description: "update", MinClientVersion: "2.0.0", RecommendedClientVersion: "2.1.0"}},
		"refused with a reason": {401, nil, `{"error":"invalid_grant","error_description":"no","reason":"device_disabled"}`,
			admin.Error{Status: 401, Code: "invalid_grant", Description: "no", Reason: "device_disabled"}},
		"not JSON":             {502, map[string]string{"Retry-After": "soon"}, `<h1>Bad gateway</h1>`, admin.Error{Status: 502}},
		"negative Retry-After": {503, map[string]string{"Retry-After": "-1"}, ``, admin.Error{Status: 503}},
	} {
		c := answering(t, tc.status, tc.header, tc.body)
		for call, do := range calls {
			var got *admin.Error
			if err := do(t.Context(), c); !errors.As(err, &got) || *got != tc.want {
				t.Errorf("%s, %s: got %#v, want %#v", name, call, err, tc.want)
			}
		}
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	t.Parallel()
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(target.Close)
	for _, status := range []int{301, 302, 303, 307, 308} {
		c := answering(t, status, map[string]string{"Location": target.URL + "/"}, "")
		for call, do := range calls {
			var got *admin.Error
			err := do(t.Context(), c)
			if !errors.As(err, &got) || got.Status != status || !strings.Contains(err.Error(), "redirect") {
				t.Errorf("%d, %s: got %v", status, call, err)
			}
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("%d requests were sent on to the redirect target", n)
	}
}

func TestNewLeavesTheCallersHTTPClientAlone(t *testing.T) {
	t.Parallel()
	h := &http.Client{}
	admin.New("https://admin.example.net", h)
	if h.CheckRedirect != nil {
		t.Fatal("the caller's client was changed")
	}
}

func TestIsSuspended(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		status int
		body   string
		want   bool
	}{
		"device":                  {403, `{"code":"device_suspended"}`, true},
		"network":                 {403, `{"code":"network_suspended"}`, true},
		"account":                 {403, `{"code":"account_suspended"}`, true},
		"membership":              {403, `{"code":"membership_suspended"}`, true},
		"refresh reason":          {401, `{"error":"invalid_grant","reason":"suspended"}`, true},
		"refresh, older Admin":    {400, `{"error":"access_denied","error_description":"This account is suspended."}`, true},
		"HTML page":               {403, `<html><body>Sign in to the Wi-Fi</body></html>`, false},
		"HTML page that suspends": {403, `<html><body>Access suspended</body></html>`, false},
		"empty":                   {403, ``, false},
		"another service's JSON":  {403, `{"message":"Forbidden"}`, false},
		"another refusal":         {403, `{"code":"quota_exceeded","message":"limit of 3"}`, false},
		"disabled":                {403, `{"code":"device_disabled"}`, false},
	} {
		_, err := answering(t, tc.status, nil, tc.body).Profile(t.Context(), "lra_x")
		if got := admin.IsSuspended(err); got != tc.want {
			t.Errorf("%s: got %v, want %v (%v)", name, got, tc.want, err)
		}
	}
}

func TestIsDisabled(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{
		`{"error":"invalid_grant","reason":"device_disabled"}`: true,
		`{"code":"device_disabled"}`:                           true,
		`{"code":"device_suspended"}`:                          false,
	} {
		_, err := answering(t, 403, nil, body).Profile(t.Context(), "lra_x")
		if got := admin.IsDisabled(err); got != want {
			t.Errorf("%s: got %v", body, got)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAStreamThatGoesQuietEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		body, admins := io.Pipe()
		c := admin.New("https://admin.example.net", &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			context.AfterFunc(r.Context(), func() { _ = admins.CloseWithError(r.Context().Err()) })
			return &http.Response{StatusCode: http.StatusOK, Body: body, Request: r}, nil
		})})
		go func() {
			for _, line := range []string{": keepalive\n\n", "event: changed\ndata: {}\n\n"} {
				time.Sleep(time.Minute)
				_, _ = io.WriteString(admins, line)
			}
		}()
		start, changes := time.Now(), 0
		err := c.Follow(t.Context(), "lra_x", func() { changes++ })
		if err == nil || !strings.Contains(err.Error(), "went quiet") {
			t.Fatalf("got %v", err)
		}
		if got := time.Since(start); changes != 1 || got != 2*time.Minute+75*time.Second {
			t.Fatalf("ended after %s with %d changes", got, changes)
		}
	})
}
