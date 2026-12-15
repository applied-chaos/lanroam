// Package testadmin is an in-memory Admin API double for the device code flow, for tests.
package testadmin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"github.com/applied-chaos/lanroam/internal/version"
)

// Admin records what the Client did and lets tests decide when a code is approved.
type Admin struct {
	*httptest.Server
	mu        sync.Mutex
	Approved  bool
	Denied    bool
	SlowOnce  bool
	Polls     int
	Revoked   []string // access tokens that deleted their Device
	Registers []string // public keys registered
	Refreshes []string // refresh tokens presented
	RejectAll bool     // every refresh and revoke gets 401
	Min       string   // when set, calls from an older X-Client-Version get 426
	Recommend string   // advertised as recommended_client_version in the Profile
	Versions  []string // X-Client-Version of every call that carried one
	issued    int
}

// New starts a double. Network "n1" is called "Home".
func New() *Admin {
	a := &Admin{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/oauth/device_authorization", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("name") == "" || r.Form.Get("os") == "" || r.Form.Get("app_version") == "" {
			a.json(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		a.json(w, 200, map[string]any{"device_code": "dc-1", "user_code": "BCDF-GHJK", "verification_uri": a.URL + "/approve", "verification_uri_complete": a.URL + "/approve?code=BCDF-GHJK", "expires_in": 900, "interval": 5})
	})
	mux.HandleFunc("POST /api/v1/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.Form.Get("grant_type") == "refresh_token" {
			a.Refreshes = append(a.Refreshes, r.Form.Get("refresh_token"))
			if a.RejectAll || !strings.HasPrefix(r.Form.Get("refresh_token"), "vxr_") {
				a.json(w, 401, map[string]string{"error": "invalid_grant"})
				return
			}
			a.issued++
			a.json(w, 200, a.token())
			return
		}
		a.Polls++
		switch {
		case a.Denied:
			a.json(w, 400, map[string]string{"error": "access_denied"})
		case a.SlowOnce:
			a.SlowOnce = false
			a.json(w, 400, map[string]string{"error": "slow_down"})
		case !a.Approved:
			a.json(w, 400, map[string]string{"error": "authorization_pending"})
		default:
			a.issued++
			a.json(w, 200, a.token())
		}
	})
	mux.HandleFunc("PUT /api/v1/client/device", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			PublicKey string `json:"public_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer vxa_") {
			a.json(w, 401, map[string]string{"code": "unauthorized"})
			return
		}
		a.mu.Lock()
		a.Registers = append(a.Registers, in.PublicKey)
		a.mu.Unlock()
		a.json(w, 200, map[string]string{"id": "dev-1", "public_key": in.PublicKey, "address": "100.96.0.2"})
	})
	mux.HandleFunc("GET /api/v1/client/profile", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		min, rec := a.Min, a.Recommend
		a.mu.Unlock()
		a.json(w, 200, map[string]any{
			"min_client_version": min, "recommended_client_version": rec,
			"network":  map[string]string{"id": "n1", "name": "Home"},
			"endpoint": "203.0.113.9:51820", "bridge_public_key": "bridgekey", "device_address": "100.96.0.2",
			"bridge_address": "100.96.0.1", "mtu": 1420, "keepalive": 25,
		})
	})
	mux.HandleFunc("DELETE /api/v1/client/device", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.RejectAll {
			a.json(w, 401, map[string]string{"code": "unauthorized"})
			return
		}
		a.Revoked = append(a.Revoked, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.WriteHeader(204)
	})
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		v, min, rec := r.Header.Get("X-Client-Version"), a.Min, a.Recommend
		if v != "" {
			a.Versions = append(a.Versions, v)
		}
		a.mu.Unlock()
		if c, ok := version.Compare(v, min); min != "" && !strings.HasSuffix(r.URL.Path, "/device_authorization") && (!ok || c < 0) {
			a.json(w, 426, map[string]string{"code": "client_update_required", "message": "update", "min_client_version": min, "recommended_client_version": rec})
			return
		}
		mux.ServeHTTP(w, r)
	}))
	return a
}

func (a *Admin) token() map[string]any {
	n := string(rune('0' + a.issued))
	return map[string]any{"access_token": "vxa_access" + n, "token_type": "Bearer", "expires_in": 3600, "refresh_token": "vxr_refresh" + n}
}

func (a *Admin) json(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Approve marks the pending code as approved.
func (a *Admin) Approve() { a.mu.Lock(); a.Approved = true; a.mu.Unlock() }

// Gate sets the minimum and recommended Client versions Admin advertises; calls below min get 426.
func (a *Admin) Gate(min, recommended string) {
	a.mu.Lock()
	a.Min, a.Recommend = min, recommended
	a.mu.Unlock()
}

// SeenVersions returns the X-Client-Version values received.
func (a *Admin) SeenVersions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.Versions...)
}

// Snapshot returns copies of the recorded calls.
func (a *Admin) Snapshot() (registers, revoked, refreshes []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.Registers...), append([]string(nil), a.Revoked...), append([]string(nil), a.Refreshes...)
}
