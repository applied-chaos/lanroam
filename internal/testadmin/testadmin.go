// Package testadmin is an in-memory Admin API double for the device code flow, for tests.
package testadmin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/signin"
	"github.com/applied-chaos/lanroam/internal/version"
)

const enrolmentGrant = "urn:lanroam:params:oauth:grant-type:enrolment_token"

// Calls is what the Client has done so far.
type Calls struct {
	Polls           int
	Revoked         []string    // access tokens that deleted their Device
	Registers       []string    // public keys registered
	Refreshes       []string    // refresh tokens presented
	RefreshMachines []string    // the machine ID sent with each
	LanIPs          []string    // lan_ip of each accepted report
	NetworkIPs      [][2]string // network_ipv4 and network_ipv6 of each accepted report
	MACs            []string    // mac of each accepted report
	KEMKeys         []string    // Device ML-KEM keys registered
	PSKSubmissions  []string    // ciphertext of each accepted PUT /client/psk
	RoutingPuts     []string    // JSON body of each accepted PUT /client/route-mode
	Versions        []string    // X-Client-Version of each Client call, in order
}

// Admin records what the Client did and lets tests decide when a code is approved.
// Its exported fields are settings, and PSKCiphertext what the Client last submitted. Once a Client is running, change them with Change or Quietly.
type Admin struct {
	*httptest.Server
	mu               sync.Mutex
	calls            Calls
	Approved         bool
	Denied           bool
	SlowOnce         bool
	RejectAll        bool // every refresh and revoke gets 401
	Disabled         bool // the Device is disabled: refreshes are refused with that reason
	streams          map[chan struct{}]bool
	access           map[string]string    // sign-in by access token
	psks, kems       map[string]string    // each sign-in's stored ciphertext and Device ML-KEM key
	pinned           map[string][2]string // Network ID and name of the sign-ins made before a SwitchNetwork
	Suspended        bool                 // refresh gets 400 access_denied (suspended); profile/route-mode/delete get 403
	ProfileSuspended bool                 // profile gets 403 device_suspended while refresh still succeeds
	FailRegister     int                  // the next n device registrations get 409
	QuotaFull        bool                 // device registration gets 403 quota_exceeded
	NotRegistered    int                  // the next n lan-ip reports get 409 not_registered
	LanIPLimited     int                  // the next n lan-ip reports get 429 with Retry-After: 1
	issued           int
	live             map[string]string // live refresh token -> sign-in
	retired          map[string]string // rotated refresh token -> sign-in
	dead             map[string]bool   // sign-ins revoked by reuse of a rotated token
	tokens           map[string]int    // Enrolment token to redemptions left
	enrolled         []url.Values
	codes            []url.Values

	// CodeNonce is echoed by the authorization_code grant; CodeError, when set, fails it with that OAuth error.
	CodeNonce, CodeError string
	ApproverEmail        string // named on a new sign-in; empty omits it

	// Profile and Network answers; New fills in defaults, and tests may change them before the first call.
	NetworkID, NetworkName, AccountID, AccountName string
	UserName, UserEmail                            string
	Endpoint, BridgeKey, DeviceAddr, BridgeAddr    string
	// DeviceID is the Device the Profile names.
	DeviceID string

	// MinClient and RecClient are the versions Admin demands and recommends; empty means none.
	// BridgeKEM is the Bridge's ML-KEM public key the Profile offers; New makes one, and empty means none reported.
	// PSKCiphertext is what the Client last submitted for it.
	BridgeKEM, PSKCiphertext string
	BridgeKEMPrivate         string // for tests that act as the Bridge
	FailPSK                  int    // the next n PUT /client/psk get 409 bridge_not_ready

	// RouteMode, Routes and LocalIPv6 are the Device's routing the Profile carries; PUT /client/route-mode replaces them.
	RouteMode string
	Routes    []string
	LocalIPv6 string
	// BlockReconnecting is left out of the Profile while false, which a Client must read as off.
	BlockReconnecting bool
	// NoBlockReconnecting answers as an Admin that predates the setting.
	NoBlockReconnecting bool
	LocalLANAccess      *bool
	// ManagedSettings are the settings a Policy fixes; nil leaves the field out. Changing one gets 409 setting_managed.
	ManagedSettings []string
	NoRouteMode     bool // answer PUT /client/route-mode 404, as an Admin that predates it
	// LANPrefixes are the home LAN subnets the Profile carries; nil leaves the field out.
	LANPrefixes []string

	// UpdateRequired is the Account's minimum version as the Profile carries it; nil leaves the field out.
	UpdateRequired *version.Requirement

	// SignIn is the repeat sign-in the Profile carries; nil leaves the field out, as an Admin that predates it does.
	SignIn *signin.Deadline
	// BlockWhenDue answers blocked from the moment a sign-in or update deadline passes, with no event.
	BlockWhenDue bool
	// SilentEvents leaves new event streams open but says nothing, as when the stream is down.
	SilentEvents bool

	MinClient, RecClient string
}

// Public IDs the double hands out by default.
const (
	DefaultNetworkID = "net_k7m2q9ab"
	DefaultAccountID = "acc_3fh8w2xs"
	OtherNetworkID   = "net_p5r6s7t8"
	DefaultDeviceID  = "dev_t4x8c2dz"
)

// New starts a double. The default Network is called "Home".
func New() *Admin { return NewWith(nil) }

// NewWith is New with wrap around the API handler, for tests that watch every exchange.
func NewWith(wrap func(http.Handler) http.Handler) *Admin {
	a := &Admin{
		NetworkID: DefaultNetworkID, DeviceID: DefaultDeviceID, NetworkName: "Home", AccountID: DefaultAccountID, AccountName: "Pat Lee",
		UserEmail: "owner@example.com",
		access:    map[string]string{}, pinned: map[string][2]string{}, psks: map[string]string{}, kems: map[string]string{},
		live: map[string]string{}, retired: map[string]string{}, dead: map[string]bool{},
		RouteMode: "full", Routes: []string{}, LocalIPv6: "block",
		Endpoint: "203.0.113.9:51820", BridgeKey: "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", DeviceAddr: "100.96.0.2", BridgeAddr: "100.96.0.1",
	}
	if priv, pub, err := psk.Generate(); err == nil {
		a.BridgeKEM, a.BridgeKEMPrivate = pub, priv
	}
	mux := http.NewServeMux()
	gate := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			v := r.Header.Get("X-Client-Version")
			a.mu.Lock()
			a.calls.Versions = append(a.calls.Versions, v)
			min, rec := a.MinClient, a.RecClient
			a.mu.Unlock()
			if min != "" && version.Valid(v) && version.Compare(v, min) < 0 {
				a.json(w, 426, map[string]string{"code": "client_update_required", "message": "update", "min_client_version": min, "recommended_client_version": rec})
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("POST /api/v1/oauth/device_authorization", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("name") == "" || r.Form.Get("os") == "" || r.Form.Get("app_version") == "" {
			a.json(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		a.json(w, 200, map[string]any{"device_code": "dc-1", "user_code": "BCDF-GHJK", "verification_uri": a.baseURL() + "/approve", "verification_uri_complete": a.baseURL() + "/approve?code=BCDF-GHJK", "expires_in": 900, "interval": 5})
	})
	mux.HandleFunc("POST /api/v1/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.Form.Get("grant_type") == "refresh_token" {
			old := r.Form.Get("refresh_token")
			a.calls.Refreshes = append(a.calls.Refreshes, old)
			a.calls.RefreshMachines = append(a.calls.RefreshMachines, r.Form.Get("machine_id"))
			signin, ok := a.live[old]
			if rs, reused := a.retired[old]; reused {
				a.dead[rs] = true // reuse of a rotated token revokes the whole sign-in
			}
			if a.Suspended {
				a.json(w, 400, map[string]string{"error": "access_denied", "error_description": "This account is suspended."})
				return
			}
			if a.Disabled && ok {
				a.json(w, 401, map[string]string{"error": "invalid_grant", "reason": "device_disabled"})
				return
			}
			if a.RejectAll || !ok || a.dead[signin] {
				a.json(w, 401, map[string]string{"error": "invalid_grant"})
				return
			}
			delete(a.live, old)
			a.retired[old] = signin
			a.issued++
			t := a.token()
			a.live[t["refresh_token"].(string)] = signin
			a.access[t["access_token"].(string)] = signin
			a.json(w, 200, t)
			return
		}
		if r.Form.Get("grant_type") == "authorization_code" {
			a.codes = append(a.codes, r.Form)
			if a.CodeError != "" {
				a.json(w, 400, map[string]string{"error": a.CodeError})
				return
			}
			a.issued++
			t := a.newSignIn()
			t["nonce"] = a.CodeNonce
			a.json(w, 200, t)
			return
		}
		if r.Form.Get("grant_type") == enrolmentGrant {
			f := r.Form
			if f.Get("public_key") == "" || f.Get("os") == "" || f.Get("app_version") == "" || f.Get("enrolment_token") == "" {
				a.json(w, 400, map[string]string{"error": "invalid_request"})
				return
			}
			if a.tokens[f.Get("enrolment_token")] <= 0 {
				a.json(w, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			a.tokens[f.Get("enrolment_token")]--
			a.enrolled = append(a.enrolled, f)
			a.issued++
			a.json(w, 200, a.newSignIn())
			return
		}
		a.calls.Polls++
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
			a.json(w, 200, a.newSignIn())
		}
	})
	mux.HandleFunc("PUT /api/v1/client/device", gate(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			PublicKey    string `json:"public_key"`
			KEMPublicKey string `json:"kem_public_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer lra_") {
			a.json(w, 401, map[string]string{"code": "unauthorized"})
			return
		}
		a.mu.Lock()
		if a.QuotaFull {
			a.mu.Unlock()
			a.json(w, 403, map[string]string{"code": "quota_exceeded", "message": "this account is at its limit of 3 Devices"})
			return
		}
		if a.FailRegister > 0 {
			a.FailRegister--
			a.mu.Unlock()
			a.json(w, 409, map[string]string{"code": "conflict", "message": "try again"})
			return
		}
		a.calls.Registers = append(a.calls.Registers, in.PublicKey)
		if who := a.signIn(r); in.KEMPublicKey != "" && a.kems[who] != in.KEMPublicKey {
			a.kems[who] = in.KEMPublicKey
			delete(a.psks, who) // a new Device key voids the stored ciphertext
		}
		if in.KEMPublicKey != "" && (len(a.calls.KEMKeys) == 0 || a.calls.KEMKeys[len(a.calls.KEMKeys)-1] != in.KEMPublicKey) {
			a.calls.KEMKeys = append(a.calls.KEMKeys, in.KEMPublicKey)
		}
		owner, addr := a.UserEmail, a.DeviceAddr
		a.mu.Unlock()
		a.json(w, 200, map[string]any{"id": DefaultDeviceID, "name": "laptop", "owner": owner, "status": "enabled", "created_at": "2026-01-02T03:04:05Z", "public_key": in.PublicKey, "address": addr, "route_mode": "full", "routes": []string{}})
	}))
	mux.HandleFunc("PUT /api/v1/client/lan-ip", gate(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			LanIP string `json:"lan_ip"`
			V4    string `json:"network_ipv4"`
			V6    string `json:"network_ipv6"`
			MAC   string `json:"mac"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer lra_") {
			a.json(w, 401, map[string]string{"code": "unauthorized"})
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.NotRegistered > 0 {
			a.NotRegistered--
			a.json(w, 409, map[string]string{"code": "not_registered", "message": "register the device first"})
			return
		}
		if a.LanIPLimited > 0 {
			a.LanIPLimited--
			w.Header().Set("Retry-After", "1")
			a.json(w, 429, map[string]string{"code": "rate_limited", "message": "slow down"})
			return
		}
		a.calls.LanIPs = append(a.calls.LanIPs, in.LanIP)
		a.calls.NetworkIPs = append(a.calls.NetworkIPs, [2]string{in.V4, in.V6})
		a.calls.MACs = append(a.calls.MACs, in.MAC)
		w.WriteHeader(204)
	}))
	mux.HandleFunc("PUT /api/v1/client/psk", gate(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			BridgeKEM  string `json:"bridge_kem_public_key"`
			Ciphertext string `json:"ciphertext"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.mu.Lock()
		defer a.mu.Unlock()
		switch {
		case !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer lra_"):
			a.json(w, 401, map[string]string{"code": "unauthorized"})
		case a.FailPSK > 0:
			a.FailPSK--
			a.json(w, 409, map[string]string{"code": "bridge_not_ready", "message": "try again"})
		case len(a.calls.KEMKeys) == 0:
			a.json(w, 409, map[string]string{"code": "no_kem_key", "message": "register an ML-KEM key first"})
		case a.BridgeKEM == "":
			a.json(w, 409, map[string]string{"code": "bridge_not_ready", "message": "the Bridge has not reported a key"})
		case in.BridgeKEM != a.BridgeKEM:
			a.json(w, 409, map[string]string{"code": "stale_bridge_key", "message": "the Bridge key changed"})
		case !psk.ValidCiphertext(in.Ciphertext):
			a.json(w, 400, map[string]string{"code": "invalid_request", "message": "bad ciphertext"})
		default:
			a.PSKCiphertext, a.psks[a.signIn(r)] = in.Ciphertext, in.Ciphertext
			a.calls.PSKSubmissions = append(a.calls.PSKSubmissions, in.Ciphertext)
			w.WriteHeader(204)
		}
	}))
	mux.HandleFunc("PUT /api/v1/client/route-mode", gate(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		missing := a.NoRouteMode
		a.mu.Unlock()
		if missing {
			http.NotFound(w, r)
			return
		}
		var in struct {
			RouteMode string   `json:"route_mode"`
			Routes    []string `json:"routes"`
			LocalIPv6 string   `json:"local_ipv6,omitempty"`

			BlockReconnecting *bool `json:"block_reconnecting,omitempty"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || (in.RouteMode != "full" && in.RouteMode != "subnet") || in.Routes == nil {
			a.json(w, 400, map[string]string{"code": "invalid_request", "message": "bad routing"})
			return
		}
		if in.LocalIPv6 != "" && in.LocalIPv6 != "block" && in.LocalIPv6 != "allow" {
			a.json(w, 400, map[string]string{"code": "invalid_request", "message": "local_ipv6 must be block or allow"})
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.Suspended {
			a.json(w, 403, map[string]string{"code": "account_suspended", "message": "This account is suspended."})
			return
		}
		if in.RouteMode == "full" && len(in.Routes) > 0 {
			a.json(w, 400, map[string]string{"code": "invalid_request", "message": "Routes only apply in subnet mode."})
			return
		}
		for _, m := range a.ManagedSettings {
			if (m == "route_mode" && (in.RouteMode != a.RouteMode || !slices.Equal(in.Routes, a.Routes))) ||
				(m == "local_ipv6" && in.LocalIPv6 != "" && in.LocalIPv6 != a.LocalIPv6) ||
				(m == "block_reconnecting" && in.BlockReconnecting != nil && *in.BlockReconnecting != a.BlockReconnecting) {
				a.json(w, 409, map[string]string{"code": "setting_managed", "message": "Your organisation manages this setting."})
				return
			}
		}
		a.RouteMode, a.Routes = in.RouteMode, in.Routes
		if in.LocalIPv6 != "" {
			a.LocalIPv6 = in.LocalIPv6
		}
		var block *bool
		if !a.NoBlockReconnecting {
			if in.BlockReconnecting != nil {
				a.BlockReconnecting = *in.BlockReconnecting
			}
			block = &a.BlockReconnecting
		}
		out := struct {
			RouteMode string   `json:"route_mode"`
			Routes    []string `json:"routes"`
			LocalIPv6 string   `json:"local_ipv6,omitempty"`

			BlockReconnecting *bool `json:"block_reconnecting,omitempty"`
		}{RouteMode: a.RouteMode, Routes: a.Routes, LocalIPv6: a.LocalIPv6, BlockReconnecting: block}
		b, _ := json.Marshal(in)
		a.calls.RoutingPuts = append(a.calls.RoutingPuts, string(b))
		a.json(w, 200, out)
	}))
	mux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.json(w, 200, map[string]string{"version": "dev", "instance_id": "5f0c3c1e-6d3b-4a55-9d53-0a4f5a7a1b11", "recommended_client_version": a.RecClient})
	})
	mux.HandleFunc("GET /api/v1/client/events", func(w http.ResponseWriter, r *http.Request) {
		ch := make(chan struct{}, 1)
		a.mu.Lock()
		silent := a.SilentEvents
		if !silent {
			ch <- struct{}{}
		}
		if a.streams == nil {
			a.streams = map[chan struct{}]bool{}
		}
		if !silent {
			a.streams[ch] = true
		}
		a.mu.Unlock()
		defer func() { a.mu.Lock(); delete(a.streams, ch); a.mu.Unlock() }()
		w.Header().Set("Content-Type", "text/event-stream")
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ch:
				_, _ = io.WriteString(w, "event: changed\ndata: {}\n\n")
				_ = http.NewResponseController(w).Flush()
			}
		}
	})
	mux.HandleFunc("GET /api/v1/client/profile", gate(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.Suspended || a.ProfileSuspended {
			a.json(w, 403, map[string]string{"code": "device_suspended", "message": "This device is suspended."})
			return
		}
		id, name := a.NetworkID, a.NetworkName
		if n, ok := a.pinned[a.signIn(r)]; ok {
			id, name = n[0], n[1]
		}
		p := map[string]any{
			"network":      map[string]string{"id": id, "name": name},
			"account_id":   a.AccountID,
			"account_name": a.AccountName,
			"endpoint":     a.Endpoint, "bridge_public_key": a.BridgeKey, "device_address": a.DeviceAddr,
			"bridge_address": a.BridgeAddr, "mtu": 1420, "keepalive": 25, "route_mode": a.RouteMode, "routes": a.Routes,
			"device": map[string]string{"id": a.DeviceID},
		}
		if u := a.UpdateRequired; u != nil {
			out := *u
			out.Blocked = out.Blocked || a.BlockWhenDue && !time.Now().Before(out.Deadline)
			p["update_required"] = out
		}
		if s := a.SignIn; s != nil {
			out := *s
			out.Blocked = out.Blocked || a.BlockWhenDue && !time.Now().Before(out.DueAt)
			p["sign_in"] = out
		}
		if a.LANPrefixes != nil {
			p["lan_ipv4_prefixes"] = a.LANPrefixes
		}
		if a.LocalIPv6 != "" {
			p["local_ipv6"] = a.LocalIPv6
		}
		if a.BlockReconnecting && !a.NoBlockReconnecting {
			p["block_reconnecting"] = true
		}
		if a.LocalLANAccess != nil {
			p["local_lan_access"] = *a.LocalLANAccess
		}
		if a.ManagedSettings != nil {
			p["managed_settings"] = a.ManagedSettings
		}
		if a.BridgeKEM != "" {
			p["bridge_kem_public_key"] = a.BridgeKEM
			// Tests empty PSKCiphertext to void every one.
			if ct := a.psks[a.signIn(r)]; ct != "" && a.PSKCiphertext != "" {
				p["psk"] = ct
			}
		}
		if a.UserName != "" {
			p["user"] = map[string]string{"name": a.UserName, "email": a.UserEmail}
		}
		if a.MinClient != "" {
			p["min_client_version"] = a.MinClient
		}
		if a.RecClient != "" {
			p["recommended_client_version"] = a.RecClient
		}
		a.json(w, 200, p)
	}))
	mux.HandleFunc("DELETE /api/v1/client/device", gate(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.RejectAll {
			a.json(w, 401, map[string]string{"code": "unauthorized"})
			return
		}
		if a.Suspended {
			a.json(w, 403, map[string]string{"code": "account_suspended", "message": "This account is suspended."})
			return
		}
		a.calls.Revoked = append(a.calls.Revoked, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.WriteHeader(204)
	}))
	var h http.Handler = mux
	if wrap != nil {
		h = wrap(mux)
	}
	srv := httptest.NewServer(h)
	a.mu.Lock()
	a.Server = srv
	a.mu.Unlock()
	return a
}

// newSignIn issues the first token pair of a sign-in. Caller holds a.mu.
func (a *Admin) newSignIn() map[string]any {
	t := a.token()
	if a.ApproverEmail != "" {
		t["approver_email"] = a.ApproverEmail
	}
	a.live[t["refresh_token"].(string)] = t["refresh_token"].(string)
	a.access[t["access_token"].(string)] = t["refresh_token"].(string)
	return t
}

// signIn is the sign-in behind a request. Caller holds a.mu.
func (a *Admin) signIn(r *http.Request) string {
	return a.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
}

// Change edits what Admin holds and tells every open event stream, as Admin does.
func (a *Admin) Change(edit func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	edit()
	for ch := range a.streams {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Streams is how many event streams are open.
func (a *Admin) Streams() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.streams) }

func (a *Admin) token() map[string]any {
	n := strconv.Itoa(a.issued)
	return map[string]any{"access_token": "lra_access" + n, "token_type": "Bearer", "expires_in": 3600, "refresh_token": "lrr_refresh" + n}
}

func (a *Admin) json(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Approve marks the pending code as approved.
func (a *Admin) Approve() { a.mu.Lock(); a.Approved = true; a.mu.Unlock() }

// Calls returns a copy of what was recorded. It takes the lock, so do not call it between Lock and Unlock.
func (a *Admin) Calls() Calls {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.calls
	for _, l := range []*[]string{&c.Revoked, &c.Registers, &c.Refreshes, &c.RefreshMachines, &c.LanIPs, &c.MACs, &c.KEMKeys, &c.PSKSubmissions, &c.RoutingPuts, &c.Versions} {
		*l = slices.Clone(*l)
	}
	c.NetworkIPs = slices.Clone(c.NetworkIPs)
	return c
}

// Snapshot returns three of the lists in Calls.
func (a *Admin) Snapshot() (registers, revoked, refreshes []string) {
	c := a.Calls()
	return c.Registers, c.Revoked, c.Refreshes
}

// SwitchNetwork makes later sign-ins join another Network. Existing ones stay in theirs.
func (a *Admin) SwitchNetwork(id, name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, who := range a.live {
		if _, ok := a.pinned[who]; !ok {
			a.pinned[who] = [2]string{a.NetworkID, a.NetworkName}
		}
	}
	a.NetworkID, a.NetworkName = id, name
}

// Lock and Unlock guard the exported fields while a test changes or reads them.
func (a *Admin) Lock()   { a.mu.Lock() }
func (a *Admin) Unlock() { a.mu.Unlock() }

func (a *Admin) baseURL() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.URL
}

// AddToken makes an Enrolment token redeemable uses times.
func (a *Admin) AddToken(token string, uses int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tokens == nil {
		a.tokens = map[string]int{}
	}
	a.tokens[token] = uses
}

// CodeExchanges returns the form of each authorization_code grant, in order.
func (a *Admin) CodeExchanges() []url.Values {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.codes)
}

// Enrolments returns the form of each successful Enrolment token redemption.
func (a *Admin) Enrolments() []url.Values {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]url.Values(nil), a.enrolled...)
}

// SetRouting changes the routing the Profile carries, as an admin would.
func (a *Admin) SetRouting(mode string, routes ...string) {
	a.mu.Lock()
	a.RouteMode, a.Routes = mode, append([]string{}, routes...)
	a.mu.Unlock()
}

// SetLANPrefixes renumbers the home LAN the Profile reports.
func (a *Admin) SetLANPrefixes(prefixes ...string) {
	a.mu.Lock()
	a.LANPrefixes = append([]string{}, prefixes...)
	a.mu.Unlock()
}

// SetLocalIPv6 changes the local IPv6 policy the Profile carries, as an admin would.
func (a *Admin) SetLocalIPv6(policy string) {
	a.mu.Lock()
	a.LocalIPv6 = policy
	a.mu.Unlock()
}

func (a *Admin) SetUpdateRequired(r *version.Requirement) {
	a.mu.Lock()
	a.UpdateRequired = r
	a.mu.Unlock()
}

// Quietly edits the double without telling the event streams.
func (a *Admin) Quietly(edit func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	edit()
}

// SetSignIn changes the repeat sign-in the Profile carries, without telling the event streams.
func (a *Admin) SetSignIn(d *signin.Deadline) {
	a.mu.Lock()
	a.SignIn = d
	a.mu.Unlock()
}

// SignInURL is a sign-in link on this Admin's host. It is https although the double serves http.
func (a *Admin) SignInURL() string {
	return "https" + strings.TrimPrefix(a.URL, "http") + "/auth/sso/start/" + a.AccountID + "?device=" + a.DeviceID
}

// SetBlockReconnecting changes the blocking while reconnecting the Profile carries.
func (a *Admin) SetBlockReconnecting(on bool) {
	a.mu.Lock()
	a.BlockReconnecting = on
	a.mu.Unlock()
}
