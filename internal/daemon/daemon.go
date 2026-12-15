// Package daemon implements lanroamd: the root-owned socket API, per-Device state and crash replay.
package daemon

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/version"
)

// DefaultAdminURL is the hosted Admin.
const DefaultAdminURL = "https://admin.lanroam.com"

// ServerURL returns the LANROAM_SERVER override, or the hosted Admin.
func ServerURL(override string) string {
	if override != "" {
		return override
	}
	return DefaultAdminURL
}

// Config wires the daemon. Zero Cred, Allowed and Sleep get production defaults.
type Config struct {
	StateDir string
	AdminURL string
	OS       OS
	Version  string
	Cred     func(net.Conn) (Cred, error)
	Allowed  func(Cred) bool
	Sleep    func(context.Context, time.Duration) error
	// HealthInterval is how often a connected Network is checked (default 10s).
	HealthInterval time.Duration
	// RetryBase is the first wait after a failed rebuild; it doubles up to five minutes (default 5s).
	RetryBase time.Duration
	// Logs, when set, is served at /v1/logs.
	Logs *LogRing
}

// Daemon owns the state, journal and socket API.
type Daemon struct {
	cfg     Config
	admin   *admin.Client
	store   *state.Store
	journal *journal.Journal

	mu     sync.Mutex // serialises changes to Device state
	logins map[string]*login
	active *active

	vmu              sync.Mutex
	seenMin, seenRec string
}

type login struct{ auth admin.DeviceAuthorization }

// New opens state, then undoes whatever a previous run left in the journal. A failed undo is returned so the caller retries.
func New(ctx context.Context, cfg Config) (*Daemon, error) {
	if cfg.Cred == nil {
		cfg.Cred = connCred
	}
	if cfg.Allowed == nil {
		cfg.Allowed = RootOrGroup("lanroam", SystemIsMember)
	}
	if cfg.Sleep == nil {
		cfg.Sleep = func(ctx context.Context, d time.Duration) error {
			select {
			case <-time.After(d):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	if cfg.RetryBase == 0 {
		cfg.RetryBase = 5 * time.Second
	}
	if cfg.HealthInterval == 0 {
		cfg.HealthInterval = 10 * time.Second
	}
	st, err := state.Open(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	j, err := journal.Open(filepath.Join(cfg.StateDir, "journal"))
	if err != nil {
		return nil, err
	}
	if err := j.Replay(func(op journal.Op) error { return cfg.OS.Undo(ctx, op) }); err != nil {
		return nil, fmt.Errorf("replay journal: %w", err)
	}
	return &Daemon{cfg: cfg, admin: admin.New(cfg.AdminURL, nil).WithVersion(version.Bare(cfg.Version)), store: st, journal: j, logins: map[string]*login{}}, nil
}

// Journal exposes the change journal for the data plane to record into.
func (d *Daemon) Journal() *journal.Journal { return d.journal }

// Listen opens the socket at path, readable by root and group (when it exists).
func Listen(path, group string) (net.Listener, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	if g, err := user.LookupGroup(group); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil && os.Chown(path, 0, gid) == nil {
			mode = 0o660
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

type credKey struct{}

type credResult struct {
	cred Cred
	err  error
}

// Serve answers socket API requests on ln until ctx ends.
func (d *Daemon) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler: d.Handler(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			cred, err := d.cfg.Cred(c)
			return context.WithValue(ctx, credKey{}, credResult{cred, err})
		},
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	err := srv.Serve(ln)
	_ = d.down(context.WithoutCancel(ctx))
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type apiErr struct {
	status int
	msg    string
}

func (e *apiErr) Error() string { return e.msg }

func fail(status int, format string, a ...any) error {
	return &apiErr{status, fmt.Sprintf(format, a...)}
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		status := http.StatusBadGateway
		var ae *apiErr
		if errors.As(err, &ae) {
			status = ae.status
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

// Handler is the socket API with the peer-credential check in front.
func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/login", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.LoginRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" || in.OS == "" {
			reply(w, nil, fail(400, "name and os are required"))
			return
		}
		out, err := d.loginStart(r.Context(), in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/token", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.TokenLogin
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Token == "" || in.Name == "" || in.OS == "" {
			reply(w, nil, fail(400, "token, name and os are required"))
			return
		}
		out, err := d.loginToken(r.Context(), in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/authorize", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.AuthorizeRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" || in.OS == "" || in.CodeChallenge == "" || in.State == "" || in.Nonce == "" {
			reply(w, nil, fail(400, "name, os, code_challenge, state and nonce are required"))
			return
		}
		out, err := d.loginAuthorize(in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/code", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.CodeLogin
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Code == "" || in.CodeVerifier == "" || in.RedirectURI == "" || in.Nonce == "" {
			reply(w, nil, fail(400, "code, code_verifier, redirect_uri and nonce are required"))
			return
		}
		out, err := d.loginCode(r.Context(), in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/{id}/wait", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.loginWait(r.Context(), r.PathValue("id"))
		reply(w, out, err)
	})
	mux.HandleFunc("GET /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.networks()
		reply(w, out, err)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		ns, err := d.networks()
		st := ipc.Status{Version: d.cfg.Version, Networks: ns}
		if err == nil {
			err = d.versions(&st)
		}
		reply(w, st, err)
	})
	mux.HandleFunc("POST /v1/networks/{ref}/refresh", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.refresh(r.Context(), r.PathValue("ref"))
		reply(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/networks/{ref}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{}, d.logout(r.Context(), r.PathValue("ref")))
	})
	mux.HandleFunc("POST /v1/up", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Network string `json:"network"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		out, err := d.up(r.Context(), in.Network)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/down", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{}, d.down(r.Context()))
	})
	mux.HandleFunc("PUT /v1/networks/{ref}/mode", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.ModeRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(w, nil, fail(400, "mode is required"))
			return
		}
		out, err := d.setMode(r.Context(), r.PathValue("ref"), plan.Mode(in.Mode), in.Routes)
		reply(w, out, err)
	})
	mux.HandleFunc("GET /v1/logs", func(w http.ResponseWriter, _ *http.Request) {
		lines := []ipc.LogLine{}
		if d.cfg.Logs != nil {
			lines = d.cfg.Logs.Lines()
		}
		reply(w, lines, nil)
	})
	mux.HandleFunc("GET /v1/diag", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.diag()
		reply(w, out, err)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cr, _ := r.Context().Value(credKey{}).(credResult)
		if cr.err != nil || !d.cfg.Allowed(cr.cred) {
			reply(w, nil, fail(http.StatusForbidden, "permission denied: run as root or join the lanroam group"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (d *Daemon) loginStart(ctx context.Context, in ipc.LoginRequest) (ipc.LoginStart, error) {
	mid, err := d.store.MachineID()
	if err != nil {
		return ipc.LoginStart{}, err
	}
	auth, err := d.admin.RequestDeviceCode(ctx, in.Name, in.OS, d.cfg.Version, mid)
	if err != nil {
		return ipc.LoginStart{}, err
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	d.mu.Lock()
	d.logins[id] = &login{auth: auth}
	d.mu.Unlock()
	return ipc.LoginStart{LoginID: id, UserCode: auth.UserCode, VerificationURI: auth.VerificationURI, VerificationURIComplete: auth.VerificationURIComplete, ExpiresIn: auth.ExpiresIn}, nil
}

// loopbackRedirect reports whether u is the loopback callback Admin accepts (RFC 8252): http, 127.0.0.1 or [::1], any port, path /callback.
func loopbackRedirect(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.Path != "/callback" || p.RawQuery != "" || p.Fragment != "" || p.User != nil {
		return false
	}
	h := p.Hostname()
	return (h == "127.0.0.1" || h == "::1") && p.Port() != ""
}

func (d *Daemon) loginAuthorize(in ipc.AuthorizeRequest) (ipc.AuthorizeResponse, error) {
	if !loopbackRedirect(in.RedirectURI) {
		return ipc.AuthorizeResponse{}, fail(400, "redirect_uri must be http://127.0.0.1:PORT/callback")
	}
	mid, err := d.store.MachineID()
	if err != nil {
		return ipc.AuthorizeResponse{}, err
	}
	q := url.Values{
		"response_type": {"code"}, "redirect_uri": {in.RedirectURI}, "code_challenge": {in.CodeChallenge}, "code_challenge_method": {"S256"},
		"state": {in.State}, "nonce": {in.Nonce}, "name": {in.Name}, "os": {in.OS}, "app_version": {version.Bare(d.cfg.Version)}, "machine_id": {mid},
	}
	return ipc.AuthorizeResponse{URL: d.admin.AuthorizeURL(q)}, nil
}

func (d *Daemon) loginCode(ctx context.Context, in ipc.CodeLogin) (ipc.NetworkInfo, error) {
	if !loopbackRedirect(in.RedirectURI) {
		return ipc.NetworkInfo{}, fail(400, "redirect_uri must be http://127.0.0.1:PORT/callback")
	}
	tok, err := d.admin.ExchangeAuthorizationCode(ctx, in.Code, in.CodeVerifier, in.RedirectURI)
	if err != nil {
		if admin.IsCode(err, "invalid_grant") {
			return ipc.NetworkInfo{}, fail(400, "sign-in code expired or already used; sign in again")
		}
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	if subtle.ConstantTimeCompare([]byte(tok.Nonce), []byte(in.Nonce)) != 1 {
		return ipc.NetworkInfo{}, fail(400, "sign-in response did not match this request; sign in again")
	}
	priv, pub, err := newKeypair()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.enrol(ctx, tok, priv, pub)
}

func (d *Daemon) loginWait(ctx context.Context, id string) (ipc.NetworkInfo, error) {
	d.mu.Lock()
	l, ok := d.logins[id]
	if ok {
		delete(d.logins, id)
	}
	d.mu.Unlock()
	if !ok {
		return ipc.NetworkInfo{}, fail(404, "unknown or finished login")
	}
	interval := time.Duration(max(l.auth.Interval, 1)) * time.Second
	var tok admin.Token
	for {
		if err := d.cfg.Sleep(ctx, interval); err != nil {
			return ipc.NetworkInfo{}, err
		}
		var err error
		tok, err = d.admin.ExchangeDeviceCode(ctx, l.auth.DeviceCode)
		if err == nil {
			break
		}
		switch {
		case admin.IsCode(err, "authorization_pending"):
		case admin.IsCode(err, "slow_down"):
			interval += 5 * time.Second
		case admin.IsCode(err, "access_denied"):
			return ipc.NetworkInfo{}, fail(403, "sign-in denied")
		case admin.IsCode(err, "expired_token"):
			return ipc.NetworkInfo{}, fail(410, "code expired; run login again")
		default:
			return ipc.NetworkInfo{}, err
		}
	}
	priv, pub, err := newKeypair()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.enrol(ctx, tok, priv, pub)
}

func (d *Daemon) loginToken(ctx context.Context, in ipc.TokenLogin) (ipc.NetworkInfo, error) {
	mid, err := d.store.MachineID()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	priv, pub, err := newKeypair()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	tok, err := d.admin.ExchangeEnrolmentToken(ctx, in.Token, pub, in.Name, in.OS, d.cfg.Version, mid)
	if err != nil {
		switch {
		case admin.IsCode(err, "invalid_grant"):
			return ipc.NetworkInfo{}, fail(400, "enrolment token is expired, used or revoked; get a new one from Admin")
		case admin.IsCode(err, "invalid_request"):
			return ipc.NetworkInfo{}, fail(400, "Admin rejected the enrolment request")
		}
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	return d.enrol(ctx, tok, priv, pub)
}

// enrol registers pub for the session, fetches the Profile and stores the Device.
func (d *Daemon) enrol(ctx context.Context, tok admin.Token, priv, pub string) (ipc.NetworkInfo, error) {
	dev, err := d.admin.RegisterDevice(ctx, tok.AccessToken, pub)
	if err != nil {
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	prof, err := d.admin.Profile(ctx, tok.AccessToken)
	if err != nil {
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	if prof.Network.ID == "" {
		return ipc.NetworkInfo{}, errors.New("admin returned a Profile without a network")
	}
	netID, netName := prof.Network.ID, prof.Network.Name
	rec := state.Device{
		NetworkID: netID, NetworkName: netName, DeviceID: dev.ID, PrivateKey: priv, PublicKey: pub,
		RefreshToken: tok.RefreshToken, Profile: toProfile(prof),
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.store.Save(rec); err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.info(rec), nil
}

func toProfile(p admin.Profile) state.Profile {
	return state.Profile{Endpoint: p.Endpoint, BridgePublicKey: p.BridgePublicKey, DeviceAddress: p.DeviceAddress, BridgeAddress: p.BridgeAddress, MTU: p.MTU, Keepalive: p.Keepalive,
		MinClientVersion: p.MinClientVersion, RecommendedClientVersion: p.RecommendedClientVersion}
}

func (d *Daemon) info(r state.Device) ipc.NetworkInfo {
	return ipc.NetworkInfo{
		NetworkID: r.NetworkID, Network: r.NetworkName, DeviceID: r.DeviceID, Address: r.Profile.DeviceAddress,
		Connected: len(d.journal.PendingFor(r.NetworkID)) > 0, Mode: string(modeOf(r)), Routes: r.Routes, Revoked: r.Revoked,
	}
}

func (d *Daemon) networks() ([]ipc.NetworkInfo, error) {
	recs, err := d.store.List()
	if err != nil {
		return nil, err
	}
	out := make([]ipc.NetworkInfo, 0, len(recs))
	for _, r := range recs {
		out = append(out, d.info(r))
	}
	return out, nil
}

// resolve finds a Device by Network ID or (case-insensitive) name.
func (d *Daemon) resolve(ref string) (state.Device, error) {
	recs, err := d.store.List()
	if err != nil {
		return state.Device{}, err
	}
	var hits []state.Device
	for _, r := range recs {
		if r.NetworkID == ref || strings.EqualFold(r.NetworkName, ref) {
			hits = append(hits, r)
		}
	}
	switch len(hits) {
	case 0:
		return state.Device{}, fail(404, "no such network: %s", ref)
	case 1:
		return hits[0], nil
	}
	return state.Device{}, fail(409, "network name %q is ambiguous; use its ID", ref)
}

// access rotates the refresh token, persisting the new one before it is used, and returns an access token.
// Caller holds d.mu.
func (d *Daemon) access(ctx context.Context, r *state.Device) (string, error) {
	tok, err := d.admin.Refresh(ctx, r.RefreshToken)
	if err != nil {
		if admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant") {
			r.Revoked = true
			if serr := d.store.Save(*r); serr != nil {
				return "", serr
			}
		}
		return "", err
	}
	r.RefreshToken, r.Revoked = tok.RefreshToken, false
	if err := d.store.Save(*r); err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

func (d *Daemon) refresh(ctx context.Context, ref string) (ipc.NetworkInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	at, err := d.access(ctx, &r)
	if err != nil {
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	prof, err := d.admin.Profile(ctx, at)
	if err != nil {
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	r.Profile = toProfile(prof)
	if err := d.store.Save(r); err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.info(r), nil
}

func (d *Daemon) logout(ctx context.Context, ref string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return err
	}
	if d.active != nil && d.active.network == r.NetworkID {
		if err := d.downLocked(ctx); err != nil {
			return fmt.Errorf("tear down: %w", err)
		}
	}
	if err := d.journal.ReplayFor(r.NetworkID, func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	if !r.Revoked {
		at, err := d.access(ctx, &r)
		switch {
		case err == nil:
			// 401 means Admin already dropped the Device, which is what we want.
			if err := d.admin.RevokeDevice(ctx, at); err != nil && !admin.IsUnauthorized(err) {
				return err
			}
		case admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant"):
		default:
			return err
		}
	}
	return d.store.Delete(r.NetworkID)
}

type diagBundle struct {
	Version  string         `json:"version"`
	OS       string         `json:"os"`
	Arch     string         `json:"arch"`
	Time     time.Time      `json:"time"`
	Networks []diagNetwork  `json:"networks"`
	Journal  []journal.Op   `json:"pending_journal"`
	Notes    map[string]any `json:"notes"`
}

type diagNetwork struct {
	NetworkID string `json:"network_id"`
	Network   string `json:"network"`
	DeviceID  string `json:"device_id"`
	Address   string `json:"address"`
	Endpoint  string `json:"endpoint"`
	MTU       int    `json:"mtu"`
	Keepalive int    `json:"keepalive"`
	Revoked   bool   `json:"revoked"`
	Connected bool   `json:"connected"`
}

// diag builds a support bundle with keys, tokens and the Bridge endpoint left out.
func (d *Daemon) diag() (diagBundle, error) {
	recs, err := d.store.List()
	if err != nil {
		return diagBundle{}, err
	}
	b := diagBundle{Version: d.cfg.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Time: time.Now().UTC(), Journal: d.journal.Pending(),
		Notes: map[string]any{"redacted": []string{"private keys", "refresh and access tokens", "bridge endpoint address"}}}
	for _, r := range recs {
		port := ""
		if _, p, err := net.SplitHostPort(r.Profile.Endpoint); err == nil {
			port = p
		}
		b.Networks = append(b.Networks, diagNetwork{
			NetworkID: r.NetworkID, Network: r.NetworkName, DeviceID: r.DeviceID, Address: r.Profile.DeviceAddress,
			Endpoint: "<redacted>:" + port, MTU: r.Profile.MTU, Keepalive: r.Profile.Keepalive, Revoked: r.Revoked,
			Connected: len(d.journal.PendingFor(r.NetworkID)) > 0,
		})
	}
	slices.SortFunc(b.Networks, func(a, c diagNetwork) int { return strings.Compare(a.NetworkID, c.NetworkID) })
	return b, nil
}

// adminErr turns Admin's 426 into a clear "update required" and remembers the versions it named.
func (d *Daemon) adminErr(err error) error {
	e, ok := admin.IsUpdateRequired(err)
	if !ok {
		return err
	}
	d.vmu.Lock()
	d.seenMin, d.seenRec = e.MinClientVersion, e.RecommendedClientVersion
	d.vmu.Unlock()
	return fail(http.StatusUpgradeRequired, "update required: this is lanroam %s and Admin needs %s or newer", version.Bare(d.cfg.Version), e.MinClientVersion)
}

// versions fills in what Admin wants from the cached Profiles and the last 426.
func (d *Daemon) versions(st *ipc.Status) error {
	recs, err := d.store.List()
	if err != nil {
		return err
	}
	d.vmu.Lock()
	min, rec := d.seenMin, d.seenRec
	d.vmu.Unlock()
	for _, r := range recs {
		if version.Compare(r.Profile.MinClientVersion, min) > 0 || min == "" {
			min = r.Profile.MinClientVersion
		}
		if version.Compare(r.Profile.RecommendedClientVersion, rec) > 0 || rec == "" {
			rec = r.Profile.RecommendedClientVersion
		}
	}
	st.MinVersion, st.RecommendedVersion = min, rec
	st.UpdateRequired = min != "" && version.Compare(d.cfg.Version, min) < 0
	st.UpdateAvailable = rec != "" && version.Compare(d.cfg.Version, rec) < 0
	return nil
}
