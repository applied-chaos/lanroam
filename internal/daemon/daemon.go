// Package daemon implements lanroamd: the root-owned socket API, per-Device state and crash replay.
package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/version"
	"github.com/applied-chaos/lanroam/internal/vxlan"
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

// Group is the system group whose members may use the socket.
const Group = "lanroam"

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
	// ProfileInterval is how often a connected Network's Profile is re-fetched (default 10m).
	ProfileInterval time.Duration
	// Watch reports the physical network now and after each change to it, until ctx ends. Nil leaves only HealthInterval.
	Watch func(ctx context.Context) <-chan Underlay
	// RetryBase is the first wait after a failed rebuild; it doubles up to five minutes (default 5s).
	RetryBase time.Duration
	// Logs, when set, is served at /v1/logs.
	Logs *LogRing
	// Log, when set, receives daemon log records instead of slog.Default().
	Log *slog.Logger
	// LANIP returns the Client's LAN address, or the zero Addr when it has none (default DefaultLANIP). bridge is the
	// connected Bridge's address, or zero when not connected.
	LANIP func(bridge netip.Addr) netip.Addr
	// IdleTimeout closes a socket connection with no request in flight (default 60s).
	IdleTimeout time.Duration
	// MaxConns and MaxConnsPerUID cap open socket connections (defaults 256 and 32).
	MaxConns, MaxConnsPerUID int
}

// Daemon owns the state, journal and socket API.
type Daemon struct {
	cfg     Config
	admin   atomic.Pointer[admin.Client]
	store   *state.Store
	journal *journal.Journal

	mu         sync.Mutex // serialises changes to Device state; held across Admin calls
	logins     map[string]*login
	confirms   map[string]*awaiting // browser sign-ins waiting for the user to confirm the Network
	active     *active
	lastReport atomic.Pointer[reported] // what Admin last answered for
	// reportRetryAt is when a rate-limited LAN report may be sent again, in Unix nanoseconds.
	reportRetryAt atomic.Int64
	sess          atomic.Pointer[sessionView]
	phase         atomic.Pointer[connectPhase] // read without d.mu: connecting holds it
	lastErr       atomic.Pointer[connectError]
	// unsaved holds a rotated refresh token that could not be written to disk, by Network ID.
	unsaved map[string]string
	server  atomic.Pointer[string] // Admin URL in use
	live    atomic.Pointer[string] // ID of the connected Network; read without d.mu so status never blocks
	// reconnecting is the ID of the live Network while its session is not up, whether being rebuilt or out of contact.
	reconnecting atomic.Pointer[string]

	vmu              sync.Mutex
	seenMin, seenRec string
}

// New opens state, then undoes whatever a previous run left in the journal. A failed undo is returned so the caller retries.
func New(ctx context.Context, cfg Config) (_ *Daemon, err error) {
	if cfg.Cred == nil {
		cfg.Cred = connCred
	}
	if cfg.Allowed == nil {
		cfg.Allowed = defaultAllowed()
	}
	if cfg.Sleep == nil {
		cfg.Sleep = clock.Sleep
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = time.Minute
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxConnsPerUID == 0 {
		cfg.MaxConnsPerUID = 32
	}
	if cfg.LANIP == nil {
		cfg.LANIP = DefaultLANIP
	}
	if cfg.RetryBase == 0 {
		cfg.RetryBase = 5 * time.Second
	}
	if cfg.HealthInterval == 0 {
		cfg.HealthInterval = 10 * time.Second
	}
	if cfg.ProfileInterval == 0 {
		cfg.ProfileInterval = 10 * time.Minute
	}
	st, err := state.Open(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	j, err := journal.Open(filepath.Join(cfg.StateDir, "journal"))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = j.Close()
		}
	}()
	if err := finishInterruptedRekeys(st, j); err != nil {
		return nil, fmt.Errorf("finish moving a device to its new ID: %w", err)
	}
	if err := j.Replay(func(op journal.Op) error { return cfg.OS.Undo(ctx, op) }); err != nil {
		return nil, fmt.Errorf("replay journal: %w", err)
	}
	d := &Daemon{cfg: cfg, store: st, journal: j, logins: map[string]*login{}, confirms: map[string]*awaiting{}, unsaved: map[string]string{}}
	saved, err := st.Server()
	if err != nil {
		return nil, err
	}
	d.useServer(saved)
	return d, nil
}

// useServer points the Admin client at url, or at the configured default when url is empty.
func (d *Daemon) useServer(url string) {
	if url == "" {
		url = d.cfg.AdminURL
	}
	c := admin.New(url, nil)
	if version.Valid(d.cfg.Version) {
		c = c.WithVersion(version.Bare(d.cfg.Version))
	}
	d.admin.Store(c)
	d.server.Store(&url)
}

func (d *Daemon) adm() *admin.Client { return d.admin.Load() }

var serverURL = regexp.MustCompile(`^https?://[A-Za-z0-9][A-Za-z0-9.:_-]*(/[A-Za-z0-9._/-]*)?$`)

// setServer saves the Admin URL. Enrolled Devices and enrolments in flight belong to one Admin, so it is refused while any exist.
func (d *Daemon) setServer(url string) error {
	url = strings.TrimRight(url, "/")
	if url != "" && !serverURL.MatchString(url) {
		return fail(http.StatusBadRequest, "the Admin server must be a plain http or https URL")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	devs, err := d.store.List()
	if err != nil {
		return err
	}
	if len(devs) > 0 {
		return fail(http.StatusConflict, "sign out of your networks before changing the Admin server")
	}
	d.pruneLogins(time.Now())
	pending, err := d.store.HasPending()
	if err != nil {
		return err
	}
	if len(d.logins) > 0 || pending {
		return fail(http.StatusConflict, "finish or wait out the sign-in in progress before changing the Admin server")
	}
	if err := d.store.SetServer(url); err != nil {
		return err
	}
	d.useServer(url)
	return nil
}

// undoer finishes the undo even when ctx, and so the connect it cleans up after, was cancelled.
func (d *Daemon) undoer(ctx context.Context) func(journal.Op) error {
	ctx = context.WithoutCancel(ctx)
	return func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }
}

// Journal exposes the change journal for the data plane to record into.
func (d *Daemon) log() *slog.Logger {
	if d.cfg.Log != nil {
		return d.cfg.Log
	}
	return slog.Default()
}

func (d *Daemon) Journal() *journal.Journal { return d.journal }

// Serve answers socket API requests on ln until ctx ends.
func (d *Daemon) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           d.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       d.cfg.IdleTimeout,
	}
	ln = newGate(ln, d)
	go func() { <-ctx.Done(); _ = srv.Close() }()
	go d.restore()
	err := srv.Serve(ln)
	if derr := d.down(context.WithoutCancel(ctx)); derr != nil {
		d.log().Error("shutdown failed", "err", derr)
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// gateListener drops connections from disallowed peers, and those over the caps, before any HTTP parsing.
type gateListener struct {
	net.Listener
	d      *Daemon
	mu     sync.Mutex
	total  int
	perUID map[string]int
	// vetting counts connections waiting for the group lookup, by caller and in all.
	vetting      map[string]int
	vettingTotal int
	// denying bounds the connections being answered with a refusal.
	denying chan struct{}

	admitted chan net.Conn
	errs     chan error
	closed   chan struct{}
	once     sync.Once
}

// A lookup can hang for as long as a directory server is out of reach, so it must not hold up other callers.
const (
	maxVetting          = 64
	maxVettingPerCaller = 8
)

func newGate(ln net.Listener, d *Daemon) *gateListener {
	l := &gateListener{
		Listener: ln, d: d, perUID: map[string]int{}, vetting: map[string]int{}, denying: make(chan struct{}, maxDenying),
		admitted: make(chan net.Conn), errs: make(chan error), closed: make(chan struct{}),
	}
	go l.vetAll()
	return l
}

type gatedConn struct {
	net.Conn
	once sync.Once
	free func()
}

func (c *gatedConn) Close() error {
	c.once.Do(c.free)
	return c.Conn.Close()
}

func (l *gateListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.admitted:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *gateListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

func (l *gateListener) vetAll() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.errs <- err: // the server decides whether to try again
				continue
			case <-l.closed:
				return
			}
		}
		cred, err := l.d.cfg.Cred(c)
		if err != nil || !l.beginVetting(cred.key()) {
			_ = c.Close()
			continue
		}
		go l.vet(c, cred)
	}
}

func (l *gateListener) vet(c net.Conn, cred Cred) {
	allowed := l.d.cfg.Allowed(cred)
	l.endVetting(cred.key())
	if !allowed {
		l.deny(c)
		return
	}
	if !l.take(cred.key()) {
		_ = c.Close()
		return
	}
	g := &gatedConn{Conn: c, free: func() { l.release(cred.key()) }}
	select {
	case l.admitted <- g:
	case <-l.closed:
		_ = g.Close()
	}
}

func (l *gateListener) beginVetting(uid string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.vettingTotal >= maxVetting || l.vetting[uid] >= maxVettingPerCaller {
		return false
	}
	l.vettingTotal++
	l.vetting[uid]++
	return true
}

func (l *gateListener) endVetting(uid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.vettingTotal--
	if l.vetting[uid]--; l.vetting[uid] == 0 {
		delete(l.vetting, uid)
	}
}

const (
	denyBody    = `{"error":"permission denied: ` + denyHint + `"}`
	maxDenying  = 16
	denyTimeout = time.Second
)

// deny tells a peer outside the group why, without parsing its request. Peers beyond maxDenying are just closed.
func (l *gateListener) deny(c net.Conn) {
	select {
	case l.denying <- struct{}{}:
	default:
		_ = c.Close()
		return
	}
	go func() {
		defer func() { <-l.denying }()
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(denyTimeout))
		// Answering before the request arrives makes Go clients drop it as an unsolicited response.
		if _, err := c.Read(make([]byte, 4096)); err != nil {
			return
		}
		_, _ = fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(denyBody), denyBody)
	}()
}

func (l *gateListener) take(uid string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.d.cfg.MaxConns || l.perUID[uid] >= l.d.cfg.MaxConnsPerUID {
		return false
	}
	l.total++
	l.perUID[uid]++
	return true
}

func (l *gateListener) release(uid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perUID[uid]--; l.perUID[uid] == 0 {
		delete(l.perUID, uid)
	}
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

// confirmID reads the confirm_id of a sign-in decision, answering 400 itself when it is missing.
func confirmID(w http.ResponseWriter, r *http.Request) (string, bool) {
	var in ipc.SignInDecision
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.ConfirmID == "" {
		reply(w, nil, fail(400, "confirm_id is required"))
		return "", false
	}
	return in.ConfirmID, true
}

// Handler is the socket API; the listener has already vetted the peer.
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
	mux.HandleFunc("POST /v1/login/confirm", func(w http.ResponseWriter, r *http.Request) {
		id, ok := confirmID(w, r)
		if !ok {
			return
		}
		out, err := d.loginConfirm(r.Context(), id)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/decline", func(w http.ResponseWriter, r *http.Request) {
		id, ok := confirmID(w, r)
		if !ok {
			return
		}
		reply(w, struct{}{}, d.loginDecline(r.Context(), id))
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
		st, err := d.status()
		reply(w, st, err)
	})
	mux.HandleFunc("PUT /v1/server", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.ServerRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(w, nil, fail(http.StatusBadRequest, "bad request body"))
			return
		}
		reply(w, struct{}{}, d.setServer(in.URL))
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
		reply(w, struct{}{}, d.disconnect(r.Context()))
	})
	mux.HandleFunc("PUT /v1/networks/{ref}/mode", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.ModeRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(w, nil, fail(400, "%v", err))
			return
		}
		out, err := d.setMode(r.Context(), r.PathValue("ref"), in.Mode, in.Routes, in.LocalIPv6)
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
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		mux.ServeHTTP(w, r)
	})
}

func toProfile(p admin.Profile) state.Profile {
	out := state.Profile{AccountID: p.AccountID, AccountName: p.AccountName, Endpoint: p.Endpoint, BridgePublicKey: p.BridgePublicKey, BridgeKEMPublicKey: p.BridgeKEMPublicKey, DeviceAddress: p.DeviceAddress, BridgeAddress: p.BridgeAddress, MTU: p.MTU, Keepalive: p.Keepalive,
		RouteMode: cmp.Or(p.RouteMode, plan.Full), Routes: p.Routes, LocalIPv6: cmp.Or(p.LocalIPv6, plan.BlockIPv6), MinClientVersion: p.MinClientVersion, RecommendedClientVersion: p.RecommendedClientVersion}
	if p.User != nil {
		out.UserName, out.UserEmail = p.User.Name, p.User.Email
	}
	return out
}

// mergeProfile replaces the cached Profile while preserving previously learned User identity when an Admin omits it.
func mergeProfile(cur state.Profile, p admin.Profile) state.Profile {
	out := toProfile(p)
	if p.User == nil {
		out.UserName, out.UserEmail = cur.UserName, cur.UserEmail
	} else if out.UserEmail == "" {
		out.UserEmail = cur.UserEmail
	}
	return out
}

func (d *Daemon) info(r state.Device) ipc.NetworkInfo {
	live := d.isLive(r.NetworkID)
	reconnecting := d.isReconnecting(r.NetworkID)
	rt := routingOf(r)
	n := ipc.NetworkInfo{
		NetworkID: r.NetworkID, Network: r.NetworkName, Account: r.Profile.AccountName, AccountID: r.Profile.AccountID, DeviceID: r.DeviceID, Address: r.Profile.DeviceAddress,
		Connected: live && !reconnecting && !d.connecting(r.NetworkID), Reconnecting: reconnecting, Degraded: !live && len(d.journal.PendingFor(r.NetworkID)) > 0,
		Mode: rt.Mode, Routes: rt.Routes, LocalIPv6: rt.LocalIPv6, Revoked: r.Revoked, Suspended: r.Suspended,
	}
	if p := d.phase.Load(); p != nil && p.network == r.NetworkID {
		n.ConnectPhase = p.step
	}
	if e := d.lastErr.Load(); e != nil && e.network == r.NetworkID && !n.Connected {
		n.LastError = e.msg
		if !e.next.IsZero() {
			n.NextAttempt = e.next.UTC().Format(time.RFC3339)
		}
	}
	if v := d.sess.Load(); n.Connected && v != nil && v.network == r.NetworkID {
		n.LANIPv4, n.LANIPv6, n.MACAddress = v.h.Lease, v.h.IPv6, vxlan.MAC(r.MACSeed).String()
		if v.h.Latency != nil {
			ms := max(0, int(v.h.Latency.Round(time.Millisecond)/time.Millisecond))
			n.LatencyMS = &ms
		}
		for _, ro := range v.h.Routes {
			via := ro.Via.Interface
			if ro.Via.Gateway.IsValid() {
				via = ro.Via.Gateway.String()
			}
			n.ActiveRoutes = append(n.ActiveRoutes, ipc.ActiveRoute{Dest: ro.Dest.String(), Via: via})
		}
		for _, p := range v.h.PendingRoutes {
			n.ActiveRoutes = append(n.ActiveRoutes, ipc.ActiveRoute{Dest: p.String(), Pending: true})
		}
	}
	return n
}

func (d *Daemon) connecting(network string) bool {
	p := d.phase.Load()
	return p != nil && p.network == network
}

func (d *Daemon) isLive(network string) bool {
	id := d.live.Load()
	return id != nil && *id == network
}

func (d *Daemon) isReconnecting(network string) bool {
	id := d.reconnecting.Load()
	return id != nil && *id == network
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

func (d *Daemon) resolve(ref string) (state.Device, error) {
	recs, err := d.store.List()
	if err != nil {
		return state.Device{}, err
	}
	var hits []state.Device
	for _, r := range recs {
		if strings.EqualFold(r.NetworkID, ref) || strings.EqualFold(r.NetworkName, ref) {
			hits = append(hits, r)
		}
	}
	switch len(hits) {
	case 0:
		return state.Device{}, fail(404, "no such network: %s", ref)
	case 1:
		return hits[0], nil
	}
	accts := make([]string, len(hits))
	for i, r := range hits {
		accts[i] = fmt.Sprintf("%s in %s", r.NetworkID, cmp.Or(r.Profile.AccountName, "an unknown account"))
	}
	return state.Device{}, fail(409, "network name %q is ambiguous (%s); use its ID", ref, strings.Join(accts, ", "))
}

const rotateTimeout = 30 * time.Second

// access rotates the refresh token, persisting the new one before it is used, and returns an access token.
// Rotation runs detached from ctx's cancellation and deadline: if Admin rotated but the reply was dropped, the
// old token is dead and reusing it revokes the whole sign-in. Caller holds d.mu.
func (d *Daemon) access(ctx context.Context, r *state.Device) (string, error) {
	rt := r.RefreshToken
	if t, ok := d.unsaved[r.NetworkID]; ok {
		rt = t
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotateTimeout)
	defer cancel()
	// The network may have changed since the last call, leaving pooled connections with a dead source address.
	d.adm().CloseIdle()
	tok, err := d.adm().Refresh(rctx, rt)
	if err != nil {
		switch {
		case admin.IsSuspended(err):
			r.Suspended, r.Revoked = true, false
			if serr := d.store.Save(*r); serr != nil {
				return "", serr
			}
		case admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant"):
			r.Revoked, r.Suspended = true, false
			delete(d.unsaved, r.NetworkID)
			if serr := d.store.Save(*r); serr != nil {
				return "", serr
			}
		}
		return "", err
	}
	r.RefreshToken, r.Revoked, r.Suspended = tok.RefreshToken, false, false
	if err := d.saveRotated(*r); err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// saveRotated retries the save of a Device after rotation. If the disk stays unwritable the new token is kept in
// memory, so the next call still has the only live copy, and the error says so.
func (d *Daemon) saveRotated(r state.Device) error {
	var err error
	for i := range 3 {
		if err = d.store.Save(r); err == nil {
			delete(d.unsaved, r.NetworkID)
			return nil
		}
		time.Sleep(time.Duration(i+1) * 50 * time.Millisecond)
	}
	d.unsaved[r.NetworkID] = r.RefreshToken
	return fmt.Errorf("could not save the new sign-in token (%w); it is held in memory, so restarting lanroamd now means logging in again", err)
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
		if admin.IsSuspended(err) {
			return ipc.NetworkInfo{}, errSuspended()
		}
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	prof, err := d.adm().Profile(ctx, at)
	if err != nil {
		switch {
		case admin.IsSuspended(err):
			r.Suspended, r.Revoked = true, false
			if serr := d.store.Save(r); serr != nil {
				return ipc.NetworkInfo{}, serr
			}
			return ipc.NetworkInfo{}, errSuspended()
		case admin.IsUnauthorized(err):
			r.Revoked, r.Suspended = true, false
			if serr := d.store.Save(r); serr != nil {
				return ipc.NetworkInfo{}, serr
			}
			return ipc.NetworkInfo{}, errRevoked(r)
		}
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	if err := d.rekeyLocked(&r, prof); err != nil {
		return ipc.NetworkInfo{}, err
	}
	r.Profile = mergeProfile(r.Profile, prof)
	r.Suspended, r.Revoked = false, false
	r = d.uploadPendingRouting(ctx, at, r)
	d.syncPSK(ctx, d.adm(), at, &r, prof)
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
	if last, _ := d.store.Last(); last == r.NetworkID {
		if err := d.store.ClearLast(); err != nil {
			return err
		}
	}
	if d.active != nil && d.active.network == r.NetworkID {
		if err := d.downLocked(ctx); err != nil {
			return fmt.Errorf("tear down: %w", err)
		}
	}
	if err := d.journal.ReplayFor(r.NetworkID, d.undoer(ctx)); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	if !r.Revoked {
		at, err := d.access(ctx, &r)
		switch {
		case err == nil:
			// 401 means Admin already dropped the Device; 403/suspended refuses client calls until Admin clears it.
			if err := d.adm().RevokeDevice(ctx, at); err != nil && !admin.IsUnauthorized(err) && !admin.IsSuspended(err) {
				return err
			}
		case admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant") || admin.IsSuspended(err):
		default:
			return err
		}
	}
	delete(d.unsaved, r.NetworkID)
	return d.store.Delete(r.NetworkID)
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

// status builds the daemon Status snapshot from the stored Devices.
func (d *Daemon) status() (ipc.Status, error) {
	recs, err := d.store.List()
	if err != nil {
		return ipc.Status{}, err
	}
	ns := make([]ipc.NetworkInfo, 0, len(recs))
	for _, r := range recs {
		ns = append(ns, d.info(r))
	}
	st := ipc.Status{Version: d.cfg.Version, Networks: ns, Server: *d.server.Load()}
	d.fillVersions(&st, recs)
	d.fillUser(&st, recs)
	return st, nil
}

// fillUser picks the signed-in User's name and email, preferring the connected Network.
func (d *Daemon) fillUser(st *ipc.Status, recs []state.Device) {
	for _, r := range recs {
		if d.isLive(r.NetworkID) {
			st.UserName, st.UserEmail = r.Profile.UserName, r.Profile.UserEmail
			break
		}
	}
	for _, r := range recs {
		if st.UserName == "" {
			st.UserName = r.Profile.UserName
		}
		if st.UserEmail == "" {
			st.UserEmail = r.Profile.UserEmail
		}
		if st.UserName != "" && st.UserEmail != "" {
			break
		}
	}
}

// fillVersions fills in what Admin wants from the cached Profiles and the last 426.
func (d *Daemon) fillVersions(st *ipc.Status, recs []state.Device) {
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
	gated := version.Valid(d.cfg.Version) // dev builds are never gated
	st.UpdateRequired = gated && min != "" && version.Compare(d.cfg.Version, min) < 0
	st.UpdateAvailable = gated && rec != "" && version.Compare(d.cfg.Version, rec) < 0
}
