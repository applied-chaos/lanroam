// Package daemon implements lanroamd: the root-owned socket API, per-Device state and crash replay.
package daemon

import (
	"context"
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
	"github.com/applied-chaos/lanroam/internal/journal"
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

// Group is the system group whose members may use the socket.
const Group = "lanroam"

// Config wires the daemon. Zero Cred, Allowed and Sleep get production defaults.
type Config struct {
	StateDir string
	AdminURL string
	OS       OS
	Version  string
	// MachineID identifies this machine across reinstalls. Nil or "" falls back to a random ID kept in StateDir.
	MachineID func() string
	Cred      func(net.Conn) (Cred, error)
	Allowed   func(Cred) bool
	Sleep     func(context.Context, time.Duration) error
	// HealthInterval is how often a connected Network is checked (default 10s).
	HealthInterval time.Duration
	// ProfileInterval is how often a connected Network's Profile is re-fetched (default 10m).
	ProfileInterval time.Duration
	// SignInPoll is how often to ask Admin whether a Device dropped for its sign-in is allowed again, for when the
	// event stream is down, and the soonest it asks again after a deadline Admin has not yet enforced.
	SignInPoll time.Duration
	// BridgeSilence is how long a Full mode session may be SessionUnderlayDown before it counts as lost. The default, 90s,
	// is how long WireGuard itself keeps trying one handshake.
	BridgeSilence time.Duration
	// Watch reports the physical network now and after each change to it, until ctx ends. When it cannot see changes it
	// still reports the network now. Nil leaves only HealthInterval.
	Watch func(ctx context.Context) <-chan Underlay
	// Underlay reads the physical network now, to log what changed when a session is lost. Nil logs it as unknown.
	Underlay func(ctx context.Context) Underlay
	// Follow keeps an event stream to Admin open, so that changes made there apply at once. FollowRetry is the first wait
	// before reopening it (default 1s).
	Follow      bool
	FollowRetry time.Duration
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
	confirms   map[string]*awaiting      // browser sign-ins waiting for the user to confirm the Network
	browser    map[string]*browserSignIn // browser sign-ins waiting for their code, by nonce
	signingIn  int                       // sign-in requests being served
	turns      map[string]*turn          // sign-ins being redeemed, by nonce and pending record key
	active     *active
	lastReport atomic.Pointer[reported] // what Admin last answered for
	// reportRetryAt is when a rate-limited LAN report may be sent again, in Unix nanoseconds.
	reportRetryAt   atomic.Int64
	phase           atomic.Pointer[connectPhase] // read without d.mu: connecting holds it
	lastErr         atomic.Pointer[connectError]
	resolvedBridges sync.Map
	// unsaved holds a rotated refresh token that could not be written to disk, by Network ID.
	unsaved             map[string]string
	server              atomic.Pointer[string]   // Admin URL in use
	live                atomic.Pointer[liveView] // what is read of active without d.mu; nil once it is being disconnected
	hold                hold
	abortRebuild        atomic.Pointer[context.CancelCauseFunc]
	rebuildInterrupters atomic.Int32

	// life ends as Serve begins to stop, and with it everything spawn started.
	life    context.Context
	endLife context.CancelFunc
	bgMu    sync.Mutex // keeps spawn from adding to bg once life has ended; may be taken while holding mu
	bg      sync.WaitGroup
	// late counts exchanges with Admin that must end by themselves, as their answer replaces a token that no longer works.
	late sync.WaitGroup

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
	if cfg.FollowRetry == 0 {
		cfg.FollowRetry = time.Second
	}
	if cfg.HealthInterval == 0 {
		cfg.HealthInterval = 10 * time.Second
	}
	if cfg.ProfileInterval == 0 {
		cfg.ProfileInterval = 10 * time.Minute
	}
	if cfg.SignInPoll == 0 {
		cfg.SignInPoll = 30 * time.Second
	}
	if cfg.BridgeSilence == 0 {
		cfg.BridgeSilence = 90 * time.Second
	}
	// First, so that nothing else that fails here can leave the computer blocked.
	if err := cfg.OS.Release(ctx); err != nil {
		return nil, fmt.Errorf("remove the traffic block: %w", err)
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
	d := &Daemon{cfg: cfg, store: st, journal: j, logins: map[string]*login{}, confirms: map[string]*awaiting{}, browser: map[string]*browserSignIn{}, turns: map[string]*turn{}, unsaved: map[string]string{}}
	d.life, d.endLife = context.WithCancel(context.WithoutCancel(ctx))
	d.hold.os, d.hold.journal, d.hold.log = cfg.OS, j, d.log()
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
	c := admin.New(url, &http.Client{Timeout: 30 * time.Second, Transport: d.hold.transport()})
	if version.Valid(d.cfg.Version) {
		c = c.WithVersion(version.Bare(d.cfg.Version))
	}
	d.admin.Store(c)
	d.server.Store(&url)
}

func (d *Daemon) adm() *admin.Client { return d.admin.Load() }

var serverURL = regexp.MustCompile(`^https?://[A-Za-z0-9][A-Za-z0-9.:_-]*(/[A-Za-z0-9._/-]*)?$`)

// setServer saves the Admin URL. Enrolled Devices and enrolments in flight belong to one Admin, so it is refused while any exist.
func (d *Daemon) setServer(ctx context.Context, url string) error {
	url = strings.TrimRight(url, "/")
	if url != "" && !serverURL.MatchString(url) {
		return fail(http.StatusBadRequest, "the Admin server must be a plain http or https URL")
	}
	d.dropStaleConfirms(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	devs, err := d.store.List()
	if err != nil {
		return err
	}
	if len(devs) > 0 {
		return fail(http.StatusConflict, "sign out of your networks before changing the Admin server")
	}
	now := time.Now()
	d.pruneLogins(now)
	d.pruneBrowser(now)
	busy := d.signingIn > 0 || len(d.logins) > 0 || len(d.browser) > 0 || len(d.confirms) > 0
	if !busy {
		if busy, err = d.store.HasPending(); err != nil {
			return err
		}
	}
	if busy {
		return fail(http.StatusConflict, "finish or wait out the sign-in in progress before changing the Admin server")
	}
	if err := d.store.SetServer(url); err != nil {
		return err
	}
	d.useServer(url)
	d.vmu.Lock()
	d.seenMin, d.seenRec = "", ""
	d.vmu.Unlock()
	return nil
}

// undoer finishes the undo even when ctx, and so the connect it cleans up after, was cancelled.
func (d *Daemon) undoer(ctx context.Context) func(journal.Op) error {
	ctx = context.WithoutCancel(ctx)
	return func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }
}

func (d *Daemon) log() *slog.Logger {
	if d.cfg.Log != nil {
		return d.cfg.Log
	}
	return slog.Default()
}

// Journal exposes the change journal for the data plane to record into.
func (d *Daemon) Journal() *journal.Journal { return d.journal }

// spawn runs f until it returns or the daemon stops, whichever it heeds first; Serve waits for it. Once the daemon is
// stopping it does nothing.
func (d *Daemon) spawn(f func(ctx context.Context)) {
	d.bgMu.Lock()
	defer d.bgMu.Unlock()
	if d.life.Err() != nil {
		return
	}
	d.bg.Go(func() { f(d.life) })
}

// lateGrace is how long the teardown waits at shutdown for a token on its way, as it may cut the connection bringing it.
// Well under the 10s Windows gives a service when it shuts down.
const lateGrace = 5 * time.Second

func errStopping() error { return fail(http.StatusServiceUnavailable, "lanroamd is stopping") }

// beginLate registers an exchange that Serve waits for after the teardown, or refuses it once the daemon is stopping.
func (d *Daemon) beginLate() (done func(), err error) {
	d.bgMu.Lock()
	defer d.bgMu.Unlock()
	if d.life.Err() != nil {
		return nil, errStopping()
	}
	d.late.Add(1)
	return d.late.Done, nil
}

func (d *Daemon) beginStop() {
	d.bgMu.Lock()
	defer d.bgMu.Unlock()
	d.endLife()
}

// httpStopTimeout is how long requests in progress get to answer. Their context has already ended.
const httpStopTimeout = 2 * time.Second

// Serve answers socket API requests on ln until ctx ends, then disconnects and closes the journal. A Daemon serves once.
func (d *Daemon) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := &http.Server{
		Handler:           d.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       d.cfg.IdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	ln = newGate(ln, d)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	d.spawn(d.restore)
	d.spawn(d.warnOncePerDeadline)
	if d.cfg.Follow {
		d.spawn(d.followAdmin)
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-served:
		cancel()
	}
	d.beginStop()
	// Before any wait: traffic may be blocked, and the service manager may not wait for us.
	d.unblockNow(ctx)
	d.stopHTTP(ctx, srv)
	if err == nil {
		err = <-served
	}
	d.bg.Wait()
	if derr := d.down(context.WithoutCancel(ctx)); derr != nil {
		d.log().Error("shutdown failed", "err", derr)
	}
	if cerr := d.journal.Close(); cerr != nil {
		d.log().Error("cannot close the journal", "err", cerr)
	}
	d.late.Wait() // last, so that being killed here leaves nothing to undo
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (d *Daemon) stopHTTP(ctx context.Context, srv *http.Server) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), httpStopTimeout)
	defer cancel()
	if srv.Shutdown(ctx) != nil {
		_ = srv.Close()
	}
}
