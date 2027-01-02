package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/version"
)

// DefaultPollInterval is the fallback cadence while the WebSocket is down.
const DefaultPollInterval = 30 * time.Second

// SyncConfig is the Bridge's link to Admin. Zero durations and ProtocolVersion
// take their defaults; the knobs exist so tests can run fast.
type SyncConfig struct {
	AdminURL    string
	Credential  string
	DataDir     string
	Version     string
	InstallMode syncproto.InstallMode
	HostName    string // valid DNS name; empty when unknown

	Kernel Kernel
	Config Config

	DHCP            *DHCPLedger   // DHCP servers seen on the LAN, reported by a Remote bridge; nil reports none
	PSKs            *PSKStore     // derives each peer's preshared key; nil leaves peers without one
	KEMPublicKey    string        // base64 ML-KEM public key reported to Admin
	PSKInterval     time.Duration // how often rotations are settled (5s)
	ResolveInterval time.Duration // DefaultResolveInterval

	HTTP *http.Client // polling and enrolment; needs a Timeout

	PollInterval    time.Duration // fallback cadence while the WebSocket is down (30s)
	StatusInterval  time.Duration // status frame and ping cadence over the WebSocket (10s)
	ProbeInterval   time.Duration // Latency probe cadence (2s)
	Pinger          Pinger        // nil disables Latency probes
	Loop            *LoopGuard    // nil reports no loop
	OnRole          func(Role)    // told the role of every state as it is applied; may be nil
	Retry, RetryMax time.Duration // backoff bounds for reconnecting and for a failed apply (1s, 30s)
	ProtocolVersion int

	Log *slog.Logger
}

// Syncer keeps the kernel at Admin's desired state, polling only while the
// WebSocket is down; the cached last state survives restarts.
type Syncer struct {
	cfg            SyncConfig
	log            *slog.Logger
	wsUp           atomic.Bool
	mu             sync.Mutex // serialises kernel access
	last           *Desired   // the latest desired state, before preshared keys are resolved
	resolved       Desired    // last with the Bridge endpoint looked up, as last applied
	uncachedRaw    []byte
	remotePSKOffer pskOffer
	retryTimer     *time.Timer
	retryWait      time.Duration

	wsSessions atomic.Uint64

	probes probeWindow
}

func NewSyncer(cfg SyncConfig) *Syncer {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&cfg.PollInterval, DefaultPollInterval)
	def(&cfg.StatusInterval, 10*time.Second)
	def(&cfg.ProbeInterval, DefaultProbeInterval)
	def(&cfg.PSKInterval, 5*time.Second)
	def(&cfg.ResolveInterval, DefaultResolveInterval)
	def(&cfg.Retry, time.Second)
	def(&cfg.RetryMax, 30*time.Second)
	if cfg.ProtocolVersion == 0 {
		cfg.ProtocolVersion = syncproto.Version
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 15 * time.Second}
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	retry := time.NewTimer(0)
	retry.Stop()
	return &Syncer{cfg: cfg, log: log, retryTimer: retry, retryWait: cfg.Retry}
}

// Run applies the cached state, then syncs until ctx ends or Admin revokes the
// credential. Other failures are retried. ErrRevoked means every peer and the
// cached state are gone; ctx ending first gives the clean-up's error instead.
func (s *Syncer) Run(ctx context.Context) error {
	err := s.syncUntilStopped(ctx)
	if !errors.Is(err, ErrRevoked) {
		return err
	}
	s.log.Warn("Admin revoked this Bridge; disconnecting every peer")
	for wait := s.cfg.Retry; ; wait = min(wait*2, s.cfg.RetryMax) {
		ferr := s.forget()
		if ferr == nil {
			return err
		}
		s.log.Error("disconnecting a revoked Bridge failed", "err", ferr, "retry_in", wait)
		if clock.Sleep(ctx, wait) != nil {
			return fmt.Errorf("the Bridge was revoked but its clean-up did not finish: %w", ferr)
		}
	}
}

func (s *Syncer) forget() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retryTimer.Stop()
	return Forget(s.cfg.Kernel, s.cfg.DataDir)
}

func (s *Syncer) syncUntilStopped(ctx context.Context) error {
	if d, err := LoadCachedDesired(s.cfg.DataDir); err == nil {
		s.reconcile(d, nil, "cached", s.wsSessions.Load())
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait()
	if s.cfg.Pinger != nil {
		wg.Go(func() { s.probeLoop(ctx) })
	}
	if s.cfg.PSKs != nil {
		wg.Go(func() { s.pskLoop(ctx) })
	}
	wg.Go(func() { s.checkLoop(ctx) })
	wg.Go(func() { s.retryLoop(ctx) })
	errs := make(chan error, 2)
	go func() { errs <- s.wsLoop(ctx) }()
	go func() { errs <- s.pollLoop(ctx) }()
	err := <-errs
	cancel()
	<-errs //nolint:errcheck // first error wins
	if ctx.Err() != nil && !errors.Is(err, ErrRevoked) {
		return nil
	}
	return err
}

// reconcile looks up the Bridge endpoint before taking the lock, so a slow resolver holds up neither status nor the kernel.
func (s *Syncer) reconcile(d Desired, uncachedRaw []byte, source string, asOfSession uint64) {
	r := s.resolveEndpoint(d)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wsSessions.Load() != asOfSession {
		s.log.Info("dropping a desired state older than the current connection", "source", source)
		return
	}
	s.last, s.uncachedRaw = &d, uncachedRaw
	s.retryWait = s.cfg.Retry
	s.applyOrRetryLocked(r, source)
}

func (s *Syncer) resolveEndpoint(d Desired) Desired {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := d.ResolveEndpoint(ctx)
	if err != nil {
		s.log.Warn("keeping the last Bridge endpoint", "err", err)
	}
	return r
}

func (s *Syncer) applyOrRetryLocked(resolved Desired, source string) {
	s.resolved = resolved
	if err := s.applyLocked(resolved, source); err != nil {
		s.log.Error("reconcile failed", "source", source, "err", err, "retry_in", s.retryWait)
		s.retryTimer.Reset(s.retryWait)
		s.retryWait = min(s.retryWait*2, s.cfg.RetryMax)
		return
	}
	s.retryTimer.Stop()
	s.retryWait = s.cfg.Retry
}

func (s *Syncer) applyLocked(d Desired, source string) error {
	removed, removeErr := RemoveStalePeers(s.cfg.Kernel, d)
	if removed > 0 {
		s.log.Info("removed peers", "source", source, "peers", removed)
	}
	saveErr := s.saveLocked()
	if s.cfg.Loop != nil {
		s.cfg.Loop.SetRole(d.Role())
		s.cfg.Loop.SetPeers(d)
	}
	if s.cfg.OnRole != nil {
		s.cfg.OnRole(d.Role())
	}
	var err error
	if d.Remote == nil {
		s.remotePSKOffer = pskOffer{}
	}
	switch {
	case d.Remote != nil:
		if d, err = s.resolveRemotePSK(d); err != nil {
			return errors.Join(removeErr, saveErr, fmt.Errorf("preshared key with the Bridge: %w", err))
		}
	case s.cfg.PSKs != nil:
		d, err = s.cfg.PSKs.Resolve(d)
	}
	var pskErr error
	if err != nil {
		pskErr = fmt.Errorf("saving preshared keys: %w", err)
	}
	acts, err := Reconcile(s.cfg.Kernel, s.cfg.Config, d)
	if err == nil && len(acts) > 0 {
		s.log.Info("reconciled", "source", source, "actions", len(acts), "peers", len(d.Peers))
	}
	return errors.Join(removeErr, saveErr, pskErr, err)
}

func (s *Syncer) saveLocked() error {
	if s.uncachedRaw == nil {
		return nil
	}
	if err := saveDesired(s.cfg.DataDir, s.uncachedRaw); err != nil {
		return fmt.Errorf("saving the desired state: %w", err)
	}
	s.uncachedRaw = nil
	return nil
}

func (s *Syncer) retryLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.retryTimer.C:
		}
		s.mu.Lock()
		s.applyOrRetryLocked(s.resolved, "retry")
		s.mu.Unlock()
	}
}

type pskOffer struct{ ciphertext, bridgeKEM string }

func (s *Syncer) resolveRemotePSK(d Desired) (Desired, error) {
	d, ct, fresh, err := ResolveRemotePSK(s.cfg.DataDir, s.cfg.Config.PrivateKey.PublicKey(), d)
	if err != nil {
		return d, err
	}
	if fresh {
		s.log.Info("new preshared key with the Bridge; offering it to Admin")
	}
	_, link, _ := remoteBridgePeer(d)
	s.remotePSKOffer = pskOffer{ct, link.KEMPublicKey}
	return d, nil
}

func (s *Syncer) applyState(raw []byte) { s.applyStateFrom(raw, s.wsSessions.Load()) }

func (s *Syncer) applyStateFrom(raw []byte, session uint64) {
	d, err := ParseDesired(raw)
	if err != nil {
		s.log.Error("ignoring invalid desired state from Admin", "err", err)
		return
	}
	s.reconcile(d, raw, "admin", session)
}

// checkLoop re-applies the state, to repair what another program changed and to follow a Bridge endpoint name that now
// points elsewhere.
func (s *Syncer) checkLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.ResolveInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		last, retrying := s.last, s.retryWait != s.cfg.Retry
		s.mu.Unlock()
		if last == nil || (last.Remote == nil && retrying) {
			continue
		}
		r := s.resolveEndpoint(*last)
		s.mu.Lock()
		if s.last == last {
			s.applyOrRetryLocked(r, "check")
		}
		s.mu.Unlock()
	}
}

// pskLoop settles key rotations and applies the previous key where a new one was never used.
func (s *Syncer) pskLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.PSKInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		swapped, err := s.cfg.PSKs.TickKernel(s.cfg.Kernel)
		if err != nil {
			s.log.Warn("settling preshared keys failed", "err", err)
		}
		if swapped && s.last != nil {
			s.applyOrRetryLocked(s.resolved, "psk fallback")
		}
		s.mu.Unlock()
	}
}

func (s *Syncer) hello() syncproto.Hello {
	return syncproto.Hello{BridgeVersion: version.Bare(s.cfg.Version), ProtocolVersion: s.cfg.ProtocolVersion, InstallMode: s.cfg.InstallMode, HostName: s.cfg.HostName}
}

func (s *Syncer) status() syncproto.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := syncproto.Status{ListenPort: s.cfg.Config.ListenPort, PublicKey: s.cfg.Config.PrivateKey.PublicKey().String(), KEMPublicKey: s.cfg.KEMPublicKey, SentAt: time.Now().UTC(), Peers: []syncproto.PeerStatus{},
		BridgeVersion: statusVersion(s.cfg.Version), InstallMode: s.cfg.InstallMode, HostName: s.cfg.HostName,
		PSKCiphertext: s.remotePSKOffer.ciphertext, PSKBridgeKEMPublicKey: s.remotePSKOffer.bridgeKEM, LoopDetected: s.cfg.Loop != nil && s.cfg.Loop.Detected()}
	if s.last != nil && s.last.Remote != nil {
		st.LocalBlockDHCP = s.cfg.Config.BlockDHCP
		if s.cfg.DHCP != nil {
			st.DHCPServers = s.cfg.DHCP.Servers(time.Now())
		}
	}
	cur, err := s.cfg.Kernel.Current()
	if err != nil {
		s.log.Warn("status: reading kernel state failed", "err", err)
		return st
	}
	st.LANPrefixes = LANPrefixes(cur.LAN)
	probes := s.probes.drain()
	remoteVNIs, looped := map[wgtypes.Key]int{}, map[int]bool{}
	if s.cfg.Loop != nil && s.last != nil {
		looped = s.cfg.Loop.LoopedTunnels()
		for _, p := range s.last.Peers {
			if l, ok := p.Link.(RemoteBridgeLink); ok {
				remoteVNIs[p.Key] = l.VNI
			}
		}
	}
	for k, p := range cur.Peers {
		ps := syncproto.PeerStatus{PublicKey: k.String(), RxBytes: p.Rx, TxBytes: p.Tx}
		if !p.LastHandshake.IsZero() {
			t := p.LastHandshake.UTC()
			ps.LastHandshake = &t
		}
		if p.Endpoint.IsValid() {
			ps.Endpoint = p.Endpoint.Addr().String()
		}
		ps.Probe = probes[k]
		if vni, ok := remoteVNIs[k]; ok {
			ps.LoopDetected = looped[vni]
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}

func (s *Syncer) wsLoop(ctx context.Context) error {
	backoff := s.cfg.Retry
	for ctx.Err() == nil {
		start := time.Now()
		err := s.wsSession(ctx)
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) > s.cfg.RetryMax {
			backoff = s.cfg.Retry
		}
		s.log.Warn("admin WebSocket down; polling until it returns", "err", err, "retry_in", backoff)
		if clock.Sleep(ctx, backoff) != nil {
			return nil
		}
		backoff = min(backoff*2, s.cfg.RetryMax)
	}
	return nil
}

func (s *Syncer) wsSession(ctx context.Context) error {
	dialCtx, cancelDial := context.WithTimeout(ctx, 15*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, strings.TrimRight(s.cfg.AdminURL, "/")+syncproto.WSPath, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + s.cfg.Credential}},
	})
	cancelDial()
	if err != nil {
		if resp != nil {
			// The library leaves at most 1 KiB of the body, already read.
			if body, rerr := io.ReadAll(resp.Body); rerr == nil && revoked(resp, body) {
				return ErrRevoked
			}
		}
		return err
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(4 << 20)

	hello, err := syncproto.Frame(syncproto.TypeHello, s.hello())
	if err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	if err := writeTimeout(ctx, conn, hello); err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	s.wsUp.Store(true) // before wsSessions, so a poll that sees the new session also sees it is up
	s.wsSessions.Add(1)
	defer s.wsUp.Store(false)
	s.log.Info("connected to Admin", "protocol_version", s.cfg.ProtocolVersion)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	kick := make(chan struct{}, 1)
	readErr := make(chan error, 1)
	readDone := make(chan struct{})
	go func() { defer close(readDone); readErr <- s.readFrames(ctx, conn, kick) }()
	defer func() { cancel(); _ = conn.CloseNow(); <-readDone }()

	tick := time.NewTicker(s.cfg.StatusInterval)
	defer tick.Stop()
	var loopChanged <-chan struct{}
	if s.cfg.Loop != nil {
		loopChanged = s.cfg.Loop.Changed()
	}
	for {
		select {
		case err := <-readErr:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-kick:
		case <-loopChanged:
		case <-tick.C:
			pctx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Ping(pctx)
			cancelPing()
			if err != nil {
				return fmt.Errorf("ping: %w", err)
			}
		}
		b, err := syncproto.Frame(syncproto.TypeStatus, s.status())
		if err != nil {
			return fmt.Errorf("status: %w", err)
		}
		if err := writeTimeout(ctx, conn, b); err != nil {
			return fmt.Errorf("status: %w", err)
		}
	}
}

func (s *Syncer) readFrames(ctx context.Context, conn *websocket.Conn, kick chan<- struct{}) error {
	for {
		_, b, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		f, err := syncproto.Decode(b)
		if err != nil {
			return err
		}
		switch f.Type {
		case syncproto.TypeState:
			s.applyState(f.Data)
			select {
			case kick <- struct{}{}:
			default:
			}
		case syncproto.TypeError:
			var e syncproto.Error
			_ = json.Unmarshal(f.Data, &e)
			s.log.Error("Admin rejected this Bridge", "message", e.Message)
			return fmt.Errorf("admin: %s", e.Message)
		default:
			s.log.Warn("ignoring unknown frame from Admin", "type", f.Type)
		}
	}
}

func writeTimeout(ctx context.Context, c *websocket.Conn, b []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageText, b)
}

func (s *Syncer) pollLoop(ctx context.Context) error {
	t := time.NewTicker(s.cfg.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		session := s.wsSessions.Load()
		if s.wsUp.Load() {
			continue
		}
		if err := s.pollOnce(ctx, session); errors.Is(err, ErrRevoked) {
			return err
		} else if err != nil && ctx.Err() == nil {
			s.log.Warn("admin poll failed; keeping the cached state", "err", err)
		}
	}
}

func (s *Syncer) pollOnce(ctx context.Context, session uint64) error {
	raw, err := s.adminDo(ctx, http.MethodGet, "/bridge/state?protocol_version="+strconv.Itoa(s.cfg.ProtocolVersion), nil)
	if err != nil {
		return err
	}
	s.applyStateFrom(raw, session)
	body, err := json.Marshal(s.status())
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	_, err = s.adminDo(ctx, http.MethodPost, "/bridge/status", body)
	return err
}

// adminDo calls the Admin API with the Bridge credential.
func (s *Syncer) adminDo(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, apiURL(s.cfg.AdminURL, path), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.Credential)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case revoked(resp, out):
		return nil, ErrRevoked
	case resp.StatusCode >= 300:
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(out, &e)
		s.log.Error("Admin rejected request", "path", path, "status", resp.StatusCode, "message", e.Message)
		return nil, fmt.Errorf("%s %s: status %d: %s", method, path, resp.StatusCode, e.Message)
	}
	return out, nil
}

// statusVersion is the bare version for Status, or empty (omitted) for builds such as "dev" or "develop".
func statusVersion(v string) string {
	if version.Valid(v) {
		return version.Bare(v)
	}
	return ""
}
