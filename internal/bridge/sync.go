package bridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/syncproto"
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
