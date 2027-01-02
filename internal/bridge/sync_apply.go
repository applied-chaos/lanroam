package bridge

import (
	"context"
	"errors"
	"fmt"
	"time"
)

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
