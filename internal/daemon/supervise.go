package daemon

import (
	"context"
	"errors"
	"time"
)

// restore reconnects the Network that was connected when the daemon last stopped. A failed attempt is retried by
// supervise with the usual backoff while status shows the Network as reconnecting.
func (d *Daemon) restore(ctx context.Context) {
	id, err := d.store.Last()
	if err != nil || id == "" {
		return
	}
	d.mu.Lock()
	r, ok, err := d.store.Get(id)
	if err != nil || !ok || r.Revoked || standing(r) != nil || d.active != nil || ctx.Err() != nil {
		d.mu.Unlock()
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	a := &active{network: id, cancel: cancel, wake: make(chan struct{}, 1)}
	d.active = a
	d.stopActive.Store(&cancel)
	d.live.Store(&id)
	d.reconnecting.Store(&id)
	d.superviseLocked(sctx, a, nil)
	d.mu.Unlock()
	d.spawn(func(context.Context) { d.supervise(sctx, a) })
}

func (d *Daemon) supervise(ctx context.Context, a *active) {
	t := time.NewTicker(d.cfg.HealthInterval)
	defer t.Stop()
	var changes <-chan Underlay
	if d.cfg.Watch != nil {
		changes = d.cfg.Watch(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.wake:
		case u, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			d.mu.Lock()
			if a.movedTo(u) {
				a.failures, a.retryAt = 0, time.Time{}
			}
			d.mu.Unlock()
		}
		for again := true; again; {
			d.mu.Lock()
			again = ctx.Err() == nil && d.superviseLocked(ctx, a, changes)
			d.mu.Unlock()
		}
	}
}

func (d *Daemon) superviseLocked(ctx context.Context, a *active, changes <-chan Underlay) (again bool) {
	r, ok, _ := d.store.Get(a.network)
	if !ok {
		return false
	}
	if d.droppedErr(r) != nil && time.Since(a.lastProfile) < d.recheckAfter(r) {
		d.waitUntilServedLocked(ctx, a, r)
		return false
	}
	lost, reason := a.sess == nil, "no session"
	if a.sess != nil {
		h := d.observe(ctx, a)
		if ctx.Err() != nil {
			return false // the user disconnected, which can end a check early
		}
		// Just after a move the session still counts as connected on a handshake made over the network before.
		answered := h.Latency != nil || h.HandshakeAge < time.Since(a.underlayChangedAt)
		if h.State == SessionConnected && answered && a.underlay != (Underlay{}) {
			a.lastHealthyUnderlay = a.underlay
		}
		lost, reason = h.State == SessionLost, h.Reason
		if h.State != SessionUnderlayDown {
			a.silentSince = time.Time{}
		} else if a.silentSince.IsZero() {
			a.silentSince = time.Now()
		}
		// All traffic, lookups included, goes into the dead tunnel, so only a rebuild can find a Bridge that has moved.
		if a.full && h.State == SessionUnderlayDown && time.Since(a.silentSince) >= d.cfg.BridgeSilence {
			lost, reason, a.silentSince = true, "the bridge has stopped answering", time.Time{}
		} else if h.State == SessionUnderlayDown && time.Since(a.silentSince) >= d.cfg.BridgeSilence {
			// Admin may know why, such as a required update.
			a.lastProfile, a.silentSince = time.Time{}, time.Time{}
		}
		d.setReconnecting(a.network, h.State != SessionConnected)
	}
	stale := d.profileStale(r, a.lastProfile)
	// A saved change the session was not built with, such as when the Bridge name could not be looked up.
	pending := a.sess != nil && !sameSessionRouting(a.built, r)
	if !lost && !stale && !pending {
		if d.reportChanged(a.network) && !time.Now().Before(a.retryAt) {
			d.reportSession(ctx, r)
		}
		return false
	}
	if time.Now().Before(a.retryAt) {
		return false
	}
	if lost && !a.currentLossLogged && d.droppedErr(r) == nil {
		a.currentLossLogged = true
		d.log().Warn("session lost; rebuilding", "network", r.NetworkName, "reason", reason,
			"default_before", a.lastHealthyUnderlay.defaultInterface(), "default_after", d.currentUnderlay(ctx).defaultInterface())
	}
	refresh := lost || stale
	if lost && a.sess != nil {
		// Admin may only be reachable through the dead tunnel, so drop it first and rebuild from the cached Profile.
		// The zero lastProfile makes the next check ask Admin, and stops a second loss skipping that again.
		refresh = a.lastProfile.IsZero()
		a.lastProfile = time.Time{}
		d.keepClosedLocked(ctx, a, r)
		_ = d.dropLocked(ctx, a) // rebuildLocked retries it and reports the error
	}
	if refresh {
		fresh, err := d.refreshProfile(ctx, r)
		a.lastProfile = time.Now()
		if err != nil {
			d.log().Warn("profile refresh failed", "network", r.NetworkName, "err", err)
		} else {
			r = fresh
		}
		if !routingOf(r).BlockReconnecting {
			_ = d.hold.stop(ctx) // observe ends the block only once a session answers
		}
	}
	if d.droppedErr(r) != nil {
		d.waitUntilServedLocked(ctx, a, r)
		return false
	}
	lost = lost || a.sess == nil
	if !lost {
		conn, err := d.connectionOf(ctx, r)
		if err != nil || (conn == a.conn && sameSessionRouting(a.built, r)) {
			return false
		}
		d.log().Info("profile changed; reconnecting", "network", r.NetworkName)
	}
	changed, moved, err := d.rebuildWatching(ctx, a, r, changes)
	if errors.Is(err, errInterruptedBySetting) {
		return false // whoever interrupted wakes us
	}
	if err != nil && moved {
		d.log().Info("network changed while reconnecting; starting again", "network", r.NetworkName)
		a.failures, a.retryAt = 0, time.Time{}
		d.lastErr.Store(nil)
		return true
	}
	if err != nil {
		a.retryAt = retryTime(d.cfg.RetryBase, a.failures)
		a.failures++
		d.lastErr.Store(&connectError{network: a.network, msg: err.Error(), next: a.retryAt})
		d.log().Error("reconnect failed", "network", r.NetworkName, "err", err, "next_attempt", a.retryAt.Format(time.TimeOnly))
		return changed
	}
	a.failures, a.retryAt = 0, time.Time{}
	if !moved {
		// The rebuild's own changes trigger a check, so a session lost again at once would otherwise loop.
		a.retryAt = time.Now().Round(0).Add(d.cfg.HealthInterval)
	}
	return changed
}
