package daemon

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
)

const (
	followRetryMax = time.Minute
	// followSettled is how long a stream must last before the next retry starts from the shortest wait again.
	followSettled = time.Minute
	// followUnsupported is the wait before asking an Admin without the stream again.
	followUnsupported = time.Hour
)

// followAdmin keeps an event stream open for each signed-in Network, connected or not, so that changes made in Admin apply at once.
func (d *Daemon) followAdmin(ctx context.Context) {
	running := map[string]context.CancelFunc{}
	t := time.NewTicker(d.cfg.HealthInterval)
	defer t.Stop()
	for {
		if devs, err := d.store.List(); err == nil {
			want := map[string]bool{}
			for _, r := range devs {
				if r.Revoked {
					continue
				}
				want[r.NetworkID] = true
				if running[r.NetworkID] == nil {
					fctx, cancel := context.WithCancel(ctx)
					running[r.NetworkID] = cancel
					d.spawn(func(context.Context) { d.followNetwork(fctx, r.NetworkID) })
				}
			}
			for id, cancel := range running {
				if !want[id] {
					cancel()
					delete(running, id)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Daemon) followNetwork(ctx context.Context, network string) {
	// Applying a change can take a while, and the stream must be read meanwhile.
	changed := make(chan struct{}, 1)
	var unblocked atomic.Bool
	d.spawn(func(context.Context) {
		for {
			select {
			case <-ctx.Done():
				return
			case <-changed:
				d.adminChanged(ctx, network, &unblocked)
			}
		}
	})
	wait := d.cfg.FollowRetry
	for ctx.Err() == nil {
		opened := time.Now()
		err := d.followOnce(ctx, network, &unblocked, func() {
			// An earlier change may still be waiting for the attempt to end.
			d.abortReconnect(network)
			select {
			case changed <- struct{}{}:
			default:
			}
		})
		var ae *admin.Error
		switch {
		case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
			wait = followUnsupported
		case time.Since(opened) >= followSettled:
			wait = d.cfg.FollowRetry
		}
		if ctx.Err() == nil {
			d.log().Debug("update stream ended", "network", network, "err", err)
		}
		// Jittered, so that every Client does not come back at once when Admin restarts.
		if d.cfg.Sleep(ctx, wait/2+rand.N(wait/2+1)) != nil {
			return
		}
		wait = min(wait*2, followRetryMax)
	}
}

// followOnce sets unblocked when getting an access token shows that Admin allows a Device it had turned away.
func (d *Daemon) followOnce(ctx context.Context, network string, unblocked *atomic.Bool, changed func()) error {
	d.mu.Lock()
	r, ok, err := d.store.Get(network)
	if err != nil || !ok || r.Revoked {
		d.mu.Unlock()
		return err
	}
	wasBlocked := standing(r) != nil
	at, err := d.accessLocked(ctx, &r)
	if err == nil && wasBlocked {
		unblocked.Store(true)
	}
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return d.adm().Follow(ctx, at, changed)
}

// adminChanged applies what changed in Admin to a Network. unblocked, which it clears, says the Device was turned away
// until now although its record no longer does.
func (d *Daemon) adminChanged(ctx context.Context, network string, unblocked *atomic.Bool) {
	// The change may turn blocking off, which cannot wait for a reconnect attempt to end.
	if d.isLive(network) {
		d.lockInterruptingRebuild()
	} else {
		d.mu.Lock()
	}
	defer d.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if a := d.active; a != nil && a.network == network {
		a.lastProfile, a.failures, a.retryAt = time.Time{}, 0, time.Time{}
		a.checkNow()
		unblocked.Store(false) // supervise reconnects it
		return
	}
	r, ok, err := d.store.Get(network)
	if err != nil || !ok || r.Revoked {
		return
	}
	wasBlocked := standing(r) != nil || unblocked.Load()
	if _, err := d.refreshProfile(ctx, r); err != nil {
		d.log().Info("Admin refused this device", "network", r.NetworkName, "err", err)
		return
	}
	unblocked.Store(false)
	if wasBlocked {
		d.spawn(d.restore) // does nothing unless this Network was connected when it was blocked
	}
}
