package daemon

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

const retryCap = 5 * time.Minute

// backoff is the wait after the nth consecutive failure: base, 2*base, ... capped, with 20% jitter either way.
func backoff(base time.Duration, failures int) time.Duration {
	d := min(retryCap, base<<min(failures, 10))
	return d + time.Duration((rand.Float64()*0.4-0.2)*float64(d))
}

// retryTime is when to try again. It is wall-clock only: the monotonic clock stops while the machine sleeps.
func retryTime(base time.Duration, failures int) time.Time {
	return time.Now().Round(0).Add(backoff(base, failures))
}

// waitUntilServedLocked drops a session the Bridge no longer serves, keeping the Network wanted so that it connects
// again once allowed.
func (d *Daemon) waitUntilServedLocked(ctx context.Context, a *active, r state.Device) {
	d.setReconnecting(a.network, false)
	d.lastErr.Store(nil)
	a.failures, a.retryAt = 0, time.Time{}
	d.keepClosedLocked(ctx, a, r)
	had := a.sess != nil
	if err := d.dropLocked(ctx, a); err != nil {
		d.log().Error("cannot disconnect a device the bridge no longer serves", "network", r.NetworkName, "err", err)
		return
	}
	if had {
		why := "disconnected until lanroam is updated"
		if d.updateRequiredErr(r) == nil {
			why = "signed out by the organisation: disconnected until you sign in again"
		}
		d.log().Warn(why, "network", r.NetworkName)
		d.reportSession(ctx, r)
	}
}

// keepClosedLocked blocks traffic before a Full mode session is torn down, until observe finds the next one connected.
func (d *Daemon) keepClosedLocked(ctx context.Context, a *active, r state.Device) {
	rt := routingOf(r)
	if rt.Mode != plan.Full {
		a.full = false
	}
	if a.full && rt.BlockReconnecting {
		d.hold.start(ctx)
		return
	}
	_ = d.hold.stop(ctx)
}

var errInterruptedBySetting = errors.New("interrupted by a settings change")

func (d *Daemon) abortReconnect(network string) {
	if abort := d.abortRebuild.Load(); abort != nil && d.isLive(network) {
		(*abort)(errInterruptedBySetting)
	}
}

// lockInterruptingRebuild takes d.mu without waiting for a rebuild that keeps traffic blocked. It ends the rebuild, and
// supervise starts another once d.mu is free.
func (d *Daemon) lockInterruptingRebuild() {
	d.rebuildInterrupters.Add(1)
	if abort := d.abortRebuild.Load(); abort != nil {
		(*abort)(errInterruptedBySetting)
	}
	d.mu.Lock()
	d.rebuildInterrupters.Add(-1)
	if d.active != nil {
		d.active.checkNow()
	}
}

// rebuildLocked tears the session down and connects again from the stored Device. Call keepClosedLocked first: only a
// rebuild that blocks traffic can be interrupted.
func (d *Daemon) rebuildLocked(ctx context.Context, a *active, r state.Device) (err error) {
	ctx, abort := context.WithCancelCause(ctx)
	defer abort(nil)
	if d.hold.isOn() {
		d.abortRebuild.Store(&abort)
		defer d.abortRebuild.Store(nil)
		if d.rebuildInterrupters.Load() > 0 {
			abort(errInterruptedBySetting)
		}
	}
	defer func() {
		if err != nil && errors.Is(context.Cause(ctx), errInterruptedBySetting) {
			d.lastErr.Store(nil)
			a.retryAt = time.Time{}
			err = errInterruptedBySetting
		}
		d.setReconnecting(a.network, err != nil)
	}()
	if err := d.dropLocked(ctx, a); err != nil {
		return err
	}
	sess, conn, built, err := d.connectLocked(ctx, r)
	if err != nil {
		return err
	}
	a.sess, a.conn, a.built, a.full, a.lastHealthyUnderlay, a.currentLossLogged = sess, conn, built, routingOf(built).Mode == plan.Full, d.currentUnderlay(ctx), false
	d.observe(ctx, a) // cut short, it proves nothing, and the next check decides
	return nil
}

// rebuildWatching is rebuildLocked, also cancelled when the Client moves to another network. changed reports any change
// signalled meanwhile, which the session has not been checked against.
func (d *Daemon) rebuildWatching(ctx context.Context, a *active, r state.Device, changes <-chan Underlay) (changed, moved bool, err error) {
	d.keepClosedLocked(ctx, a, r) // with a context that only the user disconnecting ends
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case u, ok := <-changes:
				if !ok {
					changes = nil
					continue
				}
				changed = true
				if a.movedTo(u) {
					moved = true
					cancel()
				}
			}
		}
	})
	err = d.rebuildLocked(ctx, a, r)
	cancel()
	wg.Wait()
	return changed, moved, err
}
