package daemon

import (
	"context"
	"errors"
	"time"
)

func (d *Daemon) down(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.downLocked(ctx)
}

// unblockNow stops any reconnect and lets traffic out without d.mu, which a reconnect holds until it fails. The user may be
// waiting to get online, or the service manager to kill us. downLocked does the rest.
func (d *Daemon) unblockNow(ctx context.Context) {
	if stop := d.stopActive.Load(); stop != nil {
		(*stop)()
	}
	_ = d.hold.stop(ctx) // downLocked retries it and reports the error
}

// disconnect is the user's down: it also stops the Network coming back after a restart.
func (d *Daemon) disconnect(ctx context.Context) error {
	d.unblockNow(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	var network string
	if d.active != nil {
		network = d.active.network
	}
	if err := errors.Join(d.store.ClearLast(), d.downLocked(ctx)); err != nil {
		if a := d.active; a != nil && !a.finishing {
			a.finishing = true
			d.spawn(func(ctx context.Context) { d.finishDown(ctx, a) })
		}
		return err
	}
	d.reportCleared(ctx, network)
	return nil
}

// finishDown retries a failed disconnect, which may have left the computer's DNS or routes pointing into the tunnel.
// When ctx ends, Serve makes the last attempt.
func (d *Daemon) finishDown(ctx context.Context, a *active) {
	t := time.NewTicker(d.cfg.HealthInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.mu.Lock()
		if d.active != a {
			d.mu.Unlock()
			return
		}
		err := d.downLocked(ctx)
		if err == nil {
			d.log().Info("finished a disconnect that had failed")
			d.reportCleared(ctx, a.network)
			d.mu.Unlock()
			return
		}
		d.mu.Unlock()
		d.log().Warn("cannot finish disconnecting; trying again", "err", err)
	}
}

// reportCleared tells Admin the Device is no longer on its Network's LAN, if the last report said it was.
func (d *Daemon) reportCleared(ctx context.Context, network string) {
	if r, ok, _ := d.store.Get(network); ok {
		d.reportSession(ctx, r)
	}
}

// downLocked stops the active session and undoes every pending change, including leftovers of earlier failures.
// If the undo fails the Network stays marked as tearing down, so that it is retried.
func (d *Daemon) downLocked(ctx context.Context) error {
	d.live.Store(nil)
	d.sess.Store(nil)
	d.lastErr.Store(nil)
	d.reconnecting.Store(nil)
	if a := d.active; a != nil {
		a.tearingDown = true
		a.cancel()
		if a.sess != nil {
			a.sess.Close()
			a.sess = nil
		}
	}
	if err := errors.Join(d.hold.stop(ctx), d.journal.Replay(d.undoer(ctx))); err != nil {
		return err
	}
	d.active = nil
	return nil
}
