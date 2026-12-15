package daemon

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

// active is the one connected Network. sess is nil while a rebuild is failing.
type active struct {
	network string
	sess    Session
	cancel  context.CancelFunc
}

func modeOf(r state.Device) plan.Mode {
	if r.Mode == "" {
		return plan.Full
	}
	return r.Mode
}

// pick finds the Device to connect: the named one, or the only one.
func (d *Daemon) pick(ref string) (state.Device, error) {
	if ref != "" {
		return d.resolve(ref)
	}
	recs, err := d.store.List()
	if err != nil {
		return state.Device{}, err
	}
	switch len(recs) {
	case 0:
		return state.Device{}, fail(404, "no networks; run lanroam login first")
	case 1:
		return recs[0], nil
	}
	names := make([]string, len(recs))
	for i, r := range recs {
		names[i] = r.NetworkName
	}
	return state.Device{}, fail(409, "more than one network (%s); name one", strings.Join(names, ", "))
}

func (d *Daemon) up(ctx context.Context, ref string) (ipc.NetworkInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := d.pick(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if r.Revoked {
		return ipc.NetworkInfo{}, fail(403, "this Device was revoked; run lanroam logout %s and log in again", r.NetworkName)
	}
	if d.active != nil {
		if d.active.network == r.NetworkID {
			return d.info(r), nil
		}
		other, _, _ := d.store.Get(d.active.network)
		return ipc.NetworkInfo{}, fail(409, "%s is connected; run lanroam down first", other.NetworkName)
	}
	r, err = d.refreshProfile(ctx, r)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	sess, err := d.connect(ctx, r)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	sctx, cancel := context.WithCancel(context.Background())
	d.active = &active{network: r.NetworkID, sess: sess, cancel: cancel}
	go d.supervise(sctx, d.active)
	return d.info(r), nil
}

// refreshProfile updates the cached Profile when Admin answers, and carries on with the cache when it doesn't.
// Caller holds d.mu.
func (d *Daemon) refreshProfile(ctx context.Context, r state.Device) (state.Device, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	at, err := d.access(ctx, &r)
	if err != nil {
		if admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant") {
			return r, fail(403, "this Device was revoked; run lanroam logout %s and log in again", r.NetworkName)
		}
		if _, ok := admin.IsUpdateRequired(err); ok {
			return r, d.adminErr(err)
		}
		return r, nil
	}
	prof, err := d.admin.Profile(ctx, at)
	if err != nil {
		if _, ok := admin.IsUpdateRequired(err); ok {
			return r, d.adminErr(err)
		}
		return r, nil
	}
	r.Profile = toProfile(prof)
	return r, d.store.Save(r)
}

// connect brings the data plane up, undoing whatever it changed if that fails. Caller holds d.mu.
func (d *Daemon) connect(ctx context.Context, r state.Device) (Session, error) {
	sess, err := d.cfg.OS.Connect(ctx, Spec{Network: r.NetworkID, Device: r, Mode: modeOf(r), Journal: d.journal})
	if err != nil {
		if uerr := d.journal.ReplayFor(r.NetworkID, func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }); uerr != nil {
			err = fmt.Errorf("%w (and rolling back failed: %v)", err, uerr)
		}
		return nil, err
	}
	return sess, nil
}

func (d *Daemon) down(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.downLocked(ctx)
}

// downLocked stops the active session and undoes every pending change, including leftovers of earlier failures.
func (d *Daemon) downLocked(ctx context.Context) error {
	if a := d.active; a != nil {
		a.cancel()
		if a.sess != nil {
			a.sess.Close()
			a.sess = nil
		}
	}
	if err := d.journal.Replay(func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }); err != nil {
		return err
	}
	d.active = nil
	return nil
}

func (d *Daemon) setMode(ctx context.Context, ref string, m plan.Mode) (ipc.NetworkInfo, error) {
	if !m.Valid() {
		return ipc.NetworkInfo{}, fail(400, "mode must be %q or %q", plan.Full, plan.Subnet)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	r.Mode = m
	if err := d.store.Save(r); err != nil {
		return ipc.NetworkInfo{}, err
	}
	if d.active != nil && d.active.network == r.NetworkID {
		if err := d.rebuild(ctx, d.active, r); err != nil {
			return ipc.NetworkInfo{}, err
		}
	}
	return d.info(r), nil
}

// rebuild tears the session down and connects again from the stored Device. Caller holds d.mu.
func (d *Daemon) rebuild(ctx context.Context, a *active, r state.Device) error {
	if a.sess != nil {
		a.sess.Close()
		a.sess = nil
	}
	if err := d.journal.ReplayFor(r.NetworkID, func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	sess, err := d.connect(ctx, r)
	if err != nil {
		return err
	}
	a.sess = sess
	return nil
}

// supervise checks the session and rebuilds it when it is lost, until the Network goes down.
func (d *Daemon) supervise(ctx context.Context, a *active) {
	t := time.NewTicker(d.cfg.HealthInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.mu.Lock()
		if ctx.Err() == nil && (a.sess == nil || a.sess.Health(ctx).State == SessionLost) {
			if r, ok, _ := d.store.Get(a.network); ok {
				_ = d.rebuild(ctx, a, r)
			}
		}
		d.mu.Unlock()
	}
}
