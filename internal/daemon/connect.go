package daemon

import (
	"context"
	"fmt"
	"log"
	"math/rand/v2"
	"net/netip"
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
	network  string
	sess     Session
	cancel   context.CancelFunc
	failures int       // consecutive failed rebuilds
	retryAt  time.Time // no rebuild before this
}

const retryCap = 5 * time.Minute

// backoff is the wait after the nth consecutive failure: base, 2*base, ... capped, with 20% jitter either way.
func backoff(base time.Duration, failures int) time.Duration {
	d := min(retryCap, base<<min(failures, 10))
	return d + time.Duration((rand.Float64()*0.4-0.2)*float64(d))
}

func modeOf(r state.Device) plan.Mode {
	if r.Mode == "" {
		return plan.Full
	}
	return r.Mode
}

func routesOf(r state.Device) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range r.Routes {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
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
	sess, err := d.connectLocked(ctx, r)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	sctx, cancel := context.WithCancel(context.Background())
	d.active = &active{network: r.NetworkID, sess: sess, cancel: cancel}
	go d.supervise(sctx, d.active)
	return d.info(r), nil
}

// refreshProfile updates the cached Profile when Admin answers, and carries on with the cache when it doesn't.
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

// connect brings the data plane up, undoing whatever it changed if that fails.
func (d *Daemon) connectLocked(ctx context.Context, r state.Device) (Session, error) {
	sess, err := d.cfg.OS.Connect(ctx, Spec{Network: r.NetworkID, Device: r, Mode: modeOf(r), Routes: routesOf(r), Journal: d.journal})
	if err != nil {
		if uerr := d.journal.ReplayFor(r.NetworkID, func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }); uerr != nil {
			err = fmt.Errorf("%w (and rolling back failed: %v)", err, uerr)
		}
		return nil, err
	}
	return sess, nil
}

// Shutdown disconnects, restoring routes and DNS. Call it when the daemon is stopping.
func (d *Daemon) Shutdown(ctx context.Context) error { return d.down(ctx) }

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

func (d *Daemon) setMode(ctx context.Context, ref string, m plan.Mode, routes []string) (ipc.NetworkInfo, error) {
	if !m.Valid() {
		return ipc.NetworkInfo{}, fail(400, "mode must be %q or %q", plan.Full, plan.Subnet)
	}
	if m == plan.Full && len(routes) > 0 {
		return ipc.NetworkInfo{}, fail(400, "routes only apply in %s mode", plan.Subnet)
	}
	var norm []string
	for _, s := range routes {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return ipc.NetworkInfo{}, fail(400, "%q is not an IPv4 CIDR", s)
		}
		norm = append(norm, p.Masked().String())
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	r.Mode, r.Routes = m, norm
	if err := d.store.Save(r); err != nil {
		return ipc.NetworkInfo{}, err
	}
	if d.active != nil && d.active.network == r.NetworkID {
		if err := d.rebuildLocked(ctx, d.active, r); err != nil {
			return ipc.NetworkInfo{}, err
		}
	}
	return d.info(r), nil
}

// rebuild tears the session down and connects again from the stored Device.
func (d *Daemon) rebuildLocked(ctx context.Context, a *active, r state.Device) error {
	if a.sess != nil {
		a.sess.Close()
		a.sess = nil
	}
	if err := d.journal.ReplayFor(r.NetworkID, func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) }); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	sess, err := d.connectLocked(ctx, r)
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
		if ctx.Err() == nil && time.Now().After(a.retryAt) && (a.sess == nil || a.sess.Health(ctx).State == SessionLost) {
			if r, ok, _ := d.store.Get(a.network); ok {
				if err := d.rebuildLocked(ctx, a, r); err != nil {
					a.retryAt = time.Now().Add(backoff(d.cfg.RetryBase, a.failures))
					a.failures++
					log.Printf("%s: reconnect failed: %v; next attempt %s", r.NetworkName, err, a.retryAt.Format(time.TimeOnly))
				} else {
					a.failures = 0
				}
			}
		}
		d.mu.Unlock()
	}
}
