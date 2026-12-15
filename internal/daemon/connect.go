package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

const (
	healthInterval = 5 * time.Second
	retryBase      = 5 * time.Second
	retryCap       = 300 * time.Second
)

// conn is the Network the daemon is holding up, or trying to.
type conn struct {
	network string
	cancel  context.CancelFunc

	mu       sync.Mutex
	state    string
	sess     Session
	health   Health
	err      string
	retryAt  time.Time
	attempts int
}

func (c *conn) fill(n *ipc.NetworkInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n.State = c.state
	n.Connected = c.state == ipc.StateConnected || c.state == ipc.StateUnderlayDown
	n.Lease, n.IPv6, n.RxBytes, n.TxBytes = c.health.Lease, c.health.IPv6, c.health.RxBytes, c.health.TxBytes
	n.Error = c.err
	if c.state == ipc.StateReconnecting {
		t := c.retryAt
		n.RetryAt = &t
	}
}

func (c *conn) set(state string) {
	c.mu.Lock()
	c.state = state
	c.mu.Unlock()
}

func (d *Daemon) current() *conn {
	d.cmu.Lock()
	defer d.cmu.Unlock()
	return d.active
}

func (d *Daemon) setActive(c *conn) {
	d.cmu.Lock()
	d.active = c
	d.cmu.Unlock()
}

func modeOf(r state.Device) string {
	if r.Mode == "" {
		return string(plan.Full)
	}
	return r.Mode
}

func (d *Daemon) undo(ctx context.Context) error {
	return d.journal.Replay(func(op journal.Op) error { return d.cfg.OS.Undo(ctx, op) })
}

// disconnect stops the active connection and undoes every journalled change. Caller holds d.life.
func (d *Daemon) disconnect(ctx context.Context) error {
	if c := d.current(); c != nil {
		c.cancel()
		c.mu.Lock()
		if c.sess != nil {
			c.sess.Close()
			c.sess = nil
		}
		c.mu.Unlock()
		d.setActive(nil)
	}
	if err := d.undo(ctx); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	return nil
}

func (d *Daemon) down(ctx context.Context) error {
	d.life.Lock()
	defer d.life.Unlock()
	return d.disconnect(ctx)
}

// Shutdown disconnects, restoring routes and DNS. Call it when the daemon is stopping.
func (d *Daemon) Shutdown(ctx context.Context) error { return d.down(ctx) }

func (d *Daemon) up(ctx context.Context, ref string) (ipc.NetworkInfo, error) {
	d.life.Lock()
	defer d.life.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if r.Revoked {
		return ipc.NetworkInfo{}, fail(409, "this Device was revoked; run `lanroam login` again")
	}
	if err := d.disconnect(ctx); err != nil {
		return ipc.NetworkInfo{}, err
	}
	d.mu.Lock()
	err = d.syncProfile(ctx, &r)
	d.mu.Unlock()
	if err != nil {
		return d.info(r), err
	}
	return d.bringUp(ctx, r)
}

// bringUp connects r and starts watching it. Caller holds d.life and has disconnected anything else.
func (d *Daemon) bringUp(ctx context.Context, r state.Device) (ipc.NetworkInfo, error) {
	mctx, cancel := context.WithCancel(d.base)
	c := &conn{network: r.NetworkID, cancel: cancel, state: ipc.StateConnecting}
	d.setActive(c)
	if err := d.connect(ctx, c, r); err != nil {
		cancel()
		d.setActive(nil)
		return d.info(r), err
	}
	go d.monitor(mctx, c)
	return d.info(r), nil
}

func (d *Daemon) spec(r state.Device) Spec {
	var routes []netip.Prefix
	for _, s := range r.Routes {
		if p, err := netip.ParsePrefix(s); err == nil {
			routes = append(routes, p)
		}
	}
	return Spec{Network: r.NetworkID, Device: r, Mode: plan.Mode(modeOf(r)), Routes: routes, Journal: d.journal}
}

// connect builds the session for c. On failure it undoes whatever the backend got through.
func (d *Daemon) connect(ctx context.Context, c *conn, r state.Device) error {
	sess, err := d.cfg.OS.Connect(ctx, d.spec(r))
	if err != nil {
		if uerr := d.undo(ctx); uerr != nil {
			return fmt.Errorf("%w (and tear down failed: %v)", err, uerr)
		}
		return err
	}
	h := sess.Health(ctx)
	c.mu.Lock()
	c.sess, c.state, c.health, c.err, c.attempts = sess, ipc.StateConnected, h, "", 0
	c.mu.Unlock()
	return nil
}

func (d *Daemon) monitor(ctx context.Context, c *conn) {
	for {
		if err := d.cfg.Wait(ctx, healthInterval); err != nil {
			return
		}
		d.life.Lock()
		if d.current() != c {
			d.life.Unlock()
			return
		}
		d.check(ctx, c)
		d.life.Unlock()
	}
}

// check runs one health check, or one reconnect attempt when the last one failed. Caller holds d.life.
func (d *Daemon) check(ctx context.Context, c *conn) {
	c.mu.Lock()
	state, sess, retryAt := c.state, c.sess, c.retryAt
	c.mu.Unlock()
	switch state {
	case ipc.StateConnected, ipc.StateUnderlayDown:
		h := sess.Health(ctx)
		if h.State != SessionLost {
			c.mu.Lock()
			c.state, c.health = string(h.State), h
			c.mu.Unlock()
			return
		}
		log.Printf("%s: lease or routes lost, reconnecting", c.network)
	case ipc.StateReconnecting:
		if d.cfg.Now().Before(retryAt) {
			return
		}
	default:
		return
	}
	d.reconnect(ctx, c)
}

func (d *Daemon) reconnect(ctx context.Context, c *conn) {
	c.mu.Lock()
	if c.sess != nil {
		c.sess.Close()
		c.sess = nil
	}
	c.mu.Unlock()
	err := d.undo(ctx)
	if err == nil {
		err = d.rebuild(ctx, c)
	}
	if err == nil {
		return
	}
	var ae *apiErr
	if errors.As(err, &ae) && ae.status == 409 {
		c.set(ipc.StateRevoked)
		d.setActive(nil)
		c.cancel()
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delay := min(retryCap, retryBase<<min(c.attempts, 10))
	delay += time.Duration(float64(delay) * d.cfg.Jitter())
	c.attempts++
	c.state, c.err, c.retryAt = ipc.StateReconnecting, err.Error(), d.cfg.Now().Add(delay)
	log.Printf("%s: reconnect failed: %v; retry in %s", c.network, err, delay)
}

func (d *Daemon) rebuild(ctx context.Context, c *conn) error {
	r, ok, err := d.store.Get(c.network)
	if err != nil || !ok {
		return fail(409, "Device is gone")
	}
	// A moved Bridge shows up in the Profile; if Admin is unreachable the cached one is still the best guess.
	d.mu.Lock()
	err = d.syncProfile(ctx, &r)
	d.mu.Unlock()
	if r.Revoked {
		return fail(409, "Device was revoked")
	}
	if _, ok := admin.IsUpdateRequired(err); ok {
		return err
	}
	return d.connect(ctx, c, r)
}

func (d *Daemon) setMode(ctx context.Context, ref string, in ipc.ModeRequest) (ipc.NetworkInfo, error) {
	mode := plan.Mode(in.Mode)
	if !mode.Valid() {
		return ipc.NetworkInfo{}, fail(400, "mode must be full or subnet")
	}
	if mode == plan.Full && len(in.Routes) > 0 {
		return ipc.NetworkInfo{}, fail(400, "routes only apply in subnet mode")
	}
	var routes []string
	for _, s := range in.Routes {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return ipc.NetworkInfo{}, fail(400, "%q is not an IPv4 CIDR", s)
		}
		routes = append(routes, p.Masked().String())
	}

	d.life.Lock()
	defer d.life.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	r.Mode, r.Routes = string(mode), routes
	d.mu.Lock()
	err = d.store.Save(r)
	d.mu.Unlock()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if c := d.current(); c == nil || c.network != r.NetworkID {
		return d.info(r), nil
	}
	if err := d.disconnect(ctx); err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.bringUp(ctx, r)
}
