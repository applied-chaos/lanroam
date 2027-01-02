package daemon

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

// active is the one Network the user wants connected, or the one whose disconnect failed part-way and is being retried.
type active struct {
	network             string
	sess                *session  // nil while there is none, such as while a rebuild is failing
	failures            int       // consecutive failed rebuilds
	retryAt             time.Time // no rebuild before this
	lastProfile         time.Time
	full                bool      // the last session that connected was in Full mode
	silentSince         time.Time // when the Bridge was first found not answering; zero while it answers
	finishing           bool      // finishDown is running
	underlay            Underlay
	underlayChangedAt   time.Time
	lastHealthyUnderlay Underlay
	currentLossLogged   bool
	wake                chan struct{} // asks supervise to check now
}

// session is a connected Session and what it was built from.
type session struct {
	Session
	conn  state.Connection
	built state.Device
}

// liveView is what status, Admin reports and a disconnect read of the active Network without d.mu, which a connect
// holds. A stored view never changes: updateLive replaces it.
type liveView struct {
	network      string
	stop         context.CancelFunc // ends supervision, and with it a reconnect in progress
	reconnecting bool               // the session is not up, whether being rebuilt or out of contact
	sess         *sessionView       // nil until the session is first found healthy, and once it is closed
}

// sessionView is the last healthy Health of a session.
type sessionView struct {
	bridge     netip.Addr // the Bridge endpoint, whose route stays on the physical network
	lanBlocked bool       // the session blocks the local LAN, which a change not yet applied may not say
	h          Health
}

// startLocked makes network the active one until downLocked, with s as its session or, when s is nil, reconnecting.
// The caller runs supervise with the returned context.
func (d *Daemon) startLocked(ctx context.Context, network string, s *session) (context.Context, *active) {
	a := &active{network: network, wake: make(chan struct{}, 1)}
	if s != nil {
		a.lastProfile = time.Now()
		d.connectedLocked(ctx, a, s)
	}
	sctx, stop := context.WithCancel(d.life)
	d.active = a
	d.live.Store(&liveView{network: network, stop: stop, reconnecting: s == nil})
	return sctx, a
}

func (d *Daemon) connectedLocked(ctx context.Context, a *active, s *session) {
	a.sess, a.full, a.lastHealthyUnderlay, a.currentLossLogged = s, routingOf(s.built).Mode == plan.Full, d.currentUnderlay(ctx), false
}

// closeLocked stops the session, if there is one. Its changes stay in the journal for the caller to undo.
func (d *Daemon) closeLocked(a *active) {
	d.updateLive(func(v *liveView) { v.sess = nil })
	if a.sess != nil {
		a.sess.Close()
		a.sess = nil
	}
}

// moveLocked follows the active Network to a new ID.
func (d *Daemon) moveLocked(a *active, to string) {
	a.network = to
	d.updateLive(func(v *liveView) { v.network = to })
}

// updateLive publishes a changed copy of the view, unless the Network is being disconnected. Caller holds d.mu.
func (d *Daemon) updateLive(change func(*liveView)) {
	if v := d.live.Load(); v != nil {
		next := *v
		change(&next)
		d.live.Store(&next)
	}
}

func (d *Daemon) setReconnecting(on bool) {
	d.updateLive(func(v *liveView) { v.reconnecting = on })
}

// resetBackoff lets the next check rebuild at once.
func (a *active) resetBackoff() { a.failures, a.retryAt = 0, time.Time{} }

func (a *active) checkNow() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (d *Daemon) observe(ctx context.Context, a *active) Health {
	h := a.sess.Health(ctx)
	if h.State == SessionConnected {
		_ = d.hold.stop(ctx) // logged, and tried again at the next check
		rt := routingOf(a.sess.built)
		sess := &sessionView{bridge: a.sess.conn.Endpoint.Addr(), lanBlocked: rt.BlockLocalLAN && rt.Mode == plan.Full, h: h}
		d.updateLive(func(v *liveView) { v.sess = sess })
	}
	return h
}

func (d *Daemon) dropLocked(ctx context.Context, a *active) error {
	d.closeLocked(a)
	if err := d.journal.ReplayFor(a.network, d.undoer(ctx)); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	return nil
}

// movedTo also counts going offline and back to the same network as a move.
func (a *active) movedTo(u Underlay) bool {
	if u == a.underlay {
		return false
	}
	a.underlay, a.underlayChangedAt = u, time.Now()
	return u != Underlay{}
}
