package daemon

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

// active is the one connected Network. sess is nil while a rebuild is failing.
type active struct {
	network             string
	sess                Session
	conn                state.Connection // what sess was built from
	built               state.Device     // the record sess was built from
	cancel              context.CancelFunc
	failures            int       // consecutive failed rebuilds
	retryAt             time.Time // no rebuild before this
	lastProfile         time.Time
	full                bool      // the last session that connected was in Full mode
	silentSince         time.Time // when the Bridge was first found not answering; zero while it answers
	tearingDown         bool      // a teardown failed part-way; it is retried in the background and by the next up or down
	finishing           bool      // finishDown is running
	underlay            Underlay
	underlayChangedAt   time.Time
	lastHealthyUnderlay Underlay
	currentLossLogged   bool
	wake                chan struct{} // asks supervise to check now
}

func (a *active) checkNow() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// sessionView is the last healthy Health of the connected Network, for status and Admin reports.
type sessionView struct {
	network    string
	bridge     netip.Addr // the Bridge endpoint, whose route stays on the physical network
	lanBlocked bool       // the session blocks the local LAN, which a change not yet applied may not say
	h          Health
}

func (d *Daemon) observe(ctx context.Context, a *active) Health {
	h := a.sess.Health(ctx)
	if h.State == SessionConnected {
		_ = d.hold.stop(ctx) // logged, and tried again at the next check
		rt := routingOf(a.built)
		d.sess.Store(&sessionView{network: a.network, bridge: a.conn.Endpoint.Addr(), lanBlocked: rt.BlockLocalLAN && rt.Mode == plan.Full, h: h})
	}
	return h
}

func (d *Daemon) dropLocked(ctx context.Context, a *active) error {
	d.sess.Store(nil)
	if a.sess != nil {
		a.sess.Close()
		a.sess = nil
	}
	if err := d.journal.ReplayFor(a.network, d.undoer(ctx)); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	return nil
}

func (d *Daemon) setReconnecting(network string, on bool) {
	if !on {
		d.reconnecting.Store(nil)
		return
	}
	d.reconnecting.Store(&network)
}

// movedTo also counts going offline and back to the same network as a move.
func (a *active) movedTo(u Underlay) bool {
	if u == a.underlay {
		return false
	}
	a.underlay, a.underlayChangedAt = u, time.Now()
	return u != Underlay{}
}
