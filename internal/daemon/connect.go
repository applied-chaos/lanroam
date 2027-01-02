package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

// connectPhase is the step a connect is on; connectError is why the last one failed and when the next is due.
type connectPhase struct{ network, step string }

type connectError struct {
	network, msg string
	next         time.Time
}

const profileTimeout = 5 * time.Second

func errRevoked(r state.Device) error {
	return fail(http.StatusForbidden, "you are signed out of %s; sign in again (lanroam login)", r.NetworkName)
}

func errDisabled() error {
	return fail(http.StatusForbidden, "this device is disabled in Admin; enable it there to connect")
}

func errSuspended() error {
	return fail(http.StatusForbidden, "Admin has suspended this device, its network or its account")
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

// up connects a Network. Any other connected Network is disconnected first, so one command switches LANs.
func (d *Daemon) up(ctx context.Context, ref string) (_ ipc.NetworkInfo, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.life.Err() != nil {
		return ipc.NetworkInfo{}, fail(http.StatusServiceUnavailable, "lanroamd is stopping")
	}
	r, err := d.pick(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if r.Revoked {
		return ipc.NetworkInfo{}, errRevoked(r)
	}
	if a := d.active; a != nil && a.network == r.NetworkID && !a.tearingDown && d.droppedErr(r) == nil {
		return d.info(r), nil
	}
	d.phase.Store(&connectPhase{r.NetworkID, "starting"})
	defer func() {
		d.phase.Store(nil)
		if err != nil {
			d.lastErr.Store(&connectError{network: r.NetworkID, msg: err.Error()})
		}
	}()
	r, err = d.refreshProfile(ctx, r)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if err := d.droppedErr(r); err != nil {
		return ipc.NetworkInfo{}, err
	}
	if d.active != nil {
		prev := d.active.network
		if err := d.downLocked(ctx); err != nil {
			d.log().Error("cannot disconnect current network", "network", r.NetworkName, "err", err)
			return ipc.NetworkInfo{}, fmt.Errorf("disconnect the current network: %w", err)
		}
		d.reportCleared(ctx, prev)
		_ = d.store.ClearLast()
	}
	sess, conn, built, err := d.connectLocked(ctx, r)
	// Connecting may have read the Profile again, which rotates the refresh token.
	if fresh, ok, _ := d.store.Get(r.NetworkID); ok {
		r = fresh
	}
	if err != nil {
		d.log().Error("up failed", "network", r.NetworkName, "err", err)
		return ipc.NetworkInfo{}, err
	}
	sctx, cancel := context.WithCancel(d.life)
	d.active = &active{network: r.NetworkID, sess: sess, conn: conn, built: built, cancel: cancel, lastProfile: time.Now(), full: routingOf(built).Mode == plan.Full, lastHealthyUnderlay: d.currentUnderlay(ctx), wake: make(chan struct{}, 1)}
	d.stopActive.Store(&cancel)
	d.live.Store(&r.NetworkID)
	d.observe(sctx, d.active)
	d.reportSession(ctx, r)
	if err := d.store.SetLast(r.NetworkID); err != nil {
		d.log().Warn("cannot remember connected network", "network", r.NetworkName, "err", err)
	}
	a := d.active
	d.spawn(func(context.Context) { d.supervise(sctx, a) })
	return d.info(r), nil
}

// refreshProfile updates the cached Profile when Admin answers, and carries on with the cache when it can't be reached.
// Admin saying the Device is gone, suspended or must update is returned.
func (d *Daemon) refreshProfile(ctx context.Context, r state.Device) (state.Device, error) {
	wasBlocked := standing(r)
	at, err := d.accessLocked(ctx, &r)
	if err != nil {
		if rerr := refused(&r, err); rerr != nil {
			return r, rerr
		}
		if _, ok := admin.IsUpdateRequired(err); ok {
			return r, d.translateAdminErr(err)
		}
		if wasBlocked != nil {
			return r, wasBlocked
		}
		d.logStaleProfile(r, err)
		return r, nil
	}
	pctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	prof, err := d.adm().Profile(pctx, at)
	if err != nil {
		if rerr := d.refusedCall(ctx, &r, err); rerr != nil {
			return r, rerr
		}
		if _, ok := admin.IsUpdateRequired(err); ok {
			return r, d.translateAdminErr(err)
		}
		d.logStaleProfile(r, err)
		return r, nil
	}
	if err := d.rekeyLocked(&r, prof); err != nil {
		return r, err
	}
	r.Profile = mergeProfile(r.Profile, prof)
	accepted(&r)
	r = d.uploadPendingRouting(pctx, at, r)
	d.syncPSK(ctx, d.adm(), at, &r, prof)
	d.reportLANIP(ctx, d.adm(), at, r.PublicKey, r.NetworkID, r.KEMPublic)
	return r, d.store.Save(r)
}

func (d *Daemon) logStaleProfile(r state.Device, err error) {
	d.log().Warn("could not refresh from Admin; using the saved profile", "network", r.NetworkName, "err", err)
}

// resolveEndpoint turns a host:port Bridge endpoint into an IP literal, preferring IPv4.
func (d *Daemon) resolveEndpoint(ctx context.Context, s string) (string, error) {
	h, err := endpoint.Parse(s)
	if err != nil {
		return "", err
	}
	ap, err := h.ResolveWith(ctx, d.hold.lookup)
	if err != nil {
		return "", err
	}
	d.resolvedBridges.Store(ap.Addr(), nil)
	d.hold.allowBridge(ctx, ap)
	return ap.String(), nil
}

// connectLocked is connectOnce, reading the Profile again before it accepts that a lease is outside the home LAN. built
// is the record it connected with, which that reading may have changed.
func (d *Daemon) connectLocked(ctx context.Context, r state.Device) (_ Session, _ state.Connection, built state.Device, _ error) {
	sess, conn, err := d.connectOnce(ctx, r)
	var outside *plan.OutsideLANsError
	if !errors.As(err, &outside) || ctx.Err() != nil || len(d.journal.PendingFor(r.NetworkID)) > 0 {
		return sess, conn, r, err
	}
	// The home LAN may just have been renumbered. An unreachable Admin leaves the cached list in force.
	fresh, ferr := d.refreshProfile(ctx, r)
	if ferr != nil {
		return nil, conn, r, ferr
	}
	if plan.CheckLease(outside.Subnet, fresh.Profile.LANIPv4Prefixes) != nil {
		return nil, conn, r, err
	}
	sess, conn, err = d.connectOnce(ctx, fresh)
	return sess, conn, fresh, err
}

// connectOnce parses the Profile and brings the data plane up, undoing whatever it changed if that fails.
func (d *Daemon) connectOnce(ctx context.Context, r state.Device) (Session, state.Connection, error) {
	ep, err := d.resolveEndpoint(ctx, r.Profile.Endpoint)
	if err != nil {
		return nil, state.Connection{}, err
	}
	// r may be saved below, and the disk keeps the Bridge's name.
	dialled := r
	dialled.Profile.Endpoint = ep
	conn, err := dialled.Connection()
	if err != nil {
		return nil, conn, fmt.Errorf("invalid profile from Admin: %w", err)
	}
	progress := func(step string) { d.phase.Store(&connectPhase{r.NetworkID, step}) }
	progress("starting")
	defer d.phase.Store(nil)
	rt := routingOf(r)
	connect := func(conn state.Connection) (Session, error) {
		return d.cfg.OS.Connect(ctx, Spec{Network: r.NetworkID, MACSeed: r.MACSeed, Conn: conn, Mode: rt.Mode, Routes: rt.Routes, LocalIPv6: rt.LocalIPv6, BlockLocalLAN: rt.BlockLocalLAN, LANs: r.Profile.LANIPv4Prefixes, Journal: d.journal, Progress: progress})
	}
	sess, err := connect(conn)
	if ctx.Err() == nil && errors.Is(err, ErrNoHandshake) && r.PSK != nil && r.PSK.CanFallBack() {
		// the Bridge may not have the new key: try the previous one once
		if uerr := d.journal.ReplayFor(r.NetworkID, d.undoer(ctx)); uerr == nil {
			d.log().Warn("no handshake with new preshared key; trying previous one", "network", r.NetworkName)
			r.PSK.FellBackAt = time.Now().UTC()
			if serr := d.store.Save(r); serr != nil {
				d.log().Warn("cannot save preshared key fallback", "network", r.NetworkName, "err", serr)
			}
			if conn, err = dialled.Connection(); err == nil {
				sess, err = connect(conn)
			}
		}
	}
	if err != nil {
		d.lastErr.Store(&connectError{network: r.NetworkID, msg: err.Error()})
		if uerr := d.journal.ReplayFor(r.NetworkID, d.undoer(ctx)); uerr != nil {
			err = fmt.Errorf("%w (and rolling back failed: %v)", err, uerr)
		}
		return nil, conn, err
	}
	d.lastErr.Store(nil)
	return sess, conn, nil
}

func (d *Daemon) connectionOf(ctx context.Context, r state.Device) (state.Connection, error) {
	ep, err := d.resolveEndpoint(ctx, r.Profile.Endpoint)
	if err != nil {
		return state.Connection{}, err
	}
	r.Profile.Endpoint = ep
	return r.Connection()
}
