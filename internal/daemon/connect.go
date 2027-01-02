package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/ipc"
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

// connectPhase is the step a connect is on; connectError is why the last one failed and when the next is due.
type connectPhase struct{ network, step string }

type connectError struct {
	network, msg string
	next         time.Time
}

const (
	retryCap       = 5 * time.Minute
	profileTimeout = 5 * time.Second
)

// backoff is the wait after the nth consecutive failure: base, 2*base, ... capped, with 20% jitter either way.
func backoff(base time.Duration, failures int) time.Duration {
	d := min(retryCap, base<<min(failures, 10))
	return d + time.Duration((rand.Float64()*0.4-0.2)*float64(d))
}

// retryTime is when to try again. It is wall-clock only: the monotonic clock stops while the machine sleeps.
func retryTime(base time.Duration, failures int) time.Time {
	return time.Now().Round(0).Add(backoff(base, failures))
}

func routingOf(r state.Device) state.Routing {
	localIPv6, block, blockLAN := cmp.Or(r.Profile.LocalIPv6, plan.BlockIPv6), r.Profile.BlockReconnecting, r.Profile.BlockLocalLAN
	if r.PendingRouting != nil {
		out := *r.PendingRouting
		out.LocalIPv6, out.BlockReconnecting, out.BlockLocalLAN = localIPv6, block, blockLAN
		return out
	}
	return state.Routing{Mode: r.Profile.RouteMode, Routes: r.Profile.Routes, LocalIPv6: localIPv6, BlockReconnecting: block, BlockLocalLAN: blockLAN}
}

func sameSessionRouting(a, b state.Device) bool {
	x, y := routingOf(a), routingOf(b)
	return x.Mode == y.Mode && slices.Equal(x.Routes, y.Routes) && x.LocalIPv6 == y.LocalIPv6 &&
		(x.Mode != plan.Full || x.BlockLocalLAN == y.BlockLocalLAN)
}

// uploadPendingRouting sends the Route mode an older Client stored locally, once. Admin keeps a mode someone already
// set there; only its default (full, no routes) is replaced.
func (d *Daemon) uploadPendingRouting(ctx context.Context, at string, r state.Device) state.Device {
	if r.PendingRouting == nil {
		return r
	}
	if slices.Contains(r.Profile.ManagedSettings, plan.ManagedRouteMode) || r.Profile.RouteMode != plan.Full || len(r.Profile.Routes) > 0 {
		d.log().Info("using Admin route mode instead of local one", "network", r.NetworkName)
		r.PendingRouting = nil
		return r
	}
	got, err := d.adm().SetRouteMode(ctx, at, admin.Routing{RouteMode: r.PendingRouting.Mode, Routes: r.PendingRouting.Routes})
	var ae *admin.Error
	switch {
	case err == nil:
		r.Profile.RouteMode, r.Profile.Routes = got.RouteMode, got.Routes
	case errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusMethodNotAllowed):
		return r
	case errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Status != http.StatusTooManyRequests:
		d.log().Warn("Admin refused local route mode; using Admin's", "network", r.NetworkName, "err", err)
	default:
		return r
	}
	r.PendingRouting = nil
	return r
}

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

func (d *Daemon) observe(ctx context.Context, a *active) Health {
	h := a.sess.Health(ctx)
	if h.State == SessionConnected {
		_ = d.hold.stop(ctx) // logged, and tried again at the next check
		rt := routingOf(a.built)
		d.sess.Store(&sessionView{network: a.network, bridge: a.conn.Endpoint.Addr(), lanBlocked: rt.BlockLocalLAN && rt.Mode == plan.Full, h: h})
	}
	return h
}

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

func (d *Daemon) setMode(ctx context.Context, ref string, req ipc.ModeRequest) (ipc.NetworkInfo, error) {
	m, routes, localIPv6, block := req.Mode, req.Routes, req.LocalIPv6, req.BlockReconnecting
	if localIPv6 != "" && !localIPv6.Valid() {
		return ipc.NetworkInfo{}, fail(400, "local_ipv6 must be %q or %q", plan.BlockIPv6, plan.AllowIPv6)
	}
	if m == "" && localIPv6 == "" && block == nil {
		return ipc.NetworkInfo{}, fail(400, "mode must be %q or %q", plan.Full, plan.Subnet)
	}
	if m != "" && !m.Valid() {
		return ipc.NetworkInfo{}, fail(400, "mode must be %q or %q", plan.Full, plan.Subnet)
	}
	if m == "" && len(routes) > 0 {
		return ipc.NetworkInfo{}, fail(400, "mode is required when routes are given")
	}
	if m == plan.Full && len(routes) > 0 {
		return ipc.NetworkInfo{}, fail(400, "routes only apply in %s mode", plan.Subnet)
	}
	norm := make([]netip.Prefix, 0, len(routes))
	for _, s := range routes {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil || p.Addr().Is4In6():
			return ipc.NetworkInfo{}, fail(400, "routes: %q is not an IPv4 or IPv6 CIDR", s)
		case p.Addr().Is6() && p.Bits() == 0:
			return ipc.NetworkInfo{}, fail(400, "routes: %s would take all IPv6 traffic; use %s mode", s, plan.Full)
		}
		norm = append(norm, p.Masked())
	}
	if block != nil && !*block {
		d.lockInterruptingRebuild()
	} else {
		d.mu.Lock()
	}
	defer d.mu.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if r.Revoked {
		return ipc.NetworkInfo{}, errRevoked(r)
	}
	change := changeRouteMode
	switch {
	case m == "" && localIPv6 == "":
		change = changeBlockReconnecting
	case m == "" && block == nil:
		change = changeLocalIPv6
	case m == "" || localIPv6 != "" || block != nil:
		change = changeRouting
	}
	wanted := func(r state.Device) (state.Routing, admin.Routing) {
		cur := routingOf(r)
		want := admin.Routing{RouteMode: m, Routes: norm, LocalIPv6: localIPv6, BlockReconnecting: block}
		if m == "" {
			want.RouteMode, want.Routes = cur.Mode, cur.Routes
		}
		if sameRoutes(want.Routes, cur.Routes) {
			want.Routes = cur.Routes // a reordered list is not a change
		}
		return cur, want
	}
	cur, want := wanted(r)
	// The update stream may have missed a lifted lock, and nothing polls a Network that is not active.
	if (d.active == nil || d.active.network != r.NetworkID) && managedChangeError(r, want) != nil {
		if r, err = d.refreshProfile(ctx, r); err != nil {
			return ipc.NetworkInfo{}, err
		}
		cur, want = wanted(r)
	}
	before := r
	if err := managedChangeError(r, want); err != nil {
		return ipc.NetworkInfo{}, err
	}
	at, err := d.accessLocked(ctx, &r)
	if err != nil {
		if rerr := refused(&r, err); rerr != nil {
			return ipc.NetworkInfo{}, rerr
		}
		return ipc.NetworkInfo{}, d.routingErr(change, err)
	}
	pctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	got, err := d.adm().SetRouteMode(pctx, at, want)
	if err != nil {
		if admin.IsCode(err, "setting_managed") {
			return ipc.NetworkInfo{}, d.applyNewPolicyAndExplainLocked(pctx, r, at, want)
		}
		if rerr := d.refusedCall(ctx, &r, err); rerr != nil {
			return ipc.NetworkInfo{}, rerr
		}
		return ipc.NetworkInfo{}, d.routingErr(change, err)
	}
	r.Profile.RouteMode, r.Profile.Routes = got.RouteMode, got.Routes
	r.Profile.LocalIPv6 = cmp.Or(got.LocalIPv6, localIPv6, cur.LocalIPv6, plan.BlockIPv6)
	// An Admin that predates the setting leaves it out of its reply.
	r.Profile.BlockReconnecting = got.BlockReconnecting != nil && *got.BlockReconnecting
	r.PendingRouting = nil
	accepted(&r)
	if err := d.store.Save(r); err != nil {
		return ipc.NetworkInfo{}, err
	}
	if a := d.active; a != nil && a.network == r.NetworkID && !a.tearingDown {
		if d.droppedErr(r) != nil {
			d.waitUntilServedLocked(context.WithoutCancel(ctx), a, r)
		} else if sameSessionRouting(before, r) && (block != nil || (a.sess != nil && sameSessionRouting(a.built, r))) {
			d.applyBlockOnlyLocked(context.WithoutCancel(ctx), a, r)
		} else {
			d.keepClosedLocked(context.WithoutCancel(ctx), a, r)
			// The change is saved, so an interrupted rebuild is supervise's to finish.
			if err := d.rebuildLocked(ctx, a, r); err != nil && !errors.Is(err, errInterruptedBySetting) {
				return ipc.NetworkInfo{}, err
			}
		}
	}
	if block != nil && *block && !r.Profile.BlockReconnecting {
		return ipc.NetworkInfo{}, fail(http.StatusBadGateway, "Admin does not support blocking traffic while reconnecting")
	}
	return d.info(r), nil
}

type routingChange string

const (
	changeRouteMode         routingChange = "route mode"
	changeLocalIPv6         routingChange = "local IPv6 setting"
	changeBlockReconnecting routingChange = "blocking while reconnecting setting"
	changeRouting           routingChange = "routing settings"
)

// routingErr explains a failed change. The caller has ruled out that Admin refused the Device itself.
func (d *Daemon) routingErr(change routingChange, err error) error {
	var ae *admin.Error
	switch {
	case admin.IsUnauthorized(err):
		return fail(http.StatusBadGateway, "Admin did not accept the %s change; try again", change)
	case errors.As(err, &ae) && ae.Code == "client_update_required":
		return d.translateAdminErr(err)
	case errors.As(err, &ae) && ae.Status == http.StatusBadRequest && ae.Description != "":
		return fail(http.StatusBadRequest, "%s", ae.Description)
	case errors.As(err, &ae):
		return fail(http.StatusBadGateway, "Admin refused the %s change: %s", change, cmp.Or(ae.Description, ae.Code))
	}
	verb := "was"
	if change == changeRouting {
		verb = "were"
	}
	return fail(http.StatusServiceUnavailable, "cannot reach Admin, so the %s %s not changed; try again when you are online", change, verb)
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

func (d *Daemon) applyBlockOnlyLocked(ctx context.Context, a *active, r state.Device) {
	switch {
	case !routingOf(r).BlockReconnecting:
		_ = d.hold.stop(ctx) // logged, and tried again at the next check
	case a.sess == nil:
		d.keepClosedLocked(ctx, a, r)
	}
	if a.sess == nil {
		a.retryAt = time.Time{}
		a.checkNow()
	}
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

func (d *Daemon) setReconnecting(network string, on bool) {
	if !on {
		d.reconnecting.Store(nil)
		return
	}
	d.reconnecting.Store(&network)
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

// movedTo also counts going offline and back to the same network as a move.
func (a *active) movedTo(u Underlay) bool {
	if u == a.underlay {
		return false
	}
	a.underlay, a.underlayChangedAt = u, time.Now()
	return u != Underlay{}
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

func (d *Daemon) connectionOf(ctx context.Context, r state.Device) (state.Connection, error) {
	ep, err := d.resolveEndpoint(ctx, r.Profile.Endpoint)
	if err != nil {
		return state.Connection{}, err
	}
	r.Profile.Endpoint = ep
	return r.Connection()
}
