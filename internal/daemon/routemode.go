package daemon

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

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
