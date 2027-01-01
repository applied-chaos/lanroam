package daemon

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

const managedBy = "Managed by your organisation"

func managedChangeError(r state.Device, want admin.Routing) error {
	cur := routingOf(r)
	var locked []string
	for _, m := range r.Profile.ManagedSettings {
		switch {
		case m == plan.ManagedRouteMode && (want.RouteMode != cur.Mode || !sameRoutes(want.Routes, cur.Routes)):
			s := "route mode is " + string(cur.Mode)
			if len(cur.Routes) > 0 {
				rs := make([]string, len(cur.Routes))
				for i, p := range cur.Routes {
					rs[i] = p.String()
				}
				s += " (" + strings.Join(rs, ", ") + ")"
			}
			locked = append(locked, s)
		case m == plan.ManagedLocalIPv6 && want.LocalIPv6 != "" && want.LocalIPv6 != cur.LocalIPv6:
			locked = append(locked, "local IPv6 is "+string(cur.LocalIPv6))
		case m == plan.ManagedBlockReconnecting && want.BlockReconnecting != nil && *want.BlockReconnecting != cur.BlockReconnecting:
			on := "off"
			if cur.BlockReconnecting {
				on = "on"
			}
			locked = append(locked, "blocking while reconnecting is "+on)
		}
	}
	if locked == nil {
		return nil
	}
	return fail(http.StatusConflict, "%s: %s", managedBy, strings.Join(locked, "; "))
}

func sameRoutes(a, b []netip.Prefix) bool {
	sorted := func(ps []netip.Prefix) []netip.Prefix {
		return slices.SortedFunc(slices.Values(ps), netip.Prefix.Compare)
	}
	return slices.Equal(sorted(a), sorted(b))
}

func (d *Daemon) applyNewPolicyAndExplainLocked(ctx context.Context, r state.Device, at string, want admin.Routing) error {
	if a := d.active; a != nil && a.network == r.NetworkID {
		// Only supervise may save the Profile of a live session, or it would not see what changed.
		if prof, err := d.adm().Profile(ctx, at); err == nil {
			r.Profile = mergeProfile(r.Profile, prof)
			r.PendingRouting = nil
		}
		a.lastProfile, a.retryAt = time.Time{}, time.Time{}
		select {
		case a.wake <- struct{}{}:
		default:
		}
	} else if fresh, err := d.refreshProfile(ctx, r); err == nil {
		r = fresh
	}
	if err := managedChangeError(r, want); err != nil {
		return err
	}
	return fail(http.StatusConflict, "%s, so the setting was not changed", managedBy)
}
