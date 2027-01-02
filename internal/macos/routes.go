package macos

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// hop is where a route goes: a gateway, or failing that an interface.
type hop struct {
	gateway netip.Addr
	iface   string
	scope   string // only sockets bound to this interface use the route
}

// target is how route names a destination: -net does not match a host route.
func target(dest netip.Prefix, host bool) []string {
	if host {
		return []string{"-host", dest.Addr().String()}
	}
	return []string{"-net", dest.String()}
}

func (h hop) args() []string {
	args := []string{"-interface", h.iface}
	if h.gateway.IsValid() {
		args = []string{h.gateway.String()}
	}
	if h.scope != "" {
		args = append(args, "-ifscope", h.scope)
	}
	return args
}

func (s *session) removeShadowedRoutes(ctx context.Context, table []plan.SystemRoute, gateway netip.Addr) error {
	keep := []netip.Addr{s.cfg.Endpoint.Addr()}
	if gateway.IsValid() {
		keep = append(keep, gateway)
	}
	for _, sh := range plan.Shadow(s.lease.Subnet, hostIface, keep, table) {
		if sh.Interface == "lo0" {
			continue
		}
		if !s.visited.contest.Removable(sh, time.Now()) {
			return fmt.Errorf("another program keeps adding the route %s on %s", sh.Dest, sh.Interface)
		}
		if err := s.shadowRoute(ctx, sh); err != nil {
			return fmt.Errorf("shadow %s: %w", sh.Dest, err)
		}
	}
	return nil
}

// shadowRoute removes a route until disconnecting, keeping one journal entry for it however often it comes back.
func (s *session) shadowRoute(ctx context.Context, sh plan.SystemRoute) error {
	h := hop{gateway: sh.Gateway}
	args := map[string]string{"dest": sh.Dest.String()}
	if sh.Gateway.IsValid() {
		args["gateway"] = sh.Gateway.String()
	} else {
		args["interface"] = sh.Interface
		h.iface = sh.Interface
	}
	if sh.Host {
		args["type"] = "host"
	}
	if s.b.leaseOffers(ctx, sh.Interface, sh.Dest) {
		args["dhcp"] = sh.Interface
	}
	id, out, err := s.applyID(ctx, journal.Op{Kind: string(opShadow), Args: args}, command{name: cmdRoute, args: slices.Concat([]string{"-n", "delete"}, target(sh.Dest, sh.Host), h.args())})
	if strings.Contains(out, "not in table") && !slices.Contains(s.routeTable(ctx), sh) {
		return nil
	}
	if err != nil {
		return err
	}
	old, again := s.visited.removed[sh]
	if s.visited.removed == nil {
		s.visited.removed = map[plan.SystemRoute]uint64{}
	}
	s.visited.removed[sh] = id
	if again {
		return s.spec.Journal.Complete(old)
	}
	return nil
}

func (b *Backend) leaseOffers(ctx context.Context, iface string, dest netip.Prefix) bool {
	out, err := b.Runner.Run(ctx, "", cmdIpconfig, "getpacket", iface)
	return err == nil && offersRoute(out, dest)
}

func (s *session) addRoute(ctx context.Context, r plan.Route) error {
	_, err := s.addRouteID(ctx, r)
	return err
}

func (s *session) hopOf(r plan.Route) hop {
	switch {
	case !r.Via.Gateway.IsValid():
		return hop{iface: r.Via.Interface}
	case s.routerMAC != "" && r.Via.Gateway == s.lease.Router:
		return hop{gateway: routerStandIn}
	}
	return hop{gateway: r.Via.Gateway}
}

func (s *session) addRouteID(ctx context.Context, r plan.Route) (uint64, error) {
	h := s.hopOf(r)
	args := map[string]string{"dest": r.Dest.String()}
	if h.gateway.IsValid() {
		args["gateway"] = h.gateway.String()
	} else {
		args["interface"] = h.iface
	}
	id, out, err := s.applyID(ctx, journal.Op{Kind: string(opRoute), Args: args}, command{name: cmdRoute, args: append([]string{"-n", "add", "-net", args["dest"]}, h.args()...)})
	if err != nil && strings.Contains(out, "File exists") {
		// The kernel already added the connected subnet route for the feth.
		if slices.ContainsFunc(s.routeTable(ctx), func(t plan.SystemRoute) bool {
			return t.Dest == r.Dest && (t.Gateway == h.gateway && t.Gateway.IsValid() || t.Interface == h.iface)
		}) {
			return id, nil
		}
		return id, routeConflict(r.Dest, err)
	}
	return id, err
}

func (s *session) addScopedRoute(ctx context.Context, r plan.Route, scope string) error {
	h := hop{gateway: r.Via.Gateway, iface: r.Via.Interface, scope: scope}
	args := map[string]string{"dest": r.Dest.String(), "scope": scope}
	if h.gateway.IsValid() {
		args["gateway"] = h.gateway.String()
	} else {
		args["interface"] = h.iface
	}
	_, out, err := s.applyID(ctx, journal.Op{Kind: string(opRoute), Args: args}, command{name: cmdRoute, args: slices.Concat([]string{"-n", "add", "-net", args["dest"]}, h.args())})
	if strings.Contains(out, "File exists") {
		return nil
	}
	return err
}

func routeConflict(dest netip.Prefix, err error) error {
	return fmt.Errorf("another network already uses %s: %w", dest, err)
}

func (s *session) routeTable(ctx context.Context) []plan.SystemRoute {
	table, _ := readRoutes(ctx, s.b.Runner, "inet")
	return table
}

// pinnedEndpoints is the Bridge's address if it needs its own route: closer than any of ours, and by the physical network.
func (s *session) pinnedEndpoints(table []plan.SystemRoute) []netip.Addr {
	ep := s.cfg.Endpoint.Addr()
	// A socket bound to the local interface needs no route of its own.
	if !ep.Is4() || ep.IsLoopback() || s.shared.iface != "" || s.onLink(table, ep) {
		return nil
	}
	return []netip.Addr{ep}
}

// onLink reports whether the local network reaches a directly, by a closer route than ours. Such an address needs no pin,
// and cannot have one when it is the router: macOS refuses a route to an address by way of itself.
func (s *session) onLink(table []plan.SystemRoute, a netip.Addr) bool {
	ours := 1 // Full mode's halves of the internet
	for _, p := range append([]netip.Prefix{s.lease.Subnet}, s.spec.Routes...) {
		if p.Contains(a) {
			ours = max(ours, p.Bits())
		}
	}
	return slices.ContainsFunc(table, func(r plan.SystemRoute) bool {
		return !strings.HasPrefix(r.Interface, "feth") && !r.Gateway.IsValid() && r.Dest.Contains(a) && r.Dest.Bits() > ours
	})
}

// pinEndpoint gives the Bridge its own route by the physical gateway. Without a gateway there is nothing to pin it to.
func (s *session) pinEndpoint(ctx context.Context, table []plan.SystemRoute, gateway netip.Addr) error {
	eps := s.pinnedEndpoints(table)
	if len(eps) == 0 || !gateway.IsValid() {
		return nil
	}
	pin := plan.Route{Dest: netip.PrefixFrom(eps[0], 32), Via: plan.NextHop{Gateway: gateway}}
	id, err := s.addRouteID(ctx, pin)
	s.pin = &endpointPin{pin, id}
	if errors.Is(err, errRouteRefused) && eps[0] == gateway && s.lease.Subnet.Contains(gateway) {
		return routeConflict(s.lease.Subnet, err)
	}
	return err
}

func (s *session) unpinEndpoint(ctx context.Context, table []plan.SystemRoute) {
	pin := s.pin
	// The new network may have its own route to this address, which delete would take instead of a pin that has gone.
	if slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == pin.Dest && t.Gateway == pin.Via.Gateway }) {
		_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-net", pin.Dest.String(), pin.Via.Gateway.String())
	}
	_ = s.spec.Journal.Complete(pin.id)
	s.pin = nil
}

// repin keeps the Bridge's route right as the Mac moves between networks.
func (s *session) repin(ctx context.Context, table []plan.SystemRoute) (changed bool) {
	gw := PhysicalGateway(table)
	wanted := len(s.pinnedEndpoints(table)) > 0
	if wanted && !gw.IsValid() {
		return false
	}
	if pin := s.pin; pin != nil {
		present := slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == pin.Dest })
		if wanted && present && pin.Via.Gateway == gw {
			return false
		}
		s.b.log().Info("re-pinning the Bridge endpoint", "dest", pin.Dest, "from", pin.Via.Gateway, "to", gw, "direct", !wanted)
		s.unpinEndpoint(ctx, table)
		changed = true
	}
	if wanted {
		if err := s.pinEndpoint(ctx, table, gw); err != nil {
			s.b.log().Warn("cannot pin the Bridge endpoint", "err", err)
		}
		changed = true
	}
	return changed
}
