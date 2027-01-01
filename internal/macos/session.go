package macos

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

type session struct {
	// localDNS: Full mode and the LAN has given no DNS server.
	localDNS         bool
	appliedDNSScript string
	b                *Backend
	spec             daemon.Spec
	cfg              PlaneConfig
	mtu              int
	plane            Plane
	lease            plan.Lease
	routes           []plan.Route
	pin              *endpointPin // nil when the Bridge needs none
	shared           sharedSubnet
	routerMAC        string       // of the home router, when routes reach it by routerStandIn
	contest          plan.Contest // home LAN routes we remove
	contested        bool
	lastHealthy      networkSnapshot
	restores         plan.Repairs
	pf               pfRef
	filterID         uint64 // journal entry of the packet filter rules
	visited          struct {
		contest plan.Contest
		warned  bool
		removed map[plan.SystemRoute]uint64 // journal entries
	}
	primary struct {
		journalID uint64
		script    string
	}
	v6 struct {
		addr          string
		routes        bool
		routeIDs      []uint64
		pinnedRouter  string
		defaultRouter string
		prefixes      []netip.Prefix
		subnetRouter  string
		blockIDs      map[netip.Prefix]uint64
	}
}

// endpointPin is the Bridge's own route by the physical gateway.
type endpointPin struct {
	plan.Route
	id uint64 // journal entry
}

func newSession(b *Backend, spec daemon.Spec) *session {
	c := spec.Conn
	return &session{b: b, spec: spec, mtu: c.MTU - vxlan.Overhead, cfg: PlaneConfig{
		FrameInterface: peerIface, Endpoint: c.Endpoint, Local: c.Device, Remote: c.Bridge,
		PrivateKey: c.PrivateKey.String(), PeerPublicKey: c.BridgeKey.String(), PresharedKey: c.PSK.String(), Keepalive: c.Keepalive,
		MAC: vxlan.MAC(spec.MACSeed),
	}}
}

func (s *session) Health(ctx context.Context) daemon.Health {
	h := daemon.Health{State: daemon.SessionConnected, IPv6: s.v6.addr, Routes: s.installedRoutes(), LocalDNS: s.localDNS}
	h.RxBytes, h.TxBytes = s.plane.Stats()
	routes := s.routeTable(ctx)
	if s.repin(ctx, routes) {
		routes = s.routeTable(ctx)
	}
	if s.takeRouterAddress(ctx, routes) {
		routes = s.routeTable(ctx)
	}
	if s.dropVisitedRoutes(ctx, routes) {
		routes = s.routeTable(ctx)
		if s.repin(ctx, routes) { // one of them may have led to the Bridge
			routes = s.routeTable(ctx)
		}
	}
	s.repin6(ctx)
	s.dropHomeRoutes(ctx, routes)
	if s.plane.SourceAddressStale() {
		s.b.log().Info("local address changed; reconnecting WireGuard socket")
		if err := s.plane.Reconnect(); err != nil {
			s.b.log().Warn("WireGuard socket reconnect failed", "err", err)
		}
	}
	age, ok := s.plane.HandshakeAge()
	h.HandshakeAge = age
	ifs := s.interfaces(ctx)
	// configd drops the ad-hoc DHCP on network changes, taking our address and every route through it.
	if reason := s.droppedReason(ctx, ifs); reason != "" {
		if err := s.restore(ctx, snapshotOf(routes, ifs), reason); err != nil {
			h.State, h.Reason = daemon.SessionLost, fmt.Sprintf("%s: %v", reason, err)
			return h
		}
		routes = s.routeTable(ctx)
	}
	lease, reason := s.lostReason(ctx, routes)
	if reason != "" {
		h.State, h.Reason = daemon.SessionLost, reason
		return h
	}
	s.lastHealthy = snapshotOf(routes, ifs)
	if err := s.applyFilter(ctx); err != nil {
		h.State, h.Reason = daemon.SessionLost, err.Error()
		return h
	}
	// Without a gateway, such a route may be how a new network reaches its own.
	if gw := PhysicalGateway(routes); s.spec.Mode == plan.Subnet && gw.IsValid() {
		if err := s.removeShadowedRoutes(ctx, routes, gw); err != nil {
			h.State, h.Reason = daemon.SessionLost, err.Error()
			return h
		}
	}
	if !ok || age > daemon.HandshakeStaleAfter {
		h.State = daemon.SessionUnderlayDown
		return h
	}
	h.Lease = lease.Address.String()
	s.followDNS(ctx, lease)
	h.LocalDNS, h.RefusedDomain = s.localDNS, plan.RefusedDomain(s.spec.Mode, lease)
	open := s.openLocalIPv6()
	s.syncIPv6(ctx)
	if open != s.openLocalIPv6() {
		_ = s.applyFilter(ctx) // the next check reports the session lost
	}
	s.syncPrimary(ctx, routes)
	h.IPv6 = s.v6.addr
	_ = s.routeSubnet6(ctx)
	h.Routes = s.installedRoutes()
	if s.v6.subnetRouter == "" {
		h.PendingRoutes = s.v6.prefixes
	}
	pctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if rtt, err := s.plane.Ping(pctx); err == nil {
		h.Latency = &rtt
	}
	return h
}

func (s *session) lostReason(ctx context.Context, table []plan.SystemRoute) (plan.Lease, string) {
	lease, ok := s.currentLease(ctx)
	switch {
	case !ok:
		return lease, "no DHCP lease on " + hostIface
	case lease.Address != s.lease.Address:
		return lease, fmt.Sprintf("DHCP address changed from %s to %s", s.lease.Address, lease.Address)
	}
	if err := plan.CheckLease(lease.Subnet, s.spec.LANs); err != nil {
		return lease, err.Error()
	}
	if s.sharedChanged(ctx, table) {
		return lease, "the local network changed how it overlaps the home LAN"
	}
	if missing := s.missingRoutes(table); len(missing) > 0 {
		return lease, "routes missing from the table: " + strings.Join(missing, ", ")
	}
	if !s.v6Intact(ctx) {
		return lease, "IPv6 default routes no longer go through " + hostIface
	}
	return lease, ""
}

// ourRoutes are the IPv4 routes, the Bridge's first.
func (s *session) ourRoutes() []plan.Route {
	var rs []plan.Route
	if s.pin != nil {
		rs = append(rs, s.pin.Route)
	}
	return append(rs, s.routes...)
}

func (s *session) installedRoutes() []plan.Route {
	rs := s.ourRoutes()
	if s.v6.routes {
		if gw, err := netip.ParseAddr(s.v6.defaultRouter); err == nil {
			for _, r := range plan.IPv6Default {
				rs = append(rs, plan.Route{Dest: netip.MustParsePrefix(r.Dest), Via: plan.NextHop{Gateway: gw}})
			}
		}
	}
	if gw, err := netip.ParseAddr(s.v6.subnetRouter); err == nil {
		for _, p := range s.v6.prefixes {
			rs = append(rs, plan.Route{Dest: p, Via: plan.NextHop{Gateway: gw}})
		}
	}
	return rs
}

func (s *session) missingRoutes(table []plan.SystemRoute) []string {
	var missing []string
	if s.pin != nil {
		r := s.pin.Route
		if !slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == r.Dest }) {
			missing = append(missing, r.Dest.String())
		}
	}
	for _, r := range s.routes {
		if !slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == r.Dest && t.Interface == hostIface }) {
			missing = append(missing, r.Dest.String())
		}
	}
	return missing
}

func (s *session) v6Intact(ctx context.Context) bool {
	if !s.v6.routes {
		return true
	}
	for _, r := range plan.IPv6Default {
		if !s.tunnels6(ctx, r.Probe) {
			return false
		}
	}
	return true
}

func (s *session) tunnels6(ctx context.Context, addr string) bool {
	out, _ := s.tool(ctx, cmdRoute, "-n", "get", "-inet6", addr)
	return strings.Contains(out, "interface: "+hostIface)
}

func (s *session) Close() {
	if s.plane != nil {
		s.plane.Stop()
	}
}
