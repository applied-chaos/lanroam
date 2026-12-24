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
	b      *Backend
	spec   daemon.Spec
	cfg    PlaneConfig
	mtu    int
	plane  Plane
	lease  plan.Lease
	routes []plan.Route // routes we added
	pins   []plan.Route // endpoint routes via the physical gateway
	pinned netip.Addr   // gateway the endpoint is pinned to
	v6     struct {
		addr     string
		routes   bool
		pinGW    string // physical IPv6 router the endpoint is pinned to
		router   string // LAN IPv6 router the defaults go through
		prefixes []netip.Prefix
		subnetGW string // LAN IPv6 router the prefixes go through; "" while they wait for one
	}
}

func newSession(b *Backend, spec daemon.Spec) *session {
	c := spec.Conn
	return &session{b: b, spec: spec, mtu: c.MTU - vxlan.Overhead, cfg: PlaneConfig{
		FrameInterface: peerIface, Endpoint: c.Endpoint, Local: c.Device, Remote: c.Bridge,
		PrivateKey: c.PrivateKey.String(), PeerPublicKey: c.BridgeKey.String(), PresharedKey: c.PSK.String(), Keepalive: c.Keepalive,
		MAC: vxlan.MAC(spec.MACSeed),
	}}
}

// Health checks the session and repairs what it can: it re-pins the endpoint after a gateway change and rebinds the socket after an address change.
func (s *session) Health(ctx context.Context) daemon.Health {
	h := daemon.Health{State: daemon.SessionConnected, IPv6: s.v6.addr, Routes: s.installedRoutes()}
	h.RxBytes, h.TxBytes = s.plane.Stats()
	routes := s.routeTable(ctx)
	if s.repin(ctx, routes) {
		routes = s.routeTable(ctx)
	}
	s.repin6(ctx)
	if s.plane.SourceAddressStale() {
		s.b.log().Info("local address changed; reconnecting WireGuard socket")
		if err := s.plane.Reconnect(); err != nil {
			s.b.log().Warn("WireGuard socket reconnect failed", "err", err)
		}
	}
	age, ok := s.plane.HandshakeAge()
	h.HandshakeAge = age
	// configd drops the ad-hoc DHCP on network changes, taking our address and every route through it.
	lease, reason := s.lostReason(ctx, routes)
	if reason != "" {
		h.State, h.Reason = daemon.SessionLost, reason
		return h
	}
	if !ok || age > daemon.HandshakeStaleAfter {
		h.State = daemon.SessionUnderlayDown
		return h
	}
	h.Lease = lease.Address.String()
	if GlobalIPv6("inet6 "+s.v6.addr) == "" {
		_, _ = s.routeIPv6(ctx)
		h.IPv6 = s.v6.addr
	}
	_ = s.routeSubnet6(ctx)
	h.Routes = s.installedRoutes()
	if s.v6.subnetGW == "" {
		h.PendingRoutes = s.v6.prefixes
	}
	pctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if rtt, err := s.plane.Ping(pctx); err == nil {
		h.Latency = &rtt
	}
	return h
}

// lostReason says what no longer matches the session as established, or "" when the session still matches.
func (s *session) lostReason(ctx context.Context, table []plan.SystemRoute) (plan.Lease, string) {
	lease, ok := s.currentLease(ctx)
	switch {
	case !ok:
		return lease, "no DHCP lease on " + hostIface
	case lease.Address != s.lease.Address:
		return lease, fmt.Sprintf("DHCP address changed from %s to %s", s.lease.Address, lease.Address)
	}
	if missing := s.missingRoutes(table); len(missing) > 0 {
		return lease, "routes missing from the table: " + strings.Join(missing, ", ")
	}
	if !s.v6Intact(ctx) {
		return lease, "IPv6 default routes no longer go through " + hostIface
	}
	return lease, ""
}

// installedRoutes is every route this session added, endpoint pins first.
func (s *session) installedRoutes() []plan.Route {
	rs := append(slices.Clone(s.pins), s.routes...)
	if s.v6.routes {
		if gw, err := netip.ParseAddr(s.v6.router); err == nil {
			for _, r := range plan.IPv6Default {
				rs = append(rs, plan.Route{Dest: netip.MustParsePrefix(r.Dest), Via: plan.NextHop{Gateway: gw}})
			}
		}
	}
	if gw, err := netip.ParseAddr(s.v6.subnetGW); err == nil {
		for _, p := range s.v6.prefixes {
			rs = append(rs, plan.Route{Dest: p, Via: plan.NextHop{Gateway: gw}})
		}
	}
	return rs
}

func (s *session) missingRoutes(table []plan.SystemRoute) []string {
	var missing []string
	for _, r := range append(slices.Clone(s.pins), s.routes...) {
		if !slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == r.Dest }) {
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
		out, _ := s.tool(ctx, cmdRoute, "-n", "get", "-inet6", r.Probe)
		if !strings.Contains(out, "interface: "+hostIface) {
			return false
		}
	}
	return true
}

// Close stops the data plane. The daemon replays the journal to undo the system changes.
func (s *session) Close() {
	if s.plane != nil {
		s.plane.Stop()
	}
}
