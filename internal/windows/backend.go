package windows

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dnsforward"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// ipv6Wait is how long Full mode holds IPv6 back for the LAN's router to appear. Without one, IPv6 stays on the local network.
const ipv6Wait = 5 * time.Second

// Backend is the Windows daemon.OS. New fills it with the production parts.
type Backend struct {
	System   System
	NewPlane func(PlaneConfig) (Plane, error)
	Sleep    func(context.Context, time.Duration) error
	Now      func() time.Time
	// After runs f once d has passed.
	After func(d time.Duration, f func())
	// Forward starts the DNS forwarder that Full mode sends every name to.
	Forward func([]netip.AddrPort, *dnsforward.Network) (Forwarder, error)
	Log     *slog.Logger

	held func() // ends the block Hold installed, nil when there is none
}

func (b *Backend) log() *slog.Logger {
	if b.Log != nil {
		return b.Log
	}
	return slog.Default()
}

// Forwarder is a running dnsforward.Server.
type Forwarder interface {
	Addr() netip.AddrPort
	SetNetwork(*dnsforward.Network)
	Done() <-chan struct{}
	Err() error
	Close()
}

// Connect brings a Network up: adapter, data plane, DHCP, routes, DNS and IPv6.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	s := &session{b: b, spec: spec, endpoint: spec.Conn.Endpoint.Addr().Unmap()}
	if err := s.establish(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

type session struct {
	// localDNS: Full mode and the LAN has given no DNS server.
	localDNS bool
	b        *Backend
	spec     daemon.Spec
	endpoint netip.Addr
	adapter  Adapter
	plane    Plane
	lease    plan.Lease
	routes   []Route // through the LAN
	path     Route   // the physical route the endpoint takes
	pinned   bool    // the endpoint has its own route along path
	planned  []netip.Prefix
	contest  plan.Contest
	shadowed map[Route]uint64 // journal entry of each route shadow removed
	unblock  func()           // ends the block on lookups, which lets allowed through
	allowed  []Pass
	dns      dnsState
	lan      struct {
		block   LANBlock
		release func()
	}
	v6 struct {
		addr   string
		wanted []netip.Prefix
		router netip.Addr // LAN router wanted goes through; invalid while they wait
		// release ends the block on the physical network's IPv6, nil when there is none; it is due at until.
		release func()
		until   time.Time
	}
}

func (s *session) record(kind opKind, args map[string]string) error {
	_, err := s.spec.Journal.Record(journal.Op{Kind: string(kind), Network: s.spec.Network, Args: args})
	return err
}

func (s *session) establish(ctx context.Context) error {
	c := s.spec.Conn
	s.spec.Report("starting the tunnel")
	var err error
	if s.adapter, err = s.b.System.Adapter(); err != nil {
		return err
	}
	if err := s.record(opAdapter, map[string]string{"guid": s.adapter.GUID}); err != nil {
		return err
	}
	mac := vxlan.MAC(s.spec.MACSeed)
	if err := s.b.System.Prepare(AdapterConfig{
		GUID: s.adapter.GUID, MAC: mac, MTU: c.MTU - vxlan.Overhead, NoGeneralDNS: s.spec.Mode != plan.Full,
	}); err != nil {
		return fmt.Errorf("prepare the network adapter: %w", err)
	}
	table, err := s.b.System.Routes()
	if err != nil {
		return err
	}
	var ok bool
	if s.path, ok = s.physicalPath(table); !ok {
		return fmt.Errorf("no route to the bridge endpoint %s", s.endpoint)
	}
	if s.plane, err = s.b.NewPlane(PlaneConfig{
		Adapter: s.adapter.GUID, Endpoint: c.Endpoint, Local: c.Device, Remote: c.Bridge,
		PrivateKey: c.PrivateKey, PeerPublicKey: c.BridgeKey, PresharedKey: c.PSK, Keepalive: c.Keepalive, MTU: c.MTU, MAC: mac,
	}); err != nil {
		return err
	}
	if err := s.plane.Start(); err != nil {
		return err
	}
	if err := s.bind(); err != nil {
		return err
	}
	s.b.log().Info("adapter configured", "adapter", s.adapter.Name, "driver", describeDriver(s.adapter.Driver), "mtu", c.MTU-vxlan.Overhead, "endpoint", c.Endpoint)
	s.spec.Report("waiting for the WireGuard handshake")
	if err := s.waitFor(ctx, 10*time.Second, func() bool { _, ok := s.plane.HandshakeAge(); return ok }); err != nil {
		return fmt.Errorf("%w within 10s: %w", daemon.ErrNoHandshake, err)
	}

	s.spec.Report("getting an address from the home LAN")
	if s.spec.Mode == plan.Full {
		// Before the lease: Windows looks for the LAN's domain on every network as soon as it learns its name.
		if err := s.holdNames(nil); err != nil {
			return fmt.Errorf("keep DNS on the LAN: %w", err)
		}
	}
	if err := s.plane.SetLink(true); err != nil {
		return err
	}
	if err := s.waitFor(ctx, 30*time.Second, func() bool {
		s.lease, ok = s.b.System.Lease(s.adapter.GUID)
		return ok
	}); err != nil {
		return fmt.Errorf("no DHCP lease from the LAN within 30s: %w", err)
	}
	s.b.log().Info("DHCP lease acquired", "address", s.lease.Address, "router", s.lease.Router)

	s.spec.Report("setting up routes and DNS")
	if err := s.holdIPv6(); err != nil {
		return err
	}
	if err := s.applyLease(); err != nil {
		return err
	}
	s.v6.addr = s.address6()
	router := s.desiredRouter6()
	if err := s.keepIPv6Blocked(router); err != nil {
		return err
	}
	if err := s.followIPv6(router); err != nil {
		return err
	}
	return s.keepLocalLANBlocked()
}

func (s *session) blockLocalIPv6() bool {
	return s.spec.Mode == plan.Full && s.spec.LocalIPv6 != plan.AllowIPv6
}

func (s *session) holdIPv6() error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	if s.blockLocalIPv6() {
		release, err := s.b.System.BlockIPv6(s.adapter.GUID, s.endpoint)
		if err != nil {
			return fmt.Errorf("block local IPv6: %w", err)
		}
		s.v6.release = release
		return nil
	}
	table, err := s.b.System.Routes()
	if err != nil {
		return err
	}
	public := netip.MustParseAddr(plan.IPv6Default[0].Probe)
	if !slices.ContainsFunc(table, func(r Route) bool { return r.Iface != s.adapter.GUID && r.Dest.Contains(public) }) {
		return nil
	}
	if s.v6.release, err = s.b.System.BlockIPv6(s.adapter.GUID, s.endpoint); err != nil {
		return fmt.Errorf("hold IPv6 back: %w", err)
	}
	s.v6.until = s.b.Now().Add(ipv6Wait)
	return nil
}

func (s *session) releaseIPv6() {
	if s.v6.release != nil {
		s.v6.release()
		s.v6.release = nil
	}
}

// keepIPv6Blocked blocks local IPv6 where the user wants that, and beside the home LAN's IPv6 whatever they want: routes
// alone lose to more specific ones that the local network advertises.
func (s *session) keepIPv6Blocked(router netip.Addr) error {
	if s.spec.Mode != plan.Full || s.v6.release != nil || (!s.blockLocalIPv6() && !router.IsValid()) {
		return nil
	}
	release, err := s.b.System.BlockIPv6(s.adapter.GUID, s.endpoint)
	if err != nil {
		return fmt.Errorf("block local IPv6: %w", err)
	}
	s.v6.release = release
	return nil
}

func (s *session) followIPv6(router netip.Addr) error {
	if err := s.route6(router); err != nil {
		return err
	}
	if s.v6.release == nil || s.v6.router.IsValid() || s.blockLocalIPv6() {
		return nil
	}
	if !s.b.Now().Before(s.v6.until) {
		s.b.log().Info("no IPv6 router on LAN; IPv6 internet stays on local network")
		s.releaseIPv6()
	}
	return nil
}

const pollInterval = 250 * time.Millisecond

func (s *session) waitFor(ctx context.Context, limit time.Duration, ok func() bool) error {
	for range int(limit / pollInterval) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok() {
			return nil
		}
		if err := s.b.Sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
	return errors.New("timed out")
}

func (s *session) applyLease() error {
	p, err := plan.Make(plan.Input{Mode: s.spec.Mode, Routes: s.spec.Routes, LANs: s.spec.LANs, Lease: s.lease, HostInterface: s.adapter.GUID})
	if err != nil {
		return err
	}
	for _, r := range p.Routes {
		s.planned = append(s.planned, r.Dest)
	}
	if s.v6.wanted = p.IPv6; s.spec.Mode == plan.Full {
		for _, r := range plan.IPv6Default {
			s.v6.wanted = append(s.v6.wanted, netip.MustParsePrefix(r.Dest))
		}
	}
	if s.covered(s.planned) {
		if err := s.pin(); err != nil {
			return err
		}
	}
	if err := s.shadow(true); err != nil {
		return err
	}
	for _, r := range p.Routes {
		ro := Route{Dest: r.Dest, Iface: s.adapter.GUID, Gateway: r.Via.Gateway}
		// Windows added the LAN's own route with the address; resetting the adapter removes it.
		if ro.Gateway.IsValid() {
			if err := s.addRoute(ro); err != nil {
				return err
			}
		}
		s.routes = append(s.routes, ro)
	}
	s.localDNS = s.spec.Mode == plan.Full && p.DNS == nil
	if p.DNS == nil {
		if s.localDNS {
			return s.holdNames(s.b.nameservers())
		}
		return nil
	}
	return s.applyDNS(*p.DNS)
}

// addRoute journals and adds r. A route that was there before us is used but never journalled, so never deleted.
func (s *session) addRoute(r Route) error {
	table, err := s.b.System.Routes()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(table, r.same) {
		return nil
	}
	if err := s.record(opRoute, routeArgs(r)); err != nil {
		return err
	}
	if err := s.b.System.AddRoute(r); err != nil {
		return fmt.Errorf("route %s: %w", r.Dest, err)
	}
	return nil
}

// shadow removes routes that would pull home LAN traffic onto the physical network. Without a known physical path it
// only fails if there are any, as one may be how a new network reaches its gateway.
func (s *session) shadow(pathKnown bool) error {
	table, err := s.b.System.Routes()
	if err != nil {
		return fmt.Errorf("read the routing table: %w", err)
	}
	keep := []netip.Addr{s.endpoint}
	if s.path.Gateway.IsValid() {
		keep = append(keep, s.path.Gateway)
	}
	left := systemRoutes(table)
	for _, r := range plan.Shadow(s.lease.Subnet, s.adapter.GUID, keep, left) {
		if !pathKnown {
			return fmt.Errorf("%s competes with the home LAN, and the physical network has no route to the bridge", r.Dest)
		}
		if !s.contest.Removable(r, s.b.Now()) {
			return fmt.Errorf("another program keeps adding the route %s", r.Dest)
		}
		i := slices.IndexFunc(table, Route{Dest: r.Dest, Iface: r.Interface, Gateway: r.Gateway}.same)
		if err := s.shadowRoute(table[i]); err != nil {
			return fmt.Errorf("shadow %s: %w", r.Dest, err)
		}
		left = slices.DeleteFunc(left, func(l plan.SystemRoute) bool { return l == r })
	}
	for _, d := range plan.HomeHalves(s.lease.Subnet, s.adapter.GUID, left) {
		if err := s.addRoute(Route{Dest: d, Iface: s.adapter.GUID}); err != nil {
			return err
		}
	}
	return nil
}

// shadowRoute removes r, keeping one journal entry for it however often it comes back. The newest entry is the one
// kept, so undo still restores the routes r needs before r.
func (s *session) shadowRoute(r Route) error {
	j := s.spec.Journal
	id, err := j.Record(journal.Op{Kind: string(opShadow), Network: s.spec.Network, Args: routeArgs(r)})
	if err != nil {
		return err
	}
	if existed, err := s.b.System.DeleteRoute(r); err != nil {
		return err
	} else if !existed {
		return j.Complete(id)
	}
	old, again := s.shadowed[r]
	if s.shadowed == nil {
		s.shadowed = map[Route]uint64{}
	}
	s.shadowed[r] = id
	if again {
		return j.Complete(old)
	}
	return nil
}

func systemRoutes(table []Route) []plan.SystemRoute {
	out := make([]plan.SystemRoute, len(table))
	for i, r := range table {
		out[i] = plan.SystemRoute{Dest: r.Dest, Interface: r.Iface, Gateway: r.Gateway, Metric: r.Metric + r.IfaceMetric}
	}
	return out
}

func (s *session) physicalPath(table []Route) (Route, bool) {
	r, ok := plan.PhysicalPath(systemRoutes(table), s.endpoint, func(iface string) bool { return iface == s.adapter.GUID })
	return Route{Dest: netip.PrefixFrom(s.endpoint, s.endpoint.BitLen()), Iface: r.Interface, Gateway: r.Gateway}, ok
}

func (s *session) covered(ps []netip.Prefix) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(s.endpoint) })
}

// pin gives the endpoint its own route along the physical path, which the routes through the LAN would otherwise swallow.
func (s *session) pin() error {
	if s.pinned || s.endpoint.IsLoopback() {
		return nil
	}
	if err := s.addRoute(s.path); err != nil {
		return err
	}
	s.pinned = true
	return nil
}

// bind holds the WireGuard socket to the physical interface, so it cannot loop into the tunnel even with the pin gone.
func (s *session) bind() error {
	if s.endpoint.IsLoopback() {
		return nil
	}
	i, err := s.b.System.Index(s.path.Iface)
	if err != nil {
		return err
	}
	return s.plane.Rebind(i)
}

// repin follows the physical path when the underlay changes, and restores the pin when something removed it.
// It reports whether that path is known.
func (s *session) repin(table []Route) bool {
	path, ok := s.physicalPath(table)
	if !ok {
		return false
	}
	moved := !path.same(s.path)
	if moved {
		s.b.log().Info("route to bridge moved", "from", s.path.Gateway, "to", path.Gateway)
	}
	if s.pinned && (moved || !slices.ContainsFunc(table, path.same)) {
		if moved {
			if _, err := s.b.System.DeleteRoute(s.path); err != nil {
				s.b.log().Warn("cannot remove old route to bridge", "err", err)
			}
		}
		if err := s.addRoute(path); err != nil {
			s.b.log().Warn("cannot add route to bridge", "err", err)
			return false
		}
	}
	s.path = path
	if moved {
		if err := s.bind(); err != nil {
			s.b.log().Warn("cannot rebind WireGuard socket", "err", err)
		}
	}
	return true
}

// address6 is our stable IPv6 address on the LAN, public before unique-local, or "".
func (s *session) address6() string {
	as, _ := s.b.System.Addresses(s.adapter.GUID)
	var local string
	for _, a := range as {
		ip := a.Prefix.Addr()
		if !ip.Is6() || !a.Preferred || a.Temporary || !ip.IsGlobalUnicast() {
			continue
		}
		if !ip.IsPrivate() {
			return ip.String()
		}
		local = ip.String()
	}
	return local
}

func (s *session) desiredRouter6() netip.Addr {
	if len(s.v6.wanted) == 0 {
		return netip.Addr{}
	}
	router, ok := s.plane.Router6()
	public, err := netip.ParseAddr(s.v6.addr)
	if !ok || err != nil || (s.spec.Mode == plan.Full && public.IsPrivate()) {
		return netip.Addr{}
	}
	return router
}

func (s *session) route6(router netip.Addr) error {
	if len(s.v6.wanted) == 0 {
		return nil
	}
	if router == s.v6.router {
		return nil
	}
	if router.IsValid() && s.covered(s.v6.wanted) {
		if err := s.pin(); err != nil {
			return err
		}
	}
	for _, p := range s.v6.wanted {
		if s.v6.router.IsValid() {
			if _, err := s.b.System.DeleteRoute(Route{Dest: p, Iface: s.adapter.GUID, Gateway: s.v6.router}); err != nil {
				return err
			}
		}
		if router.IsValid() {
			if err := s.addRoute(Route{Dest: p, Iface: s.adapter.GUID, Gateway: router}); err != nil {
				return err
			}
		}
	}
	s.b.log().Info("IPv6 router changed", "from", s.v6.router, "to", router)
	s.v6.router = router
	return nil
}

const pingTimeout = time.Second

// Health checks the session and repairs what it can: it re-pins the endpoint and rebinds the socket after a network change.
func (s *session) Health(ctx context.Context) daemon.Health {
	h := daemon.Health{State: daemon.SessionConnected, Lease: s.lease.Address.String(), LocalDNS: s.localDNS}
	h.RxBytes, h.TxBytes = s.plane.Stats()
	age, ok := s.plane.HandshakeAge()
	h.HandshakeAge = age
	table, err := s.b.System.Routes()
	pathKnown := false
	if err != nil {
		s.b.log().Warn("cannot read routing table", "err", err)
	} else {
		pathKnown = s.repin(table)
	}
	if h.Reason = s.lostReason(table, err == nil); h.Reason != "" {
		h.State = daemon.SessionLost
		return h
	}
	if err := s.shadow(pathKnown); err != nil {
		h.State, h.Reason = daemon.SessionLost, err.Error()
		return h
	}
	s.v6.addr = s.address6()
	router := s.desiredRouter6()
	if err := s.keepIPv6Blocked(router); err != nil {
		h.State, h.Reason = daemon.SessionLost, err.Error()
		return h
	}
	if err := s.followIPv6(router); err != nil {
		s.b.log().Warn("cannot update IPv6 routes", "err", err)
	}
	s.followDNS()
	s.updateDNS()
	if s.localDNS {
		if err := s.holdNames(s.b.nameservers()); err != nil {
			s.b.log().Warn("cannot follow the local DNS servers; lookups to new ones stay blocked", "err", err)
		}
	}
	if err := s.keepLocalLANBlocked(); err != nil {
		h.State, h.Reason = daemon.SessionLost, err.Error()
		return h
	}
	h.LocalDNS, h.RefusedDomain = s.localDNS, plan.RefusedDomain(s.spec.Mode, s.lease)
	h.IPv6, h.Routes = s.v6.addr, s.installedRoutes()
	if !s.v6.router.IsValid() && s.spec.Mode != plan.Full {
		h.PendingRoutes = s.v6.wanted
	}
	if !ok || age > daemon.HandshakeStaleAfter {
		h.State = daemon.SessionUnderlayDown
		// After sleep the keys have expired, and nothing else may be sending.
		if err := s.bind(); err != nil {
			s.b.log().Warn("cannot restart WireGuard handshake", "err", err)
		}
		return h
	}
	pctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if rtt, err := s.plane.Ping(pctx); err == nil {
		h.Latency = &rtt
	}
	return h
}

// lostReason says what no longer matches the session as established, or "" when it still matches.
func (s *session) lostReason(table []Route, haveTable bool) string {
	if err := s.plane.Err(); err != nil {
		return fmt.Sprintf("the network adapter failed: %v", err)
	}
	if a, err := s.b.System.Adapter(); err != nil {
		return err.Error()
	} else if a.GUID != s.adapter.GUID {
		return "the LANRoam network adapter was replaced"
	}
	lease, ok := s.b.System.Lease(s.adapter.GUID)
	if ok {
		if err := plan.CheckLease(lease.Subnet, s.spec.LANs); err != nil {
			return err.Error()
		}
	}
	if ok && lease.Address == s.lease.Address {
		s.lease = lease
	}
	switch {
	case !ok:
		return "no DHCP lease on " + s.adapter.Name
	case lease.Address != s.lease.Address:
		return fmt.Sprintf("DHCP address changed from %s to %s", s.lease.Address, lease.Address)
	case !haveTable:
		return ""
	}
	var missing []string
	for _, r := range s.routes {
		if !slices.ContainsFunc(table, r.same) {
			missing = append(missing, r.Dest.String())
		}
	}
	if len(missing) > 0 {
		return "routes missing from the table: " + strings.Join(missing, ", ")
	}
	return ""
}

// installedRoutes is every route this session uses, the endpoint pin first.
func (s *session) installedRoutes() []plan.Route {
	var rs []plan.Route
	add := func(r Route) {
		via := plan.NextHop{Gateway: r.Gateway}
		if !r.Gateway.IsValid() {
			via.Interface = s.adapter.Name
		}
		rs = append(rs, plan.Route{Dest: r.Dest, Via: via})
	}
	if s.pinned {
		add(s.path)
	}
	for _, r := range s.routes {
		add(r)
	}
	if s.v6.router.IsValid() {
		for _, p := range s.v6.wanted {
			add(Route{Dest: p, Gateway: s.v6.router})
		}
	}
	return rs
}

// Close stops the data plane. The daemon replays the journal to undo the system changes.
func (s *session) Close() {
	s.stopDNS()
	if s.plane != nil {
		s.plane.Stop()
	}
	if s.unblock != nil {
		// The lease goes first, or Windows could ask the local network about the LAN's domain.
		if err := s.b.System.Reset(s.adapter.GUID); err != nil {
			s.b.log().Warn("cannot clear network adapter", "err", err)
		}
	}
	s.releaseDNS()
	s.releaseIPv6()
	s.releaseLocalLAN()
}

func (s *session) releaseDNS() {
	if s.unblock != nil {
		s.unblock()
		s.unblock = nil
	}
}
