package windows

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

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
		full   plan.FullIPv6
		wanted []netip.Prefix // Subnet mode's
		router netip.Addr     // LAN router wanted goes through; invalid while they wait
		// release ends the block on the physical network's IPv6, nil when there is none.
		release func()
		until   time.Time // how long to wait for the LAN's router before opening local IPv6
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
	if err := s.b.System.Prepare(ctx, AdapterConfig{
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
	if err := errors.Join(s.followIPv6()); err != nil {
		return err
	}
	return s.keepLocalLANBlocked()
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
	s.v6.wanted = p.IPv6
	if p.Covers(s.endpoint) {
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
	filter, rest := s.followIPv6()
	if filter != nil {
		h.State, h.Reason = daemon.SessionLost, filter.Error()
		return h
	}
	if rest != nil {
		s.b.log().Warn("cannot update IPv6 routes", "err", rest)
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
	if !s.v6.router.IsValid() {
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
	if router := s.v6.full.Router(); router.IsValid() {
		for _, d := range plan.IPv6Default {
			add(Route{Dest: netip.MustParsePrefix(d.Dest), Gateway: router})
		}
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
