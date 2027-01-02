package macos

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func (s *session) establish(ctx context.Context) error {
	s.spec.Report("starting the tunnel")
	existing, err := s.tool(ctx, cmdIfconfig, "-l")
	if err != nil {
		return err
	}
	for _, name := range []string{hostIface, peerIface} {
		if slices.Contains(strings.Fields(existing), name) {
			return fmt.Errorf("interface %s already exists and was not created by lanroam; remove it first", name)
		}
		if err := s.apply(ctx, journal.Op{Kind: string(opFeth), Args: map[string]string{"name": name}}, command{name: cmdIfconfig, args: []string{name, "create"}}); err != nil {
			return err
		}
	}
	mtu := fmt.Sprint(s.mtu)
	for _, args := range [][]string{
		// Before peer: macOS DHCP keeps the hardware address the interface has when the pair is joined.
		{hostIface, "lladdr", s.cfg.MAC.String(), "mtu", mtu, "up"},
		{hostIface, "peer", peerIface},
		{peerIface, "mtu", mtu, "up"},
	} {
		if _, err := s.tool(ctx, cmdIfconfig, args...); err != nil {
			return err
		}
	}
	s.b.log().Info("interface configured", "iface", hostIface, "mtu", s.mtu, "endpoint", s.cfg.Endpoint)

	pl, err := s.b.NewPlane(s.cfg)
	if err != nil {
		return err
	}
	s.plane = pl
	if err := pl.Start(); err != nil {
		return err
	}
	s.spec.Report("waiting for the WireGuard handshake")
	if err := s.waitFor(ctx, 10, func() bool { _, ok := pl.HandshakeAge(); return ok }); err != nil {
		return fmt.Errorf("%w within 10s: %w", daemon.ErrNoHandshake, err)
	}

	s.spec.Report("getting an address from the home LAN")
	if err := s.apply(ctx, journal.Op{Kind: string(opDHCP), Args: map[string]string{"interface": hostIface}}, command{name: cmdIpconfig, args: []string{"set", hostIface, "DHCP"}}); err != nil {
		return err
	}
	if err := s.waitFor(ctx, 30, func() bool { l, ok := s.currentLease(ctx); s.lease = l; return ok }); err != nil {
		return fmt.Errorf("no DHCP lease from the LAN within 30s: %w", err)
	}
	s.b.log().Info("DHCP lease acquired", "address", s.lease.Address, "router", s.lease.Router)

	s.spec.Report("setting up routes and DNS")
	table, err := readRoutes(ctx, s.b.Runner, "inet")
	if err != nil {
		return err
	}
	gateway := PhysicalGateway(table)
	s.shared, _ = s.findShared(ctx, table)
	p, err := plan.Make(plan.Input{
		Mode: s.spec.Mode, Routes: s.spec.Routes, LANs: s.spec.LANs, Lease: s.lease, HostInterface: hostIface,
	})
	if err != nil {
		return err
	}
	if !gateway.IsValid() && slices.ContainsFunc(s.pinnedEndpoints(table), p.Covers) {
		return errNoPhysicalGateway
	}
	if err := s.planShared(ctx, &p); err != nil {
		return err
	}
	s.routes, s.v6.prefixes = p.Routes, p.IPv6
	s.dropHomeRoutes(ctx, table)
	if err := s.pinEndpoint(ctx, table, gateway); err != nil {
		return err
	}
	if err := s.removeShadowedRoutes(ctx, table, gateway); err != nil {
		return err
	}
	if err := s.holdLocalRouter(ctx); err != nil {
		return err
	}
	s.takeRouterAddress(ctx, table)
	if s.dropVisitedRoutes(ctx, s.routeTable(ctx)) {
		s.repin(ctx, s.routeTable(ctx))
	}
	for _, r := range p.Routes {
		if err := s.addRoute(ctx, r); err != nil {
			return err
		}
	}
	s.localDNS = s.spec.Mode == plan.Full && p.DNS == nil
	if err := s.applyFilter(ctx); err != nil {
		return err
	}
	if p.DNS != nil {
		if err := s.applyDNS(ctx, *p.DNS); err != nil {
			return err
		}
	}
	if err := s.establishIPv6(ctx); err != nil {
		return err
	}
	s.dropHomeRoutes(ctx, s.routeTable(ctx))
	if s.v6.full.Router().IsValid() { // IPv6 that was open until now goes through the tunnel
		if err := s.applyFilter(ctx); err != nil {
			return err
		}
	}
	table = s.routeTable(ctx)
	s.syncPrimary(ctx, table)
	s.lastHealthy = snapshotOf(table, s.interfaces(ctx))
	return nil
}

func (s *session) applyDNS(ctx context.Context, d plan.DNS) error {
	script := ScutilDNS(d, dnsKey)
	if script == s.appliedDNSScript {
		return nil
	}
	set := command{name: cmdScutil, stdin: script}
	var err error
	if s.appliedDNSScript == "" {
		err = s.apply(ctx, journal.Op{Kind: string(opDNS), Args: map[string]string{"key": dnsKey}}, set)
	} else { // the same key, so its journal entry holds
		_, err = s.b.run(ctx, set)
	}
	if err == nil {
		s.appliedDNSScript = script
	}
	return err
}

// followDNS takes up a DNS server or home domain that the LAN first offers, or changes, after connect.
func (s *session) followDNS(ctx context.Context, l plan.Lease) {
	d := s.reachableDNS(plan.DNSFor(s.spec.Mode, l))
	if d == nil {
		return
	}
	if err := s.applyDNS(ctx, *d); err != nil {
		s.b.log().Warn("cannot send names to LAN DNS", "err", err)
		return
	}
	if !s.localDNS {
		return
	}
	s.localDNS = false
	if err := s.applyFilter(ctx); err != nil {
		s.b.log().Warn("cannot block local DNS", "err", err) // the next check reports the session lost
	}
}

// waitFor polls once a second, up to tries times.
func (s *session) waitFor(ctx context.Context, tries int, ok func() bool) error {
	for range tries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok() {
			return nil
		}
		if err := s.b.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
	return errors.New("timed out")
}

func (s *session) currentLease(ctx context.Context) (plan.Lease, bool) {
	out, err := s.tool(ctx, cmdIpconfig, "getpacket", hostIface)
	if err != nil {
		return plan.Lease{}, false
	}
	return ParseLease(out)
}
