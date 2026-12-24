package macos

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func (s *session) blockLocalIPv6() bool {
	return s.spec.Mode == plan.Full && s.spec.LocalIPv6 != plan.AllowIPv6
}

func (s *session) installBlock6(ctx context.Context) error {
	if !s.blockLocalIPv6() || len(s.v6.blockIDs) == len(plan.IPv6BlockPrefixes) {
		return nil
	}
	if s.cfg.Endpoint.Addr().Is6() && s.v6.pinGW == "" {
		rs, _ := s.tool(ctx, cmdNdp, "-rn")
		if err := s.pinEndpoint6(ctx, rs); err != nil {
			s.b.log().Warn("cannot pin IPv6 bridge endpoint; skipping local IPv6 block", "err", err)
			return nil
		}
	}
	if s.v6.blockIDs == nil {
		s.v6.blockIDs = make(map[netip.Prefix]uint64, len(plan.IPv6BlockPrefixes))
	}
	for _, p := range plan.IPv6BlockPrefixes {
		if _, ok := s.v6.blockIDs[p]; ok {
			continue
		}
		op := journal.Op{Kind: string(opBlock6), Args: map[string]string{"dest": p.String()}}
		id, out, err := s.applyID(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", p.String(), "::1", "-reject"}})
		if err != nil && !strings.Contains(out, "File exists") {
			return err
		}
		s.v6.blockIDs[p] = id
	}
	return nil
}

func (s *session) removeBlock6(ctx context.Context) {
	for _, p := range plan.IPv6BlockPrefixes {
		id, ok := s.v6.blockIDs[p]
		if !ok {
			continue
		}
		out, err := s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", p.String(), "::1")
		if err == nil || slices.ContainsFunc(goneText[opBlock6], func(g string) bool { return strings.Contains(out, g) }) {
			_ = s.spec.Journal.Complete(id)
			delete(s.v6.blockIDs, p)
		}
	}
}

func (s *session) removeDefault6(ctx context.Context) {
	if !s.v6.routes {
		return
	}
	for _, r := range plan.IPv6Default {
		_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", r.Dest, s.v6.router)
	}
	for _, id := range s.v6.routeIDs {
		_ = s.spec.Journal.Complete(id)
	}
	s.v6.routes, s.v6.router, s.v6.routeIDs = false, "", nil
}

func (s *session) establishIPv6(ctx context.Context) error {
	s.spec.Report("waiting for IPv6")
	if err := s.installBlock6(ctx); err != nil {
		return err
	}
	if _, err := s.tool(ctx, cmdIpconfig, "set", hostIface, "AUTOMATIC-V6"); err != nil {
		return err
	}
	var routeErr error
	err := s.waitFor(ctx, 10, func() bool {
		var done bool
		done, routeErr = s.routeIPv6(ctx)
		return done || routeErr != nil
	})
	if routeErr != nil {
		return routeErr
	}
	if err != nil {
		if s.blockLocalIPv6() {
			s.b.log().Info("no public IPv6 on LAN yet; blocking local IPv6")
		} else {
			s.b.log().Info("no public IPv6 on LAN yet; IPv6 internet stays on local network")
		}
		out, _ := s.tool(ctx, cmdIfconfig, hostIface)
		s.v6.addr = ULAIPv6(out)
	}
	return s.routeSubnet6(ctx)
}

// lanRouter6 is the LAN router that advertised the prefix holding addr, scoped, or "", and the `ndp -rn` output.
// Thread border routers also send RAs; only the router that owns our prefix is a real gateway.
func (s *session) lanRouter6(ctx context.Context, addr string) (string, string) {
	rs, _ := s.tool(ctx, cmdNdp, "-rn")
	ps, _ := s.tool(ctx, cmdNdp, "-pn")
	defaults := strings.Join(NDPRouters(rs, hostIface), " ")
	for _, a := range NDPAdvertisers(ps, addr, hostIface) {
		if strings.Contains(defaults, a) {
			return a, rs
		}
	}
	return "", rs
}

// routeSubnet6 sends the Subnet-mode IPv6 prefixes through the LAN's IPv6 router, following it when it changes and
// withdrawing them when ndp stops listing it.
func (s *session) routeSubnet6(ctx context.Context) error {
	if len(s.v6.prefixes) == 0 {
		return nil
	}
	out, _ := s.tool(ctx, cmdIfconfig, hostIface)
	addr := GlobalIPv6(out)
	if addr == "" {
		addr = ULAIPv6(out)
	}
	var router, rs string
	if addr != "" {
		router, rs = s.lanRouter6(ctx, addr)
	}
	if router == s.v6.subnetGW {
		return nil
	}
	if ep := s.cfg.Endpoint.Addr(); router != "" && s.v6.pinGW == "" && slices.ContainsFunc(s.v6.prefixes, func(p netip.Prefix) bool { return p.Contains(ep) }) {
		if err := s.pinEndpoint6(ctx, rs); err != nil {
			s.b.log().Warn("IPv6 routes waiting", "err", err)
			return nil
		}
	}
	for _, p := range s.v6.prefixes {
		if s.v6.subnetGW != "" {
			_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", p.String(), s.v6.subnetGW)
		}
		if router == "" {
			continue
		}
		op := journal.Op{Kind: string(opRoute6), Args: map[string]string{"dest": p.String(), "gateway": router}}
		if err := s.apply(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", p.String(), router}}); err != nil {
			return err
		}
	}
	if router == "" {
		s.b.log().Info("IPv6 router gone; IPv6 routes pending", "router", s.v6.subnetGW)
	} else {
		s.b.log().Info("IPv6 routes installed", "router", router)
	}
	s.v6.subnetGW = router
	return nil
}

// routeIPv6 reports whether a public address was found, installing the IPv6 default in Full mode when its router is known.
func (s *session) routeIPv6(ctx context.Context) (bool, error) {
	out, _ := s.tool(ctx, cmdIfconfig, hostIface)
	addr := GlobalIPv6(out)
	if addr == "" {
		return false, nil
	}
	s.v6.addr = addr
	router, rs := s.lanRouter6(ctx, addr)
	if router == "" {
		s.b.log().Info("IPv6 address has no default router; home IPv6 is LAN-only", "address", addr)
		return true, nil
	}
	if s.spec.Mode == plan.Full {
		if !s.v6.routes || s.v6.router != router {
			if s.v6.pinGW == "" {
				if err := s.pinEndpoint6(ctx, rs); err != nil {
					s.b.log().Warn("IPv6 internet stays on local network", "err", err)
					return true, nil
				}
			}
			if s.v6.routes {
				s.removeDefault6(ctx)
			}
			var ids []uint64
			for _, r := range plan.IPv6Default {
				op := journal.Op{Kind: string(opRoute6), Args: map[string]string{"dest": r.Dest, "gateway": router}}
				id, _, err := s.applyID(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", r.Dest, router}})
				if err != nil {
					return false, err
				}
				ids = append(ids, id)
			}
			s.v6.routes, s.v6.router, s.v6.routeIDs = true, router, ids
		}
		s.removeBlock6(ctx)
	}
	return true, nil
}

// syncIPv6 keeps Full-mode IPv6 defaults and local IPv6 blocking aligned as home LAN IPv6 appears or disappears.
func (s *session) syncIPv6(ctx context.Context) {
	if s.spec.Mode != plan.Full {
		if GlobalIPv6("inet6 "+s.v6.addr) == "" {
			_, _ = s.routeIPv6(ctx)
		}
		return
	}
	out, _ := s.tool(ctx, cmdIfconfig, hostIface)
	addr := GlobalIPv6(out)
	if addr != "" {
		if router, _ := s.lanRouter6(ctx, addr); router != "" {
			_, _ = s.routeIPv6(ctx)
			return
		}
		s.v6.addr = addr
	} else {
		s.v6.addr = ULAIPv6(out)
	}
	// Block before removing stale home defaults so local IPv6 cannot leak in between.
	_ = s.installBlock6(ctx)
	s.removeDefault6(ctx)
}

// pinEndpoint6 keeps an IPv6 Bridge endpoint on the physical network, which the IPv6 default routes would otherwise swallow.
func (s *session) pinEndpoint6(ctx context.Context, routers string) error {
	ep := s.cfg.Endpoint.Addr()
	if !ep.Is6() || ep.IsLoopback() || ep.IsLinkLocalUnicast() {
		return nil
	}
	gw := PhysicalRouter(routers)
	if gw == "" {
		return fmt.Errorf("no physical IPv6 router to pin the bridge endpoint %s to", ep)
	}
	dest := netip.PrefixFrom(ep, 128).String()
	op := journal.Op{Kind: string(opRoute6), Args: map[string]string{"dest": dest, "gateway": gw}}
	if err := s.apply(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", dest, gw}}); err != nil {
		return err
	}
	s.v6.pinGW = gw
	return nil
}

// repin6 moves the IPv6 endpoint pin when the physical IPv6 router changes.
func (s *session) repin6(ctx context.Context) {
	if s.v6.pinGW == "" {
		return
	}
	routers, _ := s.tool(ctx, cmdNdp, "-rn")
	gw := PhysicalRouter(routers)
	if gw == "" || gw == s.v6.pinGW {
		return
	}
	s.b.log().Info("physical IPv6 router changed; re-pinning", "from", s.v6.pinGW, "to", gw)
	_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", netip.PrefixFrom(s.cfg.Endpoint.Addr(), 128).String(), s.v6.pinGW)
	s.v6.pinGW = ""
	_ = s.pinEndpoint6(ctx, routers)
}
