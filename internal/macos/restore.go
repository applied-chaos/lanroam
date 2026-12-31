package macos

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

const (
	bridgePings  = 3
	restoreTries = 10
)

type networkSnapshot struct {
	physicalDefault hop
	interfaces      []string
}

func snapshotOf(table []plan.SystemRoute, ifs []localInterface) networkSnapshot {
	var s networkSnapshot
	if i := slices.IndexFunc(table, isDefault); i >= 0 {
		s.physicalDefault = hop{gateway: table[i].Gateway, iface: table[i].Interface}
	}
	for _, i := range ifs {
		s.interfaces = append(s.interfaces, i.name)
	}
	return s
}

func without(names, others []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(others, n) })
}

func (s *session) interfaces(ctx context.Context) []localInterface {
	out, _ := s.tool(ctx, cmdIfconfig, "-a")
	return parseInterfaces(out)
}

// droppedReason is "" when the interface itself is gone, as only a rebuild helps then.
func (s *session) droppedReason(ctx context.Context, ifs []localInterface) string {
	i := slices.IndexFunc(ifs, func(i localInterface) bool { return i.name == hostIface })
	if i < 0 {
		return ""
	}
	lease, ok := s.currentLease(ctx)
	if !ok {
		return "no DHCP lease on " + hostIface
	}
	if sameLease(lease, s.lease) && !slices.Contains(ifs[i].subnets, lease.Subnet) {
		return "no address on " + hostIface
	}
	return ""
}

func sameLease(a, b plan.Lease) bool {
	return a.Address == b.Address && a.Subnet == b.Subnet && a.Router == b.Router
}

// restore gets back the lease and everything macOS removed with it, while the WireGuard session carries on. An error means
// only a rebuild can help. lostReason still has to check the result.
func (s *session) restore(ctx context.Context, now networkSnapshot, reason string) error {
	was, start := s.lastHealthy, time.Now()
	s.b.log().Warn("macOS dropped the tunnel's address", "reason", reason,
		"default_before", was.physicalDefault.iface, "default_after", now.physicalDefault.iface,
		"added", without(now.interfaces, was.interfaces), "removed", without(was.interfaces, now.interfaces))
	errMoved := errors.New("the default route moved")
	if now.physicalDefault != was.physicalDefault {
		return errMoved
	}
	if !s.restores.Allow(start) {
		return errors.New("it keeps being dropped")
	}
	// Full mode must stay closed with no address or routes on the tunnel, and only these rules ensure that.
	if err := s.applyFilter(ctx); err != nil {
		return err
	}
	if !s.bridgeAnswers(ctx) {
		return errors.New("the bridge does not answer")
	}
	if _, err := s.tool(ctx, cmdIpconfig, "set", hostIface, "DHCP"); err != nil {
		return err
	}
	var lease plan.Lease
	moved := false
	if err := s.waitFor(ctx, restoreTries, func() bool {
		ifs := s.interfaces(ctx)
		if moved = snapshotOf(s.routeTable(ctx), ifs).physicalDefault != was.physicalDefault; moved {
			return true
		}
		var ok bool
		lease, ok = s.currentLease(ctx)
		return ok && slices.ContainsFunc(ifs, func(i localInterface) bool { return i.name == hostIface && slices.Contains(i.subnets, lease.Subnet) })
	}); err != nil {
		return fmt.Errorf("asking for it again: %w", err)
	}
	if moved {
		return errMoved
	}
	if !sameLease(lease, s.lease) {
		return fmt.Errorf("the home LAN now gives %s in %s by %s instead of %s in %s by %s",
			lease.Address, lease.Subnet, lease.Router, s.lease.Address, s.lease.Subnet, s.lease.Router)
	}
	s.restoreRoutes(ctx)
	if err := s.restoreIPv6(ctx); err != nil {
		return err
	}
	s.restoreDNS(ctx)
	s.b.log().Info("restored the tunnel's address without reconnecting", "address", lease.Address, "took", time.Since(start).Round(time.Millisecond).String())
	return nil
}

func (s *session) bridgeAnswers(ctx context.Context) bool {
	for range bridgePings {
		pctx, cancel := context.WithTimeout(ctx, time.Second)
		_, err := s.plane.Ping(pctx)
		cancel()
		if err == nil {
			return true
		}
	}
	return false
}

func (s *session) restoreRoutes(ctx context.Context) {
	if s.routerMAC != "" {
		s.restoreRoute(ctx, plan.Route{Dest: standInNetwork, Via: plan.NextHop{Interface: hostIface}})
		if _, err := s.tool(ctx, cmdArp, "-s", routerStandIn.String(), s.routerMAC); err != nil {
			s.b.log().Warn("cannot put back the home router's stand-in", "err", err)
		}
	}
	for _, r := range s.routes {
		s.restoreRoute(ctx, r)
	}
}

// restoreRoute leaves the journal alone: connecting recorded the route, and it also goes with the tunnel interface.
func (s *session) restoreRoute(ctx context.Context, r plan.Route) {
	h := s.hopOf(r)
	for _, t := range s.routeTable(ctx) {
		if t.Dest != r.Dest {
			continue
		}
		if t.Interface == hostIface {
			return
		}
		movedToLocalNetwork := h.gateway.IsValid() && t.Gateway == h.gateway
		if movedToLocalNetwork {
			_, _ = s.tool(ctx, cmdRoute, slices.Concat([]string{"-n", "delete"}, target(r.Dest, false), h.args())...)
		}
	}
	if _, err := s.tool(ctx, cmdRoute, slices.Concat([]string{"-n", "add"}, target(r.Dest, false), h.args())...); err != nil {
		s.b.log().Warn("cannot put back a route", "dest", r.Dest, "err", err)
	}
}

func (s *session) restoreIPv6(ctx context.Context) error {
	if out, _ := s.tool(ctx, cmdIfconfig, hostIface); s.v6.addr == "" || !strings.Contains(out, s.v6.addr) {
		if _, err := s.tool(ctx, cmdIpconfig, "set", hostIface, "AUTOMATIC-V6"); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(s.v6.prefixes, func(p netip.Prefix) bool { return !s.tunnels6(ctx, p.Addr().String()) }) {
		s.forgetSubnetRoutes6()
	}
	if s.v6Intact(ctx) {
		return nil
	}
	if s.blockLocalIPv6() {
		// Local IPv6 stays blocked, so the health check can bring the routes back whenever the home LAN's IPv6 returns.
		_ = s.installBlock6(ctx)
		s.removeDefault6(ctx)
		return nil
	}
	// Without these routes the filter would open local IPv6, so wait for them.
	if err := s.waitFor(ctx, restoreTries, func() bool { return s.restoreDefault6(ctx) }); err != nil {
		return fmt.Errorf("home IPv6 did not come back: %w", err)
	}
	return nil
}

// forgetSubnetRoutes6 makes routeSubnet6 add them again.
func (s *session) forgetSubnetRoutes6() { s.v6.subnetRouter = "" }

// forgetPrimary makes syncPrimary write its settings again.
func (s *session) forgetPrimary() { s.primary.script = "" }

func (s *session) restoreDefault6(ctx context.Context) bool {
	out, _ := s.tool(ctx, cmdIfconfig, hostIface)
	addr := GlobalIPv6(out)
	if addr == "" {
		return false
	}
	router, _ := s.lanRouter6(ctx, addr)
	if router == "" {
		return false
	}
	if router != s.v6.defaultRouter {
		_, err := s.routeGlobalIPv6(ctx)
		return err == nil && s.v6Intact(ctx)
	}
	for _, r := range plan.IPv6Default { // journalled when first added
		_, _ = s.tool(ctx, cmdRoute, "-n", "add", "-inet6", r.Dest, router)
	}
	return s.v6Intact(ctx)
}

// restoreDNS writes only what is gone: each write is a network change to macOS, which could drop the lease again.
func (s *session) restoreDNS(ctx context.Context) {
	if s.appliedDNSScript != "" && s.storeLacks(ctx, dnsKey) {
		if _, err := s.b.run(ctx, command{name: cmdScutil, stdin: s.appliedDNSScript}); err != nil {
			s.b.log().Warn("cannot put back the home DNS server", "err", err)
		}
	}
	if s.primary.script != "" && s.storeLacks(ctx, ipv4Key) {
		s.forgetPrimary()
	}
}

func (s *session) storeLacks(ctx context.Context, key string) bool {
	out, err := s.b.run(ctx, command{name: cmdScutil, stdin: "show " + key + "\n"})
	return err == nil && strings.Contains(out, "No such key")
}
