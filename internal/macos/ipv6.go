package macos

import (
	"context"
	"errors"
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

// unpinnedError leaves IPv6 routes alone: without a route of its own, the Bridge would lose its way to us.
type unpinnedError struct{ cause error }

func (e unpinnedError) Error() string {
	return "the bridge has no IPv6 route of its own: " + e.cause.Error()
}
func (e unpinnedError) Unwrap() error { return e.cause }

// ipv6Ops are Full mode's IPv6 changes. The packet filter follows openLocalIPv6, so there is no filter just for IPv6.
type ipv6Ops struct {
	ctx context.Context
	s   *session
}

func (o ipv6Ops) pinBridge() error {
	s := o.s
	if !s.cfg.Endpoint.Addr().Is6() || s.v6.pinnedRouter != "" {
		return nil
	}
	rs, _ := s.tool(o.ctx, cmdNdp, "-rn")
	if err := s.pinEndpoint6(o.ctx, rs); err != nil {
		return unpinnedError{err}
	}
	return nil
}

func (o ipv6Ops) ReplaceDefault(dst netip.Prefix, old, router netip.Addr) (uint64, error) {
	if err := o.pinBridge(); err != nil {
		return 0, err
	}
	if old.IsValid() {
		_ = o.DeleteDefault(dst, old)
	}
	id, err := o.s.addRoute6(o.ctx, dst, router.String(), probeIn(dst), "interface: "+hostIface)
	if err != nil {
		return 0, err // any entry stays: the route may be there
	}
	return id, nil
}

func probeIn(dst netip.Prefix) string {
	for _, r := range plan.IPv6Default {
		if r.Dest == dst.String() {
			return r.Probe
		}
	}
	return dst.Addr().String()
}

func (o ipv6Ops) DeleteDefault(dst netip.Prefix, router netip.Addr) error {
	_, _ = o.s.tool(o.ctx, cmdRoute, "-n", "delete", "-inet6", dst.String(), router.String())
	return nil // a route that is left goes with the tunnel interface
}

func (o ipv6Ops) AddBlock(dst netip.Prefix) (uint64, error) {
	if err := o.pinBridge(); err != nil {
		return 0, err
	}
	op := journal.Op{Kind: string(opBlock6), Args: map[string]string{"dest": dst.String()}}
	id, out, err := o.s.applyID(o.ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", dst.String(), "::1", "-reject"}})
	if err != nil && !strings.Contains(out, "File exists") {
		return 0, err
	}
	return id, nil
}

func (o ipv6Ops) RemoveBlock(dst netip.Prefix) error {
	out, err := o.s.tool(o.ctx, cmdRoute, "-n", "delete", "-inet6", dst.String(), "::1")
	if slices.ContainsFunc(alreadyUndoneOutput[opBlock6], func(g string) bool { return strings.Contains(out, g) }) {
		return nil
	}
	return err
}

func (ipv6Ops) KeepFilter(uint64) (uint64, error) { return 0, nil }
func (ipv6Ops) RemoveFilter() error               { return nil }

func (o ipv6Ops) Complete(id uint64) error { return o.s.spec.Journal.Complete(id) }

// unlessUnpinned is err, except that a Bridge without its own route only costs home IPv6.
func (s *session) unlessUnpinned(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // another error may be beside it
		var rest []error
		for _, e := range joined.Unwrap() {
			rest = append(rest, s.unlessUnpinned(e))
		}
		return errors.Join(rest...)
	}
	if errors.As(err, new(unpinnedError)) {
		s.b.log().Warn("IPv6 routes left as they are", "err", err)
		return nil
	}
	return err
}

func (s *session) establishIPv6(ctx context.Context) error {
	s.spec.Report("waiting for IPv6")
	if s.spec.Mode == plan.Full {
		if _, err := s.v6.full.Hold(ipv6Ops{ctx, s}); s.unlessUnpinned(err) != nil {
			return err
		}
	} else {
		rs, _ := s.tool(ctx, cmdNdp, "-rn")
		if err := s.pinEndpoint6(ctx, rs); err != nil {
			s.b.log().Warn("cannot pin IPv6 bridge endpoint", "err", err)
		}
	}
	if _, err := s.tool(ctx, cmdIpconfig, "set", hostIface, "AUTOMATIC-V6"); err != nil {
		return err
	}
	var routeErr error
	err := s.waitFor(ctx, 10, func() bool {
		routeErr = s.unlessUnpinned(s.followIPv6(ctx))
		return GlobalIPv6("inet6 "+s.v6.addr) != "" || routeErr != nil
	})
	switch {
	case routeErr != nil:
		return routeErr
	case err == nil && s.spec.Mode == plan.Full && !s.v6.full.Router().IsValid():
		s.b.log().Info("no IPv6 route home yet; home IPv6 is LAN-only", "address", s.v6.addr)
	case err != nil && s.blockLocalIPv6():
		s.b.log().Info("no public IPv6 on LAN yet; blocking local IPv6")
	case err != nil:
		s.b.log().Info("no public IPv6 on LAN yet; IPv6 internet stays on local network")
	}
	return s.routeSubnet6(ctx)
}

func (s *session) followIPv6(ctx context.Context) error {
	router, err := s.homeIPv6(ctx)
	if s.spec.Mode != plan.Full {
		return nil
	}
	if err != nil {
		s.b.log().Warn("cannot tell whether the home LAN has IPv6; leaving IPv6 as it is", "err", err)
		_, err = s.v6.full.Hold(ipv6Ops{ctx, s})
		return err
	}
	_, err = s.v6.full.Follow(ipv6Ops{ctx, s}, router)
	return err
}

// homeIPv6 reads the tunnel's IPv6 address, and returns the router for it if it is public and there is one.
func (s *session) homeIPv6(ctx context.Context) (router netip.Addr, err error) {
	out, err := s.tool(ctx, cmdIfconfig, hostIface)
	if err != nil {
		return netip.Addr{}, err
	}
	if s.v6.addr = GlobalIPv6(out); s.v6.addr == "" {
		s.v6.addr = ULAIPv6(out)
		return netip.Addr{}, nil
	}
	found, _, err := s.lanRouter6(ctx, s.v6.addr)
	if err != nil || found == "" {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(found)
}

// Thread border routers also send RAs; only the router that owns our prefix is a real gateway.
func (s *session) lanRouter6(ctx context.Context, addr string) (router, ndpRouters string, err error) {
	rs, err := s.tool(ctx, cmdNdp, "-rn")
	if err != nil {
		return "", "", err
	}
	ps, err := s.tool(ctx, cmdNdp, "-pn")
	if err != nil {
		return "", "", err
	}
	defaults := strings.Join(NDPRouters(rs, hostIface), " ")
	for _, a := range NDPAdvertisers(ps, addr, hostIface) {
		if strings.Contains(defaults, a) {
			return a, rs, nil
		}
	}
	return "", rs, nil
}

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
		var err error
		if router, rs, err = s.lanRouter6(ctx, addr); err != nil {
			s.b.log().Warn("cannot read the home LAN's IPv6 routers; leaving IPv6 routes as they are", "err", err)
			return nil
		}
	}
	if router == s.v6.subnetRouter {
		return nil
	}
	if ep := s.cfg.Endpoint.Addr(); router != "" && s.v6.pinnedRouter == "" && slices.ContainsFunc(s.v6.prefixes, func(p netip.Prefix) bool { return p.Contains(ep) }) {
		if err := s.pinEndpoint6(ctx, rs); err != nil {
			s.b.log().Warn("IPv6 routes waiting", "err", err)
			return nil
		}
	}
	for _, p := range s.v6.prefixes {
		if s.v6.subnetRouter != "" {
			_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", p.String(), s.v6.subnetRouter)
		}
		if router == "" {
			continue
		}
		if _, err := s.addRoute6(ctx, p, router, p.Addr().String(), "interface: "+hostIface); err != nil {
			return err
		}
	}
	if router == "" {
		s.b.log().Info("IPv6 router gone; IPv6 routes pending", "router", s.v6.subnetRouter)
	} else {
		s.b.log().Info("IPv6 routes installed", "router", router)
	}
	s.v6.subnetRouter = router
	return nil
}

func (s *session) syncIPv6(ctx context.Context) {
	if s.spec.Mode != plan.Full && GlobalIPv6("inet6 "+s.v6.addr) != "" {
		return
	}
	if err := s.followIPv6(ctx); err != nil {
		s.b.log().Warn("cannot update IPv6 routes", "err", err)
	}
}

// addRoute6 accepts a route that already exists if `route get` of probe prints expect.
func (s *session) addRoute6(ctx context.Context, dest netip.Prefix, gateway, probe, expect string) (uint64, error) {
	op := journal.Op{Kind: string(opRoute6), Args: map[string]string{"dest": dest.String(), "gateway": gateway}}
	id, out, err := s.applyID(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", dest.String(), gateway}})
	if err != nil && strings.Contains(out, "File exists") {
		if got, _ := s.tool(ctx, cmdRoute, "-n", "get", "-inet6", probe); strings.Contains(got, expect) {
			return id, nil
		}
		return 0, routeConflict(dest, err)
	}
	return id, err
}

func (s *session) pinEndpoint6(ctx context.Context, routers string) error {
	ep := s.cfg.Endpoint.Addr()
	if !ep.Is6() || ep.IsLoopback() || ep.IsLinkLocalUnicast() {
		return nil
	}
	gw := PhysicalRouter(routers)
	if gw == "" {
		return fmt.Errorf("no physical IPv6 router to pin the bridge endpoint %s to", ep)
	}
	if _, err := s.addRoute6(ctx, netip.PrefixFrom(ep, 128), gw, ep.String(), "gateway: "+gw); err != nil {
		return err
	}
	s.v6.pinnedRouter = gw
	return nil
}

func (s *session) repin6(ctx context.Context) {
	if s.v6.pinnedRouter == "" {
		return
	}
	routers, _ := s.tool(ctx, cmdNdp, "-rn")
	gw := PhysicalRouter(routers)
	if gw == "" || gw == s.v6.pinnedRouter {
		return
	}
	s.b.log().Info("physical IPv6 router changed; re-pinning", "from", s.v6.pinnedRouter, "to", gw)
	_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", netip.PrefixFrom(s.cfg.Endpoint.Addr(), 128).String(), s.v6.pinnedRouter)
	s.v6.pinnedRouter = ""
	_ = s.pinEndpoint6(ctx, routers)
}
