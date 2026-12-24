//go:build linux

// Package linux is the Linux data plane: kernel WireGuard and vxlan over netlink, a DHCP client, routes and DNS.
package linux

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Interface names the Client owns.
const (
	WGInterface    = "lanroam0"
	VXLANInterface = "lanroam-vx"
	// Ethernet 14 + VXLAN 8 + UDP 8 + IPv4 20
	vxlanOverhead = 50
)

// Backend implements daemon.OS with kernel WireGuard and vxlan. The zero value uses systemd-resolved when present.
type Backend struct {
	StateDir     string        // holds the resolv.conf backup
	DNS          DNSMode       // how to apply DNS; default auto
	ResolvConf   string        // default /etc/resolv.conf
	LeaseTimeout time.Duration // default 30s
	Pinger       bridge.Pinger // nil uses bridge.ICMPPinger
}

// Connect brings the tunnel, DHCP lease, routes and DNS up. Every change is journalled before it is made.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	nl, err := netlink.NewHandle()
	if err != nil {
		return nil, err
	}
	wg, err := wgctrl.New()
	if err != nil {
		nl.Close()
		return nil, err
	}
	pinger := b.Pinger
	if pinger == nil {
		pinger = &bridge.ICMPPinger{}
	}
	s := &session{b: b, spec: spec, p: spec.Conn, nl: nl, wg: wg, pinger: pinger, v6: newFullIPv6(spec.Mode, spec.LocalIPv6)}
	if err := s.setup(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *session) record(kind opKind, args map[string]string) error {
	_, err := s.spec.Journal.Record(journal.Op{Kind: string(kind), Network: s.spec.Network, Args: args})
	return err
}

func (s *session) setup(ctx context.Context) error {
	s.spec.Report("starting the tunnel")
	if err := s.pinEndpoint(); err != nil {
		return err
	}
	wgl, err := s.createWireGuard()
	if err != nil {
		return err
	}
	vx, err := s.createVXLAN(wgl)
	if err != nil {
		return err
	}
	s.spec.Report("getting an address from the home LAN")
	lease, err := s.acquire(ctx, vx)
	if err != nil {
		return err
	}
	s.setLease(lease)
	s.spec.Report("setting up routes and DNS")
	if err := s.applyLease(ctx, vx, lease); err != nil {
		return err
	}
	s.routeIPv6()
	s.routeSubnet6()
	s.startRenewing()
	return nil
}

// pinEndpoint keeps the Bridge endpoint on its current physical path, so full-tunnel routes never loop it into the tunnel.
func (s *session) pinEndpoint() error {
	ep := s.p.Endpoint.Addr().AsSlice()
	rs, err := s.nl.RouteGet(ep)
	if err != nil || len(rs) == 0 {
		return fmt.Errorf("no route to the bridge endpoint %s: %v", s.p.Endpoint.Addr(), err)
	}
	s.endpoint = s.p.Endpoint.Addr()
	return s.installPin(rs[0])
}

// installPin routes the endpoint host address like r, a route to it on the physical network.
func (s *session) installPin(r netlink.Route) error {
	l, err := s.nl.LinkByIndex(r.LinkIndex)
	if err != nil {
		return err
	}
	s.physGW = netipAddr(r.Gw)
	if l.Attrs().Flags&net.FlagLoopback != 0 {
		return nil
	}
	pin := netlink.Route{Dst: hostNet(s.endpoint.AsSlice()), Gw: r.Gw, LinkIndex: r.LinkIndex}
	if r.Gw == nil {
		pin.Scope = netlink.SCOPE_LINK
	}
	if err := s.recordRoute(opRoute, pin, l.Attrs().Name); err != nil {
		return err
	}
	return s.nl.RouteReplace(&pin)
}

// repin follows the physical path when the underlay changes (a new gateway, or Wi-Fi to Ethernet), then
// re-sets the WireGuard endpoint so its cached route and source address are dropped.
func (s *session) repin() {
	rs, err := s.nl.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return
	}
	table, byIndex := s.systemRoutes(rs)
	path, ok := plan.PhysicalPath(table, s.endpoint, func(dev string) bool { return dev == VXLANInterface || dev == WGInterface })
	if !ok {
		return
	}
	l, err := s.nl.LinkByName(path.Interface)
	if err != nil {
		return
	}
	if cur, err := s.nl.RouteGet(s.endpoint.AsSlice()); err == nil && len(cur) > 0 &&
		byIndex[cur[0].LinkIndex] == path.Interface && netipAddr(cur[0].Gw) == path.Gateway {
		return
	}
	if err := s.installPin(netlink.Route{Gw: path.Gateway.AsSlice(), LinkIndex: l.Attrs().Index}); err != nil {
		return
	}
	ep := net.UDPAddrFromAddrPort(s.p.Endpoint)
	_ = s.wg.ConfigureDevice(WGInterface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: wgtypes.Key(s.p.BridgeKey), UpdateOnly: true, Endpoint: ep}}})
}

// systemRoutes converts main-table routes, naming their interfaces.
func (s *session) systemRoutes(rs []netlink.Route) ([]plan.SystemRoute, map[int]string) {
	names := map[int]string{}
	var out []plan.SystemRoute
	for _, r := range rs {
		if r.Table != unix.RT_TABLE_MAIN || (r.Type != 0 && r.Type != unix.RTN_UNICAST) {
			continue
		}
		if _, ok := names[r.LinkIndex]; !ok {
			l, err := s.nl.LinkByIndex(r.LinkIndex)
			if err != nil {
				continue
			}
			names[r.LinkIndex] = l.Attrs().Name
		}
		dst := r.Dst
		if dst == nil {
			dst = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
			if r.Family == netlink.FAMILY_V6 {
				dst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
			}
		}
		ro, err := routeOpOf(netlink.Route{Dst: dst, Gw: r.Gw, Src: r.Src, Priority: r.Priority}, names[r.LinkIndex])
		if err != nil {
			continue
		}
		out = append(out, plan.SystemRoute{Dest: ro.dst, Interface: ro.dev, Gateway: ro.gw, Metric: r.Priority})
	}
	return out, names
}

func (s *session) createWireGuard() (netlink.Link, error) {
	if err := s.record(opLink, map[string]string{"name": WGInterface, "type": "wireguard"}); err != nil {
		return nil, err
	}
	if err := s.nl.LinkAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: WGInterface, MTU: s.p.MTU}, LinkType: "wireguard"}); err != nil {
		return nil, fmt.Errorf("create %s: %w", WGInterface, err)
	}
	key, peer, shared, ka := wgtypes.Key(s.p.PrivateKey), wgtypes.Key(s.p.BridgeKey), wgtypes.Key(s.p.PSK), time.Duration(s.p.Keepalive)*time.Second
	if err := s.wg.ConfigureDevice(WGInterface, wgtypes.Config{
		PrivateKey: &key, ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey: peer, PresharedKey: &shared, Endpoint: net.UDPAddrFromAddrPort(s.p.Endpoint), ReplaceAllowedIPs: true,
			AllowedIPs:                  []net.IPNet{*hostNet(s.p.Bridge.AsSlice())},
			PersistentKeepaliveInterval: &ka,
		}},
	}); err != nil {
		return nil, fmt.Errorf("configure %s: %w", WGInterface, err)
	}
	l, err := s.nl.LinkByName(WGInterface)
	if err != nil {
		return nil, err
	}
	if err := s.nl.AddrAdd(l, &netlink.Addr{IPNet: hostNet(s.p.Device.AsSlice())}); err != nil {
		return nil, err
	}
	return l, s.nl.LinkSetUp(l)
}

func (s *session) createVXLAN(wgl netlink.Link) (netlink.Link, error) {
	if err := s.record(opLink, map[string]string{"name": VXLANInterface, "type": "vxlan"}); err != nil {
		return nil, err
	}
	if err := s.nl.LinkAdd(&netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface, MTU: s.p.MTU - vxlanOverhead, HardwareAddr: vxlan.MAC(s.spec.MACSeed)},
		VxlanId:   bridge.VNI, Port: bridge.VXLANPort,
		SrcAddr: s.p.Device.AsSlice(), Group: s.p.Bridge.AsSlice(), VtepDevIndex: wgl.Attrs().Index,
	}); err != nil {
		return nil, fmt.Errorf("create %s: %w", VXLANInterface, err)
	}
	l, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return nil, err
	}
	s.acceptRouterAdverts()
	if s.spec.Mode == plan.Subnet && slices.ContainsFunc(s.spec.Routes, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		if s.ra, err = watchRouterAdverts(l.Attrs().Index); err != nil {
			slog.Warn("cannot read IPv6 router advertisements; IPv6 routes stay pending", "err", err)
		}
	}
	return l, s.nl.LinkSetUp(l)
}

func (s *session) acquire(ctx context.Context, vx netlink.Link) (dhcp.Lease, error) {
	conn, err := dhcp.Listen(VXLANInterface)
	if err != nil {
		return dhcp.Lease{}, err
	}
	s.dhcp = &dhcp.Client{Conn: conn, MAC: vx.Attrs().HardwareAddr}
	s.closeConn = conn.Close
	timeout := s.b.LeaseTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	actx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	lease, err := s.dhcp.Acquire(actx)
	if err != nil {
		if s.handshakeAge() < 0 {
			return lease, fmt.Errorf("%w at %s: check the endpoint is reachable and the bridge is online", daemon.ErrNoHandshake, s.p.Endpoint)
		}
		return lease, fmt.Errorf("the bridge answered but the home LAN gave no DHCP lease: %w", err)
	}
	return lease, nil
}

func (s *session) applyLease(ctx context.Context, vx netlink.Link, lease dhcp.Lease) error {
	ones := lease.Subnet.Bits()
	if err := s.nl.AddrAdd(vx, &netlink.Addr{IPNet: &net.IPNet{IP: lease.Address.AsSlice(), Mask: net.CIDRMask(ones, 32)}}); err != nil {
		return err
	}
	pl, err := plan.Make(plan.Input{
		Mode: s.spec.Mode, Routes: s.spec.Routes, Lease: toPlanLease(lease), HostInterface: VXLANInterface,
	})
	if err != nil {
		return err
	}
	if err := s.shadow(lease); err != nil {
		return err
	}
	s.routes, s.v6Prefixes = pl.Routes, pl.IPv6
	for _, r := range pl.Routes {
		if r.Via.Interface != "" {
			continue // the kernel added the connected route with the address
		}
		nr := netlink.Route{Dst: prefixNet(r.Dest), LinkIndex: vx.Attrs().Index}
		nr.Gw = r.Via.Gateway.AsSlice()
		if err := s.nl.RouteReplace(&nr); err != nil {
			return fmt.Errorf("route %s: %w", r.Dest, err)
		}
	}
	if pl.DNS != nil {
		return s.applyDNS(ctx, *pl.DNS)
	}
	return nil
}

// shadow removes routes that would pull home LAN traffic onto the physical network.
func (s *session) shadow(lease dhcp.Lease) error {
	rs, err := s.nl.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	names := map[int]string{}
	var existing []plan.SystemRoute
	for _, r := range rs {
		if r.Dst == nil || r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if _, ok := names[r.LinkIndex]; !ok {
			l, err := s.nl.LinkByIndex(r.LinkIndex)
			if err != nil {
				continue
			}
			names[r.LinkIndex] = l.Attrs().Name
		}
		ro, err := routeOpOf(r, names[r.LinkIndex])
		if err != nil {
			continue
		}
		existing = append(existing, plan.SystemRoute{Dest: ro.dst, Interface: ro.dev, Gateway: ro.gw})
	}
	keep := []netip.Addr{s.endpoint}
	if s.physGW.IsValid() {
		keep = append(keep, s.physGW)
	}
	for _, sh := range plan.Shadow(lease.Subnet, VXLANInterface, keep, existing) {
		for _, r := range rs {
			ro, err := routeOpOf(r, names[r.LinkIndex])
			if err != nil || r.Table != unix.RT_TABLE_MAIN || ro.dst != sh.Dest || ro.dev != sh.Interface || ro.gw != sh.Gateway {
				continue
			}
			if err := s.record(opShadow, ro.args()); err != nil {
				return err
			}
			if err := s.nl.RouteDel(&r); err != nil {
				return fmt.Errorf("shadow %s: %w", sh.Dest, err)
			}
		}
	}
	return nil
}

func (s *session) recordRoute(kind opKind, r netlink.Route, dev string) error {
	ro, err := routeOpOf(r, dev)
	if err != nil {
		return err
	}
	return s.record(kind, ro.args())
}

func toPlanLease(l dhcp.Lease) plan.Lease {
	return plan.Lease{Address: l.Address, Subnet: l.Subnet, Router: l.Router, DNS: l.DNS, Domain: l.Domain}
}

func hostNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)}
}

func prefixNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func netipAddr(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}
