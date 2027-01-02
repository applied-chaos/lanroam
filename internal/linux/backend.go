//go:build linux

// Package linux is the Linux data plane: kernel WireGuard and vxlan over netlink, a DHCP client, routes and DNS.
package linux

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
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
)

// Backend implements daemon.OS with kernel WireGuard and vxlan. The zero value uses systemd-resolved when present.
type Backend struct {
	StateDir     string        // holds the resolv.conf backup
	DNS          DNSMode       // how to apply DNS; default auto
	ResolvConf   string        // default /etc/resolv.conf
	LeaseTimeout time.Duration // default 30s
	Pinger       bridge.Pinger // nil uses bridge.ICMPPinger

	filtering atomic.Bool // a session's filter is in force
}

// Connect brings the tunnel, DHCP lease, routes and DNS up. Every change is journalled before it is made.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	nl, err := netlink.NewHandle(unix.NETLINK_ROUTE)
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
	s := &session{b: b, spec: spec, p: spec.Conn, nl: nl, wg: wg, pinger: pinger, v6: plan.FullIPv6{Local: spec.LocalIPv6}}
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
	if err := s.routeIPv6(); err != nil {
		return err
	}
	s.routeSubnet6()
	s.startRenewing()
	return nil
}

// pinEndpoint keeps the Bridge endpoint on its current physical path, so full-tunnel routes never loop it into the tunnel.
func (s *session) pinEndpoint() error {
	ep := s.p.Endpoint.Addr().AsSlice()
	rs, err := s.nl.RouteGet(ep)
	if err != nil {
		return fmt.Errorf("no route to the bridge endpoint %s: %w", s.p.Endpoint.Addr(), err)
	}
	if len(rs) == 0 {
		return fmt.Errorf("no route to the bridge endpoint %s", s.p.Endpoint.Addr())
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
	if err := s.makeWay(netip.PrefixFrom(s.endpoint.WithZone(""), s.endpoint.BitLen())); err != nil {
		return err
	}
	if s.pins == nil {
		s.pins = map[hop]bool{}
	}
	s.pins[hop{l.Attrs().Name, s.physGW}] = true
	return s.replaceJournalledRoute(pin, l.Attrs().Name)
}

// repin follows the physical path when the underlay changes (a new gateway, or Wi-Fi to Ethernet), then
// re-sets the WireGuard endpoint so its cached route and source address are dropped. It reports whether that path is known.
func (s *session) repin() bool {
	rs, err := s.nl.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return false
	}
	table, byIndex := s.systemRoutes(rs)
	path, ok := plan.PhysicalPath(table, s.endpoint, isOurs)
	if !ok {
		return false
	}
	l, err := s.nl.LinkByName(path.Interface)
	if err != nil {
		return false
	}
	if cur, err := s.nl.RouteGet(s.endpoint.AsSlice()); err == nil && len(cur) > 0 &&
		byIndex[cur[0].LinkIndex] == path.Interface && netipAddr(cur[0].Gw) == path.Gateway {
		s.physGW = path.Gateway
		return true
	}
	if err := s.installPin(netlink.Route{Gw: path.Gateway.AsSlice(), LinkIndex: l.Attrs().Index}); err != nil {
		return false
	}
	ep := net.UDPAddrFromAddrPort(s.p.Endpoint)
	_ = s.wg.ConfigureDevice(WGInterface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: wgtypes.Key(s.p.BridgeKey), UpdateOnly: true, Endpoint: ep}}})
	return true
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
	if err := s.nl.LinkSetUp(l); err != nil {
		return nil, err
	}
	// The kernel does not route AllowedIPs, so replies to the Bridge's latency probes would leave outside the tunnel.
	return l, s.nl.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: hostNet(s.p.Bridge.AsSlice()), Scope: netlink.SCOPE_LINK})
}

func (s *session) createVXLAN(wgl netlink.Link) (netlink.Link, error) {
	if err := s.record(opLink, map[string]string{"name": VXLANInterface, "type": "vxlan"}); err != nil {
		return nil, err
	}
	if err := s.nl.LinkAdd(&netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface, MTU: s.p.MTU - vxlan.Overhead, HardwareAddr: vxlan.MAC(s.spec.MACSeed)},
		VxlanId:   vxlan.VNI, Port: vxlan.Port,
		SrcAddr: s.p.Device.AsSlice(), Group: s.p.Bridge.AsSlice(), VtepDevIndex: wgl.Attrs().Index,
	}); err != nil {
		return nil, fmt.Errorf("create %s: %w", VXLANInterface, err)
	}
	l, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return nil, err
	}
	s.followRouterAdverts(l)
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
	pl, err := plan.Make(plan.Input{
		Mode: s.spec.Mode, Routes: s.spec.Routes, LANs: s.spec.LANs, Lease: toPlanLease(lease), HostInterface: VXLANInterface,
	})
	if err != nil {
		return err
	}
	ones := lease.Subnet.Bits()
	if err := s.nl.AddrAdd(vx, &netlink.Addr{IPNet: &net.IPNet{IP: lease.Address.AsSlice(), Mask: net.CIDRMask(ones, 32)}}); err != nil {
		return err
	}
	if err := s.shadow(lease.Subnet, true); err != nil {
		return err
	}
	if err := s.claimHome(lease); err != nil {
		return err
	}
	s.routes, s.v6Prefixes = pl.Routes, pl.IPv6
	s.localDNS = s.spec.Mode == plan.Full && pl.DNS == nil
	if err := s.stayInTunnel(lease.Subnet); err != nil {
		return err
	}
	for _, r := range pl.Routes {
		if r.Via.Interface != "" {
			continue // the kernel added the connected route with the address
		}
		if err := s.makeWay(r.Dest); err != nil {
			return err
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

// shadow removes routes that would pull home LAN traffic onto the physical network. Without a known physical path it
// only fails if there are any, as one may be how a new network reaches its gateway.
func (s *session) shadow(lan netip.Prefix, pathKnown bool) error {
	rs, err := s.ipv4Routes()
	if err != nil {
		return err
	}
	existing, names := s.systemRoutes(rs)
	keep := []netip.Addr{s.endpoint}
	if s.physGW.IsValid() {
		keep = append(keep, s.physGW)
	}
	if router := localRouter(existing); router.IsValid() {
		keep = append(keep, router)
	}
	for _, sh := range plan.Shadow(lan, VXLANInterface, keep, existing) {
		if !pathKnown {
			return fmt.Errorf("%s on %s competes with the home LAN, and the physical network has no route to the bridge", sh.Dest, sh.Interface)
		}
		if !s.contest.Removable(sh, time.Now()) {
			return fmt.Errorf("another program keeps adding the route %s on %s", sh.Dest, sh.Interface)
		}
		for _, r := range rs {
			ro, err := routeOpOf(r, names[r.LinkIndex])
			if err != nil || r.Table != unix.RT_TABLE_MAIN || ro.dst != sh.Dest || ro.dev != sh.Interface || ro.gw != sh.Gateway || ro.metric != sh.Metric {
				continue
			}
			if err := s.shadowRoute(r, ro); err != nil {
				return fmt.Errorf("shadow %s: %w", sh.Dest, err)
			}
		}
	}
	return nil
}

// shadowRoute removes r, keeping one journal entry for it however often it comes back. The newest entry is the one
// kept, so undo still restores the routes r needs before r.
func (s *session) shadowRoute(r netlink.Route, ro routeOp) error {
	j := s.spec.Journal
	id, err := j.Record(journal.Op{Kind: string(opShadow), Network: s.spec.Network, Args: ro.args()})
	if err != nil {
		return err
	}
	if err := s.nl.RouteDel(&r); errors.Is(err, syscall.ESRCH) {
		return j.Complete(id)
	} else if err != nil {
		return err
	}
	old, again := s.shadowed[ro]
	if s.shadowed == nil {
		s.shadowed = map[routeOp]uint64{}
	}
	s.shadowed[ro] = id
	if again {
		return j.Complete(old)
	}
	return nil
}

func (s *session) replaceJournalledRoute(r netlink.Route, dev string) error {
	ro, err := routeOpOf(r, dev)
	if err != nil {
		return err
	}
	id, err := s.spec.Journal.Record(journal.Op{Kind: string(opRoute), Network: s.spec.Network, Args: ro.args()})
	if err != nil {
		return err
	}
	if err := s.nl.RouteReplace(&r); err != nil {
		return errors.Join(err, s.spec.Journal.Complete(id))
	}
	if s.ownRouteEntries == nil {
		s.ownRouteEntries = map[netip.Prefix][]uint64{}
	}
	s.forgetRoute(ro.dst)
	s.ownRouteEntries[ro.dst] = append(s.ownRouteEntries[ro.dst], id)
	return nil
}

// forgetRoute completes the journal entries of our routes to dst that are gone. It keeps those the journal fails to
// complete for the next call; undoing one does no harm.
func (s *session) forgetRoute(dst netip.Prefix) {
	s.ownRouteEntries[dst] = slices.DeleteFunc(s.ownRouteEntries[dst], func(id uint64) bool {
		err := s.spec.Journal.Complete(id)
		if err != nil {
			slog.Warn("cannot complete the journal entry of a route that is gone", "dest", dst, "err", err)
		}
		return err == nil
	})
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
