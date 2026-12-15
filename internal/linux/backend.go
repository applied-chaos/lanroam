//go:build linux

// Package linux is the Linux data plane: kernel WireGuard and vxlan over netlink, a DHCP client, routes and DNS.
package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// Interface names the Client owns.
const (
	WGInterface    = "lanroam0"
	VXLANInterface = "lanroam-vx"
	// Ethernet 14 + VXLAN 8 + UDP 8 + IPv4 20
	vxlanOverhead = 50
	defaultMTU    = 1420
)

// Backend implements daemon.OS with kernel WireGuard and vxlan. The zero value uses systemd-resolved when present.
type Backend struct {
	StateDir     string        // holds the resolv.conf backup
	DNS          DNSMode       // how to apply DNS; default auto
	ResolvConf   string        // default /etc/resolv.conf
	LeaseTimeout time.Duration // default 30s
}

// profile is the validated connection Profile.
type profile struct {
	key      wgtypes.Key
	peer     wgtypes.Key
	endpoint *net.UDPAddr
	device   netip.Addr
	bridge   netip.Addr
	mtu      int
	ka       time.Duration
}

func parseProfile(d daemon.Spec) (profile, error) {
	pr := d.Device.Profile
	var p profile
	var err error
	if p.key, err = wgtypes.ParseKey(d.Device.PrivateKey); err != nil {
		return p, fmt.Errorf("device key: %w", err)
	}
	if p.peer, err = wgtypes.ParseKey(pr.BridgePublicKey); err != nil {
		return p, fmt.Errorf("bridge public key: %w", err)
	}
	if p.endpoint, err = net.ResolveUDPAddr("udp4", pr.Endpoint); err != nil {
		return p, fmt.Errorf("bridge endpoint %q: %w", pr.Endpoint, err)
	}
	if p.device, err = addrOf(pr.DeviceAddress); err != nil {
		return p, fmt.Errorf("device address: %w", err)
	}
	if p.bridge, err = addrOf(pr.BridgeAddress); err != nil {
		return p, fmt.Errorf("bridge address: %w", err)
	}
	p.mtu = pr.MTU
	if p.mtu == 0 {
		p.mtu = defaultMTU
	}
	p.ka = time.Duration(pr.Keepalive) * time.Second
	return p, nil
}

func addrOf(s string) (netip.Addr, error) {
	if pf, err := netip.ParsePrefix(s); err == nil {
		return pf.Addr(), nil
	}
	a, err := netip.ParseAddr(s)
	if err == nil && !a.Is4() {
		err = errors.New("must be IPv4")
	}
	return a, err
}

// Connect brings the tunnel, DHCP lease, routes and DNS up. Every change is journalled before it is made.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	p, err := parseProfile(spec)
	if err != nil {
		return nil, err
	}
	nl, err := netlink.NewHandle()
	if err != nil {
		return nil, err
	}
	wg, err := wgctrl.New()
	if err != nil {
		nl.Close()
		return nil, err
	}
	s := &session{b: b, spec: spec, p: p, nl: nl, wg: wg}
	if err := s.setup(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *session) record(kind string, args map[string]string) error {
	_, err := s.spec.Journal.Record(journal.Op{Kind: kind, Network: s.spec.Network, Args: args})
	return err
}

func (s *session) setup(ctx context.Context) error {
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
	lease, err := s.acquire(ctx, vx)
	if err != nil {
		return err
	}
	s.setLease(lease)
	if err := s.applyLease(ctx, vx, lease); err != nil {
		return err
	}
	s.startRenewing()
	return nil
}

// pinEndpoint keeps the Bridge endpoint on its current physical path, so full-tunnel routes never loop it into the tunnel.
func (s *session) pinEndpoint() error {
	rs, err := s.nl.RouteGet(s.p.endpoint.IP)
	if err != nil || len(rs) == 0 {
		return fmt.Errorf("no route to the Bridge endpoint %s: %v", s.p.endpoint.IP, err)
	}
	r := rs[0]
	l, err := s.nl.LinkByIndex(r.LinkIndex)
	if err != nil {
		return err
	}
	s.physGW = netipAddr(r.Gw)
	s.endpoint = netipAddr(s.p.endpoint.IP)
	if l.Attrs().Flags&net.FlagLoopback != 0 {
		return nil
	}
	pin := netlink.Route{Dst: hostNet(s.p.endpoint.IP), Gw: r.Gw, LinkIndex: r.LinkIndex}
	if r.Gw == nil {
		pin.Scope = netlink.SCOPE_LINK
	}
	if err := s.record("route", routeArgs(pin, l.Attrs().Name)); err != nil {
		return err
	}
	return s.nl.RouteReplace(&pin)
}

func (s *session) createWireGuard() (netlink.Link, error) {
	if err := s.record("link", map[string]string{"name": WGInterface, "type": "wireguard"}); err != nil {
		return nil, err
	}
	if err := s.nl.LinkAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: WGInterface, MTU: s.p.mtu}, LinkType: "wireguard"}); err != nil {
		return nil, fmt.Errorf("create %s: %w", WGInterface, err)
	}
	if err := s.wg.ConfigureDevice(WGInterface, wgtypes.Config{
		PrivateKey: &s.p.key, ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey: s.p.peer, Endpoint: s.p.endpoint, ReplaceAllowedIPs: true,
			AllowedIPs:                  []net.IPNet{*hostNet(s.p.bridge.AsSlice())},
			PersistentKeepaliveInterval: &s.p.ka,
		}},
	}); err != nil {
		return nil, fmt.Errorf("configure %s: %w", WGInterface, err)
	}
	l, err := s.nl.LinkByName(WGInterface)
	if err != nil {
		return nil, err
	}
	if err := s.nl.AddrAdd(l, &netlink.Addr{IPNet: hostNet(s.p.device.AsSlice())}); err != nil {
		return nil, err
	}
	return l, s.nl.LinkSetUp(l)
}

func (s *session) createVXLAN(wgl netlink.Link) (netlink.Link, error) {
	if err := s.record("link", map[string]string{"name": VXLANInterface, "type": "vxlan"}); err != nil {
		return nil, err
	}
	if err := s.nl.LinkAdd(&netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface, MTU: s.p.mtu - vxlanOverhead},
		VxlanId:   bridge.VNI, Port: bridge.VXLANPort,
		SrcAddr: s.p.device.AsSlice(), Group: s.p.bridge.AsSlice(), VtepDevIndex: wgl.Attrs().Index,
	}); err != nil {
		return nil, fmt.Errorf("create %s: %w", VXLANInterface, err)
	}
	l, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return nil, err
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
			return lease, fmt.Errorf("no WireGuard handshake with the Bridge at %s: check the endpoint is reachable and the Bridge is online", s.p.endpoint)
		}
		return lease, fmt.Errorf("the Bridge answered but the home LAN gave no DHCP lease: %w", err)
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
		if r.Dst == nil || r.Table != 254 {
			continue
		}
		if _, ok := names[r.LinkIndex]; !ok {
			l, err := s.nl.LinkByIndex(r.LinkIndex)
			if err != nil {
				continue
			}
			names[r.LinkIndex] = l.Attrs().Name
		}
		pf, _ := netip.ParsePrefix(r.Dst.String())
		existing = append(existing, plan.SystemRoute{Dest: pf, Interface: names[r.LinkIndex], Gateway: netipAddr(r.Gw)})
	}
	keep := []netip.Addr{s.endpoint}
	if s.physGW.IsValid() {
		keep = append(keep, s.physGW)
	}
	for _, sh := range plan.Shadow(lease.Subnet, VXLANInterface, keep, existing) {
		for _, r := range rs {
			if r.Dst == nil || r.Table != 254 || r.Dst.String() != sh.Dest.String() || names[r.LinkIndex] != sh.Interface || netipAddr(r.Gw) != sh.Gateway {
				continue
			}
			if err := s.record("shadow", routeArgs(r, sh.Interface)); err != nil {
				return err
			}
			if err := s.nl.RouteDel(&r); err != nil {
				return fmt.Errorf("shadow %s: %w", sh.Dest, err)
			}
		}
	}
	return nil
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
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), 32)}
}

func netipAddr(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

func routeArgs(r netlink.Route, dev string) map[string]string {
	a := map[string]string{
		"dst": r.Dst.String(), "dev": dev, "metric": strconv.Itoa(r.Priority),
		"scope": strconv.Itoa(int(r.Scope)), "proto": strconv.Itoa(int(r.Protocol)),
	}
	if r.Gw != nil {
		a["gw"] = r.Gw.String()
	}
	if r.Src != nil {
		a["src"] = r.Src.String()
	}
	return a
}
