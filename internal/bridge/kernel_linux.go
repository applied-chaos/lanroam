package bridge

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables"
	mdnetlink "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Netlink drives kernel WireGuard. It only ever touches the Interface device, VXLANInterface and its own ports.
type Netlink struct {
	nl         *netlink.Handle
	wg         *wgctrl.Client
	nft        *nftables.Conn // for reads; setBridgeRules opens its own
	nftOpts    []nftables.ConnOption
	ns         netns.NsHandle
	route      routeSockets
	hostBridge string
}

// processNetNS is the network namespace the process started in; empty if it could not be read.
var processNetNS = func() string {
	ns, err := netns.Get()
	if err != nil {
		return ""
	}
	defer func() { _ = ns.Close() }()
	return ns.UniqueId()
}()

// nftBuffer holds one whole transaction and the kernel's reply to every message in it, which queue up unread.
const nftBuffer = 8 << 20

func growNFTBuffers(c *mdnetlink.Conn) error {
	return errors.Join(c.SetReadBuffer(nftBuffer), c.SetWriteBuffer(nftBuffer))
}

// NewNetlink opens sockets in the calling thread's network namespace.
func NewNetlink(hostBridge string) (*Netlink, error) {
	nl, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	wg, err := wgctrl.New()
	if err != nil {
		nl.Close()
		return nil, err
	}
	ns, err := netns.Get()
	if err != nil {
		nl.Close()
		_ = wg.Close()
		return nil, err
	}
	// nftables dials per call, on any thread. Naming the namespace makes it call setns, which needs CAP_SYS_ADMIN
	// even for the current one, so do that only when the caller has left the process's own.
	opts := []nftables.ConnOption{nftables.WithSockOptions(growNFTBuffers)}
	if ns.UniqueId() != processNetNS {
		opts = append(opts, nftables.WithNetNSFd(int(ns)))
	}
	nft, err := nftables.New(opts...)
	if err != nil {
		nl.Close()
		_ = wg.Close()
		_ = ns.Close()
		return nil, err
	}
	route, err := openRouteSockets()
	if err != nil {
		nl.Close()
		_ = wg.Close()
		_ = ns.Close()
		return nil, err
	}
	return &Netlink{nl: nl, wg: wg, nft: nft, nftOpts: opts, ns: ns, route: route, hostBridge: hostBridge}, nil
}

// OpenKernel opens the Linux backend in the calling thread's network namespace.
func OpenKernel(hostBridge string) (OSKernel, error) {
	n, err := NewNetlink(hostBridge)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (n *Netlink) Close() error {
	n.route.close()
	n.nl.Close()
	_ = n.ns.Close()
	return n.wg.Close()
}

func (n *Netlink) link() (netlink.Link, error) {
	l, err := n.nl.LinkByName(Interface)
	if err != nil {
		return nil, err
	}
	if l.Type() != "wireguard" {
		return nil, fmt.Errorf("%s exists but is a %s device, refusing to touch it", Interface, l.Type())
	}
	return l, nil
}

func (n *Netlink) Peers() ([]wgtypes.Key, error) {
	if _, err := n.link(); errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	dev, err := n.wg.Device(Interface)
	if err != nil {
		return nil, err
	}
	keys := make([]wgtypes.Key, len(dev.Peers))
	for i, p := range dev.Peers {
		keys[i] = p.PublicKey
	}
	return keys, nil
}

func (n *Netlink) Current() (Current, error) {
	var c Current
	if hb, err := n.nl.LinkByName(n.hostBridge); err == nil {
		c.HostBridge = hb.Type() == "bridge"
		as, err := n.nl.AddrList(hb, netlink.FAMILY_ALL)
		if err != nil {
			return Current{}, err
		}
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.IPNet.String()); err == nil {
				c.LAN = append(c.LAN, p)
			}
		}
	} else if !errors.As(err, new(netlink.LinkNotFoundError)) {
		return Current{}, err
	}
	v, err := n.vxlanState()
	if err != nil {
		return Current{}, err
	}
	c.VXLAN = v
	l, err := n.link()
	if err != nil && !errors.As(err, new(netlink.LinkNotFoundError)) {
		return Current{}, err
	}
	if c.Ports, err = n.ports(); err != nil {
		return Current{}, err
	}
	if c.Rules, c.RulesDamaged, err = n.bridgeRules(); err != nil {
		return Current{}, err
	}
	if l == nil {
		return c, nil
	}
	for vni, p := range c.Ports {
		if p.RouteMTU, err = n.routeMTU(l, p); err != nil {
			return Current{}, err
		}
		c.Ports[vni] = p
	}
	c.Exists = true
	c.Up, c.MTU, c.Peers = l.Attrs().Flags&net.FlagUp != 0, l.Attrs().MTU, map[wgtypes.Key]PeerState{}
	addrs, err := n.nl.AddrList(l, netlink.FAMILY_V4)
	if err != nil {
		return Current{}, err
	}
	if len(addrs) == 1 {
		c.Address, _ = netip.ParsePrefix(addrs[0].IPNet.String())
	} else if len(addrs) > 1 {
		// not ours: leave invalid so SetAddress replaces all of them
		c.Address = netip.Prefix{}
	}
	dev, err := n.wg.Device(Interface)
	if err != nil {
		return Current{}, err
	}
	c.ListenPort = dev.ListenPort
	if dev.PrivateKey != (wgtypes.Key{}) {
		c.PublicKey = dev.PublicKey
	}
	for _, p := range dev.Peers {
		ps := PeerState{
			Keepalive:     int(p.PersistentKeepaliveInterval / time.Second),
			LastHandshake: p.LastHandshakeTime,
			Rx:            uint64(p.ReceiveBytes),
			Tx:            uint64(p.TransmitBytes),
			PSK:           p.PresharedKey,
		}
		if p.Endpoint != nil {
			if a, ok := netip.AddrFromSlice(p.Endpoint.IP); ok {
				ps.Endpoint = netip.AddrPortFrom(a.Unmap(), uint16(p.Endpoint.Port))
			}
		}
		if len(p.AllowedIPs) == 1 {
			if pf, ok := netip.AddrFromSlice(p.AllowedIPs[0].IP.To4()); ok {
				if ones, _ := p.AllowedIPs[0].Mask.Size(); ones == 32 {
					ps.Address = pf
				}
			}
		}
		c.Peers[p.PublicKey] = ps
	}
	return c, nil
}

func (n *Netlink) vxlan() (*netlink.Vxlan, error) {
	l, err := n.nl.LinkByName(VXLANInterface)
	if err != nil {
		return nil, err
	}
	v, ok := l.(*netlink.Vxlan)
	if !ok {
		return nil, fmt.Errorf("%s exists but is a %s device, refusing to touch it", VXLANInterface, l.Type())
	}
	return v, nil
}

func (n *Netlink) vxlanState() (VXLANState, error) {
	v, err := n.vxlan()
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return VXLANState{}, nil
	}
	if err != nil {
		return VXLANState{}, err
	}
	s := VXLANState{Exists: true, Up: v.Flags&net.FlagUp != 0, MTU: v.MTU, VNI: v.VxlanId, Port: v.Port, FDB: map[netip.Addr]bool{}}
	s.Local, _ = netip.AddrFromSlice(v.SrcAddr.To4())
	if v.MasterIndex != 0 {
		m, err := n.nl.LinkByIndex(v.MasterIndex)
		if err != nil {
			return VXLANState{}, err
		}
		s.Master = m.Attrs().Name
		pi, err := n.nl.LinkGetProtinfo(v)
		if err != nil {
			return VXLANState{}, err
		}
		s.Hairpin = pi.Hairpin
	}
	ns, err := n.nl.NeighList(v.Index, syscall.AF_BRIDGE)
	if err != nil {
		return VXLANState{}, err
	}
	for _, e := range ns {
		if e.IP == nil || !isZeroMAC(e.HardwareAddr) {
			continue
		}
		if a, ok := netip.AddrFromSlice(e.IP.To4()); ok {
			s.FDB[a] = true
		}
	}
	return s, nil
}

func (n *Netlink) ports() (map[int]Port, error) {
	links, err := n.nl.LinkList()
	if err != nil {
		return nil, err
	}
	ports := map[int]Port{}
	for _, l := range links {
		v, ok := l.(*netlink.Vxlan)
		if !ok || !strings.HasPrefix(v.Name, ownedPortPrefix) {
			continue
		}
		p := Port{VNI: v.VxlanId, DstPort: v.Port, MTU: v.MTU, Up: v.Flags&net.FlagUp != 0}
		p.Local, _ = netip.AddrFromSlice(v.SrcAddr.To4())
		p.Remote, _ = netip.AddrFromSlice(v.Group.To4())
		if v.MasterIndex != 0 {
			m, err := n.nl.LinkByIndex(v.MasterIndex)
			if err != nil {
				return nil, err
			}
			p.Master = m.Attrs().Name
			pi, err := n.nl.LinkGetProtinfo(v)
			if err != nil {
				return nil, err
			}
			p.Hairpin = pi.Hairpin
		}
		ports[p.VNI] = p
	}
	return ports, nil
}

func (n *Netlink) routeMTU(wg netlink.Link, p Port) (int, error) {
	if !p.Remote.IsValid() {
		return 0, nil
	}
	rs, err := n.nl.RouteListFiltered(netlink.FAMILY_V4, n.portRoute(wg, p), netlink.RT_FILTER_DST|netlink.RT_FILTER_OIF)
	if err != nil || len(rs) != 1 {
		return 0, err
	}
	return rs[0].MTU, nil
}

func (n *Netlink) portRoute(wg netlink.Link, p Port) *netlink.Route {
	return &netlink.Route{LinkIndex: wg.Attrs().Index, Dst: &net.IPNet{IP: p.Remote.AsSlice(), Mask: net.CIDRMask(32, 32)},
		Scope: netlink.SCOPE_LINK, MTU: p.RouteMTU}
}

func (n *Netlink) createPort(p Port, closed bool) (err error) {
	wg, err := n.link()
	if err != nil {
		return err
	}
	if err := n.nl.RouteReplace(n.portRoute(wg, p)); err != nil {
		return fmt.Errorf("route to %s: %w", p.Remote, err)
	}
	undo := func() error { return n.deletePortRoute(wg, p) }
	defer func() {
		if err != nil {
			err = errors.Join(err, undo())
		}
	}()
	m, err := n.nl.LinkByName(p.Master)
	if err != nil {
		return err
	}
	v := &netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: PortName(p.VNI), MTU: p.MTU},
		VxlanId:   p.VNI, Port: p.DstPort, SrcAddr: p.Local.AsSlice(), Group: p.Remote.AsSlice(),
	}
	if err := n.nl.LinkAdd(v); err != nil {
		return err
	}
	undo = func() error { return errors.Join(n.nl.LinkDel(v), n.deletePortRoute(wg, p)) }
	if err := n.nl.LinkSetMaster(v, m); err != nil {
		return err
	}
	if err := n.nl.LinkSetUp(v); err != nil || !closed {
		return err
	}
	// The kernel opens a port as it comes up, so it can only be closed afterwards. A loop dies as soon as it closes.
	return n.route.setBridgePortState(v.Index, false)
}

func (n *Netlink) deletePortRoute(wg netlink.Link, p Port) error {
	if err := n.nl.RouteDel(n.portRoute(wg, p)); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("deleting the route to %s: %w", p.Remote, err)
	}
	return nil
}

func (n *Netlink) deletePort(p Port) error {
	if wg, err := n.link(); err == nil && p.Remote.IsValid() {
		if err := n.deletePortRoute(wg, p); err != nil {
			return err
		}
	}
	l, err := n.nl.LinkByName(PortName(p.VNI))
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}
	if err != nil {
		return err
	}
	return n.nl.LinkDel(l)
}

func isZeroMAC(m net.HardwareAddr) bool {
	return !slices.ContainsFunc(m, func(b byte) bool { return b != 0 })
}

func (n *Netlink) fdbEntry(v *netlink.Vxlan, dst netip.Addr) *netlink.Neigh {
	return &netlink.Neigh{
		LinkIndex:    v.Index,
		Family:       syscall.AF_BRIDGE,
		State:        netlink.NUD_PERMANENT,
		Flags:        netlink.NTF_SELF,
		IP:           dst.AsSlice(),
		HardwareAddr: net.HardwareAddr{0, 0, 0, 0, 0, 0},
	}
}

func (n *Netlink) applyVXLAN(a Action) (bool, error) {
	switch a := a.(type) {
	case CreateVXLAN:
		return true, n.nl.LinkAdd(&netlink.Vxlan{
			LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface, MTU: a.MTU},
			VxlanId:   vxlan.VNI, Port: vxlan.Port, SrcAddr: net.IP(a.Local.AsSlice()), Learning: true,
		})
	case DeleteVXLAN, SetVXLANMTU, EnslaveVXLAN, VXLANHairpin, VXLANUp, AddFDB, DelFDB:
		v, err := n.vxlan()
		if err != nil {
			return true, err
		}
		switch a := a.(type) {
		case DeleteVXLAN:
			return true, n.nl.LinkDel(v)
		case SetVXLANMTU:
			return true, n.nl.LinkSetMTU(v, a.MTU)
		case EnslaveVXLAN:
			m, err := n.nl.LinkByName(a.Master)
			if err != nil {
				return true, err
			}
			return true, n.nl.LinkSetMaster(v, m)
		case VXLANHairpin:
			return true, n.nl.LinkSetHairpin(v, true)
		case VXLANUp:
			return true, n.nl.LinkSetUp(v)
		case AddFDB:
			return true, n.nl.NeighAppend(n.fdbEntry(v, a.Dst))
		case DelFDB:
			return true, n.nl.NeighDel(n.fdbEntry(v, a.Dst))
		}
	}
	return false, nil
}

// setAddress puts the port routes back: the kernel drops every route on a device that loses its last address.
func (n *Netlink) setAddress(wg netlink.Link, want netip.Prefix) error {
	addr, err := netlink.ParseAddr(want.String())
	if err != nil {
		return err
	}
	routes, err := n.nl.RouteList(wg, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	old, err := n.nl.AddrList(wg, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	for i := range old {
		if err := n.nl.AddrDel(wg, &old[i]); err != nil {
			return err
		}
	}
	if err := n.nl.AddrAdd(wg, addr); err != nil {
		return err
	}
	for i, r := range routes {
		if r.Dst == nil || r.Protocol == unix.RTPROT_KERNEL {
			continue
		}
		if ones, _ := r.Dst.Mask.Size(); ones != 32 {
			continue
		}
		if err := n.nl.RouteReplace(&routes[i]); err != nil {
			return fmt.Errorf("restoring the route to %s: %w", r.Dst, err)
		}
	}
	return nil
}

func (n *Netlink) Apply(a Action) error {
	if ok, err := n.applyVXLAN(a); ok {
		return err
	}
	switch a := a.(type) {
	case CreatePort:
		return n.createPort(a.Port, a.Closed)
	case DeletePort:
		return n.deletePort(a.Port)
	case SetBridgeRules:
		return n.setBridgeRules(a.Rules)
	}
	if _, ok := a.(CreateLink); ok {
		return n.nl.LinkAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: Interface}, LinkType: "wireguard"})
	}
	l, err := n.link()
	if err != nil {
		return err
	}
	switch a := a.(type) {
	case SetMTU:
		return n.nl.LinkSetMTU(l, a.MTU)
	case SetAddress:
		return n.setAddress(l, a.Address)
	case ConfigureDevice:
		return n.wg.ConfigureDevice(Interface, wgtypes.Config{PrivateKey: &a.PrivateKey, ListenPort: &a.ListenPort})
	case SetPeer:
		ka := time.Duration(a.Keepalive) * time.Second
		var ep *net.UDPAddr
		if a.Endpoint.IsValid() {
			ep = net.UDPAddrFromAddrPort(a.Endpoint)
		}
		return n.wg.ConfigureDevice(Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey:                   a.Key,
			Endpoint:                    ep,
			PresharedKey:                &a.PSK,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  []net.IPNet{{IP: a.Address.AsSlice(), Mask: net.CIDRMask(32, 32)}},
			PersistentKeepaliveInterval: &ka,
		}}})
	case RemovePeer:
		return n.wg.ConfigureDevice(Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: a.Key, Remove: true}}})
	case LinkUp:
		return n.nl.LinkSetUp(l)
	}
	return fmt.Errorf("unknown action %T", a)
}
