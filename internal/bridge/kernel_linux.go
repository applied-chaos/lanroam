package bridge

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/google/nftables"
	mdnetlink "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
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
