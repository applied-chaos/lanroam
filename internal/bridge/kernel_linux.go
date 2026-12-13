package bridge

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Netlink drives kernel WireGuard. It only ever touches the Interface device.
type Netlink struct {
	nl *netlink.Handle
	wg *wgctrl.Client
}

// NewNetlink opens sockets in the calling thread's network namespace.
func NewNetlink() (*Netlink, error) {
	nl, err := netlink.NewHandle()
	if err != nil {
		return nil, err
	}
	wg, err := wgctrl.New()
	if err != nil {
		nl.Close()
		return nil, err
	}
	return &Netlink{nl, wg}, nil
}

func (n *Netlink) Close() error {
	n.nl.Close()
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

func (n *Netlink) Current() (Current, error) {
	l, err := n.link()
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return Current{}, nil
	}
	if err != nil {
		return Current{}, err
	}
	c := Current{Exists: true, Up: l.Attrs().Flags&net.FlagUp != 0, MTU: l.Attrs().MTU, Peers: map[wgtypes.Key]PeerState{}}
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
		ps := PeerState{Keepalive: int(p.PersistentKeepaliveInterval / time.Second)}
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

func (n *Netlink) Apply(a Action) error {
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
		old, err := n.nl.AddrList(l, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		for i := range old {
			if err := n.nl.AddrDel(l, &old[i]); err != nil {
				return err
			}
		}
		addr, err := netlink.ParseAddr(a.Address.String())
		if err != nil {
			return err
		}
		return n.nl.AddrAdd(l, addr)
	case ConfigureDevice:
		return n.wg.ConfigureDevice(Interface, wgtypes.Config{PrivateKey: &a.PrivateKey, ListenPort: &a.ListenPort})
	case SetPeer:
		ka := time.Duration(a.Keepalive) * time.Second
		return n.wg.ConfigureDevice(Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey:                   a.Key,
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
