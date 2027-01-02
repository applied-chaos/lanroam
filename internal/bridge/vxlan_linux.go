package bridge

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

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
