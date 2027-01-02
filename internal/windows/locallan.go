package windows

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// LANBlock blocks all traffic but what it allows. OnlyIPv6, when set, narrows the IPv6 half to those addresses.
type LANBlock struct {
	AllowOut, AllowIn []Pass
	OnlyIPv6          []netip.Prefix
}

type Interface struct {
	GUID     string
	Type     uint32 // the IANA ifType
	Hardware bool
	MAC      string
}

const (
	ifTypeEthernet = 6
	ifTypePPP      = 23
	ifTypeVirtual  = 53 // Wintun and WireGuard
	ifTypeTunnel   = 131
)

// Messages that only ever arrive: multicast listener queries and router advertisements.
var arrivingICMPv6 = []uint8{130, 134}

func (s *session) splitVisited(ifs []Interface, table []Route) (vpnsAndGuests, visited []string) {
	wayOut := func(i Interface) bool {
		return slices.ContainsFunc(table, func(r Route) bool { return r.Dest.Bits() == 0 && r.Iface == i.GUID })
	}
	sharesCard := func(i Interface) bool {
		return slices.ContainsFunc(ifs, func(o Interface) bool { return o.Hardware && o.MAC == i.MAC })
	}
	for _, i := range ifs {
		vpn := i.Type == ifTypePPP || i.Type == ifTypeVirtual || i.Type == ifTypeTunnel
		guests := i.Type == ifTypeEthernet && !i.Hardware && !wayOut(i) && !sharesCard(i)
		switch {
		case i.GUID == s.adapter.GUID:
		case i.GUID != s.path.Iface && (vpn || guests):
			vpnsAndGuests = append(vpnsAndGuests, i.GUID)
		default:
			visited = append(visited, i.GUID)
		}
	}
	return vpnsAndGuests, visited
}

func (s *session) localLANBlock() (LANBlock, error) {
	ifs, err := s.b.System.Interfaces()
	if err != nil {
		return LANBlock{}, err
	}
	table, err := s.b.System.Routes()
	if err != nil {
		return LANBlock{}, err
	}
	vpnsAndGuests, visited := s.splitVisited(ifs, table)
	passes := holdPasses(s.adapter.GUID, daemon.Hold{Bridge: s.spec.Conn.Endpoint})
	for _, guid := range vpnsAndGuests {
		passes = append(passes, Pass{Adapter: guid})
	}
	b := LANBlock{AllowOut: passes, AllowIn: slices.Clone(passes)}
	for _, t := range arrivingICMPv6 {
		b.AllowIn = append(b.AllowIn, Pass{Family: V6, ICMPv6Type: t})
	}
	if s.localDNS {
		b.AllowOut = append(b.AllowOut, lookupPasses(s.b.nameservers())...)
	}
	if s.blockLocalIPv6() || s.v6.full.Router().IsValid() {
		return b, nil
	}
	var subnets []netip.Prefix
	for _, guid := range visited {
		as, err := s.b.System.Addresses(guid)
		if err != nil {
			return LANBlock{}, err
		}
		for _, a := range as {
			subnets = append(subnets, a.Prefix)
		}
	}
	b.OnlyIPv6 = plan.VisitedIPv6(subnets)
	return b, nil
}

func (s *session) keepLocalLANBlocked() error {
	if s.spec.Mode != plan.Full || !s.spec.BlockLocalLAN {
		return nil
	}
	b, err := s.localLANBlock()
	if err == nil && s.lan.release != nil && reflect.DeepEqual(b, s.lan.block) {
		return nil
	}
	var release func()
	if err == nil {
		release, err = s.b.System.BlockLocalLAN(b)
	}
	if err != nil && s.lan.release != nil && len(s.lan.block.OnlyIPv6) == 0 {
		s.b.log().Warn("cannot update the block on the local LAN; the old one stays", "err", err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("block the local LAN: %w", err)
	}
	s.releaseLocalLAN()
	s.lan.release, s.lan.block = release, b
	return nil
}

func (s *session) releaseLocalLAN() {
	if s.lan.release != nil {
		s.lan.release()
		s.lan.release = nil
	}
}
