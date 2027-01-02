package windows

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// Protocol is an IP protocol number. AnyProtocol matches them all.
type Protocol uint8

const (
	AnyProtocol Protocol = 0
	TCP         Protocol = 6
	UDP         Protocol = 17
)

// Family is an IP version. AnyFamily matches both.
type Family uint8

const (
	AnyFamily Family = 0
	V4        Family = 4
	V6        Family = 6
)

func familyOf(a netip.Addr) Family {
	if a.Is4() {
		return V4
	}
	return V6
}

// Pass is traffic a block lets through. Zero fields match anything.
type Pass struct {
	Family     Family
	Loopback   bool
	Adapter    string // leaving by this interface GUID
	Daemon     bool   // sent by this program
	Protocol   Protocol
	Remote     netip.Addr
	RemotePort uint16
	LocalPort  uint16
	ICMPv6Type uint8 // only this message type, whatever Protocol says
}

func holdPasses(guid string, h daemon.Hold) []Pass {
	ps := []Pass{
		{Loopback: true},
		{Family: V4, Protocol: UDP, LocalPort: 68, RemotePort: 67},
		{Family: V6, Protocol: UDP, LocalPort: 546, RemotePort: 547},
	}
	if guid != "" {
		ps = append(ps, Pass{Adapter: guid})
	}
	for _, t := range plan.NeighbourDiscovery {
		ps = append(ps, Pass{Family: V6, ICMPv6Type: t})
	}
	to := func(proto Protocol, ep netip.AddrPort) {
		a := ep.Addr().Unmap().WithZone("")
		ps = append(ps, Pass{Family: familyOf(a), Daemon: true, Protocol: proto, Remote: a, RemotePort: ep.Port()})
	}
	if h.Bridge.IsValid() {
		to(UDP, h.Bridge)
	}
	for _, a := range h.Admin {
		to(TCP, a)
	}
	for _, n := range h.Nameservers {
		to(UDP, n)
		to(TCP, n)
	}
	return ps
}

func lookupPasses(servers []netip.AddrPort) []Pass {
	var ps []Pass
	for _, n := range servers {
		a := n.Addr().Unmap().WithZone("")
		for _, proto := range []Protocol{UDP, TCP} {
			ps = append(ps, Pass{Family: familyOf(a), Protocol: proto, Remote: a, RemotePort: n.Port()})
		}
	}
	return ps
}

// Hold implements daemon.OS. The new block is in place before the old one ends.
func (b *Backend) Hold(_ context.Context, h daemon.Hold, _ *journal.Journal) error {
	a, err := b.System.Adapter()
	if err != nil && !errors.Is(err, ErrNoAdapter) {
		return err
	}
	release, err := b.System.BlockAll(holdPasses(a.GUID, h))
	if err != nil {
		return err
	}
	b.unhold()
	b.held = release
	return nil
}

// Release implements daemon.OS. A block never outlives the process, so there is none left by a crash.
func (b *Backend) Release(context.Context) error {
	b.unhold()
	return nil
}

func (b *Backend) unhold() {
	if b.held != nil {
		b.held()
		b.held = nil
	}
}

// unsetNameservers holds the placeholders Windows reports for an interface with no IPv6 DNS server.
var unsetNameservers = netip.MustParsePrefix("fec0::/10")

// Nameservers implements daemon.OS: those of each interface with a default route.
func (b *Backend) Nameservers(context.Context) []netip.AddrPort { return b.nameservers() }

func (b *Backend) nameservers() []netip.AddrPort {
	table, err := b.System.Routes()
	if err != nil {
		return nil
	}
	a, _ := b.System.Adapter()
	var out []netip.AddrPort
	for _, r := range table {
		if r.Dest.Bits() != 0 || r.Iface == a.GUID {
			continue
		}
		for _, n := range b.System.Nameservers(r.Iface) {
			n = n.Unmap()
			if n.IsLoopback() || unsetNameservers.Contains(n) {
				continue
			}
			if n.Is6() && n.IsLinkLocalUnicast() {
				i, err := b.System.Index(r.Iface)
				if err != nil {
					continue
				}
				n = n.WithZone(strconv.FormatUint(uint64(i), 10))
			}
			if s := netip.AddrPortFrom(n, 53); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}
