package macos

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// openLocalIPv6: the user lets IPv6 use the local network, and the home LAN has none.
func (s *session) openLocalIPv6() bool { return !s.blockLocalIPv6() && !s.v6.full.Router().IsValid() }

// sessionRules keep traffic in the tunnel whatever the routes say. Names may go only to this computer's own virtual
// machines, to nameservers and over AirDrop's radio link.
func (s *session) sessionRules(ifs []localInterface, nameservers []netip.AddrPort) string {
	names := make([]string, len(plan.NamePorts))
	for i, p := range plan.NamePorts {
		names[i] = strconv.Itoa(int(p))
	}
	blocked := s.spec.BlockLocalLAN
	var vpns, guests []string
	var visited, virtual []netip.Prefix
	for _, i := range ifs {
		switch {
		case isVPN(i.name):
			vpns = append(vpns, i.name)
		case i.name == hostIface, i.name == "lo0":
		case i.isVMOnlyBridge():
			guests, virtual = append(guests, i.name), append(virtual, i.subnets...)
		default:
			visited = append(append(visited, i.subnets...), i.ipv6...)
		}
	}
	var b strings.Builder
	b.WriteString(alwaysOpen)
	ep := s.cfg.Endpoint
	fmt.Fprintf(&b, "pass out quick proto udp from any to %s port %d no state\n", ep.Addr().Unmap().WithZone(""), ep.Port())
	// AirDrop's own radio link to nearby Apple devices, which no router can use.
	b.WriteString("pass out quick on { awdl0 llw0 } from any to { fe80::/10 ff02::/16 } no state\n")
	if len(guests) > 0 {
		on := strings.Join(guests, " ")
		fmt.Fprintf(&b, "block drop out quick on { %s } from any to %s\n", on, s.lease.Subnet)
		fmt.Fprintf(&b, "pass out quick on { %s } from any to { %s } no state\n", on, list(plan.OpenLocal(false, virtual)))
	}
	for _, n := range nameservers {
		fmt.Fprintf(&b, "pass out quick proto { udp tcp } from any to %s port %d no state\n", n.Addr().Unmap().WithZone(""), n.Port())
	}
	fmt.Fprintf(&b, "block drop out quick proto { udp tcp } from any to any port { %s }\n", strings.Join(names, " "))
	if len(vpns) > 0 {
		fmt.Fprintf(&b, "pass out quick on { %s } no state\n", strings.Join(vpns, " "))
	}
	fmt.Fprintf(&b, "block drop out quick from any to %s\n", s.lease.Subnet)
	if open := plan.OpenLocal(blocked, visited); len(open) > 0 {
		fmt.Fprintf(&b, "pass out quick from any to { %s } no state\n", list(open))
	}
	if s.openLocalIPv6() {
		if blocked {
			fmt.Fprintf(&b, "block drop out quick from any to { %s }\n", list(plan.VisitedIPv6(visited)))
		}
		b.WriteString("pass out quick inet6 all no state\n")
	}
	b.WriteString("block drop out quick all\n")
	return b.String()
}

func list(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, " ")
}

// isVPN: what another VPN sends over the physical network is still filtered there.
func isVPN(iface string) bool { return strings.HasPrefix(iface, "utun") }

// applyFilter also puts back rules another program removed, as each health check calls it.
func (s *session) applyFilter(ctx context.Context) error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	if s.filterID == 0 {
		id, err := s.spec.Journal.Record(journal.Op{Kind: string(opFilter), Network: s.spec.Network, Blocks: true})
		if err != nil {
			return err
		}
		s.filterID = id
	}
	out, err := s.tool(ctx, cmdIfconfig, "-a")
	if err != nil {
		return err
	}
	var nameservers []netip.AddrPort
	if s.localDNS {
		nameservers = s.b.Nameservers(ctx)
	}
	if err := s.b.loadRules(ctx, sessionAnchor, s.sessionRules(parseInterfaces(out), nameservers), &s.pf, s.spec.Journal, s.spec.Network); err != nil {
		return fmt.Errorf("keep traffic in the tunnel: %w", err)
	}
	s.b.filtering.Store(true)
	return nil
}

func (b *Backend) flushSessionRules(ctx context.Context) error {
	if err := b.flushRules(ctx, sessionAnchor); err != nil {
		return err
	}
	b.filtering.Store(false)
	return nil
}
