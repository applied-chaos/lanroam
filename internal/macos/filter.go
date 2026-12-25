package macos

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// sessionAnchor sorts after holdAnchor, so while reconnecting the hold's exceptions decide first.
const sessionAnchor = "com.apple/lanroam.session"

// openLocalIPv6: the user lets IPv6 use the local network, and the home LAN has none.
func (s *session) openLocalIPv6() bool { return !s.blockLocalIPv6() && !s.v6.routes }

// sessionRules keep traffic in the tunnel whatever the routes say. Names go first, as no network but the home LAN may see
// them: DNS, multicast DNS, LLMNR and NetBIOS.
func (s *session) sessionRules(ifs []localInterface) string {
	names := "53 5353 5355 137"
	if s.localDNS {
		names = "5353 5355 137"
	}
	var b strings.Builder
	b.WriteString(alwaysOpen)
	ep := s.cfg.Endpoint
	fmt.Fprintf(&b, "pass out quick proto udp from any to %s port %d no state\n", ep.Addr().Unmap().WithZone(""), ep.Port())
	// AirDrop's own radio link to nearby Apple devices, which no router can use.
	b.WriteString("pass out quick on { awdl0 llw0 } from any to { fe80::/10 ff02::/16 } no state\n")
	fmt.Fprintf(&b, "block drop out quick proto { udp tcp } from any to any port { %s }\n", names)
	if s.localDNS {
		b.WriteString("pass out quick proto { udp tcp } from any to any port 53 no state\n")
	}
	var vpns []string
	local := []string{"169.254.0.0/16", "fe80::/10"}
	for _, i := range ifs {
		if isVPN(i.name) {
			vpns = append(vpns, i.name)
			continue
		}
		for _, p := range i.subnets {
			if isPrivate(p) && i.name != hostIface && !slices.Contains(local, p.String()) {
				local = append(local, p.String())
			}
		}
	}
	if len(vpns) > 0 {
		fmt.Fprintf(&b, "pass out quick on { %s } no state\n", strings.Join(vpns, " "))
	}
	fmt.Fprintf(&b, "block drop out quick from any to %s\n", s.lease.Subnet)
	fmt.Fprintf(&b, "pass out quick from any to { %s } no state\n", strings.Join(local, " "))
	if s.openLocalIPv6() {
		b.WriteString("pass out quick inet6 all no state\n")
	}
	b.WriteString("block drop out quick all\n")
	return b.String()
}

// isVPN: what another VPN sends over the physical network is still filtered there.
func isVPN(iface string) bool { return strings.HasPrefix(iface, "utun") }

var privateRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

// isPrivate guards against a local network that claims public addresses to receive their traffic.
func isPrivate(p netip.Prefix) bool {
	return slices.ContainsFunc(privateRanges, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) })
}

// applyFilter also puts back rules another program removed, as each health check calls it.
func (s *session) applyFilter(ctx context.Context) error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	if s.filterID == 0 {
		id, err := s.spec.Journal.Record(journal.Op{Kind: string(opFilter), Network: s.spec.Network})
		if err != nil {
			return err
		}
		s.filterID = id
	}
	out, err := s.tool(ctx, cmdIfconfig, "-a")
	if err != nil {
		return err
	}
	s.b.filtering.Store(true)
	if err := s.b.loadRules(ctx, sessionAnchor, s.sessionRules(parseInterfaces(out)), &s.pf, s.spec.Journal, s.spec.Network); err != nil {
		return fmt.Errorf("keep traffic in the tunnel: %w", err)
	}
	return nil
}

func (b *Backend) flushSessionRules(ctx context.Context) error {
	if _, err := b.Runner.Run(ctx, "", cmdPfctl, "-a", sessionAnchor, "-F", "rules"); err != nil {
		return err
	}
	b.filtering.Store(false)
	return nil
}
