package macos

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const removePrimary = "remove " + ipv6Key + "\nremove " + ipv4Key + "\n"

// syncPrimary makes the tunnel macOS's primary network in Full mode, so that apps look up AAAA records when the home LAN
// has IPv6: macOS lets no interface be primary for IPv6 alone.
func (s *session) syncPrimary(ctx context.Context, table []plan.SystemRoute) {
	if !s.canBePrimary(table) {
		s.leavePrimary(ctx)
		return
	}
	script := s.primaryScript()
	if script == s.primary.script {
		return
	}
	if s.primary.journalID == 0 {
		id, err := s.spec.Journal.Record(journal.Op{Kind: string(opPrimary), Network: s.spec.Network})
		if err != nil {
			s.b.log().Warn("cannot make the tunnel the primary network", "err", err)
			return
		}
		s.primary.journalID = id
	}
	if _, err := s.b.run(ctx, command{name: cmdScutil, stdin: script}); err != nil {
		s.b.log().Warn("cannot make the tunnel the primary network", "err", err)
		return
	}
	s.primary.script = script
}

func (s *session) canBePrimary(table []plan.SystemRoute) bool {
	i := slices.IndexFunc(table, func(r plan.SystemRoute) bool { return r.Dest.Bits() == 0 })
	overVPN := i >= 0 && isVPN(table[i].Interface)
	needsLocalDNS, needsLocalIPv6 := s.appliedDNSScript == "", s.openLocalIPv6()
	bridgeUnpinned := s.cfg.Endpoint.Addr().Is6() && s.v6.pinnedRouter == ""
	return s.spec.Mode == plan.Full && !overVPN && !needsLocalDNS && !needsLocalIPv6 && !bridgeUnpinned
}

func (s *session) primaryScript() string {
	service := func(key, addresses string, router string) string {
		return fmt.Sprintf("d.init\n%sd.add InterfaceName %s\nd.add Router %s\nd.add OverridePrimary # 1\nset %s\n", addresses, hostIface, router, key)
	}
	mask := net.IP(net.CIDRMask(s.lease.Subnet.Bits(), 32))
	v4 := service(ipv4Key, fmt.Sprintf("d.add Addresses * %s\nd.add SubnetMasks * %s\n", s.lease.Address, mask), s.lease.Router.String())
	router := s.v6.full.Router()
	if !router.IsValid() {
		return v4 + "remove " + ipv6Key + "\n"
	}
	return v4 + service(ipv6Key, fmt.Sprintf("d.add Addresses * %s\nd.add PrefixLength * # 64\n", s.v6.addr), router.WithZone("").String())
}

func (s *session) leavePrimary(ctx context.Context) {
	if s.primary.journalID == 0 {
		return
	}
	if _, err := s.b.run(ctx, command{name: cmdScutil, stdin: removePrimary}); err != nil {
		s.b.log().Warn("cannot stop being the primary network", "err", err)
		return
	}
	_ = s.spec.Journal.Complete(s.primary.journalID)
	s.primary.journalID, s.primary.script = 0, ""
}

// readRoutes lists scoped physical defaults in macOS's order of preference: netstat's own order says nothing about it.
func readRoutes(ctx context.Context, r Runner, family string) ([]plan.SystemRoute, error) {
	out, err := r.Run(ctx, "", cmdNetstat, "-rn", "-f", family)
	if err != nil {
		return nil, err
	}
	parse := parseDest
	if family == "inet6" {
		parse = parseDest6
	}
	routes, scoped := parseRoutes(out, parse)
	if len(scoped) > 1 {
		nwi, _ := r.Run(ctx, "", cmdScutil, "--nwi")
		ranked := rankedInterfaces(nwi)
		rank := func(r plan.SystemRoute) int {
			if i := slices.Index(ranked, r.Interface); i >= 0 {
				return i
			}
			return len(ranked)
		}
		slices.SortStableFunc(scoped, func(a, b plan.SystemRoute) int { return rank(a) - rank(b) })
	}
	return append(routes, scoped...), nil
}

// rankedInterfaces reads `scutil --nwi`, best first.
func rankedInterfaces(out string) []string {
	_, names, _ := strings.Cut(out, "Network interfaces:")
	return strings.Fields(names)
}
