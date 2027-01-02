//go:build linux

package linux

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// table is an nftables table the Client owns. Only one listed here can be written, and Release removes every one.
type table int

const (
	holdTable table = iota
	sessionTable
	ipv6Table
	tableCount
)

var tables = [tableCount]struct {
	family      nftables.TableFamily
	name, chain string
}{
	holdTable:    {nftables.TableFamilyINet, "lanroam_hold", "block"},
	sessionTable: {nftables.TableFamilyINet, "lanroam_session", "outside_tunnel"},
	ipv6Table:    {nftables.TableFamilyIPv6, "lanroam_client", "ipv6_block"},
}

// linkRole is where traffic leaving by an interface goes.
type linkRole int

const (
	// linkOutside is a physical network, or anything not known to be otherwise.
	linkOutside linkRole = iota
	linkOwn
	linkVPN
	// linkGuests is a bridge that only containers and virtual machines are on.
	linkGuests
)

type localLink struct {
	name    string
	role    linkRole
	subnets []netip.Prefix // IPv4
	ipv6    []netip.Prefix
}

func (s *session) localLinks() (map[int]localLink, error) {
	links, err := dump(s.nl.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	addrs, err := dump(func() ([]netlink.Addr, error) { return s.nl.AddrList(nil, netlink.FAMILY_V4) })
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	out := make(map[int]localLink, len(links))
	for _, l := range links {
		out[l.Attrs().Index] = localLink{name: l.Attrs().Name, role: s.roleOf(l, links)}
	}
	for _, a := range addrs {
		l, ok := out[a.LinkIndex]
		if !ok || a.IPNet == nil {
			continue
		}
		ones, _ := a.Mask.Size()
		l.subnets = append(l.subnets, netip.PrefixFrom(netipAddr(a.IP), ones).Masked())
		out[a.LinkIndex] = l
	}
	if !kernelHasIPv6() {
		return out, nil
	}
	addrs6, err := dump(func() ([]netlink.Addr, error) { return s.nl.AddrList(nil, netlink.FAMILY_V6) })
	if err != nil {
		return nil, fmt.Errorf("list IPv6 addresses: %w", err)
	}
	for _, a := range addrs6 {
		if l, ok := out[a.LinkIndex]; ok && a.IPNet != nil {
			ones, _ := a.Mask.Size()
			l.ipv6 = append(l.ipv6, netip.PrefixFrom(netipAddr(a.IP), ones).Masked())
			out[a.LinkIndex] = l
		}
	}
	return out, nil
}

func (s *session) roleOf(l netlink.Link, all []netlink.Link) linkRole {
	switch l.Attrs().Name {
	case "lo", WGInterface, VXLANInterface:
		return linkOwn
	}
	switch l.Type() {
	case "wireguard", "ovpn", "xfrm", "vti", "vti6":
		return linkVPN
	}
	if t, ok := l.(*netlink.Tuntap); ok && t.Mode == netlink.TUNTAP_MODE_TUN {
		return linkVPN
	}
	if _, ok := l.(*netlink.Bridge); !ok || s.isUplink(l) {
		return linkOutside
	}
	for _, m := range all {
		if m.Attrs().MasterIndex != l.Attrs().Index {
			continue
		}
		_, veth := m.(*netlink.Veth)
		if _, tap := m.(*netlink.Tuntap); !veth && !tap {
			return linkOutside
		}
	}
	return linkGuests
}

// isUplink catches a bridge over virtual members that is still the way out, as inside a container.
func (s *session) isUplink(l netlink.Link) bool {
	families := []int{netlink.FAMILY_V4}
	if kernelHasIPv6() {
		families = append(families, netlink.FAMILY_V6)
	}
	for _, family := range families {
		rs, err := s.nl.RouteList(l, family)
		if err != nil || slices.ContainsFunc(rs, func(r netlink.Route) bool { return isDefault(r.Dst) }) {
			return true
		}
	}
	rs, err := s.nl.RouteGet(s.endpoint.AsSlice())
	return err == nil && len(rs) > 0 && rs[0].LinkIndex == l.Attrs().Index
}

func toPort(proto byte, p uint16) []expr.Any {
	return append(isMeta(expr.MetaKeyL4PROTO, proto), isPayload(expr.PayloadBaseTransportHeader, 2, port(p))...)
}

func toSubnet(p netip.Prefix) []expr.Any {
	if p.Addr().Is4() {
		return append(isMeta(expr.MetaKeyNFPROTO, unix.NFPROTO_IPV4), headedFor(p)...)
	}
	return append(isMeta(expr.MetaKeyNFPROTO, unix.NFPROTO_IPV6), headedFor(p)...)
}

// openLocalIPv6: the user lets IPv6 use the local network, and the home LAN has none.
func (s *session) openLocalIPv6() bool {
	return s.spec.LocalIPv6 == plan.AllowIPv6 && !s.v6.Router().IsValid()
}

// sessionRules keep traffic in the tunnel whatever the routes say. Outside it, names may go only to containers, virtual
// machines and nameservers.
func (s *session) sessionRules(links map[int]localLink, home netip.Prefix, nameservers []netip.AddrPort) [][]expr.Any {
	accept, drop := &expr.Verdict{Kind: expr.VerdictAccept}, &expr.Verdict{Kind: expr.VerdictDrop}
	var rules [][]expr.Any
	add := func(v *expr.Verdict, match []expr.Any) { rules = append(rules, append(match, v)) }
	var vpns, guests []string
	var visited []netip.Prefix
	for _, l := range links {
		switch l.role {
		case linkVPN:
			vpns = append(vpns, l.name)
		case linkGuests:
			guests = append(guests, l.name)
		case linkOutside:
			visited = append(append(visited, l.subnets...), l.ipv6...)
		case linkOwn:
		}
	}
	slices.Sort(vpns)
	slices.Sort(guests)

	for _, m := range alwaysOpen() {
		add(accept, m)
	}
	add(accept, to(unix.IPPROTO_UDP, s.p.Endpoint))
	for _, name := range guests {
		add(accept, leavingBy(name))
	}
	for _, n := range nameservers {
		add(accept, to(unix.IPPROTO_UDP, n))
		add(accept, to(unix.IPPROTO_TCP, n))
	}
	for _, proto := range []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
		for _, p := range plan.NamePorts {
			add(drop, toPort(proto, p))
		}
	}
	for _, name := range vpns {
		add(accept, leavingBy(name))
	}
	add(drop, toSubnet(home))
	for _, p := range plan.OpenLocal(s.spec.BlockLocalLAN, visited) {
		add(accept, toSubnet(p))
	}
	if s.openLocalIPv6() {
		if s.spec.BlockLocalLAN {
			for _, p := range plan.VisitedIPv6(visited) {
				add(drop, toSubnet(p))
			}
		}
		add(accept, isMeta(expr.MetaKeyNFPROTO, unix.NFPROTO_IPV6))
	}
	add(drop, nil)
	return rules
}

// keepFilter also puts back rules another program removed, as each health check calls it.
func (s *session) keepFilter(links map[int]localLink, home netip.Prefix) error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	var nameservers []netip.AddrPort
	if s.localDNS {
		nameservers = s.b.localDNSServers()
	}
	rules := s.sessionRules(links, home, nameservers)
	if reflect.DeepEqual(rules, s.filter.rules) && tableIntact(sessionTable, s.filter.loaded) {
		return nil
	}
	if !s.filter.recorded {
		if _, err := s.spec.Journal.Record(journal.Op{Kind: string(opFilter), Network: s.spec.Network, Blocks: true}); err != nil {
			return err
		}
		s.filter.recorded = true
	}
	loaded, err := loadTable(sessionTable, rules)
	if err != nil {
		return fmt.Errorf("keep traffic in the tunnel with nftables: %w", err)
	}
	s.b.filtering.Store(true)
	s.filter.rules, s.filter.loaded = rules, loaded
	return nil
}

func (b *Backend) removeSessionFilter() error {
	if err := removeTable(sessionTable); err != nil {
		return err
	}
	b.filtering.Store(false)
	return nil
}

// replaceTable swaps the whole table in one transaction, so there is never a gap. Postrouting sees forwarded traffic,
// such as a container's, as well as the host's own.
func replaceTable(id table, rules [][]expr.Any) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	table := &nftables.Table{Family: tables[id].family, Name: tables[id].name}
	// Adding first makes the delete succeed when there is no table yet.
	c.AddTable(table)
	c.DelTable(table)
	c.AddTable(table)
	policy := nftables.ChainPolicyAccept
	ch := c.AddChain(&nftables.Chain{Name: tables[id].chain, Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityFilter, Policy: &policy})
	for _, r := range rules {
		c.AddRule(&nftables.Rule{Table: table, Chain: ch, Exprs: r})
	}
	return c.Flush()
}

// loadTable is replaceTable for a table that tableIntact checks later. It returns the rules as the kernel lists them,
// which need not be how we wrote them.
func loadTable(id table, rules [][]expr.Any) ([][]expr.Any, error) {
	if err := replaceTable(id, rules); err != nil {
		return nil, err
	}
	loaded, err := readTable(id)
	if err == nil && len(loaded) != len(rules) {
		err = fmt.Errorf("table %s has %d rules, not the %d just loaded", tables[id].name, len(loaded), len(rules))
	}
	return loaded, err
}

// readTable fails unless the table's chain sees all that leaves, as replaceTable set it up.
func readTable(id table) ([][]expr.Any, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, err
	}
	t, err := c.ListTableOfFamily(tables[id].name, tables[id].family)
	if err != nil {
		return nil, err
	}
	ch, err := c.ListChain(t, tables[id].chain)
	if err != nil {
		return nil, err
	}
	if t.Flags != 0 || ch.Type != nftables.ChainTypeFilter || ch.Hooknum == nil || *ch.Hooknum != *nftables.ChainHookPostrouting ||
		ch.Policy == nil || *ch.Policy != nftables.ChainPolicyAccept {
		return nil, fmt.Errorf("table %s is no longer as it was set up", t.Name)
	}
	listed, err := c.GetRules(t, ch)
	if err != nil {
		return nil, err
	}
	rules := make([][]expr.Any, len(listed))
	for i, r := range listed {
		rules[i] = r.Exprs
	}
	return rules, nil
}

func tableIntact(id table, loaded [][]expr.Any) bool {
	now, err := readTable(id)
	return err == nil && reflect.DeepEqual(now, loaded)
}

func removeTable(id table) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	name := tables[id].name
	found, err := c.ListTablesOfFamily(tables[id].family)
	if noNFTables(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list nftables tables: %w", err)
	}
	i := slices.IndexFunc(found, func(t *nftables.Table) bool { return t.Name == name })
	if i < 0 {
		return nil
	}
	c.DelTable(found[i])
	if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove nftables table %s: %w", name, err)
	}
	return nil
}
