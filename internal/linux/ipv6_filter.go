//go:build linux

package linux

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/plan"
)

const (
	filterTable = "lanroam_client"
	filterChain = "ipv6_block"
)

const (
	icmp6NeighbourSolicit = 135
	icmp6NeighbourAdvert  = 136
)

func leavingBy(ifname string) []expr.Any {
	name := make([]byte, unix.IFNAMSIZ)
	copy(name, ifname)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name},
	}
}

func headedFor(p netip.Prefix) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 16, Mask: prefixNet(p).Mask, Xor: make([]byte, 16)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.Masked().Addr().AsSlice()},
	}
}

func neighbourDiscovery() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMPV6}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
		&expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: []byte{icmp6NeighbourSolicit}, ToData: []byte{icmp6NeighbourAdvert}},
	}
}

// ipv6FilterRules drop plan.IPv6BlockPrefixes on every interface but loopback and the home LAN's.
func ipv6FilterRules(endpoint netip.Addr) [][]expr.Any {
	accept, drop := &expr.Verdict{Kind: expr.VerdictAccept}, &expr.Verdict{Kind: expr.VerdictDrop}
	rules := [][]expr.Any{
		append(leavingBy("lo"), accept),
		append(leavingBy(VXLANInterface), accept),
		// A router with a global address must still resolve this host, or the tunnel over it stalls.
		append(neighbourDiscovery(), accept),
	}
	if endpoint.Is6() {
		rules = append(rules, append(headedFor(netip.PrefixFrom(endpoint, 128)), accept))
	}
	for _, p := range plan.IPv6BlockPrefixes {
		rules = append(rules, append(headedFor(p), drop))
	}
	return rules
}

// hostHasIPv6 is false when the kernel has no IPv6, so there is nothing to filter.
func hostHasIPv6() bool {
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

// applyIPv6Filter replaces the whole table in one transaction, so a crash leaves the old rules or the new ones.
func applyIPv6Filter(endpoint netip.Addr) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	table := &nftables.Table{Family: nftables.TableFamilyIPv6, Name: filterTable}
	// Adding first makes the delete succeed when there is no table yet.
	c.AddTable(table)
	c.DelTable(table)
	c.AddTable(table)
	policy := nftables.ChainPolicyAccept
	// Postrouting sees forwarded traffic, such as a container's, as well as the host's own.
	chain := c.AddChain(&nftables.Chain{Name: filterChain, Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityFilter, Policy: &policy})
	for _, r := range ipv6FilterRules(endpoint) {
		c.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: r})
	}
	return c.Flush()
}

// ipv6FilterIntact is false when another tool has flushed the rules.
func ipv6FilterIntact(endpoint netip.Addr) bool {
	c, err := nftables.New()
	if err != nil {
		return false
	}
	rules, err := c.GetRules(&nftables.Table{Family: nftables.TableFamilyIPv6, Name: filterTable}, &nftables.Chain{Name: filterChain})
	return err == nil && len(rules) == len(ipv6FilterRules(endpoint))
}

func removeIPv6Filter() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyIPv6)
	if noNFTables(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list nftables IPv6 tables: %w", err)
	}
	i := slices.IndexFunc(tables, func(t *nftables.Table) bool { return t.Name == filterTable })
	if i < 0 {
		return nil
	}
	c.DelTable(tables[i])
	if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove the IPv6 filter: %w", err)
	}
	return nil
}

// noNFTables reports a kernel without nf_tables: nfnetlink answers EINVAL for a subsystem it does not have.
func noNFTables(err error) bool {
	return slices.ContainsFunc([]error{unix.EINVAL, unix.EPROTONOSUPPORT, unix.EOPNOTSUPP, unix.EAFNOSUPPORT},
		func(e error) bool { return errors.Is(err, e) })
}
