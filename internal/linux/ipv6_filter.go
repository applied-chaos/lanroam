//go:build linux

package linux

import (
	"errors"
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
	offset, size := uint32(24), uint32(16)
	if p.Addr().Is4() {
		offset, size = 16, 4
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: size},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: size, Mask: prefixNet(p).Mask, Xor: make([]byte, size)},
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

func kernelHasIPv6() bool {
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

func applyIPv6Filter(endpoint netip.Addr) error {
	return replaceTable(nftables.TableFamilyIPv6, filterTable, filterChain, ipv6FilterRules(endpoint))
}

func ipv6FilterHasAllRules(endpoint netip.Addr) bool {
	return tableHasRules(nftables.TableFamilyIPv6, filterTable, filterChain, len(ipv6FilterRules(endpoint)))
}

func removeIPv6Filter() error { return removeTable(nftables.TableFamilyIPv6, filterTable) }

// noNFTables reports a kernel without nf_tables: nfnetlink answers EINVAL for a subsystem it does not have.
func noNFTables(err error) bool {
	return slices.ContainsFunc([]error{unix.EINVAL, unix.EPROTONOSUPPORT, unix.EOPNOTSUPP, unix.EAFNOSUPPORT},
		func(e error) bool { return errors.Is(err, e) })
}
