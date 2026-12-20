package bridge

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"
)

const (
	nftTable = "lanroam"
	nftChain = "forward"
)

const (
	tpidDot1Q  = 0x8100
	tpidDot1ad = 0x88a8
)

// vlanStacks are the inline tag layouts a double-tagged frame reaches the hook in: the kernel moves one outer tag
// into metadata, except an 802.1ad tag in front of an 802.1Q one.
var vlanStacks = [][]uint16{{tpidDot1ad, tpidDot1Q}, {tpidDot1Q, tpidDot1Q}}

var dhcpServerPorts = []struct {
	etherType           [2]byte
	port                uint16
	nextHeader, srcPort uint32 // offsets in the IP header; IPv6 has a fixed header
	fixedHeader         bool
}{
	{[2]byte{0x08, 0x00}, 67, 9, 20, false},
	{[2]byte{0x86, 0xdd}, 547, 6, 40, true},
}

func be16(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }

func payloadEq(offset uint32, data ...byte) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: offset, Len: uint32(len(data))},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data},
	}
}

// dhcpMatch matches a UDP datagram from a DHCP server port: untagged by the parsed headers (stack nil), or behind
// the given inline VLAN tags by fixed offsets, which needs a plain header: see evasionMatches.
func dhcpMatch(server int, stack []uint16) []expr.Any {
	p := dhcpServerPorts[server]
	if stack == nil {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.etherType[:]},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: be16(p.port)},
		}
	}
	var e []expr.Any
	off := uint32(12)
	for _, tpid := range stack {
		e = append(e, payloadEq(off, be16(tpid)...)...)
		off += 4
	}
	e = append(e, payloadEq(off, p.etherType[:]...)...)
	ip := off + 2
	if !p.fixedHeader {
		e = append(e, payloadEq(ip, 0x45)...)
	}
	e = append(e, payloadEq(ip+p.nextHeader, unix.IPPROTO_UDP)...)
	return append(e, payloadEq(ip+p.srcPort, be16(p.port)...)...)
}

// ipv6ExtensionHeaders: hop-by-hop, routing, fragment, destination options.
var ipv6ExtensionHeaders = []byte{0, 43, 44, 60}

// evasionMatches are the tagged frames dhcpMatch's fixed offsets cannot read, which a rogue server could use to slip
// past it: IPv4 UDP with options, and IPv6 with an extension header. They are dropped whatever the port.
func evasionMatches(stack []uint16) [][]expr.Any {
	prefix := func(server int) ([]expr.Any, uint32) {
		var e []expr.Any
		off := uint32(12)
		for _, tpid := range stack {
			e = append(e, payloadEq(off, be16(tpid)...)...)
			off += 4
		}
		return append(e, payloadEq(off, dhcpServerPorts[server].etherType[:]...)...), off + 2
	}
	e, ip := prefix(0)
	out := [][]expr.Any{append(append(e,
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: ip, Len: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0x45}}),
		payloadEq(ip+dhcpServerPorts[0].nextHeader, unix.IPPROTO_UDP)...)}
	for _, h := range ipv6ExtensionHeaders {
		e, ip := prefix(1)
		out = append(out, append(e, payloadEq(ip+dhcpServerPorts[1].nextHeader, h)...))
	}
	return out
}

func dhcpRule(table *nftables.Table, chain *nftables.Chain, b DHCPBlock, match []expr.Any) *nftables.Rule {
	key := expr.MetaKeyIIFNAME
	if b.Dir == DHCPToPort {
		key = expr.MetaKeyOIFNAME
	}
	ifname := make([]byte, unix.IFNAMSIZ)
	copy(ifname, PortName(b.VNI))
	exprs := []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname},
	}
	exprs = append(exprs, match...)
	return &nftables.Rule{
		Table: table, Chain: chain,
		UserData: userdata.AppendString(nil, userdata.TypeComment, fmt.Sprintf("lanroam %s %d", b.Dir, b.VNI)),
		Exprs:    append(exprs, &expr.Verdict{Kind: expr.VerdictDrop}),
	}
}

const lanBeaconComment = "lanroam beacon"

func lanBeaconRule(table *nftables.Table, chain *nftables.Chain) *nftables.Rule {
	return &nftables.Rule{
		Table: table, Chain: chain,
		UserData: userdata.AppendString(nil, userdata.TypeComment, lanBeaconComment),
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte(ownedPortPrefix)},
			&expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{beaconEtherType >> 8, beaconEtherType & 0xff}},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	}
}

// setBridgeRules replaces the whole table in one transaction, so a crash leaves the old rules or the new ones.
func (n *Netlink) setBridgeRules(r BridgeRules) error {
	tables, err := n.nft.ListTablesOfFamily(nftables.TableFamilyBridge)
	if err != nil {
		return fmt.Errorf("list nftables bridge tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == nftTable {
			n.nft.DelTable(t)
		}
	}
	if len(r.DHCP) > 0 || r.DropLANBeacons {
		table := n.nft.AddTable(&nftables.Table{Family: nftables.TableFamilyBridge, Name: nftTable})
		accept := nftables.ChainPolicyAccept
		chain := n.nft.AddChain(&nftables.Chain{Name: nftChain, Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &accept})
		if r.DropLANBeacons {
			n.nft.AddRule(lanBeaconRule(table, chain))
		}
		for _, b := range r.DHCP {
			for server := range dhcpServerPorts {
				for _, stack := range append([][]uint16{nil}, vlanStacks...) {
					n.nft.AddRule(dhcpRule(table, chain, b, dhcpMatch(server, stack)))
				}
			}
			for _, stack := range vlanStacks {
				for _, m := range evasionMatches(stack) {
					n.nft.AddRule(dhcpRule(table, chain, b, m))
				}
			}
		}
	}
	if err := n.nft.Flush(); err != nil {
		return fmt.Errorf("apply nftables bridge rules: %w", err)
	}
	return nil
}

func (n *Netlink) bridgeRules() (BridgeRules, error) {
	rules, err := n.nft.GetRules(&nftables.Table{Family: nftables.TableFamilyBridge, Name: nftTable}, &nftables.Chain{Name: nftChain})
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPROTONOSUPPORT) {
		return BridgeRules{}, nil
	}
	if err != nil {
		return BridgeRules{}, fmt.Errorf("read nftables bridge rules: %w", err)
	}
	var out BridgeRules
	for _, r := range rules {
		c, ok := userdata.GetString(r.UserData, userdata.TypeComment)
		if !ok {
			continue
		}
		if c == lanBeaconComment {
			out.DropLANBeacons = true
		} else if b, ok := parseDHCPBlock(c); ok {
			out.DHCP = append(out.DHCP, b)
		}
	}
	out.DHCP = normaliseDHCPBlocks(out.DHCP)
	return out, nil
}

func parseDHCPBlock(comment string) (DHCPBlock, bool) {
	f := strings.Fields(comment)
	if len(f) != 3 || f[0] != "lanroam" {
		return DHCPBlock{}, false
	}
	vni, err := strconv.Atoi(f[2])
	dir := DHCPDirection(f[1])
	if err != nil || (dir != DHCPFromPort && dir != DHCPToPort) {
		return DHCPBlock{}, false
	}
	return DHCPBlock{VNI: vni, Dir: dir}, true
}
