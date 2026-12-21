package bridge

import (
	"errors"
	"fmt"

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

// vlanStacks are every two-tag layout; the hook sees both tags inline. A lone tag is moved into metadata, so the
// untagged rule covers it.
var vlanStacks = [][]uint16{{tpidDot1ad, tpidDot1Q}, {tpidDot1Q, tpidDot1Q}, {tpidDot1ad, tpidDot1ad}, {tpidDot1Q, tpidDot1ad}}

var dhcpServerPorts = []struct {
	etherType                 [2]byte
	port                      uint16
	nextHeaderOff, srcPortOff uint32
	fixedHeader               bool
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

func dhcpMatchParsed(server int) []expr.Any {
	p := dhcpServerPorts[server]
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.etherType[:]},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: be16(p.port)},
	}
}

func tagPrefix(server int, stack []uint16) (match []expr.Any, ipOffset uint32) {
	off := uint32(12)
	for _, tpid := range stack {
		match = append(match, payloadEq(off, be16(tpid)...)...)
		off += 4
	}
	return append(match, payloadEq(off, dhcpServerPorts[server].etherType[:]...)...), off + 2
}

func dhcpMatchTagged(server int, stack []uint16) []expr.Any {
	p := dhcpServerPorts[server]
	e, ip := tagPrefix(server, stack)
	if !p.fixedHeader {
		e = append(e, payloadEq(ip, 0x45)...)
	}
	e = append(e, payloadEq(ip+p.nextHeaderOff, unix.IPPROTO_UDP)...)
	return append(e, payloadEq(ip+p.srcPortOff, be16(p.port)...)...)
}

// ipv6ExtensionHeaders: hop-by-hop, routing, fragment, AH, destination options, mobility, HIP, Shim6.
var ipv6ExtensionHeaders = []byte{0, 43, 44, 51, 60, 135, 139, 140}

// evasionMatches are tagged frames dhcpMatchTagged's fixed offsets cannot read, a way past it: IPv4 UDP with
// options, and IPv6 with an extension header. They are dropped whatever the port.
func evasionMatches(stack []uint16) [][]expr.Any {
	e, ip := tagPrefix(0, stack)
	out := [][]expr.Any{append(append(e,
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: ip, Len: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0x45}}),
		payloadEq(ip+dhcpServerPorts[0].nextHeaderOff, unix.IPPROTO_UDP)...)}
	for _, h := range ipv6ExtensionHeaders {
		e, ip := tagPrefix(1, stack)
		out = append(out, append(e, payloadEq(ip+dhcpServerPorts[1].nextHeaderOff, h)...))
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
				n.nft.AddRule(dhcpRule(table, chain, b, dhcpMatchParsed(server)))
				for _, stack := range vlanStacks {
					n.nft.AddRule(dhcpRule(table, chain, b, dhcpMatchTagged(server, stack)))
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
