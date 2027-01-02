package bridge

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

const (
	nftTable = "lanroam"

	nftForwardChain = "forward"
	nftInputChain   = "input"
	nftOutputChain  = "output"
	nftDHCPChain    = "dhcp"
	nftPeerSet      = "peers"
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

func ifnameBytes(name string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, name)
	return b
}

func ifnameEq(key expr.MetaKey, name string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(name)},
	}
}

// ownedRule is one rule of the firewall; its comment is what Current reads back.
type ownedRule struct {
	comment string
	exprs   []expr.Any
}

type ownedChain struct {
	name  string
	hook  *nftables.ChainHook // nil for a chain only jumped to
	rules []ownedRule
}

const (
	lanBeaconComment  = "lanroam beacon"
	dhcpMatchComment  = "lanroam dhcp"
	tunnelPeerComment = "lanroam tunnel peers"
	tunnelDropComment = "lanroam tunnel drop"
)

func lanBeaconRule() ownedRule {
	return ownedRule{lanBeaconComment, []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte(ownedPortPrefix)},
		&expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{beaconEtherType >> 8, beaconEtherType & 0xff}},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}}
}

func dhcpDropRules() []ownedRule {
	var out []ownedRule
	drop := func(match []expr.Any) {
		out = append(out, ownedRule{dhcpMatchComment, append(match, &expr.Verdict{Kind: expr.VerdictDrop})})
	}
	for server := range dhcpServerPorts {
		drop(dhcpMatchParsed(server))
		for _, stack := range vlanStacks {
			drop(dhcpMatchTagged(server, stack))
		}
	}
	for _, stack := range vlanStacks {
		for _, m := range evasionMatches(stack) {
			drop(m)
		}
	}
	return out
}

func dhcpJumpRule(b DHCPBlock) ownedRule {
	key := expr.MetaKeyIIFNAME
	if b.Dir == DHCPToPort {
		key = expr.MetaKeyOIFNAME
	}
	return ownedRule{fmt.Sprintf("lanroam %s %d", b.Dir, b.VNI),
		append(ifnameEq(key, PortName(b.VNI)), &expr.Verdict{Kind: expr.VerdictJump, Chain: nftDHCPChain})}
}

// bridgeChains are the bridge table's chains. The Bridge computer's own traffic skips the forward hook.
func bridgeChains(r BridgeRules) []ownedChain {
	forward := ownedChain{name: nftForwardChain, hook: nftables.ChainHookForward}
	input := ownedChain{name: nftInputChain, hook: nftables.ChainHookInput}
	output := ownedChain{name: nftOutputChain, hook: nftables.ChainHookOutput}
	if r.DropLANBeacons {
		forward.rules = append(forward.rules, lanBeaconRule())
	}
	for _, b := range r.DHCP {
		jump := dhcpJumpRule(b)
		forward.rules = append(forward.rules, jump)
		if b.Dir == DHCPToPort {
			output.rules = append(output.rules, jump)
		} else {
			input.rules = append(input.rules, jump)
		}
	}
	dhcp := ownedChain{name: nftDHCPChain}
	if len(r.DHCP) > 0 {
		dhcp.rules = dhcpDropRules()
	}
	return []ownedChain{dhcp, forward, input, output}
}

func tunnelPortMatch() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: be16(vxlan.Port)},
	}
}

// tunnelChains are the inet table's chains. The input hook sees reassembled packets, so every one has its VXLAN header.
func tunnelChains(f *TunnelFilter) []ownedChain {
	if f == nil {
		return []ownedChain{{name: nftInputChain}}
	}
	peers := append(ifnameEq(expr.MetaKeyIIFNAME, Interface),
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}})
	peers = append(append(peers, tunnelPortMatch()...),
		&expr.Payload{DestRegister: unix.NFT_REG32_00, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Payload{DestRegister: unix.NFT_REG32_01, Base: expr.PayloadBaseTransportHeader, Offset: 12, Len: 3},
		&expr.Lookup{SourceRegister: unix.NFT_REG32_00, SetName: nftPeerSet},
		&expr.Verdict{Kind: expr.VerdictAccept})
	return []ownedChain{{name: nftInputChain, hook: nftables.ChainHookInput, rules: []ownedRule{
		{tunnelPeerComment, peers},
		{tunnelDropComment, append(tunnelPortMatch(), &expr.Verdict{Kind: expr.VerdictDrop})},
	}}}
}

// tunnelPeerKey is the peer set's key: the source address, then the 24-bit VNI padded to a register.
func tunnelPeerKey(p TunnelPeer) []byte {
	return append(p.Address.AsSlice(), byte(p.VNI>>16), byte(p.VNI>>8), byte(p.VNI), 0)
}

func parseTunnelPeerKey(k []byte) (TunnelPeer, bool) {
	if len(k) != 8 {
		return TunnelPeer{}, false
	}
	return TunnelPeer{netip.AddrFrom4([4]byte(k[:4])), int(k[4])<<16 | int(k[5])<<8 | int(k[6])}, true
}

func addChains(c *nftables.Conn, table *nftables.Table, chains []ownedChain) {
	accept := nftables.ChainPolicyAccept
	for _, want := range chains {
		if len(want.rules) == 0 {
			continue
		}
		chain := &nftables.Chain{Name: want.name, Table: table}
		if want.hook != nil {
			chain.Type, chain.Hooknum, chain.Priority, chain.Policy = nftables.ChainTypeFilter, want.hook, nftables.ChainPriorityFilter, &accept
		}
		c.AddChain(chain)
		for _, r := range want.rules {
			c.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: r.exprs,
				UserData: userdata.AppendString(nil, userdata.TypeComment, r.comment)})
		}
	}
}

// peerSetBatch keeps each message of set elements within a netlink attribute's 64 KiB.
const peerSetBatch = 1000

func addTunnelTable(c *nftables.Conn, f *TunnelFilter) error {
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable})
	// Concatenation stays unset: kernels before 5.6 reject its flag, and only ranges need it.
	set := &nftables.Set{Table: table, Name: nftPeerSet,
		KeyType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInteger)}
	if err := c.AddSet(set, nil); err != nil {
		return err
	}
	for peers := range slices.Chunk(f.Peers, peerSetBatch) {
		elems := make([]nftables.SetElement, len(peers))
		for i, p := range peers {
			elems[i].Key = tunnelPeerKey(p)
		}
		if err := c.SetAddElements(set, elems); err != nil {
			return err
		}
	}
	addChains(c, table, tunnelChains(f))
	return nil
}

// setBridgeRules replaces both tables in one transaction, so a crash leaves the old rules or the new ones.
func (n *Netlink) setBridgeRules(r BridgeRules) error {
	// A Conn keeps a failed build's error and messages, so a shared one would fail every later call.
	c, err := nftables.New(n.nftOpts...)
	if err != nil {
		return err
	}
	for _, family := range []nftables.TableFamily{nftables.TableFamilyBridge, nftables.TableFamilyINet} {
		tables, err := c.ListTablesOfFamily(family)
		if err != nil {
			return fmt.Errorf("list nftables tables: %w", err)
		}
		for _, t := range tables {
			if t.Name == nftTable {
				c.DelTable(t)
			}
		}
	}
	if len(r.DHCP) > 0 || r.DropLANBeacons {
		addChains(c, c.AddTable(&nftables.Table{Family: nftables.TableFamilyBridge, Name: nftTable}), bridgeChains(r))
	}
	if r.Tunnel != nil {
		if err := addTunnelTable(c, r.Tunnel); err != nil {
			return fmt.Errorf("build nftables tunnel rules: %w", err)
		}
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("apply nftables rules: %w", err)
	}
	return nil
}

func nftAbsent(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPROTONOSUPPORT)
}

// ruleComments reads the comments of a chain's rules in order; a missing chain has none.
func (n *Netlink) ruleComments(family nftables.TableFamily, chain string) ([]string, error) {
	rules, err := n.nftReads.GetRules(&nftables.Table{Family: family, Name: nftTable}, &nftables.Chain{Name: chain})
	if err != nil && !nftAbsent(err) {
		return nil, fmt.Errorf("read nftables rules: %w", err)
	}
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i], _ = userdata.GetString(r.UserData, userdata.TypeComment)
	}
	return out, nil
}

func (n *Netlink) tunnelPeers() ([]TunnelPeer, error) {
	elems, err := n.nftReads.GetSetElements(&nftables.Set{Name: nftPeerSet, Table: &nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable}})
	if err != nil {
		return nil, fmt.Errorf("read nftables tunnel peers: %w", err)
	}
	var out []TunnelPeer
	for _, e := range elems {
		if p, ok := parseTunnelPeerKey(e.Key); ok {
			out = append(out, p)
		}
	}
	return normaliseTunnelPeers(out), nil
}

func (n *Netlink) bridgeRules() (out BridgeRules, damaged bool, err error) {
	got := map[nftables.TableFamily]map[string][]string{nftables.TableFamilyBridge: {}, nftables.TableFamilyINet: {}}
	for family, chains := range map[nftables.TableFamily][]ownedChain{
		nftables.TableFamilyBridge: bridgeChains(out), nftables.TableFamilyINet: tunnelChains(nil),
	} {
		for _, c := range chains {
			comments, err := n.ruleComments(family, c.name)
			if err != nil {
				return BridgeRules{}, false, err
			}
			got[family][c.name] = comments
			for _, comment := range comments {
				if comment == lanBeaconComment {
					out.DropLANBeacons = true
				} else if b, ok := parseDHCPBlock(comment); ok {
					out.DHCP = append(out.DHCP, b)
				}
			}
		}
	}
	out.DHCP = normaliseDHCPBlocks(out.DHCP)
	if tunnel := got[nftables.TableFamilyINet][nftInputChain]; len(tunnel) > 0 {
		out.Tunnel = &TunnelFilter{}
		// The set is certain to exist only while a rule uses it.
		if slices.Contains(tunnel, tunnelPeerComment) {
			if out.Tunnel.Peers, err = n.tunnelPeers(); err != nil {
				return BridgeRules{}, false, err
			}
		}
	}
	intact := func(family nftables.TableFamily, chains []ownedChain) bool {
		return !slices.ContainsFunc(chains, func(c ownedChain) bool {
			return !slices.EqualFunc(c.rules, got[family][c.name], func(r ownedRule, comment string) bool { return r.comment == comment })
		})
	}
	damaged = !intact(nftables.TableFamilyBridge, bridgeChains(out)) || !intact(nftables.TableFamilyINet, tunnelChains(out.Tunnel))
	return out, damaged, nil
}
