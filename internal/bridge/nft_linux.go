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

var dhcpServerPorts = []struct {
	etherType [2]byte
	port      uint16
}{
	{[2]byte{0x08, 0x00}, 67},
	{[2]byte{0x86, 0xdd}, 547},
}

func dhcpRule(table *nftables.Table, chain *nftables.Chain, b DHCPBlock, etherType [2]byte, port uint16) *nftables.Rule {
	key := expr.MetaKeyIIFNAME
	if b.Dir == DHCPToPort {
		key = expr.MetaKeyOIFNAME
	}
	ifname := make([]byte, unix.IFNAMSIZ)
	copy(ifname, PortName(b.VNI))
	return &nftables.Rule{
		Table: table, Chain: chain,
		UserData: userdata.AppendString(nil, userdata.TypeComment, fmt.Sprintf("lanroam %s %d", b.Dir, b.VNI)),
		Exprs: []expr.Any{
			&expr.Meta{Key: key, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname},
			&expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: etherType[:]},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(port >> 8), byte(port)}},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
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
			for _, p := range dhcpServerPorts {
				n.nft.AddRule(dhcpRule(table, chain, b, p.etherType, p.port))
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
