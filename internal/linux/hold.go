//go:build linux

package linux

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
)

const (
	holdTable = "lanroam_hold"
	holdChain = "block"
	// resolvedUplinks lists the real servers behind systemd-resolved's local stub.
	resolvedUplinks = "/run/systemd/resolve/resolv.conf"
)

func isMeta(key expr.MetaKey, data ...byte) []expr.Any {
	return []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data}}
}

func isPayload(base expr.PayloadBase, offset uint32, data []byte) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: base, Offset: offset, Len: uint32(len(data))},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data},
	}
}

func port(p uint16) []byte { return binary.BigEndian.AppendUint16(nil, p) }

// to matches packets of proto headed for ep.
func to(proto byte, ep netip.AddrPort) []expr.Any {
	a := ep.Addr().Unmap().WithZone("")
	family, offset := byte(unix.NFPROTO_IPV6), uint32(24)
	if a.Is4() {
		family, offset = unix.NFPROTO_IPV4, 16
	}
	return slices.Concat(
		isMeta(expr.MetaKeyNFPROTO, family), isMeta(expr.MetaKeyL4PROTO, proto),
		isPayload(expr.PayloadBaseNetworkHeader, offset, a.AsSlice()),
		isPayload(expr.PayloadBaseTransportHeader, 2, port(ep.Port())),
	)
}

func dhcpTo(family byte, client, server uint16) []expr.Any {
	return slices.Concat(isMeta(expr.MetaKeyNFPROTO, family), isMeta(expr.MetaKeyL4PROTO, unix.IPPROTO_UDP),
		isPayload(expr.PayloadBaseTransportHeader, 0, append(port(client), port(server)...)))
}

func holdRules(h daemon.Hold) [][]expr.Any {
	asRoot := isMeta(expr.MetaKeySKUID, 0, 0, 0, 0)
	let := [][]expr.Any{
		leavingBy("lo"), leavingBy(WGInterface), leavingBy(VXLANInterface),
		dhcpTo(unix.NFPROTO_IPV4, 68, 67), dhcpTo(unix.NFPROTO_IPV6, 546, 547),
	}
	// Multicast listener reports (131, 143) let switches deliver neighbour solicitations to this host.
	for _, t := range []byte{131, 133, icmp6NeighbourSolicit, icmp6NeighbourAdvert, 143} {
		let = append(let, append(isMeta(expr.MetaKeyL4PROTO, unix.IPPROTO_ICMPV6), isPayload(expr.PayloadBaseTransportHeader, 0, []byte{t})...))
	}
	if h.Bridge.IsValid() {
		let = append(let, to(unix.IPPROTO_UDP, h.Bridge))
	}
	for _, a := range h.Admin {
		let = append(let, append(to(unix.IPPROTO_TCP, a), asRoot...))
	}
	for _, n := range h.Nameservers {
		let = append(let, append(to(unix.IPPROTO_UDP, n), asRoot...), append(to(unix.IPPROTO_TCP, n), asRoot...))
	}
	rules := make([][]expr.Any, 0, len(let)+1)
	for _, m := range let {
		rules = append(rules, append(m, &expr.Verdict{Kind: expr.VerdictAccept}))
	}
	return append(rules, []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}})
}

// Hold implements daemon.OS. It replaces the whole table in one transaction, so there is never a gap.
func (b *Backend) Hold(_ context.Context, h daemon.Hold, _ *journal.Journal) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: holdTable}
	// Adding first makes the delete succeed when there is no table yet.
	c.AddTable(table)
	c.DelTable(table)
	c.AddTable(table)
	policy := nftables.ChainPolicyAccept
	chain := c.AddChain(&nftables.Chain{Name: holdChain, Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityFilter, Policy: &policy})
	for _, r := range holdRules(h) {
		c.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: r})
	}
	return c.Flush()
}

// Release implements daemon.OS.
func (b *Backend) Release(context.Context) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if noNFTables(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list nftables tables: %w", err)
	}
	i := slices.IndexFunc(tables, func(t *nftables.Table) bool { return t.Name == holdTable })
	if i < 0 {
		return nil
	}
	c.DelTable(tables[i])
	if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove nftables table %s: %w", holdTable, err)
	}
	return nil
}

// Nameservers implements daemon.OS.
func (b *Backend) Nameservers(context.Context) []netip.AddrPort {
	path := b.ResolvConf
	if path == "" {
		path = "/etc/resolv.conf"
	}
	if ns := nameserversIn(path); len(ns) > 0 {
		return ns
	}
	return nameserversIn(resolvedUplinks)
}

func nameserversIn(path string) []netip.AddrPort {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []netip.AddrPort
	for sc := bufio.NewScanner(f); sc.Scan(); {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(fields[1]); err == nil && !a.IsLoopback() {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}
