//go:build linux

package linux

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const (
	// resolvedUplinks lists the real servers behind systemd-resolved's local stub.
	resolvedUplinks = "/run/systemd/resolve/resolv.conf"
	// networkManagerUplinks lists those behind a stub that NetworkManager runs.
	networkManagerUplinks = "/run/NetworkManager/no-stub-resolv.conf"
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

// alwaysOpen is what keeps the host's own addresses and the tunnel working.
func alwaysOpen() [][]expr.Any {
	let := [][]expr.Any{
		leavingBy("lo"), leavingBy(WGInterface), leavingBy(VXLANInterface),
		dhcpTo(unix.NFPROTO_IPV4, 68, 67), dhcpTo(unix.NFPROTO_IPV6, 546, 547),
	}
	for _, t := range plan.NeighbourDiscovery {
		let = append(let, append(isMeta(expr.MetaKeyL4PROTO, unix.IPPROTO_ICMPV6), isPayload(expr.PayloadBaseTransportHeader, 0, []byte{t})...))
	}
	return let
}

func holdRules(h daemon.Hold) [][]expr.Any {
	asRoot := isMeta(expr.MetaKeySKUID, 0, 0, 0, 0)
	let := alwaysOpen()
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

// Hold implements daemon.OS.
func (b *Backend) Hold(_ context.Context, h daemon.Hold, _ *journal.Journal) error {
	return replaceTable(holdTable, holdRules(h))
}

// Release implements daemon.OS. With no session filtering, any other table was left by a crash and goes too.
func (b *Backend) Release(context.Context) error {
	var errs []error
	for id := range tables {
		if table(id) == holdTable || !b.filtering.Load() {
			errs = append(errs, removeTable(table(id)))
		}
	}
	return errors.Join(errs...)
}

// Nameservers implements daemon.OS.
func (b *Backend) Nameservers(context.Context) []netip.AddrPort {
	if ns := nameserversIn(b.resolvConfPath()); len(ns) > 0 {
		return ns
	}
	return nameserversIn(resolvedUplinks)
}

// localDNSServers are every server a program may ask while the home LAN has none of its own, whether or not it uses a stub.
func (b *Backend) localDNSServers() []netip.AddrPort {
	return nameserversInAny(b.resolvConfPath(), resolvedUplinks, networkManagerUplinks)
}

func nameserversInAny(paths ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, p := range paths {
		for _, n := range nameserversIn(p) {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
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
