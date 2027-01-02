package windows_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/windows"
)

func TestHoldBlocksAllButReconnecting(t *testing.T) {
	r := newRig(t)
	h := daemon.Hold{
		Bridge:      netip.MustParseAddrPort("203.0.113.9:51820"),
		Admin:       []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::5]:443")},
		Nameservers: []netip.AddrPort{netip.MustParseAddrPort("[fe80::1%7]:53")},
	}
	if err := r.b.Hold(t.Context(), h, r.j); err != nil {
		t.Fatal(err)
	}
	want := []windows.Pass{
		{Loopback: true},
		{Family: windows.V4, Protocol: windows.UDP, LocalPort: 68, RemotePort: 67},
		{Family: windows.V6, Protocol: windows.UDP, LocalPort: 546, RemotePort: 547},
		{Adapter: tapGUID},
		{Family: windows.V6, ICMPv6Type: 131},
		{Family: windows.V6, ICMPv6Type: 133},
		{Family: windows.V6, ICMPv6Type: 135},
		{Family: windows.V6, ICMPv6Type: 136},
		{Family: windows.V6, ICMPv6Type: 143},
		{Family: windows.V4, Daemon: true, Protocol: windows.UDP, Remote: addr("203.0.113.9"), RemotePort: 51820},
		{Family: windows.V6, Daemon: true, Protocol: windows.TCP, Remote: addr("2001:db8::5"), RemotePort: 443},
		{Family: windows.V6, Daemon: true, Protocol: windows.UDP, Remote: addr("fe80::1"), RemotePort: 53},
		{Family: windows.V6, Daemon: true, Protocol: windows.TCP, Remote: addr("fe80::1"), RemotePort: 53},
	}
	if len(r.sys.blocks) != 1 || !slices.Equal(r.sys.blocks[0], want) {
		t.Fatalf("blocks %+v", r.sys.blocks)
	}

	h.Bridge = netip.MustParseAddrPort("203.0.113.10:51820")
	if err := r.b.Hold(t.Context(), h, r.j); err != nil {
		t.Fatal(err)
	}
	if len(r.sys.blocks) != 1 || r.sys.blocks[0][9].Remote != addr("203.0.113.10") {
		t.Fatalf("the block did not follow the Bridge: %+v", r.sys.blocks)
	}
	if slices.Contains(r.sys.log, "unblock all") {
		t.Fatal("traffic was open while the block was replaced")
	}
	for range 2 {
		if err := r.b.Release(t.Context()); err != nil || len(r.sys.blocks) != 0 {
			t.Fatalf("%v, still blocked: %+v", err, r.sys.blocks)
		}
	}
}

func TestHoldOutlastsSessions(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Full))
	if err := r.b.Hold(t.Context(), daemon.Hold{}, r.j); err != nil {
		t.Fatal(err)
	}
	s.Close()
	r.plane.noShake = true
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Full)); err == nil {
		t.Fatal("setup: the reconnect was meant to fail")
	}
	if len(r.sys.blocks) != 1 {
		t.Fatal("a failed reconnect ended the block")
	}
}

func TestHoldWithoutTheAdapterStillBlocks(t *testing.T) {
	r := newRig(t)
	r.sys.missing = true
	if err := r.b.Hold(t.Context(), daemon.Hold{}, r.j); err != nil || len(r.sys.blocks) != 1 {
		t.Fatalf("%v, blocks %+v", err, r.sys.blocks)
	}
	if slices.ContainsFunc(r.sys.blocks[0], func(p windows.Pass) bool {
		return p.Adapter == "" && !p.Loopback && p.Protocol == 0 && p.ICMPv6Type == 0 && !p.Remote.IsValid()
	}) {
		t.Fatal("an exception with no condition lets everything through")
	}
}

func TestNameserversAreThePhysicalNetworks(t *testing.T) {
	r := newRig(t)
	r.sys.servers = map[string][]netip.Addr{ethGUID: {addr("127.0.0.1"), addr("fec0:0:0:ffff::1"), addr("172.20.10.1"), addr("fe80::1")}, tapGUID: {addr("192.168.160.1")}}
	r.sys.table = append(r.sys.table, windows.Route{Dest: pfx("0.0.0.0/0"), Iface: tapGUID, Gateway: addr("192.168.160.1")})
	if got := fmt.Sprint(r.b.Nameservers(t.Context())); got != "[172.20.10.1:53 [fe80::1%11]:53]" {
		t.Fatal(got)
	}
}
