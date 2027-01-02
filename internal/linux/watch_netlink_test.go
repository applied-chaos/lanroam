//go:build linux

package linux

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

func TestNetlinkCurrentUnderlay(t *testing.T) {
	h := netnsHandle(t)
	if got := CurrentUnderlay(t.Context()); got != (daemon.Underlay{}) {
		t.Fatalf("offline: %+v", got)
	}
	add := func(name, addr, gateway string, metric int) {
		t.Helper()
		if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			t.Fatal(err)
		}
		l, err := h.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		a, err := netlink.ParseAddr(addr)
		if err != nil {
			t.Fatal(err)
		}
		for _, err := range []error{h.AddrAdd(l, a), h.LinkSetUp(l), h.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.ParseIP(gateway), Priority: metric})} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	want := func(iface, gateway, source string) {
		t.Helper()
		if got := CurrentUnderlay(t.Context()); got != (daemon.Underlay{Interface: iface, Gateway: netip.MustParseAddr(gateway), Source: netip.MustParseAddr(source)}) {
			t.Fatalf("got %+v, want %s via %s from %s", got, iface, gateway, source)
		}
	}
	add(VXLANInterface, "192.168.160.50/22", "192.168.160.1", 10)
	if got := CurrentUnderlay(t.Context()); got != (daemon.Underlay{}) {
		t.Fatalf("counted our own interface: %+v", got)
	}
	add("wifi", "192.168.1.23/24", "192.168.1.1", 600)
	want("wifi", "192.168.1.1", "192.168.1.23")
	add("wired", "10.1.0.5/24", "10.1.0.1", 100)
	want("wired", "10.1.0.1", "10.1.0.5")
}
