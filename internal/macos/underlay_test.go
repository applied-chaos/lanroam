package macos

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

type netstatByFamily map[string]string

func (t netstatByFamily) Run(_ context.Context, _, _ string, args ...string) (string, error) {
	return t[args[len(args)-1]], nil
}

func TestCurrentUnderlay(t *testing.T) {
	const (
		tunnel4 = "default 192.168.160.1 UGScIg feth100\n0/1 192.168.160.1 UGSc feth100\n"
		others6 = "default fe80::%utun0 UGcIg utun0\ndefault fe80::9%feth100 UGcIg feth100\n"
	)
	addrs := map[string][]netip.Addr{
		"en0": {netip.MustParseAddr("fe80::2"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("192.168.1.23")},
		"en7": {netip.MustParseAddr("192.168.7.23")},
		"en5": {netip.MustParseAddr("fe80::5")},
	}
	for name, tc := range map[string]struct {
		routes netstatByFamily
		want   daemon.Underlay
	}{
		"ipv4":                      {netstatByFamily{"inet": tunnel4 + "default 192.168.1.1 UGScg en0\n", "inet6": others6}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("192.168.1.1"), Source: netip.MustParseAddr("192.168.1.23")}},
		"ipv6 only":                 {netstatByFamily{"inet": tunnel4, "inet6": others6 + "default fe80::1%en0 UGcg en0\n"}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("fe80::1%en0"), Source: netip.MustParseAddr("2001:db8::2")}},
		"ipv4, not primary":         {netstatByFamily{"inet": tunnel4 + "default 192.168.1.1 UGScIg en0\n", "inet6": others6}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("192.168.1.1"), Source: netip.MustParseAddr("192.168.1.23")}},
		"ipv6 only, not primary":    {netstatByFamily{"inet": tunnel4, "inet6": others6 + "default fe80::1%en0 UGcIg en0\n"}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("fe80::1%en0"), Source: netip.MustParseAddr("2001:db8::2")}},
		"two networks, not primary": {netstatByFamily{"inet": "default 192.168.1.1 UGScIg en0\ndefault 192.168.7.1 UGScIg en7\n", "--nwi": "Network interfaces: feth100 en7 en0\n"}, daemon.Underlay{Interface: "en7", Gateway: netip.MustParseAddr("192.168.7.1"), Source: netip.MustParseAddr("192.168.7.23")}},
		"ipv6 beside other routes":  {netstatByFamily{"inet": tunnel4, "inet6": others6 + "default fe80::1%en0 UGcg en0\n::1 ::1 UHL lo0\n2001:db8::/64 link#4 UC en0\nfe80::%en0/64 link#4 UCI en0\n"}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("fe80::1%en0"), Source: netip.MustParseAddr("2001:db8::2")}},
		"offline":                   {netstatByFamily{"inet": tunnel4, "inet6": others6}, daemon.Underlay{}},
		"no address yet":            {netstatByFamily{"inet": "default 10.0.0.1 UGScg en5\n"}, daemon.Underlay{}},
		"netstat says no row":       {netstatByFamily{}, daemon.Underlay{}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := currentUnderlay(t.Context(), tc.routes, func(iface string) []netip.Addr { return addrs[iface] }); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestReadRoutesReadsEachFamilyAsItself(t *testing.T) {
	out := netstatByFamily{
		"inet": "default 192.168.1.1 UGScg en0\n10/8 192.168.1.9 UGSc en0\n",
		"inet6": "default fe80::1%en0 UGcg en0\ndefault fe80::7%en7 UGcIg en7\ndefault fe80::%utun0 UGcIg utun0\n" +
			"2001:db8:1::/48 fe80::2%en0 UGSc en0\n2001:db8::5 link#4 UHLWI en0\nfe80::%en0/64 link#4 UCI en0\n",
	}
	for family, want := range map[string][]string{
		"inet":  {"0.0.0.0/0 en0", "10.0.0.0/8 en0"},
		"inet6": {"::/0 en0", "2001:db8:1::/48 en0", "::/0 en7"},
	} {
		rs, err := readRoutes(t.Context(), out, family)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rs {
			got = append(got, r.Dest.String()+" "+r.Interface)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", family, got, want)
		}
	}
}
