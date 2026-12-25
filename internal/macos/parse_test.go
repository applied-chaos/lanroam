package macos_test

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/macos"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestParseLease(t *testing.T) {
	l, ok := macos.ParseLease(getpacket)
	want := plan.Lease{
		Address: ip("192.168.161.50"), Subnet: pfx("192.168.160.0/22"), Router: ip("192.168.160.1"),
		DNS: []netip.Addr{ip("192.168.160.1"), ip("1.1.1.1")}, Domain: "home.lan",
	}
	if !ok || !reflect.DeepEqual(l, want) {
		t.Fatalf("got %+v ok=%v", l, ok)
	}
	if _, ok := macos.ParseLease(strings.Replace(getpacket, "router (ip_mult): {192.168.160.1}\n", "", 1)); ok {
		t.Error("lease without a router accepted")
	}
	if _, ok := macos.ParseLease(""); ok {
		t.Error("empty lease accepted")
	}
}

func TestParseLeaseRejectsUnsafeMasksAndDropsBadDomains(t *testing.T) {
	for _, m := range []string{"0.0.0.0", "255.0.255.0", "128.0.0.0", "255.255.255.254", "255.255.255.255"} {
		if _, ok := macos.ParseLease(strings.Replace(getpacket, "255.255.252.0", m, 1)); ok {
			t.Errorf("mask %s accepted", m)
		}
	}
	for _, d := range []string{"x.test nameserver 192.0.2.1", ".", "a.test com", "~.", "a..test"} {
		l, ok := macos.ParseLease(strings.Replace(getpacket, "home.lan", d, 1))
		if !ok || l.Domain != "" {
			t.Errorf("domain %q: %+v ok=%v", d, l, ok)
		}
	}
}

const netstatSample = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                link#46            UScg               utun17
default            172.20.10.1        UGScg                 en0
127                127.0.0.1          UCS                   lo0
128.0/1            link#46            USc                utun17
172.20.10/28       link#15            UCS                   en0      !
192.168.160/22     link#46            UScg               utun17
192.168.175        link#46            UCS                utun17
192.168.175.3      192.168.175.3      UH                 utun17
`

func TestParseRoutes(t *testing.T) {
	got := macos.ParseRoutes(netstatSample)
	if len(got) != 8 {
		t.Fatalf("%d routes: %+v", len(got), got)
	}
	for _, want := range []plan.SystemRoute{
		{Dest: pfx("0.0.0.0/1"), Interface: "utun17"},
		{Dest: pfx("0.0.0.0/0"), Interface: "en0", Gateway: ip("172.20.10.1")},
		{Dest: pfx("172.20.10.0/28"), Interface: "en0"},
		{Dest: pfx("192.168.175.0/24"), Interface: "utun17"},
		{Dest: pfx("192.168.175.3/32"), Interface: "utun17", Gateway: ip("192.168.175.3"), Host: true},
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %+v", want)
		}
	}
}

func TestParseRoutesSkipsClonedARPScopedAndBroadcastEntries(t *testing.T) {
	const raw = `Internet:
Destination        Gateway            Flags               Netif Expire
default            172.20.10.1        UGScg                 en0
default            192.168.160.1      UGScIg            feth100
192.168.160/22     link#15            UCS                   en0      !
192.168.160/22     link#15            UCSI                  en0      !
192.168.160.1      58:9c:fc:10:27:17  UHLWIir               en0   1143
192.168.160.30     52:78:7d:d0:45:f8  UHLW                  en0   1162
192.168.160.255    ff:ff:ff:ff:ff:ff  UHLWb                 en0      !
192.168.161.0/24   172.20.10.2        UGSc                  en0
`
	got := macos.ParseRoutes(raw)
	want := []plan.SystemRoute{
		{Dest: pfx("0.0.0.0/0"), Interface: "en0", Gateway: ip("172.20.10.1")},
		{Dest: pfx("192.168.160.0/22"), Interface: "en0"},
		{Dest: pfx("192.168.161.0/24"), Interface: "en0", Gateway: ip("172.20.10.2")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestPhysicalGateway(t *testing.T) {
	rs := macos.ParseRoutes("default feth100gw UGScg feth100\ndefault 172.20.10.1 UGScg en0\n")
	if g := macos.PhysicalGateway(rs); g != ip("172.20.10.1") {
		t.Fatalf("gateway %v", g)
	}
	if g := macos.PhysicalGateway(macos.ParseRoutes(netstatSample)); g != ip("172.20.10.1") {
		t.Fatalf("gateway %v", g)
	}
}

func TestScutilDNS(t *testing.T) {
	primary := plan.DNS{Primary: true, Servers: []netip.Addr{ip("192.168.160.1"), ip("1.1.1.1")}, Search: []string{"home.lan"}}
	if got, want := macos.ScutilDNS(primary, "State:/Network/Service/lanroam/DNS"),
		"d.init\nd.add ServerAddresses * 192.168.160.1 1.1.1.1\nd.add SupplementalMatchDomains * \"\"\nd.add SearchDomains * home.lan\nset State:/Network/Service/lanroam/DNS\n"; got != want {
		t.Errorf("primary:\n%q\nwant\n%q", got, want)
	}
	supp := plan.DNS{Servers: []netip.Addr{ip("192.168.160.1")}, Domains: []string{"home.lan"}}
	if got, want := macos.ScutilDNS(supp, "K"),
		"d.init\nd.add ServerAddresses * 192.168.160.1\nd.add SupplementalMatchDomains * home.lan\nset K\n"; got != want {
		t.Errorf("supplemental:\n%q\nwant\n%q", got, want)
	}
}

const ndpRoutersSample = `fe80::a0ee:1aff:febb:a664%en0 if=en0, flags=OT, pref=medium, expire=2h29m12s
fe80::1%feth100 if=feth100, flags=, pref=high, expire=29m
fe80::%utun0 if=utun0, flags=IST, pref=medium, expire=Never
`

const ndpPrefixesSample = `fd1c:8f74:f851:b28a::/64 if=feth100
flags=ALO vltime=1800, pltime=1800, expire=29m56s, ref=1
  advertised by
    fe80::5d7f:3bb8:2b40:739e%feth100 (reachable)
    fe80::1053:9559:1ed8:e5c1%feth100 (reachable)
2a0f:85c1:d91:1000::/64 if=feth100
flags=ALO vltime=86400, pltime=14400, expire=23h, ref=1
  advertised by
    fe80::5a9c:fcff:fe10:2717%feth100 (reachable)
fe80::%feth100/64 if=feth100
flags=AILSO vltime=infinity, pltime=infinity, expire=Never, ref=0
  No advertising router
2a0f:85c1:d91:1000::/64 if=en0
flags=ALO vltime=1800, pltime=1800, expire=29m, ref=1
  advertised by
    fe80::1%en0 (reachable)
`

func TestNDPRouters(t *testing.T) {
	if got := macos.NDPRouters(ndpRoutersSample, "feth100"); !reflect.DeepEqual(got, []string{"fe80::1%feth100"}) {
		t.Errorf("got %v", got)
	}
	if got := macos.NDPRouters(ndpRoutersSample, "feth1"); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestNDPAdvertisers(t *testing.T) {
	if got := macos.NDPAdvertisers(ndpPrefixesSample, "2a0f:85c1:d91:1000:71:e678:8997:7881", "feth100"); !reflect.DeepEqual(got, []string{"fe80::5a9c:fcff:fe10:2717%feth100"}) {
		t.Errorf("global: %v", got)
	}
	if got := macos.NDPAdvertisers(ndpPrefixesSample, "fd1c:8f74:f851:b28a::5", "feth100"); len(got) != 2 {
		t.Errorf("ula: %v", got)
	}
	if got := macos.NDPAdvertisers(ndpPrefixesSample, "2001:db8::1", "feth100"); len(got) != 0 {
		t.Errorf("other: %v", got)
	}
}

func TestIfconfigAddresses(t *testing.T) {
	out := "feth100: flags=8863<UP> mtu 1370\n" +
		"\tinet6 fe80::14fe:672d:164b:1fbe%feth100 prefixlen 64 secured scopeid 0x32\n" +
		"\tinet6 2a0f:85c1:d91:1f00:fc08:b59e:3715:9d03 prefixlen 64 autoconf temporary\n" +
		"\tinet6 2a0f:85c1:d91:1f00:71:e678:8997:7881 prefixlen 64 autoconf secured\n"
	if got := macos.GlobalIPv6(out); got != "2a0f:85c1:d91:1f00:71:e678:8997:7881" {
		t.Errorf("global %q", got)
	}
	if got := macos.GlobalIPv6("\tinet6 fe80::1%lo0 prefixlen 64"); got != "" {
		t.Errorf("link-local counted: %q", got)
	}
	ula := "\tinet6 fd1c:8f74:f851:b28a:824:e6b7:2a35:766f prefixlen 64 autoconf secured"
	if macos.GlobalIPv6(ula) != "" || macos.ULAIPv6(ula) != "fd1c:8f74:f851:b28a:824:e6b7:2a35:766f" {
		t.Error("ULA classified as global")
	}
}

func TestPhysicalRouter(t *testing.T) {
	if got := macos.PhysicalRouter(ndpRoutersSample); got != "fe80::a0ee:1aff:febb:a664%en0" {
		t.Errorf("got %q", got)
	}
	if got := macos.PhysicalRouter("fe80::1%feth100 if=feth100, flags=\nfe80::%utun0 if=utun0, flags=IST\n"); got != "" {
		t.Errorf("tunnel-only routers gave %q", got)
	}
}
