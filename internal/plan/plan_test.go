package plan_test

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/plan"
)

const getpacket = `op = BOOTREPLY
yiaddr = 192.168.161.50
options:
Options count is 7
dhcp_message_type (uint8): ACK 0x5
server_identifier (ip): 192.168.160.1
lease_time (uint32): 0xe10
subnet_mask (ip): 255.255.252.0
router (ip_mult): {192.168.160.1}
domain_name_server (ip_mult): {192.168.160.1, 1.1.1.1}
domain_name (string): home.lan
end (none):
`

func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func pfxs(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, pfx(x))
	}
	return out
}

func TestParseLease(t *testing.T) {
	l, ok := plan.ParseLease(getpacket)
	want := plan.Lease{
		Address: ip("192.168.161.50"), Subnet: pfx("192.168.160.0/22"), Router: ip("192.168.160.1"),
		DNS: []netip.Addr{ip("192.168.160.1"), ip("1.1.1.1")}, Domain: "home.lan",
	}
	if !ok || !reflect.DeepEqual(l, want) {
		t.Fatalf("got %+v ok=%v", l, ok)
	}
	if _, ok := plan.ParseLease(strings.Replace(getpacket, "router (ip_mult): {192.168.160.1}\n", "", 1)); ok {
		t.Error("lease without a router accepted")
	}
	if _, ok := plan.ParseLease(""); ok {
		t.Error("empty lease accepted")
	}
}

const netstat = `Routing tables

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
	got := plan.ParseRoutes(netstat)
	if len(got) != 8 {
		t.Fatalf("%d routes: %+v", len(got), got)
	}
	for _, want := range []plan.SystemRoute{
		{pfx("0.0.0.0/1"), "utun17", netip.Addr{}, 0},
		{pfx("0.0.0.0/0"), "en0", ip("172.20.10.1"), 0},
		{pfx("172.20.10.0/28"), "en0", netip.Addr{}, 0},
		{pfx("192.168.175.0/24"), "utun17", netip.Addr{}, 0},
		{pfx("192.168.175.3/32"), "utun17", ip("192.168.175.3"), 0},
	} {
		if !contains(got, want) {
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
	got := plan.ParseRoutes(raw)
	want := []plan.SystemRoute{
		{Dest: pfx("0.0.0.0/0"), Interface: "en0", Gateway: ip("172.20.10.1")},
		{Dest: pfx("192.168.160.0/22"), Interface: "en0"},
		{Dest: pfx("192.168.161.0/24"), Interface: "en0", Gateway: ip("172.20.10.2")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func contains(rs []plan.SystemRoute, r plan.SystemRoute) bool {
	for _, x := range rs {
		if x == r {
			return true
		}
	}
	return false
}

func TestPhysicalGateway(t *testing.T) {
	rs := plan.ParseRoutes("default feth100gw UGScg feth100\ndefault 172.20.10.1 UGScg en0\n")
	if g := plan.PhysicalGateway(rs); g != ip("172.20.10.1") {
		t.Fatalf("gateway %v", g)
	}
	if g := plan.PhysicalGateway(plan.ParseRoutes(netstat)); g != ip("172.20.10.1") {
		t.Fatalf("gateway %v", g)
	}
}

func lease(t *testing.T) plan.Lease {
	l, ok := plan.ParseLease(getpacket)
	if !ok {
		t.Fatal("lease")
	}
	return l
}

func TestSubnetMode(t *testing.T) {
	p, err := plan.Make(plan.Input{
		Mode: plan.Subnet, Routes: pfxs("10.20.0.0/16"),
		Lease: lease(t), HostInterface: "feth100", Endpoints: []netip.Addr{ip("203.0.113.9")}, PhysicalGateway: ip("172.20.10.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []plan.Route{
		{pfx("192.168.160.0/22"), plan.NextHop{Interface: "feth100"}},
		{pfx("10.20.0.0/16"), plan.NextHop{Gateway: ip("192.168.160.1")}},
	}
	if !reflect.DeepEqual(p.Routes, want) || len(p.Pins) != 0 {
		t.Fatalf("%+v", p)
	}
	if p.DNS == nil || p.DNS.Primary || !reflect.DeepEqual(p.DNS.Domains, []string{"home.lan"}) {
		t.Fatalf("dns %+v", p.DNS)
	}
}

func TestFullModeRoutesEverythingAndPinsEndpoint(t *testing.T) {
	p, err := plan.Make(plan.Input{
		Mode: plan.Full, Lease: lease(t), HostInterface: "feth100",
		Endpoints: []netip.Addr{ip("203.0.113.9")}, PhysicalGateway: ip("172.20.10.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var dests []netip.Prefix
	for _, r := range p.Routes {
		dests = append(dests, r.Dest)
	}
	if !reflect.DeepEqual(dests, pfxs("192.168.160.0/22", "0.0.0.0/1", "128.0.0.0/1")) {
		t.Fatalf("routes %v", dests)
	}
	if !reflect.DeepEqual(p.Pins, []plan.Route{{pfx("203.0.113.9/32"), plan.NextHop{Gateway: ip("172.20.10.1")}}}) {
		t.Fatalf("pins %+v", p.Pins)
	}
	if p.DNS == nil || !p.DNS.Primary || !reflect.DeepEqual(p.DNS.Search, []string{"home.lan"}) {
		t.Fatalf("dns %+v", p.DNS)
	}
}

func TestFullModeNeedsPhysicalGateway(t *testing.T) {
	_, err := plan.Make(plan.Input{Mode: plan.Full, Lease: lease(t), HostInterface: "feth100", Endpoints: []netip.Addr{ip("203.0.113.9")}})
	if err != plan.ErrNoPhysicalGateway {
		t.Fatalf("err %v", err)
	}
}

func TestSubnetModeRouteCoveringEndpointIsPinned(t *testing.T) {
	p, err := plan.Make(plan.Input{
		Mode: plan.Subnet, Routes: pfxs("203.0.113.0/24"), Lease: lease(t), HostInterface: "feth100",
		Endpoints: []netip.Addr{ip("203.0.113.9")}, PhysicalGateway: ip("172.20.10.1"),
	})
	if err != nil || len(p.Pins) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestNoDNSWithoutServers(t *testing.T) {
	l := lease(t)
	l.DNS = nil
	p, _ := plan.Make(plan.Input{Mode: plan.Subnet, Lease: l, HostInterface: "feth100"})
	if p.DNS != nil {
		t.Fatalf("dns %+v", p.DNS)
	}
}

func TestScutil(t *testing.T) {
	primary := plan.DNS{Primary: true, Servers: []netip.Addr{ip("192.168.160.1"), ip("1.1.1.1")}, Search: []string{"home.lan"}}
	if got, want := primary.Scutil("State:/Network/Service/lanroam/DNS"),
		"d.init\nd.add ServerAddresses * 192.168.160.1 1.1.1.1\nd.add SupplementalMatchDomains * \"\"\nd.add SearchDomains * home.lan\nset State:/Network/Service/lanroam/DNS\n"; got != want {
		t.Errorf("primary:\n%q\nwant\n%q", got, want)
	}
	supp := plan.DNS{Servers: []netip.Addr{ip("192.168.160.1")}, Domains: []string{"home.lan"}}
	if got, want := supp.Scutil("K"),
		"d.init\nd.add ServerAddresses * 192.168.160.1\nd.add SupplementalMatchDomains * home.lan\nset K\n"; got != want {
		t.Errorf("supplemental:\n%q\nwant\n%q", got, want)
	}
}

func TestParseLeaseRejectsUnsafeMasksAndDropsBadDomains(t *testing.T) {
	for _, m := range []string{"0.0.0.0", "255.0.255.0", "128.0.0.0", "255.255.255.254", "255.255.255.255"} {
		if _, ok := plan.ParseLease(strings.Replace(getpacket, "255.255.252.0", m, 1)); ok {
			t.Errorf("mask %s accepted", m)
		}
	}
	for _, d := range []string{"x.test nameserver 192.0.2.1", ".", "a.test com", "~.", "a..test"} {
		l, ok := plan.ParseLease(strings.Replace(getpacket, "home.lan", d, 1))
		if !ok || l.Domain != "" {
			t.Errorf("domain %q: %+v ok=%v", d, l, ok)
		}
	}
}

func TestSubnetIPv6PrefixesWaitForTheLANRouterAndNeverAddADefault(t *testing.T) {
	l, _ := plan.ParseLease(getpacket)
	p, err := plan.Make(plan.Input{Mode: plan.Subnet, Lease: l, HostInterface: "feth100",
		Routes: pfxs("10.30.0.0/16", "2001:db8:5::1/48", "fd00:1::/64")})
	if err != nil {
		t.Fatal(err)
	}
	want := []plan.Route{
		{Dest: pfx("192.168.160.0/22"), Via: plan.NextHop{Interface: "feth100"}},
		{Dest: pfx("10.30.0.0/16"), Via: plan.NextHop{Gateway: ip("192.168.160.1")}},
	}
	if !reflect.DeepEqual(p.Routes, want) {
		t.Errorf("routes %v", p.Routes)
	}
	if !reflect.DeepEqual(p.IPv6, pfxs("2001:db8:5::/48", "fd00:1::/64")) {
		t.Errorf("ipv6 %v", p.IPv6)
	}
	full, _ := plan.Make(plan.Input{Mode: plan.Full, Lease: l, Routes: pfxs("2001:db8::/32")})
	if full.IPv6 != nil {
		t.Errorf("full mode planned ipv6 prefixes %v", full.IPv6)
	}
}
