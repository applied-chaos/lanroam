package macos_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/macos"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const sessionAnchor = "com.apple/lanroam.session"

const openToAll = `pass out quick on { lo0 feth100 feth101 } no state
pass out quick inet proto udp from any port 68 to any port 67 no state
pass out quick inet6 proto udp from any port 546 to any port 547 no state
pass out quick inet6 proto icmp6 all icmp6-type { 131, 133, 135, 136, 143 } no state allow-opts
`

const blockNames = "block drop out quick proto { udp tcp } from any to any port { 53 5353 5355 137 }\n"

func TestFullModeBlocksTrafficOutsideTheTunnel(t *testing.T) {
	r := newRig(t)
	r.connect(plan.Full)
	want := openToAll + "pass out quick proto udp from any to 203.0.113.9 port 51820 no state\n" +
		"pass out quick on { awdl0 llw0 } from any to { fe80::/10 ff02::/16 } no state\n" + blockNames + `pass out quick on { utun4 } no state
block drop out quick from any to 192.168.160.0/22
pass out quick from any to { 169.254.0.0/16 fe80::/10 172.20.10.0/28 } no state
block drop out quick all
`
	if got := r.pf.anchors[sessionAnchor]; got != want {
		t.Fatalf("rules:\n%s\nwant:\n%s", got, want)
	}
	if len(r.pf.refs) != 1 {
		t.Fatalf("pf references: %v, want one", r.pf.refs)
	}
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if len(r.pf.anchors) != 0 || len(r.pf.refs) != 0 {
		t.Fatalf("left behind: rules %v, references %v", r.pf.anchors, r.pf.refs)
	}
}

func TestSubnetModeLeavesThePacketFilterAlone(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Subnet)
	s.Health(t.Context())
	if len(r.pf.anchors) != 0 || r.pf.issued != 0 {
		t.Fatalf("rules %v, %d references", r.pf.anchors, r.pf.issued)
	}
}

func TestAHomeLANWithoutDNSLeavesLocalDNSOpenUntilItOffersSome(t *testing.T) {
	r := newRig(t)
	r.sys.lease = strings.Replace(getpacket, "domain_name_server (ip_mult): {192.168.160.1, 1.1.1.1}\n", "", 1)
	s := r.connect(plan.Full)
	if got := r.pf.anchors[sessionAnchor]; strings.Contains(got, "port 53 ") || !strings.Contains(got, blockNames) {
		t.Fatalf("lookups open with no local DNS server:\n%s", got)
	}
	for _, server := range []string{"172.20.10.1", "fe80::1"} {
		r.sys.dns = systemDNS(server, "127.0.0.1")
		s.Health(t.Context())
		want := "pass out quick proto { udp tcp } from any to " + server + " port 53 no state\n" + blockNames
		if got := r.pf.anchors[sessionAnchor]; !strings.Contains(got, want) || strings.Count(got, "port 53 ") != 1 {
			t.Fatalf("rules:\n%s\nwant among them, and no other lookups:\n%s", got, want)
		}
	}
	r.sys.lease = getpacket
	s.Health(t.Context())
	if got := r.pf.anchors[sessionAnchor]; !strings.Contains(got, blockNames) || strings.Contains(got, "port 53 ") {
		t.Fatalf("DNS still open:\n%s", got)
	}
}

func TestUnblockingAfterAReconnectKeepsTheSessionsRules(t *testing.T) {
	r := newRig(t)
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	r.connect(plan.Full)
	if err := r.b.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r.pf.anchors[holdAnchor] != "" || r.pf.anchors[sessionAnchor] == "" || len(r.pf.refs) != 1 {
		t.Fatalf("rules %v, references %v", r.pf.anchors, r.pf.refs)
	}
}

func TestTheNextStartRemovesACrashedSessionsRulesWithoutTheJournal(t *testing.T) {
	r := newRig(t)
	r.connect(plan.Full)
	r.b = &macos.Backend{Runner: r.pf}
	if err := r.b.Release(t.Context()); err != nil || len(r.pf.anchors) != 0 {
		t.Fatalf("rules %v, %v", r.pf.anchors, err)
	}
	if err := r.undoAll(); err != nil || len(r.pf.refs) != 0 {
		t.Fatalf("references %v, %v", r.pf.refs, err)
	}
}

type stuckHold struct{ *pf }

func (s stuckHold) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	if slices.Contains(args, holdAnchor) {
		return "", errors.New("exit status 1")
	}
	return s.pf.Run(ctx, stdin, name, args...)
}

func TestOneAnchorThatCannotBeClearedDoesNotKeepTheOther(t *testing.T) {
	r := newRig(t)
	r.connect(plan.Full)
	if err := (&macos.Backend{Runner: stuckHold{r.pf}}).Release(t.Context()); err == nil {
		t.Error("the failure was not reported")
	}
	if len(r.pf.anchors) != 0 {
		t.Errorf("still blocked: %v", r.pf.anchors)
	}
}

func TestFullModeFailsWhenPFIgnoresOurRules(t *testing.T) {
	r := newRig(t)
	r.pf.main = "pass all flags any\n"
	_, err := r.b.Connect(t.Context(), r.spec(plan.Full))
	if err == nil {
		t.Fatal("connected with rules that are never evaluated")
	}
	for _, part := range []string{`anchor "com.apple/*"`, "/etc/pf.conf", "Subnet mode"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("%q does not mention %s", err, part)
		}
	}
	if err := r.undoAll(); err != nil || len(r.pf.refs) != 0 {
		t.Fatalf("references %v, %v", r.pf.refs, err)
	}
}

func TestHealthRestoresTheRulesOrReportsTheSessionLost(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	r.pf.anchors, r.pf.refs = map[string]string{}, nil // another program ran pfctl -F all and pfctl -d
	if h := s.Health(t.Context()); h.State != daemon.SessionConnected || r.pf.anchors[sessionAnchor] == "" || len(r.pf.refs) != 1 {
		t.Fatalf("%s %s, rules %v, references %v", h.State, h.Reason, r.pf.anchors, r.pf.refs)
	}
	r.pf.main = "pass all flags any\n"
	if h := s.Health(t.Context()); h.State != daemon.SessionLost {
		t.Fatalf("%s while pf ignores the rules", h.State)
	}
	if r.pf.anchors[sessionAnchor] == "" {
		t.Fatal("losing the session opened it before the block while reconnecting could start")
	}
}

func TestRulesAFailedConnectCouldNotRemoveGoWithTheBlock(t *testing.T) {
	r := newRig(t)
	r.sys.fail["/sbin/pfctl -E"] = "pfctl: failed"
	r.sys.fail["/sbin/pfctl -a "+sessionAnchor+" -F"] = "pfctl: failed"
	if _, err := r.b.Connect(t.Context(), r.spec(plan.Full)); err == nil || r.pf.anchors[sessionAnchor] == "" {
		t.Fatalf("setup: %v, rules %v", err, r.pf.anchors)
	}
	clear(r.sys.fail)
	if err := r.b.Release(t.Context()); err != nil || len(r.pf.anchors) != 0 {
		t.Fatalf("still blocked: %v, %v", r.pf.anchors, err)
	}
}

func TestOnlyPrivateLocalSubnetsStayReachable(t *testing.T) {
	r := newRig(t)
	r.sys.all = `en0: flags=8863<UP> mtu 1500
	inet 198.51.100.9 netmask 0xffffff00 broadcast 198.51.100.255
	inet 8.0.0.9 netmask 0xf8000000 broadcast 15.255.255.255
	inet 192.168.1.9 netmask 0xff000000 broadcast 192.255.255.255
en5: flags=8863<UP> mtu 1500
	inet 10.1.2.3 netmask 0xffff0000 broadcast 10.1.255.255
`
	r.connect(plan.Full)
	want := "to { 169.254.0.0/16 fe80::/10 10.1.0.0/16 } no state\n"
	if got := r.pf.anchors[sessionAnchor]; !strings.Contains(got, want) {
		t.Fatalf("rules:\n%s\nwant among them:\n%s", got, want)
	}
}

const visitedInterfaces = `lo0: flags=8049<UP,LOOPBACK> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
	inet6 ::1 prefixlen 128
en0: flags=8863<UP> mtu 1500
	inet6 fe80::1c2b:3a4d%en0 prefixlen 64 secured scopeid 0x4
	inet6 2001:db8:5:1::77 prefixlen 64 autoconf secured
	inet 172.20.10.2 netmask 0xfffffff0 broadcast 172.20.10.15
bridge100: flags=8a63<UP> mtu 1500
	inet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
	member: vmenet0 flags=3<LEARNING,DISCOVER>
bridge101: flags=8a63<UP> mtu 1500
	inet 192.168.65.1 netmask 0xffffff00 broadcast 192.168.65.255
	member: en5 flags=3<LEARNING,DISCOVER>
	member: vmenet1 flags=3<LEARNING,DISCOVER>
utun4: flags=8051<UP> mtu 1380
	inet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00
`

func (r *rig) connectWithoutLocalLAN(local plan.LocalIPv6) daemon.Session {
	r.t.Helper()
	r.sys.all = visitedInterfaces
	spec := r.spec(plan.Full)
	spec.LocalIPv6, spec.BlockLocalLAN = local, true
	s, err := r.b.Connect(r.t.Context(), spec)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

// openToGuests goes before the name ports, so that a virtual machine can be a DNS server.
const openToGuests = `block drop out quick on { bridge100 } from any to 192.168.160.0/22
pass out quick on { bridge100 } from any to { 169.254.0.0/16 fe80::/10 192.168.64.0/24 } no state
`

func TestVirtualMachinesKeepTheirNamesWhateverTheLocalLANSetting(t *testing.T) {
	r := newRig(t)
	r.sys.all = visitedInterfaces
	r.connect(plan.Full)
	got := r.pf.anchors[sessionAnchor]
	if !strings.Contains(got, openToGuests+blockNames) {
		t.Fatalf("rules:\n%s\nwant among them:\n%s", got, openToGuests+blockNames)
	}
	if want := "pass out quick from any to { 169.254.0.0/16 fe80::/10 172.20.10.0/28 192.168.65.0/24 } no state\n"; !strings.Contains(got, want) {
		t.Fatalf("rules:\n%s\nwant among them:\n%s", got, want)
	}
}

func TestLocalLANAccessOffLeavesNoVisitedAddressOpen(t *testing.T) {
	r := newRig(t)
	s := r.connectWithoutLocalLAN(plan.BlockIPv6)
	want := openToAll + "pass out quick proto udp from any to 203.0.113.9 port 51820 no state\n" +
		"pass out quick on { awdl0 llw0 } from any to { fe80::/10 ff02::/16 } no state\n" + openToGuests + blockNames + `pass out quick on { utun4 } no state
block drop out quick from any to 192.168.160.0/22
block drop out quick all
`
	if got := r.pf.anchors[sessionAnchor]; got != want {
		t.Fatalf("rules:\n%s\nwant:\n%s", got, want)
	}

	r.sys.all = strings.ReplaceAll(visitedInterfaces, "172.20.10.2 ", "10.1.2.3 ")
	s.Health(t.Context())
	if got := r.pf.anchors[sessionAnchor]; got != want {
		t.Fatalf("a new visited network changed the rules:\n%s", got)
	}
	if err := r.undoAll(); err != nil || len(r.pf.anchors) != 0 {
		t.Fatalf("%v, left behind: %v", err, r.pf.anchors)
	}
}

func TestLocalLANAccessOffKeepsAllowedIPv6InternetOnly(t *testing.T) {
	r := newRig(t)
	r.connectWithoutLocalLAN(plan.AllowIPv6)
	want := "block drop out quick from any to { fe80::/10 fc00::/7 ff00::/8 2001:db8:5:1::/64 }\npass out quick inet6 all no state\n"
	if got := r.pf.anchors[sessionAnchor]; !strings.Contains(got, want) {
		t.Fatalf("rules:\n%s\nwant among them:\n%s", got, want)
	}
}

func TestReconnectingWithLocalLANAccessOffKeepsBothRuleSets(t *testing.T) {
	r := newRig(t)
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	held := r.pf.anchors[holdAnchor]
	r.connectWithoutLocalLAN(plan.BlockIPv6)
	if r.pf.anchors[holdAnchor] != held {
		t.Fatalf("connecting changed the block:\n%s", r.pf.anchors[holdAnchor])
	}
	closed := r.pf.anchors[sessionAnchor]
	if err := r.b.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r.pf.anchors[sessionAnchor] != closed || closed == "" {
		t.Fatalf("ending the block opened the local LAN:\n%s", r.pf.anchors[sessionAnchor])
	}
}

func TestLocalIPv6IsOpenOnlyWhileAllowedAndTheHomeLANHasNone(t *testing.T) {
	const open = "pass out quick inet6 all no state\n"
	r := newRig(t)
	spec := r.spec(plan.Full)
	spec.LocalIPv6 = plan.AllowIPv6
	s, err := r.b.Connect(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.pf.anchors[sessionAnchor]; !strings.Contains(got, open) {
		t.Fatalf("local IPv6 blocked:\n%s", got)
	}
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	s.Health(t.Context())
	if got := r.pf.anchors[sessionAnchor]; strings.Contains(got, open) {
		t.Fatalf("local IPv6 open beside the home LAN's:\n%s", got)
	}
}

func TestLocalIPv6IsClosedWhenTheHomeLANsCannotBeRouted(t *testing.T) {
	const open = "pass out quick inet6 all no state\n"
	for name, tc := range map[string]struct{ endpoint, refuse string }{
		"first default refused":  {"", "/sbin/route -n add -inet6 ::/1 " + lanRouter6},
		"second default refused": {"", "/sbin/route -n add -inet6 8000::/1 " + lanRouter6},
		"bridge not pinned":      {"[2001:db8:113::1]:51820", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			if tc.endpoint != "" {
				r.endpoint = tc.endpoint
			}
			spec := r.spec(plan.Full)
			spec.LocalIPv6 = plan.AllowIPv6
			s, err := r.b.Connect(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			r.sys.ifconfig = v6Addr
			r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
			if tc.refuse != "" {
				r.sys.fail[tc.refuse] = "not permitted"
			}
			for range 2 {
				if h := s.Health(t.Context()); h.State != daemon.SessionConnected {
					t.Fatalf("health: %+v", h)
				}
				if got := r.pf.anchors[sessionAnchor]; strings.Contains(got, open) {
					t.Fatalf("local IPv6 open beside the home LAN's:\n%s", got)
				}
			}
			r.sys.ifconfig, r.sys.ndpR, r.sys.ndpP = "", "", ""
			s.Health(t.Context())
			if got := r.pf.anchors[sessionAnchor]; !strings.Contains(got, open) {
				t.Fatalf("local IPv6 still blocked once the home LAN has none:\n%s", got)
			}
		})
	}
}

func TestAConnectWhoseBridgeCannotBePinnedKeepsLocalIPv6Closed(t *testing.T) {
	r := newRig(t)
	r.endpoint = "[2001:db8:113::1]:51820"
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	spec := r.spec(plan.Full)
	spec.LocalIPv6 = plan.AllowIPv6
	if _, err := r.b.Connect(t.Context(), spec); err != nil {
		t.Fatal(err)
	}
	if got := r.pf.anchors[sessionAnchor]; strings.Contains(got, "pass out quick inet6 all") {
		t.Fatalf("local IPv6 open beside the home LAN's:\n%s", got)
	}
}

const (
	visitedRoutes = "198.51.100 172.20.10.1 UGSc en0\n192.168.160.1 172.20.10.1 UGHS en0\n64/2 172.20.10.1 UGSc en0\n10.99/16 link#15 UCS en0\n"
	keptRoutes    = "169.254 link#15 UCS en0\n172.20.10.1/32 link#15 UCS en0\n203.0.113 link#15 UCS en0\n224.0.0/4 link#15 UmCS en0\n10.8/16 10.8.0.1 UGSc utun4\n"
)

func TestVisitedRoutesAreRemovedInFullMode(t *testing.T) {
	for name, before := range map[string]bool{"before connecting": true, "during the session": false} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			if before {
				r.sys.base += visitedRoutes + keptRoutes
			}
			s := r.connect(plan.Full)
			if !before {
				r.sys.base += visitedRoutes + keptRoutes
			}
			for range 2 {
				if h := s.Health(t.Context()); h.State != daemon.SessionConnected {
					t.Fatalf("%s: %s", h.State, h.Reason)
				}
			}
			if r.sys.base != defaultRoutes+keptRoutes {
				t.Fatalf("routes left:\n%s", r.sys.base)
			}
			if err := r.undoAll(); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{"198.51.100.0/24", "64.0.0.0/2", "10.99.0.0/16"} {
				if !r.sys.find(d, false) {
					t.Errorf("%s not restored", d)
				}
			}
			if !r.sys.find("192.168.160.1/32", true) {
				t.Error("the host route was not restored")
			}
		})
	}
}

func TestAWideLocalRouteOverTheRouterOrTheBridgeIsRemoved(t *testing.T) {
	for _, endpoint := range []string{"203.0.113.9:51820", bridgeRouter} {
		t.Run(endpoint, func(t *testing.T) {
			r := newRig(t)
			r.endpoint = endpoint
			r.sys.base += "128.0/2 link#15 UCS en0\n192.0.0.0/2 link#15 UCS en0\n"
			s := r.connect(plan.Full)
			check := func(when string) {
				t.Helper()
				if r.sys.base != defaultRoutes {
					t.Fatalf("%s, routes left:\n%s", when, r.sys.base)
				}
				if endpoint != bridgeRouter && !r.sys.find("203.0.113.9/32", false) {
					t.Fatalf("%s, the Bridge has no route of its own: %v", when, r.sys.table)
				}
			}
			check("on connect")
			r.sys.base += "128.0/2 link#15 UCS en0\n192.0.0.0/2 link#15 UCS en0\n"
			if h := s.Health(t.Context()); h.State != daemon.SessionConnected {
				t.Fatalf("%s: %s", h.State, h.Reason)
			}
			check("during the session")
		})
	}
}

func TestSubnetModeLeavesVisitedRoutesOutsideTheHomeLAN(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Subnet)
	r.sys.base += visitedRoutes
	s.Health(t.Context())
	if want := defaultRoutes + strings.Replace(visitedRoutes, "192.168.160.1 172.20.10.1 UGHS en0\n", "", 1); r.sys.base != want {
		t.Fatalf("routes left:\n%s", r.sys.base)
	}
}

func TestOnlyRoutesTheVisitedNetworkStillOffersAreRestored(t *testing.T) {
	r := newRig(t)
	r.sys.base += "198.51.100 172.20.10.1 UGSc en0\n192.168.160.1 172.20.10.1 UGHS en0\n"
	r.sys.offer = offerOf("198.51.100.0/24", "192.168.160.1/32")
	s := r.connect(plan.Full)
	r.sys.offer = offerOf("198.51.100.0/24")
	s.Health(t.Context())
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !r.sys.find("198.51.100.0/24", false) || r.sys.find("192.168.160.1/32", true) {
		t.Fatalf("restored:\n%s", r.sys.table)
	}
}

func TestARouteThatKeepsComingBackIsLeftBlocked(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	const route = "198.51.100 172.20.10.1 UGSc en0\n"
	for range 6 {
		r.sys.base = defaultRoutes + route
		if h := s.Health(t.Context()); h.State != daemon.SessionConnected {
			t.Fatalf("%s: %s", h.State, h.Reason)
		}
	}
	if r.sys.base != defaultRoutes+route {
		t.Fatal("still fighting over the route")
	}
	n := 0
	for _, k := range r.kinds() {
		if k == "shadow" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d journal entries for one route", n)
	}
}

// offerOf is what `ipconfig getpacket` prints for a lease with classless static routes.
func offerOf(dests ...string) string {
	var b strings.Builder
	b.WriteString("op = BOOTREPLY\nyiaddr = 172.20.10.2\noptions:\nrouter (ip_mult): {172.20.10.1}\nclassless_static_route (classless_route): {")
	for i, d := range dests {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(d + ", 172.20.10.1")
	}
	return b.String() + "}\nend (none): \n"
}
