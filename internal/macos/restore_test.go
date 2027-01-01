package macos_test

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const tunnelAddress = "\tinet 192.168.161.50 netmask 0xfffffc00 broadcast 192.168.163.255\n"

// dropLease does what macOS does: the lease, the address and every IPv4 route through the tunnel go. The next request gets reply.
func (r *rig) dropLease(reply string) {
	s := r.sys
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lease, s.cmds = "", nil
	s.all = strings.Replace(s.all, tunnelAddress, "", 1)
	s.table = slices.DeleteFunc(s.table, func(l string) bool { return !strings.HasPrefix(l, "v6 ") && strings.HasSuffix(l, " feth100") })
	s.onDHCPRequest = func() {
		if s.lease = reply; reply == getpacket {
			s.all += tunnelAddress
		}
	}
}

func (r *rig) wantKept(h daemon.Health) {
	r.t.Helper()
	if h.State != daemon.SessionConnected || h.Lease != "192.168.161.50" {
		r.t.Fatalf("%s: %s\n%s", h.State, h.Reason, strings.Join(r.sys.commands(), "\n"))
	}
	if r.plane.stopped != 0 {
		r.t.Error("the WireGuard session was ended")
	}
}

func TestADroppedLeaseIsRestoredInPlace(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t)
			s := r.connect(mode, map[plan.Mode][]string{plan.Subnet: {"10.9.0.0/16"}}[mode]...)
			before, journalled := slices.Clone(r.sys.table), r.kinds()
			stored := len(r.sys.dynamicStore)
			r.dropLease(getpacket)
			clear(r.sys.dynamicStore)

			r.wantKept(s.Health(t.Context()))
			slices.Sort(before)
			after := slices.Sorted(slices.Values(r.sys.table))
			if !slices.Equal(before, after) {
				t.Errorf("routes %v, want %v", after, before)
			}
			if len(r.sys.dynamicStore) != stored {
				t.Errorf("DNS or primary network not put back: %v", r.sys.dynamicStore)
			}
			if got := r.kinds(); !slices.Equal(got, journalled) {
				t.Errorf("journal grew from %v to %v", journalled, got)
			}
			r.sys.cmds = nil
			if r.wantKept(s.Health(t.Context())); r.sys.saw("/usr/sbin/ipconfig set") {
				t.Error("restored again without a drop")
			}
		})
	}
}

func TestSettingsThatSurvivedADropAreLeftAlone(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	r.dropLease(getpacket)
	before := r.sys.scutilKeysSet
	r.wantKept(s.Health(t.Context()))
	if n := r.sys.scutilKeysSet - before; n != 0 {
		t.Errorf("wrote %d settings that were in place", n)
	}
}

func TestAnAddressLostWithoutItsLeaseIsRestored(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	r.dropLease(getpacket)
	r.sys.lease = getpacket
	r.wantKept(s.Health(t.Context()))
	r.wantTunnel("0.0.0.0/1", "128.0.0.0/1", "192.168.160.0/22")
}

func TestADropThatCannotBeRestoredLosesTheSession(t *testing.T) {
	for name, tc := range map[string]struct {
		reply string
		mod   func(*rig)
		asked bool
		want  string
	}{
		"no answer":         {"", nil, true, "timed out"},
		"another address":   {strings.Replace(getpacket, "192.168.161.50", "192.168.161.77", 1), func(r *rig) { r.sys.all += tunnelAddress }, true, "192.168.161.77"},
		"another router":    {strings.Replace(getpacket, "router (ip_mult): {192.168.160.1}", "router (ip_mult): {192.168.160.2}", 1), func(r *rig) { r.sys.all += tunnelAddress }, true, "192.168.160.2"},
		"bridge silent":     {getpacket, func(r *rig) { r.plane.pingErr = context.DeadlineExceeded }, false, "bridge does not answer"},
		"another gateway":   {getpacket, func(r *rig) { r.sys.base = strings.ReplaceAll(defaultRoutes, "172.20.10.1 ", "172.20.10.9 ") }, false, "default route moved"},
		"another interface": {getpacket, func(r *rig) { r.sys.base = strings.ReplaceAll(defaultRoutes, "en0", "en7") }, false, "default route moved"},
		"route taken by another program": {getpacket, func(r *rig) {
			r.sys.base += "0/1 10.8.0.1 UGSc utun4\n"
		}, true, "0.0.0.0/1"},
		"packet filter gone": {getpacket, func(r *rig) { r.pf.main = "pass all flags any\n" }, false, "tunnel"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			s := r.connect(plan.Full)
			r.dropLease(tc.reply)
			if tc.mod != nil {
				tc.mod(r)
			}
			h := s.Health(t.Context())
			if h.State != daemon.SessionLost || !strings.Contains(h.Reason, tc.want) {
				t.Fatalf("%s: %q, want lost with %q", h.State, h.Reason, tc.want)
			}
			if asked := r.sys.saw("/usr/sbin/ipconfig set feth100 DHCP"); asked != tc.asked {
				t.Errorf("asked for a lease: %v, want %v", asked, tc.asked)
			}
		})
	}
}

func TestALeaseThatKeepsBeingDroppedLosesTheSession(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	for range 4 {
		r.dropLease(getpacket)
		r.wantKept(s.Health(t.Context()))
	}
	r.dropLease(getpacket)
	if h := s.Health(t.Context()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "keeps being dropped") {
		t.Fatalf("%s: %s", h.State, h.Reason)
	}
}

func TestADefaultRouteThatMovesDuringARestoreLosesTheSession(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	r.dropLease("")
	r.sys.onDHCPRequest = func() { r.sys.base = strings.ReplaceAll(defaultRoutes, "en0", "en7") }
	if h := s.Health(t.Context()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "default route moved") {
		t.Fatalf("%s: %s", h.State, h.Reason)
	}
}

func TestFullModeStaysClosedWhileALeaseIsRestored(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	r.dropLease("")
	r.pf.flush()
	checked := false
	r.sys.onDHCPRequest = func() {
		checked = true
		rules := r.pf.anchors[sessionAnchor]
		if !strings.HasSuffix(rules, "block drop out quick all\n") || !strings.Contains(rules, "block drop out quick from any to 192.168.160.0/22\n") || len(r.pf.refs) != 1 {
			t.Errorf("traffic could leave outside the tunnel while the address is missing:\n%s", rules)
		}
	}
	if h := s.Health(t.Context()); h.State != daemon.SessionLost || !checked {
		t.Fatalf("%s: %s, rules checked %v", h.State, h.Reason, checked)
	}
	if rules := r.pf.anchors[sessionAnchor]; !strings.HasSuffix(rules, "block drop out quick all\n") {
		t.Errorf("open after a failed restore, before the daemon blocks traffic:\n%s", rules)
	}
}

const (
	homeV6     = "\tinet6 2001:db8:1:1000:71:e678:8997:7881 prefixlen 64 autoconf secured\n"
	homeV6R    = "fe80::5a9c:fcff:fe10:2717%feth100 if=feth100, flags=, pref=high, expire=29m\n"
	homeV6P    = "2001:db8:1:1000::/64 if=feth100\nflags=ALO\n  advertised by\n    fe80::5a9c:fcff:fe10:2717%feth100 (reachable)\n"
	openInet6  = "pass out quick inet6 all no state"
	defaultsV6 = 2
)

func (r *rig) homeIPv6(on bool) {
	r.sys.ifconfig, r.sys.ndpR, r.sys.ndpP = "", "", ""
	if on {
		r.sys.ifconfig, r.sys.ndpR, r.sys.ndpP = homeV6, homeV6R, homeV6P
	}
}

func (r *rig) routes6() (n int) {
	for _, l := range r.sys.table {
		if strings.HasPrefix(l, "v6 ") && strings.HasSuffix(l, "%feth100") {
			n++
		}
	}
	return n
}

func TestIPv6DroppedWithTheLeaseComesBack(t *testing.T) {
	for _, local := range []plan.LocalIPv6{plan.BlockIPv6, plan.AllowIPv6} {
		for name, returns := range map[string]bool{"IPv6 returns": true, "IPv6 stays away": false} {
			t.Run(string(local)+", "+name, func(t *testing.T) {
				r := newRig(t)
				r.homeIPv6(true)
				spec := r.spec(plan.Full)
				spec.LocalIPv6 = local
				s, err := r.b.Connect(t.Context(), spec)
				if err != nil {
					t.Fatal(err)
				}
				r.dropLease(getpacket)
				r.homeIPv6(false)
				r.sys.table = slices.DeleteFunc(r.sys.table, func(l string) bool { return strings.HasPrefix(l, "v6 ") && strings.HasSuffix(l, "%feth100") })
				r.sys.onAutomaticV6 = func() {
					if strings.Contains(r.pf.anchors[sessionAnchor], openInet6) {
						t.Error("IPv6 may use the local network during the restore")
					}
					r.homeIPv6(returns)
				}
				h := s.Health(t.Context())
				if strings.Contains(r.pf.anchors[sessionAnchor], openInet6) {
					t.Error("IPv6 may use the local network after the restore")
				}
				if local == plan.AllowIPv6 && !returns {
					if h.State != daemon.SessionLost {
						t.Fatalf("%s: opening local IPv6 is for a rebuild to decide", h.State)
					}
					return
				}
				r.wantKept(h)
				if want := map[bool]int{true: defaultsV6}[returns]; r.routes6() != want {
					t.Errorf("%d IPv6 routes in the tunnel, want %d: %v", r.routes6(), want, r.sys.table)
				}
			})
		}
	}
}

func TestIPv6SubnetRoutesComeBackWithTheLease(t *testing.T) {
	r := newRig(t)
	r.homeIPv6(true)
	s := r.connect(plan.Subnet, "2001:db8:5::/48")
	r.dropLease(getpacket)
	r.sys.table = slices.DeleteFunc(r.sys.table, func(l string) bool { return strings.HasPrefix(l, "v6 ") })
	r.wantKept(s.Health(t.Context()))
	if r.routes6() != 1 {
		t.Fatalf("not put back: %v", r.sys.table)
	}
}

func TestTheStandInForTheHomeRouterComesBackWithTheLease(t *testing.T) {
	r := newRig(t)
	r.onTheHomeSubnet()
	s := r.connect(plan.Subnet, "10.9.0.0/16")
	r.dropLease(getpacket)
	r.wantKept(s.Health(t.Context()))
	r.wantTunnel("169.254.77.0/30", "10.9.0.0/16")
	if !r.sys.saw("/usr/sbin/arp -s 169.254.77.1 " + homeMAC) {
		t.Error("the stand-in has no hardware address")
	}
}

func TestADropLogsWhatChanged(t *testing.T) {
	r := newRig(t)
	var log bytes.Buffer
	r.b.Log = slog.New(slog.NewTextHandler(&log, nil))
	s := r.connect(plan.Full)
	r.dropLease(getpacket)
	r.sys.all = strings.Replace(r.sys.all, "utun4:", "en9:", 1)
	r.wantKept(s.Health(t.Context()))
	for _, want := range []string{`reason="no DHCP lease on feth100"`, "default_before=en0", "default_after=en0", "added=[en9]", "removed=[utun4]", "restored"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("no %s in\n%s", want, log.String())
		}
	}
}

func TestALostTunnelInterfaceIsNotWaitedFor(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	r.dropLease("")
	r.sys.all, _, _ = strings.Cut(r.sys.all, "feth100:")
	if h := s.Health(t.Context()); h.State != daemon.SessionLost || r.sys.saw("/usr/sbin/ipconfig set") {
		t.Fatalf("%s: %s\n%s", h.State, h.Reason, strings.Join(r.sys.commands(), "\n"))
	}
}
