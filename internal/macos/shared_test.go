package macos_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const (
	homeRouter = "192.168.160.1"
	homeMAC    = "a6:4a:f2:1e:c4:18"
	router32   = "192.168.160.1/32 link#15 UCS en0"
)

// onLocal puts the Mac on a local network with this subnet and router.
func (r *rig) onLocal(subnet, mask, addr, router string) {
	r.sys.base = "default " + router + " UGScg en0\n" + subnet + " link#15 UCS en0\n" + router + "/32 link#15 UCS en0\n"
	r.sys.all = "en0: flags=8863<UP> mtu 1500\n\tinet " + addr + " netmask " + mask + " broadcast 0.0.0.0\n" +
		"feth100: flags=8863<UP> mtu 1370\n\tinet 192.168.161.50 netmask 0xfffffc00 broadcast 192.168.163.255\n"
	r.sys.arp = "? (" + homeRouter + ") at " + homeMAC + " on feth100 ifscope [ethernet]\n"
}

func (r *rig) onTheHomeSubnet() {
	r.onLocal("192.168.160/22", "0xfffffc00", "192.168.162.9", homeRouter)
}

func (r *rig) wantTunnel(dests ...string) {
	r.t.Helper()
	for _, d := range dests {
		if !slices.ContainsFunc(r.sys.table, func(l string) bool { return strings.HasPrefix(l, d+" ") && strings.HasSuffix(l, " feth100") }) {
			r.t.Errorf("%s does not go through the tunnel: %v", d, r.sys.table)
		}
	}
}

func (r *rig) wantRestored(before string) {
	r.t.Helper()
	if err := r.undoAll(); err != nil {
		r.t.Fatal(err)
	}
	lines := func(s string) []string {
		l := strings.Split(strings.TrimSpace(strings.ReplaceAll(s, "link#9", "link#15")), "\n")
		slices.Sort(l)
		return l
	}
	if got := lines(r.sys.base + "\n" + strings.Join(r.sys.table, "\n")); !slices.Equal(lines(before), slices.DeleteFunc(got, func(l string) bool { return l == "" })) {
		r.t.Errorf("local routes after disconnecting:\n%s\nwant:\n%s", strings.Join(got, "\n"), before)
	}
	if len(r.sys.scoped) > 0 {
		r.t.Errorf("left behind: %v", r.sys.scoped)
	}
}

func TestSharedSubnetInFullMode(t *testing.T) {
	for name, router := range map[string]string{"same router address": homeRouter, "another router address": "192.168.163.254"} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.onLocal("192.168.160/22", "0xfffffc00", "192.168.162.9", router)
			before := r.sys.base
			s := r.connect(plan.Full)
			r.wantTunnel("192.168.160.0/23", "192.168.162.0/23", "0.0.0.0/1", "128.0.0.0/1")
			if r.sys.find(router+"/32", false) {
				t.Error("the local router still takes a home address")
			}
			if r.plane.bound != "en0" || !slices.Contains(r.sys.scoped, "0.0.0.0/0 "+router+" -ifscope en0") ||
				!slices.Contains(r.sys.scoped, "192.168.160.0/22 -interface en0 -ifscope en0") {
				t.Errorf("the Bridge and DHCP cannot use the local network: bound to %q, %v", r.plane.bound, r.sys.scoped)
			}
			for range 2 {
				if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
					t.Fatalf("%+v", h)
				}
			}
			s.Close()
			r.wantRestored(before)
		})
	}
}

func TestSharedSubnetRecoversWhenMacOSPutsItsRouterRouteBack(t *testing.T) {
	r := newRig(t)
	r.onTheHomeSubnet()
	s := r.connect(plan.Full)
	// A DHCP renewal does this, and macOS then moves our routes by that address to it.
	r.sys.base += router32 + "\n"
	for i, l := range r.sys.table {
		if strings.Contains(l, " "+homeRouter+" ") {
			r.sys.table[i] = strings.Replace(l, "feth100", "en0", 1)
		}
	}
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("%+v", h)
	}
	r.wantTunnel("0.0.0.0/1", "128.0.0.0/1")
	if r.sys.find(homeRouter+"/32", false) {
		t.Error("the local router took its address back")
	}
}

func TestSharedSubnetInSubnetModeKeepsTheLocalRouter(t *testing.T) {
	r := newRig(t)
	r.onTheHomeSubnet()
	r.sys.lease = strings.Replace(getpacket, "{192.168.160.1, 1.1.1.1}", "{192.168.160.1}", 1)
	before := r.sys.base
	s := r.connect(plan.Subnet, "10.20.0.0/16")
	r.wantTunnel("192.168.160.0/23", "192.168.162.0/23")
	if !slices.Contains(r.sys.table, "10.20.0.0/16 169.254.77.1 UGS feth100") || !r.sys.saw("/usr/sbin/arp -s 169.254.77.1 "+homeMAC) {
		t.Errorf("the chosen route would go to the local router: %v", r.sys.table)
	}
	if !strings.Contains(r.sys.base, router32) {
		t.Error("the Mac lost its own router, and the internet with it")
	}
	if r.plane.bound != "en0" || len(r.sys.scoped) > 0 {
		t.Errorf("bound to %q, scoped %v", r.plane.bound, r.sys.scoped)
	}
	if r.sys.stdin["/usr/sbin/scutil"] != "" {
		t.Errorf("home names would be asked of the local router:\n%s", r.sys.stdin["/usr/sbin/scutil"])
	}
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("%+v", h)
	}
	if script := r.sys.dynamicStore["State:/Network/Service/lanroam/DNS"]; script != "" {
		t.Errorf("a health check sent home names to the local router:\n%s", script)
	}
	r.sys.arp = strings.Replace(r.sys.arp, homeMAC, "a6:4a:f2:1e:c4:19", 1)
	if h := s.Health(context.Background()); h.State != daemon.SessionLost {
		t.Errorf("kept routes to a home router that has been replaced: %+v", h)
	}
	s.Close()
	r.wantRestored(before)
}

func TestSharedSubnetInSubnetModeWithAnotherRouterAddress(t *testing.T) {
	r := newRig(t)
	r.onLocal("192.168.160/22", "0xfffffc00", "192.168.162.9", "192.168.163.254")
	r.connect(plan.Subnet, "10.20.0.0/16")
	r.wantTunnel("192.168.160.0/23", "192.168.162.0/23", "10.20.0.0/16")
	if script := r.sys.stdin["/usr/sbin/scutil"]; !strings.Contains(script, "ServerAddresses * 192.168.160.1") {
		t.Errorf("home DNS not set:\n%s", script)
	}
}

func TestHomeSubnetInsideTheLocalOne(t *testing.T) {
	r := newRig(t)
	r.onLocal("192.168", "0xffff0000", "192.168.9.9", "192.168.0.1")
	before := r.sys.base
	s := r.connect(plan.Full)
	r.wantTunnel("192.168.160.0/22")
	if r.plane.bound != "" || !slices.Contains(r.sys.table, "203.0.113.9/32 192.168.0.1 UGS en0") {
		t.Errorf("bound to %q, routes %v", r.plane.bound, r.sys.table)
	}
	s.Close()
	r.wantRestored(before)
}

func TestLocalSubnetInsideTheHomeOne(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t)
			r.onLocal("192.168.161", "0xffffff00", "192.168.161.77", "192.168.161.1")
			before := r.sys.base
			s := r.connect(mode)
			r.wantTunnel("192.168.160.0/22", "192.168.161.0/25", "192.168.161.128/25")
			if r.plane.bound != "en0" {
				t.Errorf("bound to %q", r.plane.bound)
			}
			if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
				t.Fatalf("%+v", h)
			}
			s.Close()
			r.wantRestored(before)
		})
	}
}

func TestLocalNetworkStartsOrStopsSharingTheHomeSubnet(t *testing.T) {
	r := newRig(t)
	r.onTheHomeSubnet()
	s := r.connect(plan.Full)
	shared, all := r.sys.base, r.sys.all

	r.sys.base, r.sys.all = "", ""
	if h := s.Health(context.Background()); h.State == daemon.SessionLost {
		t.Errorf("rebuilding while the Mac is offline cannot work: %+v", h)
	}
	r.sys.base = defaultRoutes
	if h := s.Health(context.Background()); h.State != daemon.SessionLost {
		t.Errorf("still set up for the last network: %+v", h)
	}

	r = newRig(t)
	s = r.connect(plan.Full)
	r.sys.base, r.sys.all = shared, all
	if h := s.Health(context.Background()); h.State != daemon.SessionLost {
		t.Errorf("not set up for a network on the home subnet: %+v", h)
	}
}
