package windows_test

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/windows"
)

const (
	ethernet = 6
	ppp      = 23
	wintun   = 53
)

func (r *rig) specWithoutLocalLAN(mode plan.Mode) daemon.Spec {
	sp := r.spec(mode)
	sp.BlockLocalLAN = true
	return sp
}

func (r *rig) lanBlock() windows.LANBlock {
	r.t.Helper()
	if len(r.sys.lanBlocks) != 1 {
		r.t.Fatalf("%d blocks of the local LAN, want one", len(r.sys.lanBlocks))
	}
	return r.sys.lanBlocks[0]
}

func TestLocalLANAccessOffBlocksAllOutsideTheTunnel(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.specWithoutLocalLAN(plan.Full))
	open := []windows.Pass{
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
	}
	// A router's advertisements and multicast queries, which only arrive.
	arriving := append(slices.Clone(open), windows.Pass{Family: windows.V6, ICMPv6Type: 130}, windows.Pass{Family: windows.V6, ICMPv6Type: 134})
	if got, want := r.lanBlock(), (windows.LANBlock{AllowOut: open, AllowIn: arriving}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	s.Health(t.Context())
	r.lanBlock()
	s.Close()
	if len(r.sys.lanBlocks) != 0 {
		t.Fatal("still blocked after disconnecting")
	}
}

func TestLocalLANStaysOpenUnlessTurnedOffInFullMode(t *testing.T) {
	r := newRig(t)
	r.connect(r.spec(plan.Full)).Close()
	r.connect(r.specWithoutLocalLAN(plan.Subnet))
	if slices.Contains(r.sys.log, "unblock lan") || len(r.sys.lanBlocks) != 0 {
		t.Fatalf("blocked: %+v", r.sys.lanBlocks)
	}
}

func TestLocalLANAccessOffLeavesVPNsAndVirtualMachinesOpen(t *testing.T) {
	r := newRig(t)
	r.sys.ifaces = []windows.Interface{
		{GUID: tapGUID, Type: ethernet, MAC: "tap"},
		{GUID: ethGUID, Type: ethernet, Hardware: true, MAC: "nic"},
		{GUID: wifiGUID, Type: 71, Hardware: true, MAC: "wifi"},
		{GUID: "{WG}", Type: wintun},
		{GUID: "{WORK}", Type: ppp},
		{GUID: "{WSL}", Type: ethernet, MAC: "wsl"},
		{GUID: "{SWITCH-ON-WIFI}", Type: ethernet, MAC: "wifi"},
		{GUID: "{UPLINK}", Type: ethernet, MAC: "other"},
	}
	r.sys.table = append(r.sys.table, windows.Route{Dest: pfx("0.0.0.0/0"), Iface: "{UPLINK}", Gateway: addr("10.9.9.1"), Metric: 500},
		windows.Route{Dest: pfx("0.0.0.0/0"), Iface: "{WG}", Metric: 900})
	s := r.connect(r.specWithoutLocalLAN(plan.Full))
	adapters := func() (out []string) {
		b := r.lanBlock()
		for _, p := range b.AllowOut {
			if p.Adapter != "" {
				out = append(out, p.Adapter)
			}
			if !slices.Contains(b.AllowIn, p) {
				t.Errorf("%+v is only open one way", p)
			}
		}
		return out
	}
	if got := adapters(); !slices.Equal(got, []string{tapGUID, "{WG}", "{WORK}", "{WSL}"}) {
		t.Fatalf("open interfaces %v", got)
	}

	r.sys.edit(func() { r.sys.ifaces = r.sys.ifaces[:4] })
	s.Health(t.Context())
	if got := adapters(); !slices.Equal(got, []string{tapGUID, "{WG}"}) {
		t.Fatalf("open interfaces %v", got)
	}
	if slices.Contains(r.sys.log, "unblock lan") {
		t.Fatal("the local LAN was open while the block was replaced")
	}
}

func TestLocalLANAccessOffKeepsAllowedIPv6InternetOnly(t *testing.T) {
	r := newRig(t)
	r.sys.ifaces = []windows.Interface{{GUID: ethGUID, Type: ethernet, Hardware: true, MAC: "nic"}, {GUID: "{WG}", Type: wintun}}
	r.sys.addrs[ethGUID] = append(r.sys.addrs[ethGUID], windows.Address{Prefix: pfx("2001:db8:5:1::77/128"), Preferred: true})
	r.sys.addrs["{WG}"] = []windows.Address{{Prefix: pfx("2001:db8:99::1/64"), Preferred: true}}
	sp := r.specWithoutLocalLAN(plan.Full)
	sp.LocalIPv6 = plan.AllowIPv6
	r.connect(sp)
	want := []netip.Prefix{pfx("fe80::/10"), pfx("fc00::/7"), pfx("ff00::/8"), pfx("2001:db8:5:1::/64")}
	if got := r.lanBlock().OnlyIPv6; !slices.Equal(got, want) {
		t.Fatalf("IPv6 blocked %v, want %v", got, want)
	}
}

func TestLocalLANAccessOffLeavesLookupsOpenWithoutAHomeDNSServer(t *testing.T) {
	r := newRig(t)
	r.sys.lease.DNS = nil
	r.sys.servers = map[string][]netip.Addr{ethGUID: {addr("172.20.10.1")}}
	s := r.connect(r.specWithoutLocalLAN(plan.Full))
	open := func(ps []windows.Pass) []windows.Pass {
		return slices.DeleteFunc(slices.Clone(ps), func(p windows.Pass) bool { return p.RemotePort != 53 })
	}
	if b := r.lanBlock(); !slices.Equal(open(b.AllowOut), lookups("172.20.10.1")) || len(open(b.AllowIn)) != 0 {
		t.Fatalf("lookups want to be open outwards only, to the local server: %+v", b)
	}
	r.sys.edit(func() { r.sys.lease.DNS = []netip.Addr{addr("192.168.160.1")} })
	s.Health(t.Context())
	if len(open(r.lanBlock().AllowOut)) != 0 {
		t.Fatal("lookups stayed open beside the home DNS server")
	}
}

func TestAFailedLocalLANBlockFailsTheConnectButNotAHealthySession(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.specWithoutLocalLAN(plan.Full))
	before := r.lanBlock()
	r.sys.edit(func() {
		r.sys.lanErr = errors.New("firewall service stopped")
		r.sys.ifaces = []windows.Interface{{GUID: "{WG}", Type: wintun}}
	})
	if h := s.Health(t.Context()); h.State != daemon.SessionConnected || !reflect.DeepEqual(r.lanBlock(), before) {
		t.Fatalf("%s %s, block %+v", h.State, h.Reason, r.sys.lanBlocks)
	}
	s.Close()
	if _, err := r.b.Connect(t.Context(), r.specWithoutLocalLAN(plan.Full)); err == nil {
		t.Fatal("connected with the local LAN open")
	}
}

func TestTheReconnectBlockAndTheLocalLANBlockEndSeparately(t *testing.T) {
	r := newRig(t)
	if err := r.b.Hold(t.Context(), daemon.Hold{}, r.j); err != nil {
		t.Fatal(err)
	}
	s := r.connect(r.specWithoutLocalLAN(plan.Full))
	if len(r.sys.blocks) != 1 {
		t.Fatal("connecting ended the reconnect block")
	}
	if err := r.b.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.lanBlock()
	if err := r.b.Hold(t.Context(), daemon.Hold{}, r.j); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if len(r.sys.blocks) != 1 || len(r.sys.lanBlocks) != 0 {
		t.Fatalf("reconnect blocks %d, local LAN blocks %d", len(r.sys.blocks), len(r.sys.lanBlocks))
	}
}

func TestAFailedUpdateLosesASessionWhoseBlockIsOpenToANewIPv6Network(t *testing.T) {
	r := newRig(t)
	r.sys.ifaces = []windows.Interface{{GUID: ethGUID, Type: ethernet, Hardware: true, MAC: "nic"}}
	sp := r.specWithoutLocalLAN(plan.Full)
	sp.LocalIPv6 = plan.AllowIPv6
	s := r.connect(sp)
	r.sys.edit(func() {
		r.sys.lanErr = errors.New("firewall service stopped")
		r.sys.addrs[ethGUID] = append(r.sys.addrs[ethGUID], windows.Address{Prefix: pfx("2001:db8:7::5/64"), Preferred: true})
	})
	if h := s.Health(t.Context()); h.State != daemon.SessionLost {
		t.Fatalf("%s with the new network's IPv6 addresses open", h.State)
	}
}
