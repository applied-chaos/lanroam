package bridge_test

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
)

func linkIndex(t *testing.T, h *netlink.Handle, name string) int {
	t.Helper()
	l, err := h.LinkByName(name)
	must(t, err)
	return l.Attrs().Index
}

func TestNetlinkCountsOnlyTheLANsOwnPortsAsLAN(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	_, err = bridge.Reconcile(k, bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51899, HostBridge: "br0"}, bridgeWithRemote(t))
	must(t, err)
	must(t, h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "nic0", MasterIndex: linkIndex(t, h, "br0")}}))
	nic, err := h.LinkByName("nic0")
	must(t, err)
	must(t, h.LinkSetUp(nic))

	lan, up, tunnels, err := bridge.HostBridgePorts(h, "br0")
	must(t, err)
	if want := []int{linkIndex(t, h, "nic0")}; !slices.Equal(slices.Collect(maps.Keys(lan)), want) || !slices.Equal(up, want) {
		t.Errorf("LAN ports %v, up %v, want only %v; %s is %d", lan, up, want, bridge.VXLANInterface, linkIndex(t, h, bridge.VXLANInterface))
	}
	if want := []int{linkIndex(t, h, bridge.PortName(1001))}; !slices.Equal(tunnels, want) {
		t.Errorf("tunnel ports %v, want %v", tunnels, want)
	}
}

func TestNetlinkFirewallRecoversFromARuleSetThatCouldNotBeBuilt(t *testing.T) {
	k, _ := newNetns(t, "br0")
	// The rule's comment wraps its 16-bit attribute length to zero, which fails as the message is built.
	unbuildable := bridge.BridgeRules{DHCP: []bridge.DHCPBlock{{VNI: 1001, Dir: bridge.DHCPDirection(strings.Repeat("x", 1<<16-20))}}}
	if err := k.Apply(bridge.SetBridgeRules{Rules: unbuildable}); err == nil {
		t.Fatal("the broken rules were applied, so this proves nothing")
	}
	want := bridge.BridgeRules{DropLANBeacons: true, DHCP: []bridge.DHCPBlock{{VNI: 1001, Dir: bridge.DHCPFromPort}}}
	must(t, k.Apply(bridge.SetBridgeRules{Rules: want}))
	c, err := k.Current()
	must(t, err)
	if !c.Rules.Equal(want) || c.RulesDamaged {
		t.Fatalf("rules %+v, damaged %t", c.Rules, c.RulesDamaged)
	}
}

func TestNetlinkLeavesNoHalfBuiltPort(t *testing.T) {
	k, ns := newNetns(t, "br0")
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	must(t, k.Apply(bridge.CreateLink{}))
	must(t, k.Apply(bridge.SetAddress{Address: netip.MustParsePrefix("10.200.0.1/24")}))
	must(t, k.Apply(bridge.LinkUp{}))
	must(t, h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "notabridge"}}))
	for name, master := range map[string]string{"no host bridge": "absent", "host bridge that takes no ports": "notabridge"} {
		t.Run(name, func(t *testing.T) {
			port := wantPort(1001, netip.MustParseAddr("10.200.0.1"), netip.MustParseAddr("10.200.0.9"), master)
			if err := k.Apply(bridge.CreatePort{Port: port}); err == nil {
				t.Fatal("the port was built, so this proves nothing")
			}
			if c, err := k.Current(); err != nil || len(c.Ports) != 0 {
				t.Errorf("ports %+v, err %v: want none", c.Ports, err)
			}
			if got := portRoutes(t, h); len(got) != 0 {
				t.Errorf("routes left: %v", got)
			}
		})
	}
}

func TestNetlinkPortsSurviveASubnetMaskChange(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	cfg := bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51899, HostBridge: "br0"}
	d := bridgeWithRemote(t)
	_, err = bridge.Reconcile(k, cfg, d)
	must(t, err)
	before := portRoutes(t, h)
	if len(before) != 1 || before[0].MTU != bridge.PMTUCheckBypassMTU {
		t.Fatalf("port routes %v", before)
	}
	port := linkIndex(t, h, bridge.PortName(1001))

	d.Subnet = netip.PrefixFrom(d.Subnet.Addr(), 24)
	_, err = bridge.Reconcile(k, cfg, d)
	must(t, err)
	must(t, bridge.Health(k, cfg, d))
	if after := portRoutes(t, h); len(after) != 1 || !after[0].Equal(before[0]) {
		t.Errorf("port routes %v, want %v", after, before)
	}
	if now := linkIndex(t, h, bridge.PortName(1001)); now != port {
		t.Error("the port was rebuilt, which cuts the link")
	}
}

func portRoutes(t *testing.T, h *netlink.Handle) []netlink.Route {
	t.Helper()
	wg, err := h.LinkByName(bridge.Interface)
	must(t, err)
	rs, err := h.RouteList(wg, netlink.FAMILY_V4)
	must(t, err)
	return slices.DeleteFunc(rs, func(r netlink.Route) bool {
		return r.Dst == nil || !slices.Equal(r.Dst.Mask, net.CIDRMask(32, 32))
	})
}
