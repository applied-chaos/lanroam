package bridge_test

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// broadcastFrame is an Ethernet broadcast of a UDP datagram to 192.168.77.255:9000.
func broadcastFrame(payload string) []byte {
	b := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 0x66, 0x08, 0x00}
	ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 77, 66, 192, 168, 77, 255}
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+8+len(payload)))
	var sum uint32
	for i := 0; i < len(ip); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	sum = sum&0xffff + sum>>16
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum&0xffff+sum>>16))
	udp := []byte{0x23, 0x28, 0x23, 0x28, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)+len(payload)))
	return append(append(append(b, ip...), udp...), payload...)
}

func sendVXLAN(t *testing.T, from netns.NsHandle, to string, vni int, payload string) {
	t.Helper()
	pkt := append([]byte{0x08, 0, 0, 0, byte(vni >> 16), byte(vni >> 8), byte(vni), 0}, broadcastFrame(payload)...)
	within(t, from, func() {
		c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(to), Port: vxlan.Port})
		must(t, err)
		defer func() { _ = c.Close() }()
		_, err = c.Write(pkt)
		must(t, err)
	})
}

func TestNetlinkTunnelTrafficReachesTheLANOnlyFromItsOwnPeer(t *testing.T) {
	k, ns := newNetns(t, "br0")
	hostBridgeUp(t, ns)
	home := lanHost(t, ns, "lrt-home", "192.168.77.10")
	outside := namedNetns(t, "lrt-out")
	underlay(t, ns, outside, 5).Close()

	priv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	dev, rb := newDevice(t, 1), newDevice(t, 2)
	d := bridge.Desired{Subnet: netip.MustParsePrefix("10.200.0.0/24"), MTU: 1420, Keepalive: 1, Peers: []bridge.Peer{
		{Key: dev.key.PublicKey(), Address: dev.vtep},
		{Key: rb.key.PublicKey(), Address: rb.vtep, Link: bridge.RemoteBridgeLink{VNI: 1001}},
	}}
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}
	_, err = bridge.Reconcile(k, cfg, d)
	must(t, err)
	must(t, bridge.Health(k, cfg, d))
	peerNS := map[string]netns.NsHandle{}
	for i, p := range []device{dev, rb} {
		addDevice(t, ns, priv, i+1, p)
		must(t, exec.Command("ip", "-n", p.ns, "route", "add", "10.200.0.1", "dev", "wg0").Run())
		h, err := netns.GetFromName(p.ns)
		must(t, err)
		t.Cleanup(func() { _ = h.Close() })
		peerNS[p.ns] = h
		ping(t, p.ns, "10.200.0.1")
	}

	rx := udpListen(t, home, "udp4", 9000)
	defer func() { _ = rx.Close() }()
	want := map[string]bool{}
	for _, tc := range []struct {
		name    string
		from    netns.NsHandle
		to      string
		vni     int
		arrives bool
	}{
		{"outside the VPN on the Device tunnel", outside, "10.99.5.1", vxlan.VNI, false},
		{"outside the VPN on the Remote bridge's tunnel", outside, "10.99.5.1", 1001, false},
		{"a Device on its own tunnel", peerNS[dev.ns], "10.200.0.1", vxlan.VNI, true},
		{"a Device on the Remote bridge's tunnel", peerNS[dev.ns], "10.200.0.1", 1001, false},
		{"a Remote bridge on its own tunnel", peerNS[rb.ns], "10.200.0.1", 1001, true},
		{"a Remote bridge on the Device tunnel", peerNS[rb.ns], "10.200.0.1", vxlan.VNI, false},
	} {
		want[tc.name] = tc.arrives
		sendVXLAN(t, tc.from, tc.to, tc.vni, tc.name)
	}
	got := map[string]bool{}
	must(t, rx.SetReadDeadline(time.Now().Add(arrivalWindow)))
	for buf := make([]byte, 2048); ; {
		n, _, err := rx.ReadFrom(buf)
		if err != nil {
			break
		}
		got[string(buf[:n])] = true
	}
	for name, arrives := range want {
		if got[name] != arrives {
			t.Errorf("%s: reached the LAN %t, want %t", name, got[name], arrives)
		}
	}
}

func TestNetlinkRepairsMissingFirewallRules(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	priv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}
	d := bridgeWithRemote(t)
	d.Peers[1].Link = bridge.RemoteBridgeLink{VNI: 1001, BlockDHCP: true}
	_, err = bridge.Reconcile(k, cfg, d)
	must(t, err)

	nft, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	must(t, err)
	inet := &nftables.Table{Family: nftables.TableFamilyINet, Name: "lanroam"}
	br := &nftables.Table{Family: nftables.TableFamilyBridge, Name: "lanroam"}
	deleteRule := func(table *nftables.Table, chain string, last bool) {
		rules, err := nft.GetRules(table, &nftables.Chain{Name: chain})
		must(t, err)
		if len(rules) == 0 {
			t.Fatalf("no rules in %s", chain)
		}
		r := rules[0]
		if last {
			r = rules[len(rules)-1]
		}
		must(t, nft.DelRule(r))
	}
	for _, tc := range []struct {
		name   string
		damage func()
	}{
		{"every rule", func() { nft.FlushRuleset() }},
		{"the tunnel table", func() { nft.DelTable(inet) }},
		{"the tunnel accept rule", func() { deleteRule(inet, "input", false) }},
		{"the tunnel drop rule", func() { deleteRule(inet, "input", true) }},
		{"one tunnel peer", func() {
			set, err := nft.GetSetByName(inet, "peers")
			must(t, err)
			elems, err := nft.GetSetElements(set)
			must(t, err)
			must(t, nft.SetDeleteElements(set, elems[:1]))
		}},
		{"the tunnel accept rule and its peers", func() {
			deleteRule(inet, "input", false)
			must(t, nft.Flush())
			set, err := nft.GetSetByName(inet, "peers")
			must(t, err)
			nft.DelSet(set)
		}},
		{"DHCP blocking towards the Bridge computer", func() { deleteRule(br, "input", false) }},
		{"DHCP blocking of forwarded traffic", func() { deleteRule(br, "forward", true) }},
		{"one DHCP match", func() { deleteRule(br, "dhcp", true) }},
		{"all but an older version's rules", func() {
			nft.FlushRuleset()
			table := nft.AddTable(br)
			chain := nft.AddChain(&nftables.Chain{Name: "forward", Table: table, Type: nftables.ChainTypeFilter,
				Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter})
			for _, c := range []string{"lanroam beacon", "lanroam from 1001"} {
				nft.AddRule(&nftables.Rule{Table: table, Chain: chain, UserData: userdata.AppendString(nil, userdata.TypeComment, c),
					Exprs: []expr.Any{&expr.Counter{}}})
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.damage()
			must(t, nft.Flush())
			if err := bridge.Health(k, cfg, d); err == nil {
				t.Error("healthy with rules missing")
			}
			if acts, err := bridge.Reconcile(k, cfg, d); err != nil || len(acts) != 1 {
				t.Fatalf("repair: %#v %v", acts, err)
			}
			must(t, bridge.Health(k, cfg, d))
		})
	}
}

func TestNetlinkFirewallHoldsALargeNetwork(t *testing.T) {
	k, _ := newNetns(t, "br0")
	want := bridge.BridgeRules{DropLANBeacons: true, Tunnel: &bridge.TunnelFilter{}}
	for i := range 2500 {
		want.Tunnel.Peers = append(want.Tunnel.Peers, bridge.TunnelPeer{Address: netip.AddrFrom4([4]byte{10, 200, byte(i >> 8), byte(i)}), VNI: vxlan.VNI})
	}
	for i := range 253 {
		want.DHCP = append(want.DHCP, bridge.DHCPBlock{VNI: 1001 + i, Dir: bridge.DHCPFromPort})
	}
	must(t, k.Apply(bridge.SetBridgeRules{Rules: want}))
	c, err := k.Current()
	must(t, err)
	if !c.Rules.Equal(want) || c.RulesDamaged {
		t.Fatalf("read back %d peers, %d DHCP blocks, damaged %t", len(c.Rules.Tunnel.Peers), len(c.Rules.DHCP), c.RulesDamaged)
	}
}

// Kernels before 5.6 reject the concatenation flag, and OpenWRT 21.02 runs 5.4.
func TestNetlinkPeerSetHasNoConcatenationFlag(t *testing.T) {
	k, ns := newNetns(t, "br0")
	must(t, k.Apply(bridge.SetBridgeRules{Rules: bridge.BridgeRules{Tunnel: &bridge.TunnelFilter{
		Peers: []bridge.TunnelPeer{{Address: netip.MustParseAddr("10.200.0.2"), VNI: vxlan.VNI}},
	}}}))
	c, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	must(t, err)
	sets, err := c.GetSets(&nftables.Table{Family: nftables.TableFamilyINet, Name: "lanroam"})
	must(t, err)
	if len(sets) != 1 || sets[0].Concatenation {
		t.Fatalf("sets: %+v", sets)
	}
}
