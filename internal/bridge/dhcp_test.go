package bridge_test

import (
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
)

func TestParseDesiredBlockDHCP(t *testing.T) {
	ct := fixturePSK(t)
	peers := func(extra string) string {
		return `{"subnet":"10.200.0.0/24","mtu":1420,"keepalive":25,"peers":[{"kind":"remote_bridge","vni":1001,"public_key":"` + testKey2 + `","address":"10.200.0.9","psk":"` + ct + `"` + extra + `}]}`
	}
	for name, tc := range map[string]struct {
		in   string
		want bool
	}{
		"absent means on": {peers(``), true},
		"on":              {peers(`,"block_dhcp":true`), true},
		"off":             {peers(`,"block_dhcp":false`), false},
	} {
		d, err := bridge.ParseDesired([]byte(tc.in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := d.Peers[0].Link.(bridge.RemoteBridgeLink).BlockDHCP; got != tc.want {
			t.Errorf("%s: peer BlockDHCP %v, want %v", name, got, tc.want)
		}
	}
	for name, edit := range map[string][2]string{
		"remote role on":  {`"vni":1001`, `"vni":1001,"block_dhcp":true`},
		"remote role off": {`"vni":1001`, `"vni":1001,"block_dhcp":false`},
	} {
		d, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, edit[0], edit[1], 1)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, want := d.Peers[0].Link.(bridge.BridgeLink).BlockDHCP, strings.HasSuffix(name, "on"); got != want {
			t.Errorf("%s: BlockDHCP %v, want %v", name, got, want)
		}
	}
	for name, in := range map[string]string{
		"Device with block_dhcp": strings.Replace(peers(`,"block_dhcp":true`), `"kind":"remote_bridge","vni":1001,`, ``, 1),
		"Bridge with block_dhcp": strings.Replace(peers(``), `"peers"`, `"block_dhcp":true,"peers"`, 1),
	} {
		if _, err := bridge.ParseDesired([]byte(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func dhcpPlan(t *testing.T, cfg bridge.Config, d bridge.Desired, cur bridge.Current) []bridge.DHCPBlock {
	t.Helper()
	for _, a := range bridge.Plan(cfg, d, cur) {
		if s, ok := a.(bridge.SetBridgeRules); ok {
			return s.Rules.DHCP
		}
	}
	return nil
}

func TestBridgeBlocksDHCPFromEachRemoteBridgeThatAsksForIt(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	d := bridgeWithRemote(t)
	d.Peers[1].Link = bridge.RemoteBridgeLink{VNI: 1001, BlockDHCP: true}
	if got := dhcpPlan(t, cfg, d, bridge.Current{}); !slices.Equal(got, []bridge.DHCPBlock{{VNI: 1001, Dir: bridge.DHCPFromPort}}) {
		t.Fatalf("blocks %v", got)
	}
	d.Peers[1].Link = bridge.RemoteBridgeLink{VNI: 1001}
	if got := dhcpPlan(t, cfg, d, bridge.Current{}); got != nil {
		t.Fatalf("off still blocks: %v", got)
	}
	cur := bridge.Current{Rules: bridge.BridgeRules{DHCP: []bridge.DHCPBlock{{VNI: 1001, Dir: bridge.DHCPFromPort}}, DropLANBeacons: true}}
	acts := bridge.Plan(cfg, d, cur)
	if i := slices.IndexFunc(acts, func(a bridge.Action) bool { _, ok := a.(bridge.SetBridgeRules); return ok }); i < 0 || len(acts[i].(bridge.SetBridgeRules).Rules.DHCP) != 0 {
		t.Fatalf("stale rules not removed: %#v", acts)
	}
	cfg.BlockDHCP = true
	if got := dhcpPlan(t, cfg, d, bridge.Current{}); got != nil {
		t.Fatalf("a Remote bridge's local config changed the Bridge: %v", got)
	}
}

func TestRemoteBridgeBlocksItsOwnLANWhenAdminOrLocalConfigSaysSo(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	for name, tc := range map[string]struct {
		admin, local string
		want         bool
	}{
		"admin on":           {`"block_dhcp":true`, "", true},
		"admin off":          {`"block_dhcp":false`, "", false},
		"local tightens off": {`"block_dhcp":false`, "local", true},
		"local with on":      {`"block_dhcp":true`, "local", true},
	} {
		cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0", BlockDHCP: tc.local != ""}
		d, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, `"vni":1001`, `"vni":1001,`+tc.admin, 1)))
		if err != nil {
			t.Fatal(err)
		}
		want := []bridge.DHCPBlock(nil)
		if tc.want {
			want = []bridge.DHCPBlock{{VNI: 1001, Dir: bridge.DHCPToPort}}
		}
		if got := dhcpPlan(t, cfg, d, bridge.Current{}); !slices.Equal(got, want) {
			t.Errorf("%s: blocks %v, want %v", name, got, want)
		}
	}
}

func TestDHCPBlocksAreIdempotentOnFake(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	d := bridgeWithRemote(t)
	d.Peers[1].Link = bridge.RemoteBridgeLink{VNI: 1001, BlockDHCP: true}
	k := bridge.NewFake()
	if _, err := bridge.Reconcile(k, cfg, d); err != nil {
		t.Fatal(err)
	}
	if acts, err := bridge.Reconcile(k, cfg, d); err != nil || len(acts) != 0 {
		t.Fatalf("second reconcile: %v %#v", err, acts)
	}
	if err := bridge.Health(k, cfg, d); err != nil {
		t.Fatal(err)
	}
}

func TestEveryNodeWithARemoteBridgeLinkDropsBeaconsFromItsLAN(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	rules := func(d bridge.Desired) bridge.BridgeRules {
		for _, a := range bridge.Plan(cfg, d, bridge.Current{}) {
			if s, ok := a.(bridge.SetBridgeRules); ok {
				return s.Rules
			}
		}
		return bridge.BridgeRules{}
	}
	if !rules(bridgeWithRemote(t)).DropLANBeacons {
		t.Error("the Bridge with a Remote bridge lets beacons from its LAN go round")
	}
	remote, err := bridge.ParseDesired([]byte(remoteJSON))
	if err != nil {
		t.Fatal(err)
	}
	if !rules(remote).DropLANBeacons {
		t.Error("a Remote bridge lets beacons from its LAN go round")
	}
	devicesOnly := bridgeWithRemote(t)
	devicesOnly.Peers = devicesOnly.Peers[:1]
	if rules(devicesOnly).DropLANBeacons {
		t.Error("a Bridge with only Devices needs no nftables table")
	}
}
