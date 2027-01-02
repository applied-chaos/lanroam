package bridge_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

const (
	testKey  = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="
	testKey2 = "gN65BkIKy1eCE9pP1wdc8ROUtkHLF2PfAqYdyYBz6EA="
)

func fixturePSK(t *testing.T) string {
	t.Helper()
	return loadFixture(t).Peers[0].Ciphertext
}

func TestParseDesiredPeerKinds(t *testing.T) {
	ct := fixturePSK(t)
	d, err := bridge.ParseDesired([]byte(`{"subnet":"10.200.0.0/24","mtu":1420,"keepalive":25,"peers":[
		{"public_key":"` + testKey + `","address":"10.200.0.2","psk":"` + ct + `"},
		{"kind":"remote_bridge","vni":1001,"public_key":"` + testKey2 + `","address":"10.200.0.9","psk":"` + ct + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if d.Remote != nil || len(d.Peers) != 2 || d.Peers[0].Link != nil || d.Peers[1].Link != (bridge.RemoteBridgeLink{VNI: 1001, BlockDHCP: true}) {
		t.Fatalf("unexpected %+v", d)
	}
}

func TestParseDesiredRejectsBadPeerKinds(t *testing.T) {
	ct := fixturePSK(t)
	peer := func(key, addr, extra string) string {
		return `{"public_key":"` + key + `","address":"` + addr + `","psk":"` + ct + `"` + extra + `}`
	}
	for name, peers := range map[string]string{
		"unknown kind":      peer(testKey, "10.200.0.2", `,"kind":"router"`),
		"device with vni":   peer(testKey, "10.200.0.2", `,"vni":1001`),
		"remote no vni":     peer(testKey, "10.200.0.2", `,"kind":"remote_bridge"`),
		"remote device vni": peer(testKey, "10.200.0.2", `,"kind":"remote_bridge","vni":10`),
		"remote vni range":  peer(testKey, "10.200.0.2", `,"kind":"remote_bridge","vni":16777216`),
		"bridge kind":       peer(testKey, "10.200.0.2", `,"kind":"bridge","vni":1001`),
		"duplicate vni":     peer(testKey, "10.200.0.2", `,"kind":"remote_bridge","vni":1001`) + "," + peer(testKey2, "10.200.0.3", `,"kind":"remote_bridge","vni":1001`),
	} {
		in := `{"subnet":"10.200.0.0/24","mtu":1420,"keepalive":25,"peers":[` + peers + `]}`
		if _, err := bridge.ParseDesired([]byte(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	named, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, "203.0.113.1:51820", "home.example.net:51820", 1)))
	if err != nil || named.Remote.Bridge.String() != "home.example.net:51820" {
		t.Errorf("dynamic DNS endpoint: %v", err)
	}
	if _, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, `"vni":1001`, `"vni":1001,"peers":[]`, 1))); err != nil {
		t.Errorf("Admin's empty peers list: %v", err)
	}
}

const remoteJSON = `{"role":"remote_bridge","subnet":"10.200.0.0/24","address":"10.200.0.9","mtu":1420,"keepalive":25,"vni":1001,
	"bridge":{"public_key":"` + testKey + `","endpoint":"203.0.113.1:51820","kem_public_key":"KEM"}}`

func TestParseDesiredRemoteRole(t *testing.T) {
	d, err := bridge.ParseDesired([]byte(remoteJSON))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := wgtypes.ParseKey(testKey)
	want := bridge.Peer{Key: key, Address: netip.MustParseAddr("10.200.0.1"),
		Link: bridge.BridgeLink{VNI: 1001, Endpoint: bridge.KeepLastEndpoint{}, KEMPublicKey: "KEM", BlockDHCP: true}}
	if d.Remote == nil || *d.Remote != (bridge.RemoteBridge{Self: netip.MustParseAddr("10.200.0.9"), Bridge: mustEndpoint(t, "203.0.113.1:51820")}) || d.Address() != netip.MustParsePrefix("10.200.0.9/24") || len(d.Peers) != 1 || d.Peers[0] != want {
		t.Fatalf("unexpected %+v", d)
	}
	for name, edit := range map[string][2]string{
		"bridge address":  {`"address":"10.200.0.9"`, `"address":"10.200.0.1"`},
		"outside subnet":  {`"address":"10.200.0.9"`, `"address":"10.9.0.9"`},
		"no endpoint":     {`"endpoint":"203.0.113.1:51820"`, `"endpoint":""`},
		"device vni":      {`"vni":1001`, `"vni":10`},
		"no kem key":      {`"kem_public_key":"KEM"`, `"kem_public_key":""`},
		"bad bridge key":  {testKey, "x"},
		"unknown role":    {`"role":"remote_bridge"`, `"role":"relay"`},
		"peers on remote": {`"vni":1001`, `"vni":1001,"peers":[{"public_key":"` + testKey2 + `","address":"10.200.0.3"}]`},
	} {
		if _, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func bridgeWithRemote(t *testing.T) bridge.Desired {
	d := loadFixture(t)
	d.Peers = append([]bridge.Peer(nil), d.Peers...)
	d.Peers[1].Link = bridge.RemoteBridgeLink{VNI: 1001}
	return d
}

func wantPort(vni int, local, remote netip.Addr, master string) bridge.Port {
	return bridge.Port{VNI: vni, DstPort: vxlan.Port, Local: local, Remote: remote, Master: master,
		MTU: bridge.RemoteMTU, RouteMTU: bridge.PMTUCheckBypassMTU, Up: true}
}

func remoteSuite(t *testing.T, k bridge.Kernel, newRemote func() bridge.Kernel) {
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}
	d := bridgeWithRemote(t)
	reconcile := func(t *testing.T, k bridge.Kernel, cfg bridge.Config, d bridge.Desired) []bridge.Action {
		t.Helper()
		acts, err := bridge.Reconcile(k, cfg, d)
		if err != nil {
			t.Fatal(err)
		}
		return acts
	}
	reconcile(t, k, cfg, d)
	c, err := k.Current()
	if err != nil {
		t.Fatal(err)
	}
	dev, rb := d.Peers[0], d.Peers[1]
	if len(c.Peers) != 2 || c.Peers[rb.Key].Address != rb.Address {
		t.Fatalf("remote bridge is not a WireGuard peer: %+v", c.Peers)
	}
	if !c.VXLAN.FDB[dev.Address] || c.VXLAN.FDB[rb.Address] || len(c.VXLAN.FDB) != 1 {
		t.Fatalf("a remote bridge must never sit behind %s: fdb %v", bridge.VXLANInterface, c.VXLAN.FDB)
	}
	if want := wantPort(1001, d.Address().Addr(), rb.Address, "br0"); len(c.Ports) != 1 || c.Ports[1001] != want {
		t.Fatalf("ports %+v, want %+v", c.Ports, want)
	}
	if acts := reconcile(t, k, cfg, d); len(acts) != 0 {
		t.Fatalf("not idempotent: %#v", acts)
	}

	t.Run("moves then becomes a Device", func(t *testing.T) {
		d.Peers[1].Address = netip.MustParseAddr("100.96.0.7")
		reconcile(t, k, cfg, d)
		if c, _ := k.Current(); c.Ports[1001].Remote != d.Peers[1].Address || len(c.Ports) != 1 {
			t.Fatalf("port not moved: %+v", c.Ports)
		}
		d.Peers[1].Link = nil
		reconcile(t, k, cfg, d)
		if c, _ := k.Current(); len(c.Ports) != 0 || !c.VXLAN.FDB[d.Peers[1].Address] {
			t.Fatalf("stale port left: %+v fdb %v", c.Ports, c.VXLAN.FDB)
		}
	})

	t.Run("Remote bridge role", func(t *testing.T) {
		r := newRemote()
		rpriv, _ := wgtypes.GeneratePrivateKey()
		rcfg := bridge.Config{PrivateKey: rpriv, ListenPort: 51898, HostBridge: "br0", DataDir: t.TempDir()}
		rd, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, testKey, priv.PublicKey().String(), 1)))
		if err != nil {
			t.Fatal(err)
		}
		if rd, err = rd.ResolveEndpoint(t.Context()); err != nil {
			t.Fatal(err)
		}
		rd.Peers[0].PSK = wgtypes.Key{1}
		reconcile(t, r, rcfg, rd)
		rc, err := r.Current()
		if err != nil {
			t.Fatal(err)
		}
		bp := rc.Peers[priv.PublicKey()]
		if rc.VXLAN.Exists || rc.Address != rd.Address() || len(rc.Peers) != 1 || bp.Address != rd.Peers[0].Address || bp.Endpoint.String() != "203.0.113.1:51820" {
			t.Fatalf("unexpected remote state %+v", rc)
		}
		if want := wantPort(1001, rd.Address().Addr(), rd.Peers[0].Address, "br0"); len(rc.Ports) != 1 || rc.Ports[1001] != want {
			t.Fatalf("remote ports %+v, want %+v", rc.Ports, want)
		}
		if acts := reconcile(t, r, rcfg, rd); len(acts) != 0 {
			t.Fatalf("remote not idempotent: %#v", acts)
		}

		// Set away from the configured endpoint, with no handshake there.
		from := netip.MustParseAddrPort("203.0.113.1:1024")
		p := rd.Peers[0]
		if err := r.Apply(bridge.SetPeer{Key: p.Key, Address: p.Address, Keepalive: rd.Keepalive, PSK: p.PSK, Endpoint: from}); err != nil {
			t.Fatal(err)
		}
		unresolved := rd
		link := p.Link.(bridge.BridgeLink)
		link.Endpoint = bridge.KeepLastEndpoint{}
		unresolved.Peers = []bridge.Peer{{Key: p.Key, Address: p.Address, Link: link, PSK: wgtypes.Key{2}}}
		reconcile(t, r, rcfg, unresolved)
		if rc, err := r.Current(); err != nil || rc.Peers[p.Key].Endpoint != from {
			t.Fatalf("a new key moved the endpoint to %s (%v)", rc.Peers[p.Key].Endpoint, err)
		}
		reconcile(t, r, rcfg, rd)
		if rc, err := r.Current(); err != nil || rc.Peers[p.Key].Endpoint.String() != "203.0.113.1:51820" {
			t.Fatalf("a dead link still sends to %s (%v)", rc.Peers[p.Key].Endpoint, err)
		}
		if acts := reconcile(t, r, rcfg, rd); len(acts) != 0 {
			t.Fatalf("applied again: %#v", acts)
		}
	})
}

func TestRemoteBridgeFake(t *testing.T) {
	remoteSuite(t, bridge.NewFake(), func() bridge.Kernel { return bridge.NewFake() })
}

func TestRemoteRoleDropsSharedDevicesPort(t *testing.T) {
	k := bridge.NewFake()
	_ = k.Apply(bridge.CreateVXLAN{Local: netip.MustParseAddr("10.200.0.9"), MTU: 1370})
	d, err := bridge.ParseDesired([]byte(remoteJSON))
	if err != nil {
		t.Fatal(err)
	}
	d.Peers[0].PSK = wgtypes.Key{1}
	priv, _ := wgtypes.GeneratePrivateKey()
	if _, err := bridge.Reconcile(k, bridge.Config{PrivateKey: priv, ListenPort: 51898, HostBridge: "br0"}, d); err != nil {
		t.Fatal(err)
	}
	if c, _ := k.Current(); c.VXLAN.Exists {
		t.Fatalf("%s left on a Remote bridge", bridge.VXLANInterface)
	}
}

func mustEndpoint(t *testing.T, s string) endpoint.HostPort {
	t.Helper()
	h, err := endpoint.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRemoteBridgeDialsItsBridgeByNameOnceResolved(t *testing.T) {
	d, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, "203.0.113.1:51820", "localhost:51820", 1)))
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	setPeerEndpoint := func(d bridge.Desired) (netip.AddrPort, bool) {
		for _, a := range bridge.Plan(cfg, d, bridge.Current{}) {
			if sp, ok := a.(bridge.SetPeer); ok {
				return sp.Endpoint, true
			}
		}
		return netip.AddrPort{}, false
	}
	if ep, ok := setPeerEndpoint(d); !ok || ep.IsValid() {
		t.Fatalf("an unresolved name was dialled: %v %v", ep, ok)
	}
	r, err := d.ResolveEndpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if ep, ok := setPeerEndpoint(r); !ok || !ep.Addr().IsLoopback() || ep.Port() != 51820 {
		t.Fatalf("resolved endpoint not dialled: %v", ep)
	}
	if d.Peers[0].Link.(bridge.BridgeLink).Endpoint != (bridge.KeepLastEndpoint{}) {
		t.Fatal("resolving changed the cached desired state")
	}
}

func TestPlanAsksNoBeaconDropOfAKernelThatCannot(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	for _, a := range bridge.Plan(cfg, bridgeWithRemote(t), bridge.Current{NoBeaconDrop: true}) {
		if r, ok := a.(bridge.SetBridgeRules); ok && r.Rules.DropLANBeacons {
			t.Fatalf("asked for a beacon drop: %+v", r)
		}
	}
}

func TestPlanFirewallsTheTunnelBeforeItsDevicesExist(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	remote, err := bridge.ParseDesired([]byte(remoteJSON))
	if err != nil {
		t.Fatal(err)
	}
	home := bridgeWithRemote(t)
	noPeers := loadFixture(t)
	noPeers.Peers = nil
	for name, tc := range map[string]struct {
		d    bridge.Desired
		want []bridge.TunnelPeer
	}{
		"Bridge":               {home, []bridge.TunnelPeer{{Address: home.Peers[0].Address, VNI: vxlan.VNI}, {Address: home.Peers[1].Address, VNI: 1001}}},
		"Remote bridge":        {remote, []bridge.TunnelPeer{{Address: netip.MustParseAddr("10.200.0.1"), VNI: 1001}}},
		"Bridge with no peers": {noPeers, nil},
	} {
		t.Run(name, func(t *testing.T) {
			firewalled := false
			for _, a := range bridge.Plan(cfg, tc.d, bridge.Current{}) {
				switch a := a.(type) {
				case bridge.SetBridgeRules:
					if a.Rules.Tunnel == nil || !slices.Equal(a.Rules.Tunnel.Peers, tc.want) {
						t.Fatalf("tunnel filter %+v, want peers %v", a.Rules.Tunnel, tc.want)
					}
					firewalled = true
				case bridge.CreateVXLAN, bridge.CreatePort:
					if !firewalled {
						t.Fatalf("%T before the firewall", a)
					}
				}
			}
			if !firewalled {
				t.Fatal("no firewall planned")
			}
		})
	}
	for _, a := range bridge.Plan(cfg, home, bridge.Current{NoTunnelFilter: true}) {
		if r, ok := a.(bridge.SetBridgeRules); ok && r.Rules.Tunnel != nil {
			t.Fatal("asked for a tunnel filter of a kernel without one")
		}
	}
}

func dialling(t *testing.T, endpoint string) bridge.Desired {
	t.Helper()
	d, err := bridge.ParseDesired([]byte(strings.Replace(remoteJSON, "203.0.113.1:51820", endpoint, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if d, err = d.ResolveEndpoint(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.Peers[0].PSK = wgtypes.Key{1}
	return d
}

func mustReconcile(t *testing.T, k bridge.Kernel, cfg bridge.Config, d bridge.Desired) {
	t.Helper()
	if _, err := bridge.Reconcile(k, cfg, d); err != nil {
		t.Fatal(err)
	}
}

// roamingKernel can answer from another address, and have had its last handshake some time ago.
type roamingKernel struct {
	bridge.Kernel
	roam  func(to string)
	shake func(ago time.Duration)
}

func roamingKernels(t *testing.T, peer wgtypes.Key) map[string]roamingKernel {
	fake, bsd := bridge.NewFake(), newBSDHost(t, "br0")
	return map[string]roamingKernel{
		"Linux": {fake, func(to string) { fake.SetEndpoint(peer, netip.MustParseAddrPort(to)) },
			func(ago time.Duration) { fake.SetStats(peer, time.Now().Add(-ago), 0, 0) }},
		"FreeBSD": {bsd.kernel("br0"), func(to string) { bsd.wg.peers[peer].endpoint = to },
			func(ago time.Duration) { bsd.wg.peers[peer].shaken = time.Now().Add(-ago).Unix() }},
	}
}

func TestADeadRemoteBridgeLinkGoesBackToTheConfiguredEndpoint(t *testing.T) {
	const configured, roamed = "203.0.113.1:51820", "198.51.100.7:1024"
	d := dialling(t, configured)
	peer := d.Peers[0].Key
	for name, tc := range map[string]struct {
		live   string
		shaken time.Duration // 0 is never
		reset  bool
	}{
		"dead and roamed":         {roamed, 4 * time.Minute, true},
		"live and roamed":         {roamed, 2 * time.Minute, false},
		"never had a handshake":   {roamed, 0, true},
		"dead where configured":   {configured, 4 * time.Minute, false},
		"never, where configured": {configured, 0, false},
	} {
		for os, k := range roamingKernels(t, peer) {
			t.Run(name+"/"+os, func(t *testing.T) {
				cfg := bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51820, HostBridge: "br0", DataDir: t.TempDir()}
				mustReconcile(t, k, cfg, d)
				k.roam(tc.live)
				if tc.shaken != 0 {
					k.shake(tc.shaken)
				}
				if err := bridge.Health(k, cfg, d); (err != nil) != tc.reset {
					t.Errorf("health: %v", err)
				}
				acts, err := bridge.Reconcile(k, cfg, d)
				if err != nil || (len(acts) == 1) != tc.reset || len(acts) > 1 {
					t.Errorf("actions %#v, %v", acts, err)
				}
				want := tc.live
				if tc.reset {
					want = configured
				}
				if c, err := k.Current(); err != nil || c.Peers[peer].Endpoint.String() != want {
					t.Errorf("sending to %s, want %s (%v)", c.Peers[peer].Endpoint, want, err)
				}
				if acts, err := bridge.Reconcile(k, cfg, d); err != nil || len(acts) != 0 {
					t.Errorf("applied again: %#v, %v", acts, err)
				}
			})
		}
	}
}

func TestRemoteBridgeKeepsTheAddressItsBridgeAnswersFrom(t *testing.T) {
	peer := dialling(t, "203.0.113.1:51820").Peers[0].Key
	for name, tc := range roamingKernels(t, peer) {
		t.Run(name, func(t *testing.T) {
			cfg := bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51820, HostBridge: "br0", DataDir: t.TempDir()}
			settled := func(d bridge.Desired, want string) {
				t.Helper()
				if err := bridge.Health(tc, cfg, d); err != nil {
					t.Errorf("unhealthy: %v", err)
				}
				if acts, err := bridge.Reconcile(tc, cfg, d); err != nil || len(acts) != 0 {
					t.Errorf("not settled: %#v, %v", acts, err)
				}
				if c, err := tc.Current(); err != nil || c.Peers[peer].Endpoint.String() != want {
					t.Errorf("sending to %s, want %s (%v)", c.Peers[peer].Endpoint, want, err)
				}
			}
			d := dialling(t, "203.0.113.1:51820")
			mustReconcile(t, tc, cfg, d)
			tc.shake(0)
			settled(d, "203.0.113.1:51820")
			for _, from := range []string{"203.0.113.1:1024", "198.51.100.7:1024"} {
				tc.roam(from)
				settled(d, from)
			}

			d.Peers[0].PSK = wgtypes.Key{2}
			mustReconcile(t, tc, cfg, d)
			settled(d, "198.51.100.7:1024")

			moved := dialling(t, "203.0.113.1:51999")
			moved.Peers[0].PSK = d.Peers[0].PSK
			if bridge.Health(tc, cfg, moved) == nil {
				t.Error("healthy before the new port was applied")
			}
			mustReconcile(t, tc, cfg, moved)
			settled(moved, "203.0.113.1:51999")
		})
	}
}

func TestRemoteBridgeDialsOnceItsBridgesNameResolves(t *testing.T) {
	k, cfg := bridge.NewFake(), bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51820, HostBridge: "br0", DataDir: t.TempDir()}
	d := dialling(t, "203.0.113.1:51820")
	peer := d.Peers[0].Key
	mustReconcile(t, k, cfg, d)
	if err := k.Apply(bridge.RemovePeer{Key: peer}); err != nil {
		t.Fatal(err)
	}
	unresolved, err := bridge.ParseDesired([]byte(remoteJSON))
	if err != nil {
		t.Fatal(err)
	}
	unresolved.Peers[0].PSK = d.Peers[0].PSK
	mustReconcile(t, k, cfg, unresolved)
	mustReconcile(t, k, cfg, d)
	if c, _ := k.Current(); c.Peers[peer].Endpoint != netip.MustParseAddrPort("203.0.113.1:51820") {
		t.Fatalf("sending to %s", c.Peers[peer].Endpoint)
	}
}

func TestRemoteBridgeFollowsItsBridgeToANewPortOnTheSameAddress(t *testing.T) {
	k, cfg := bridge.NewFake(), bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51820, HostBridge: "br0"}
	if _, err := bridge.Reconcile(k, cfg, dialling(t, "203.0.113.1:51820")); err != nil {
		t.Fatal(err)
	}
	moved := dialling(t, "203.0.113.1:51999")
	if _, err := bridge.Reconcile(k, cfg, moved); err != nil {
		t.Fatal(err)
	}
	c, err := k.Current()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Peers[moved.Peers[0].Key].Endpoint; got != netip.MustParseAddrPort("203.0.113.1:51999") {
		t.Fatalf("still dialling %s", got)
	}
	if acts, err := bridge.Reconcile(k, cfg, moved); err != nil || len(acts) != 0 {
		t.Fatalf("not idempotent: %#v, %v", acts, err)
	}
}
