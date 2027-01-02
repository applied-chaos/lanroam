package bridge_test

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/private"
)

func loadFixture(t *testing.T) bridge.Desired {
	t.Helper()
	data, err := os.ReadFile("../../testdata/desired-state.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := bridge.ParseDesired(data)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestParseDesiredFixture(t *testing.T) {
	d := loadFixture(t)
	if d.Subnet != netip.MustParsePrefix("100.96.0.0/16") || d.MTU != 1420 || d.Keepalive != 25 || len(d.Peers) != 2 {
		t.Fatalf("unexpected %+v", d)
	}
	if got := d.Address(); got != netip.MustParsePrefix("100.96.0.1/16") {
		t.Fatalf("bridge address %s", got)
	}
}

func TestParseDesiredRejectsBadInput(t *testing.T) {
	const key = `"TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="`
	for name, in := range map[string]string{
		"not json":       `{`,
		"bad subnet":     `{"subnet":"nope","mtu":1420,"keepalive":25,"peers":[]}`,
		"ipv6 subnet":    `{"subnet":"fd00::/64","mtu":1420,"keepalive":25,"peers":[]}`,
		"low mtu":        `{"subnet":"100.96.0.0/16","mtu":100,"keepalive":25,"peers":[]}`,
		"mtu below 1280": `{"subnet":"100.96.0.0/16","mtu":1279,"keepalive":25,"peers":[]}`,
		"no psk":         `{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[{"public_key":` + key + `,"address":"100.96.0.2"}]}`,
		"short psk":      `{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[{"public_key":` + key + `,"address":"100.96.0.2","psk":"AAAA"}]}`,
		"bad key":        `{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[{"public_key":"x","address":"100.96.0.2"}]}`,
		"outside subnet": `{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[{"public_key":` + key + `,"address":"10.0.0.2"}]}`,
		"bridge address": `{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[{"public_key":` + key + `,"address":"100.96.0.1"}]}`,
		"broadcast peer": `{"subnet":"100.96.0.0/24","mtu":1420,"keepalive":25,"peers":[{"public_key":` + key + `,"address":"100.96.0.255","psk":"` + fixturePSK(t) + `"}]}`,
		"whole internet": `{"subnet":"0.0.0.0/0","mtu":1420,"keepalive":25,"peers":[]}`,
		"wider than /8":  `{"subnet":"10.0.0.0/7","mtu":1420,"keepalive":25,"peers":[]}`,
		"broadcast self": `{"role":"remote_bridge","subnet":"10.200.0.0/24","address":"10.200.0.255","mtu":1420,"keepalive":25,"vni":1001,"peers":[],"bridge":{"public_key":` + key + `,"endpoint":"203.0.113.1:51820","kem_public_key":"KEM"}}`,
		"duplicate key":  `{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[{"public_key":` + key + `,"address":"100.96.0.2"},{"public_key":` + key + `,"address":"100.96.0.3"}]}`,
	} {
		if _, err := bridge.ParseDesired([]byte(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestParseDesiredAcceptsTheWidestSubnetAndItsLastHost(t *testing.T) {
	in := `{"subnet":"10.0.0.0/8","mtu":1420,"keepalive":25,"peers":[{"public_key":"TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=","address":"10.255.255.254","psk":"` + fixturePSK(t) + `"}]}`
	if _, err := bridge.ParseDesired([]byte(in)); err != nil {
		t.Fatal(err)
	}
}

func TestLoadOrCreateKeyPersists(t *testing.T) {
	dir := t.TempDir()
	a, err := bridge.LoadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bridge.LoadOrCreateKey(dir)
	if err != nil || a != b {
		t.Fatalf("key not reused: %v", err)
	}
	if err := private.Check(filepath.Join(dir, "wg.key")); err != nil {
		t.Fatal(err)
	}
}

// reconcileSuite runs the same behaviour against any Kernel implementation.
func reconcileSuite(t *testing.T, k bridge.Kernel, hostBridge string) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: hostBridge}
	d := loadFixture(t)

	reconcile := func(d bridge.Desired) []bridge.Action {
		t.Helper()
		acts, err := bridge.Reconcile(k, cfg, d)
		if err != nil {
			t.Fatal(err)
		}
		return acts
	}
	current := func() bridge.Current {
		t.Helper()
		c, err := k.Current()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	if keys, err := k.Peers(); err != nil || len(keys) != 0 {
		t.Fatalf("peers before the interface exists: %v, %v", keys, err)
	}
	if len(reconcile(d)) == 0 {
		t.Fatal("first reconcile changed nothing")
	}
	c := current()
	if !c.Exists || !c.Up || c.MTU != 1420 || c.Address != d.Address() || c.ListenPort != 51899 || c.PublicKey != priv.PublicKey() || len(c.Peers) != 2 {
		t.Fatalf("unexpected state %+v", c)
	}
	for _, p := range d.Peers {
		if got := c.Peers[p.Key]; got.Address != p.Address || got.Keepalive != 25 {
			t.Fatalf("peer %s: %+v", p.Key, got)
		}
	}
	checkVXLAN := func(d bridge.Desired) {
		t.Helper()
		v := current().VXLAN
		if !v.Exists || !v.Up || v.VNI != 10 || v.Port != 4789 || v.Master != hostBridge || v.Local != d.Address().Addr() || v.MTU != d.MTU-50 || !v.Hairpin {
			t.Fatalf("unexpected vxlan %+v", v)
		}
		if len(v.FDB) != len(d.Peers) {
			t.Fatalf("fdb %v does not match %d peers", v.FDB, len(d.Peers))
		}
		for _, p := range d.Peers {
			if !v.FDB[p.Address] {
				t.Fatalf("no fdb entry for %s: %v", p.Address, v.FDB)
			}
		}
	}
	checkVXLAN(d)
	if current().VXLAN.MTU != 1370 {
		t.Fatalf("vxlan mtu %d, want 1370", current().VXLAN.MTU)
	}

	if acts := reconcile(d); len(acts) != 0 {
		t.Fatalf("second reconcile made changes: %v", acts)
	}

	// a rotated preshared key reaches the kernel
	d3 := d
	d3.Peers = append([]bridge.Peer(nil), d.Peers...)
	d3.Peers[0].PSK = wgtypes.Key{9}
	if acts := reconcile(d3); len(acts) != 1 {
		t.Fatalf("new psk: %v", acts)
	}
	if got := current().Peers[d.Peers[0].Key].PSK; got != (wgtypes.Key{9}) {
		t.Fatalf("psk not applied: %v", got)
	}
	reconcile(d)

	// remove one peer, change the other's address, add a new one, change MTU
	newKey, _ := wgtypes.GeneratePrivateKey()
	d2 := d
	d2.MTU = 1380
	d2.Peers = []bridge.Peer{
		{Key: d.Peers[0].Key, Address: netip.MustParseAddr("100.96.0.9")},
		{Key: newKey.PublicKey(), Address: netip.MustParseAddr("100.96.0.4")},
	}
	reconcile(d2)
	c = current()
	if c.MTU != 1380 || len(c.Peers) != 2 {
		t.Fatalf("unexpected state %+v", c)
	}
	checkVXLAN(d2)
	if _, ok := c.Peers[d.Peers[1].Key]; ok {
		t.Fatal("peer missing from desired state was not removed")
	}
	if c.Peers[d.Peers[0].Key].Address != netip.MustParseAddr("100.96.0.9") || c.Peers[newKey.PublicKey()].Address != netip.MustParseAddr("100.96.0.4") {
		t.Fatalf("peers not updated: %+v", c.Peers)
	}
	if acts := reconcile(d2); len(acts) != 0 {
		t.Fatalf("not idempotent: %v", acts)
	}

	peers := func() []wgtypes.Key {
		t.Helper()
		keys, err := k.Peers()
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	if got := peers(); len(got) != 2 {
		t.Fatalf("peers %v, want 2", got)
	}
	d2.Peers = d2.Peers[:1]
	if n, err := bridge.RemoveStalePeers(k, d2); n != 1 || err != nil {
		t.Fatalf("removed %d, %v", n, err)
	}
	if got := peers(); len(got) != 1 || got[0] != d2.Peers[0].Key {
		t.Fatalf("peers left %v", got)
	}

	d2.Peers = nil
	reconcile(d2)
	if n := len(current().Peers); n != 0 {
		t.Fatalf("%d peers left", n)
	}
	checkVXLAN(d2)
}

func TestReconcileFake(t *testing.T) {
	reconcileSuite(t, bridge.NewFake(), "br0")
}

func TestReconcileRefusesMissingHostBridge(t *testing.T) {
	k := bridge.NewFake()
	k.NoHostBridge = true
	_, err := bridge.Reconcile(k, bridge.Config{HostBridge: "br0"}, loadFixture(t))
	if err == nil || !strings.Contains(err.Error(), "br0") {
		t.Fatalf("want error naming br0, got %v", err)
	}
	if c, _ := k.Current(); c.Exists || c.VXLAN.Exists {
		t.Fatalf("created devices without a host bridge: %+v", c)
	}
}

func TestHealth(t *testing.T) {
	k := bridge.NewFake()
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}
	d := loadFixture(t)
	if err := bridge.Health(k, cfg, d); err == nil {
		t.Fatal("healthy before reconcile")
	}
	if _, err := bridge.Reconcile(k, cfg, d); err != nil {
		t.Fatal(err)
	}
	if err := bridge.Health(k, cfg, d); err != nil {
		t.Fatal(err)
	}
	if err := k.Apply(bridge.DelFDB{Dst: d.Peers[0].Address}); err != nil {
		t.Fatal(err)
	}
	if err := bridge.Health(k, cfg, d); err == nil {
		t.Fatal("healthy with a missing fdb entry")
	}
}

func TestLoadDesiredFallsBackToCache(t *testing.T) {
	dir := t.TempDir()
	data, err := os.ReadFile("../../testdata/desired-state.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := bridge.LoadDesired(dir, func() ([]byte, error) { return data, nil })
	if err != nil {
		t.Fatal(err)
	}
	got, err := bridge.LoadDesired(dir, func() ([]byte, error) { return nil, errors.New("admin down") })
	if err != nil || got.Subnet != d.Subnet || len(got.Peers) != len(d.Peers) {
		t.Fatalf("cache not used: %+v %v", got, err)
	}
	if _, err := bridge.LoadDesired(t.TempDir(), func() ([]byte, error) { return nil, errors.New("admin down") }); err == nil {
		t.Fatal("no source and no cache must fail")
	}
	if _, err := bridge.LoadDesired(dir, func() ([]byte, error) { return []byte("{"), nil }); err == nil {
		t.Fatal("invalid state must not be replaced by the cache")
	}
}
