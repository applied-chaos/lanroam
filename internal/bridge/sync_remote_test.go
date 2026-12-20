package bridge

import (
	"encoding/json"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func TestSyncerAsRemoteBridgeSendsItsPSKToAdmin(t *testing.T) {
	bridgeKEM, bridgeKEMPub, _ := psk.Generate()
	bridgeKey, _ := wgtypes.GeneratePrivateKey()
	priv, _ := wgtypes.GeneratePrivateKey()
	ownKEM, ownKEMPub, _ := psk.Generate()
	store, err := OpenPSKStore(t.TempDir(), ownKEM, priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	k := NewFake()
	s := NewSyncer(SyncConfig{Kernel: k, Config: Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}, DataDir: t.TempDir(), PSKs: store, KEMPublicKey: ownKEMPub})
	if st := s.status(); st.PSKCiphertext != "" || st.PSKBridgeKEMPublicKey != "" {
		t.Fatalf("psk sent before any state: %+v", st)
	}

	state, _ := json.Marshal(map[string]any{"role": "remote_bridge", "subnet": "10.200.0.0/24", "address": "10.200.0.9", "mtu": 1420, "keepalive": 25, "vni": 1001,
		"peers":  []any{},
		"bridge": map[string]string{"public_key": bridgeKey.PublicKey().String(), "endpoint": "203.0.113.1:51820", "kem_public_key": bridgeKEMPub}})
	s.applyState(state)

	st := s.status()
	if st.PSKBridgeKEMPublicKey != bridgeKEMPub || st.PSKCiphertext == "" {
		t.Fatalf("status psk: %q for %q", st.PSKCiphertext, st.PSKBridgeKEMPublicKey)
	}
	want, err := psk.Decapsulate(bridgeKEM, st.PSKCiphertext, psk.Peers{Device: priv.PublicKey(), Bridge: bridgeKey.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := k.Current()
	if got := cur.Peers[bridgeKey.PublicKey()].PSK; got != wgtypes.Key(want) || got == (wgtypes.Key{}) {
		t.Fatalf("kernel psk %v, Bridge derives %v", got, want)
	}

	s.cfg.PSKs = nil
	s.applyState([]byte(`{"subnet":"10.200.0.0/24","mtu":1420,"keepalive":25,"peers":[]}`))
	if st := s.status(); st.PSKCiphertext != "" || st.PSKBridgeKEMPublicKey != "" {
		t.Fatalf("a Bridge still offers its old Remote bridge psk: %+v", st)
	}
}

func TestSyncerAsRemoteBridgeReportsDHCPServersAndItsLocalBlocking(t *testing.T) {
	bridgeKey, _ := wgtypes.GeneratePrivateKey()
	priv, _ := wgtypes.GeneratePrivateKey()
	_, bridgeKEMPub, _ := psk.Generate()
	ownKEM, ownKEMPub, _ := psk.Generate()
	state := func(role string) []byte {
		m := map[string]any{"subnet": "10.200.0.0/24", "mtu": 1420, "keepalive": 25, "peers": []any{}}
		if role == "remote_bridge" {
			m["role"], m["address"], m["vni"], m["block_dhcp"] = role, "10.200.0.9", 1001, false
			m["bridge"] = map[string]string{"public_key": bridgeKey.PublicKey().String(), "endpoint": "203.0.113.1:51820", "kem_public_key": bridgeKEMPub}
		}
		b, _ := json.Marshal(m)
		return b
	}
	seen := syncproto.DHCPServer{IP: "192.168.50.1", MAC: "b8:27:eb:4a:91:0c", LastOffer: time.Now().UTC().Truncate(time.Second)}
	validStatus := testadmin.Schema(t, "BridgeStatus")
	newSyncer := func(local bool) *Syncer {
		store, err := OpenPSKStore(t.TempDir(), ownKEM, priv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		ledger := &DHCPLedger{}
		ledger.Observe(seen)
		return NewSyncer(SyncConfig{Kernel: NewFake(), Config: Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0", BlockDHCP: local},
			DataDir: t.TempDir(), PSKs: store, KEMPublicKey: ownKEMPub, DHCP: ledger})
	}

	s := newSyncer(true)
	if st := s.status(); st.DHCPServers != nil || st.LocalBlockDHCP {
		t.Fatalf("reported before any state: %+v", st)
	}
	s.applyState(state("remote_bridge"))
	st := s.status()
	if len(st.DHCPServers) != 1 || st.DHCPServers[0] != seen || !st.LocalBlockDHCP {
		t.Fatalf("Remote bridge status %+v", st)
	}
	raw, _ := json.Marshal(st)
	if err := validStatus(raw); err != nil {
		t.Fatalf("status breaks the pinned schema: %v\n%s", err, raw)
	}

	if st := newSyncer(false).status(); st.LocalBlockDHCP {
		t.Fatalf("local blocking reported without the local setting")
	}
	b := newSyncer(true)
	b.applyState(state("bridge"))
	if st := b.status(); st.DHCPServers != nil || st.LocalBlockDHCP {
		t.Fatalf("the Bridge reported the Remote bridge's DHCP fields: %+v", st)
	}
}
