package bridge

import (
	"encoding/json"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/psk"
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
}
