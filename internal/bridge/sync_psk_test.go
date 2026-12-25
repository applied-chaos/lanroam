package bridge

import (
	"encoding/json"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/psk"
)

func TestSyncerAppliesPSKsAndFallsBack(t *testing.T) {
	kem, kemPub, _ := psk.Generate()
	priv, _ := wgtypes.GeneratePrivateKey()
	dev, _ := wgtypes.GeneratePrivateKey()
	k := NewFake()
	store, err := OpenPSKStore(t.TempDir(), kem, priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	s := NewSyncer(SyncConfig{Kernel: k, Config: Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}, DataDir: t.TempDir(), PSKs: store, KEMPublicKey: kemPub})
	if got := s.status().KEMPublicKey; got != kemPub {
		t.Fatalf("status KEM key %q", got)
	}

	state := func(ct string) []byte {
		b, _ := json.Marshal(map[string]any{"subnet": "100.96.0.0/16", "mtu": 1420, "keepalive": 25,
			"peers": []map[string]string{{"public_key": dev.PublicKey().String(), "address": "100.96.0.2", "psk": ct}}})
		return b
	}
	ct1, k1, _ := psk.Encapsulate(kemPub, psk.Peers{Device: dev.PublicKey(), Bridge: priv.PublicKey()})
	ct2, k2, _ := psk.Encapsulate(kemPub, psk.Peers{Device: dev.PublicKey(), Bridge: priv.PublicKey()})
	got := func() wgtypes.Key { c, _ := k.Current(); return c.Peers[dev.PublicKey()].PSK }

	s.applyState(state(ct1))
	if got() != wgtypes.Key(k1) {
		t.Fatal("first key not applied")
	}
	s.applyState(state(ct2))
	if got() != wgtypes.Key(k2) {
		t.Fatal("rotated key not applied")
	}
	store.Grace = 0
	time.Sleep(time.Millisecond)
	s.mu.Lock()
	swapped, _ := store.TickKernel(k)
	if swapped && s.last != nil {
		s.applyOrRetryLocked(s.resolved, "test")
	}
	s.mu.Unlock()
	if got() != wgtypes.Key(k1) {
		t.Fatal("unused new key did not fall back to the previous one")
	}
}
