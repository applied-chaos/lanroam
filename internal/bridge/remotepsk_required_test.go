package bridge

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/psk"
)

func remoteState(t *testing.T, bridgeKey wgtypes.Key, kemPub string) Desired {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"role": "remote_bridge", "subnet": "10.200.0.0/24", "address": "10.200.0.9", "mtu": 1420, "keepalive": 25, "vni": 1001,
		"bridge": map[string]string{"public_key": bridgeKey.String(), "endpoint": "203.0.113.1:51820", "kem_public_key": kemPub}})
	d, err := ParseDesired(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSyncerAsRemoteBridgeAppliesNothingWithoutItsPSK(t *testing.T) {
	_, kemPub, _ := psk.Generate()
	priv, _ := wgtypes.GeneratePrivateKey()
	bridgeKey, _ := wgtypes.GeneratePrivateKey()
	revoked, _ := wgtypes.GeneratePrivateKey()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		kemPub      string
		break_, fix func(dir string)
	}{
		"unwritable": {kemPub,
			func(dir string) { must(os.Remove(dir)) },
			func(dir string) { must(os.Mkdir(dir, 0o700)) }},
		"unreadable": {kemPub,
			func(dir string) { must(os.Mkdir(filepath.Join(dir, remotePSKFile), 0o700)) },
			func(dir string) { must(os.Remove(filepath.Join(dir, remotePSKFile))) }},
		"malformed": {"KEM", func(string) {}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			must(os.Mkdir(dir, 0o700))
			tc.break_(dir)
			k := NewFake()
			must(k.Apply(CreateLink{}))
			must(k.Apply(SetPeer{Key: revoked.PublicKey()}))
			s := NewSyncer(SyncConfig{Kernel: k, Config: Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}, DataDir: dir, Retry: time.Millisecond, RetryMax: time.Millisecond})

			s.reconcile(remoteState(t, bridgeKey.PublicKey(), tc.kemPub), nil, "test", 0)
			if cur, _ := k.Current(); len(cur.Peers) != 0 {
				t.Fatalf("peers %+v", cur.Peers)
			}
			if tc.fix == nil {
				select {
				case <-s.retryTimer.C:
				case <-time.After(5 * time.Second):
					t.Fatal("no retry scheduled")
				}
				return
			}
			tc.fix(dir)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); s.retryLoop(ctx) }()
			defer func() { cancel(); <-done }()
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				s.mu.Lock()
				cur, _ := k.Current()
				s.mu.Unlock()
				if cur.Peers[bridgeKey.PublicKey()].PSK != (wgtypes.Key{}) {
					return
				}
				if time.Now().After(deadline) {
					t.Fatal("not applied on retry")
				}
			}
		})
	}
}

func TestReconcileRefusesABridgePeerWithoutAPSK(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	bridgeKey, _ := wgtypes.GeneratePrivateKey()
	k := NewFake()
	acts, err := Reconcile(k, Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}, remoteState(t, bridgeKey.PublicKey(), "KEM"))
	if cur, _ := k.Current(); err == nil || len(acts) != 0 || cur.Exists || len(cur.Peers) != 0 {
		t.Fatalf("applied %v, err %v, kernel %+v", acts, err, cur)
	}
}

func TestResolveRemotePSKReplacesAZeroSavedKey(t *testing.T) {
	_, kemPub, _ := psk.Generate()
	self, _ := wgtypes.GeneratePrivateKey()
	bridgeKey, _ := wgtypes.GeneratePrivateKey()
	dir := t.TempDir()
	data, _ := json.Marshal(remotePSK{KEMPublicKey: kemPub, Bridge: bridgeKey.PublicKey().String(), PSK: psk.Key{}.String()})
	if err := os.WriteFile(filepath.Join(dir, remotePSKFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	d, _, fresh, err := ResolveRemotePSK(dir, self.PublicKey(), remoteState(t, bridgeKey.PublicKey(), kemPub))
	if err != nil || !fresh || d.Peers[0].PSK == (wgtypes.Key{}) {
		t.Fatalf("fresh %v, psk %v, err %v", fresh, d.Peers[0].PSK, err)
	}
}
