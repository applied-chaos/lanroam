package bridge_test

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/psk"
)

func TestRemotePSKMatchesTheBridgesAndPersists(t *testing.T) {
	kemPriv, kemPub, err := psk.Generate()
	if err != nil {
		t.Fatal(err)
	}
	bridgeKey, _ := wgtypes.GeneratePrivateKey()
	self, _ := wgtypes.GeneratePrivateKey()
	json := strings.NewReplacer(testKey, bridgeKey.PublicKey().String(), `"KEM"`, `"`+kemPub+`"`).Replace(remoteJSON)
	d, err := bridge.ParseDesired([]byte(json))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	got, ct, fresh, err := bridge.ResolveRemotePSK(dir, self.PublicKey(), d)
	if err != nil || !fresh {
		t.Fatalf("first resolve: fresh %v err %v", fresh, err)
	}
	want, err := psk.Decapsulate(kemPriv, ct, psk.Peers{Device: self.PublicKey(), Bridge: bridgeKey.PublicKey()})
	if err != nil || got.Peers[0].PSK != wgtypes.Key(want) || got.Peers[0].PSK == (wgtypes.Key{}) {
		t.Fatalf("psk %v does not match the Bridge's %v: %v", got.Peers[0].PSK, want, err)
	}
	again, ct2, fresh, err := bridge.ResolveRemotePSK(dir, self.PublicKey(), d)
	if err != nil || fresh || ct2 != ct || again.Peers[0].PSK != got.Peers[0].PSK {
		t.Fatalf("not reused: fresh %v err %v", fresh, err)
	}

	_, kemPub2, _ := psk.Generate()
	l := d.Peers[0].Link.(bridge.BridgeLink)
	l.KEMPublicKey = kemPub2
	d.Peers[0].Link = l
	if _, ct3, fresh, err := bridge.ResolveRemotePSK(dir, self.PublicKey(), d); err != nil || !fresh || ct3 == ct {
		t.Fatalf("new Bridge key kept the old ciphertext: fresh %v err %v", fresh, err)
	}
}

func remoteDesired(t *testing.T) bridge.Desired {
	t.Helper()
	_, kemPub, err := psk.Generate()
	if err != nil {
		t.Fatal(err)
	}
	bridgeKey, _ := wgtypes.GeneratePrivateKey()
	d, err := bridge.ParseDesired([]byte(strings.NewReplacer(testKey, bridgeKey.PublicKey().String(), `"KEM"`, `"`+kemPub+`"`).Replace(remoteJSON)))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLookupRemotePSKNeverWrites(t *testing.T) {
	d := remoteDesired(t)
	self, _ := wgtypes.GeneratePrivateKey()
	dir := t.TempDir()
	if _, err := bridge.LookupRemotePSK(dir, d); !errors.Is(err, bridge.ErrNoRemotePSK) {
		t.Fatalf("lookup with nothing saved: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("lookup wrote %v", entries)
	}
	want, _, _, err := bridge.ResolveRemotePSK(dir, self.PublicKey(), d)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "remote-psk.json")
	before, _ := os.ReadFile(path)
	got, err := bridge.LookupRemotePSK(dir, d)
	if err != nil || got.Peers[0].PSK != want.Peers[0].PSK {
		t.Fatalf("lookup %v, want the saved key: %v", got.Peers[0].PSK, err)
	}

	other := remoteDesired(t)
	if _, err := bridge.LookupRemotePSK(dir, other); !errors.Is(err, bridge.ErrNoRemotePSK) {
		t.Fatalf("lookup for another Bridge: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("lookup changed the saved key")
	}
}

func TestCorruptRemotePSKIsReplacedWithAWarning(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	d := remoteDesired(t)
	self, _ := wgtypes.GeneratePrivateKey()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "remote-psk.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.LookupRemotePSK(dir, d); !errors.Is(err, bridge.ErrNoRemotePSK) {
		t.Fatalf("lookup of a corrupt file: %v", err)
	}
	if logs.Len() != 0 {
		t.Fatalf("lookup logged %q", logs.String())
	}
	if _, _, fresh, err := bridge.ResolveRemotePSK(dir, self.PublicKey(), d); err != nil || !fresh {
		t.Fatalf("resolve: fresh %v err %v", fresh, err)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "corrupt") {
		t.Fatalf("no warning before replacing a corrupt key: %q", logs.String())
	}
}
