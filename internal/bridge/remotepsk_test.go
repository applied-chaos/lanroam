package bridge_test

import (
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
