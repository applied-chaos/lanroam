package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/psk"
)

const remotePSKFile = "remote-psk.json"

type remotePSK struct {
	KEMPublicKey string `json:"kem_public_key"`
	Bridge       string `json:"bridge"`
	Ciphertext   string `json:"ciphertext"`
	PSK          string `json:"psk"`
}

// ResolveRemotePSK sets a Remote bridge's preshared key with the Bridge. It encapsulates to the Bridge's ML-KEM key
// once per Bridge and keeps the result in dir. fresh reports a new ciphertext, which the Bridge needs as this peer's psk.
func ResolveRemotePSK(dir string, self wgtypes.Key, d Desired) (_ Desired, ciphertext string, fresh bool, _ error) {
	_, remote := d.Role.(RemoteBridgeRole)
	if !remote || len(d.Peers) != 1 {
		return d, "", false, errors.New("not a Remote bridge's desired state")
	}
	b := d.Peers[0]
	link, ok := b.Link.(BridgeLink)
	if !ok {
		return d, "", false, errors.New("a Remote bridge's peer must be the Bridge")
	}
	path := filepath.Join(dir, remotePSKFile)
	var saved remotePSK
	if data, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(data, &saved) != nil {
			saved = remotePSK{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return d, "", false, err
	}
	key, err := psk.ParseKey(saved.PSK)
	if err != nil || saved.KEMPublicKey != link.KEMPublicKey || saved.Bridge != b.Key.String() {
		ct, k, err := psk.Encapsulate(link.KEMPublicKey, psk.Peers{Device: self, Bridge: b.Key})
		if err != nil {
			return d, "", false, err
		}
		saved = remotePSK{KEMPublicKey: link.KEMPublicKey, Bridge: b.Key.String(), Ciphertext: ct, PSK: k.String()}
		data, err := json.Marshal(saved)
		if err != nil {
			return d, "", false, err
		}
		if err := atomicfile.Write(path, data, 0o600); err != nil {
			return d, "", false, fmt.Errorf("save remote psk: %w", err)
		}
		key, fresh = k, true
	}
	d.Peers = []Peer{b}
	d.Peers[0].PSK = wgtypes.Key(key)
	return d, saved.Ciphertext, fresh, nil
}
