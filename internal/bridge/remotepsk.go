package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/psk"
)

const remotePSKFile = "remote-psk.json"

// ErrNoRemotePSK means no saved preshared key matches the Bridge in the desired state.
var ErrNoRemotePSK = errors.New("no preshared key with this Bridge saved yet")

var errRemotePSKCorrupt = errors.New(remotePSKFile + " is corrupt")

type remotePSK struct {
	KEMPublicKey string `json:"kem_public_key"`
	Bridge       string `json:"bridge"`
	Ciphertext   string `json:"ciphertext"`
	PSK          string `json:"psk"`
}

func remoteBridgePeer(d Desired) (Peer, BridgeLink, error) {
	if d.Remote == nil || len(d.Peers) != 1 {
		return Peer{}, BridgeLink{}, errors.New("not a Remote bridge's desired state")
	}
	link, ok := d.Peers[0].Link.(BridgeLink)
	if !ok {
		return Peer{}, BridgeLink{}, errors.New("a Remote bridge's peer must be the Bridge")
	}
	return d.Peers[0], link, nil
}

// loadRemotePSK returns the saved key for the Bridge in d, or ErrNoRemotePSK when none matches.
func loadRemotePSK(dir string, d Desired) (remotePSK, psk.Key, error) {
	b, link, err := remoteBridgePeer(d)
	if err != nil {
		return remotePSK{}, psk.Key{}, err
	}
	data, err := os.ReadFile(filepath.Join(dir, remotePSKFile))
	if errors.Is(err, os.ErrNotExist) {
		return remotePSK{}, psk.Key{}, ErrNoRemotePSK
	}
	if err != nil {
		return remotePSK{}, psk.Key{}, err
	}
	var saved remotePSK
	if err := json.Unmarshal(data, &saved); err != nil {
		return remotePSK{}, psk.Key{}, fmt.Errorf("%w: %w: %w", ErrNoRemotePSK, errRemotePSKCorrupt, err)
	}
	key, err := psk.ParseKey(saved.PSK)
	if err == nil && key == (psk.Key{}) {
		err = errors.New("empty key")
	}
	if err != nil {
		return remotePSK{}, psk.Key{}, fmt.Errorf("%w: %w: %w", ErrNoRemotePSK, errRemotePSKCorrupt, err)
	}
	if saved.KEMPublicKey != link.KEMPublicKey || saved.Bridge != b.Key.String() {
		return remotePSK{}, psk.Key{}, ErrNoRemotePSK
	}
	return saved, key, nil
}

func withRemotePSK(d Desired, key psk.Key) Desired {
	b := d.Peers[0]
	b.PSK = wgtypes.Key(key)
	d.Peers = []Peer{b}
	return d
}

// LookupRemotePSK sets a Remote bridge's saved preshared key with the Bridge without writing anything.
func LookupRemotePSK(dir string, d Desired) (Desired, error) {
	_, key, err := loadRemotePSK(dir, d)
	if err != nil {
		return d, err
	}
	return withRemotePSK(d, key), nil
}

// ResolveRemotePSK sets a Remote bridge's preshared key with the Bridge. It encapsulates to the Bridge's ML-KEM key
// once per Bridge and keeps the result in dir. fresh reports a new ciphertext, which the Bridge needs as this peer's psk.
func ResolveRemotePSK(dir string, self wgtypes.Key, d Desired) (_ Desired, ciphertext string, fresh bool, _ error) {
	saved, key, err := loadRemotePSK(dir, d)
	if err == nil {
		return withRemotePSK(d, key), saved.Ciphertext, false, nil
	}
	if !errors.Is(err, ErrNoRemotePSK) {
		return d, "", false, err
	}
	if errors.Is(err, errRemotePSKCorrupt) {
		slog.Warn("replacing the preshared key with the Bridge", "err", err)
	}
	b, link, _ := remoteBridgePeer(d)
	ct, k, err := psk.Encapsulate(link.KEMPublicKey, psk.Peers{Device: self, Bridge: b.Key})
	if err != nil {
		return d, "", false, err
	}
	data, err := json.Marshal(remotePSK{KEMPublicKey: link.KEMPublicKey, Bridge: b.Key.String(), Ciphertext: ct, PSK: k.String()})
	if err != nil {
		return d, "", false, err
	}
	if err := atomicfile.Write(filepath.Join(dir, remotePSKFile), data, 0o600); err != nil {
		return d, "", false, fmt.Errorf("save remote psk: %w", err)
	}
	return withRemotePSK(d, k), ct, true, nil
}
