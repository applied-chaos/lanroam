package state

import (
	"errors"
	"time"

	"github.com/applied-chaos/lanroam/internal/psk"
)

// PSK is a Device's preshared key material for one Bridge key. The previous key is kept for one fallback.
type PSK struct {
	BridgeKEMKey string `json:"bridge_kem_key"` // the Bridge ML-KEM public key encapsulated to
	// BridgeKey is the Bridge WireGuard public key bound into Current; empty in records older Clients saved.
	BridgeKey  string    `json:"bridge_key,omitempty"`
	Ciphertext string    `json:"ciphertext"` // what Admin relays to the Bridge for Current
	Current    string    `json:"current"`    // base64 preshared key
	Previous   string    `json:"previous,omitempty"`
	Created    time.Time `json:"created"`
	// FellBackAt is set when the handshake with Current failed and Previous is in use.
	FellBackAt time.Time `json:"fell_back_at,omitempty"`
}

// Active is the preshared key the tunnel uses.
func (p PSK) Active() string {
	if !p.FellBackAt.IsZero() {
		return p.Previous
	}
	return p.Current
}

// CanFallBack reports whether a failed handshake may switch to the previous key.
func (p PSK) CanFallBack() bool { return p.Previous != "" && p.FellBackAt.IsZero() }

// Rotated is p after a new encapsulation: the key that was working becomes the fallback.
func (p *PSK) Rotated(bridgeKEMKey, bridgeKey, ciphertext string, key psk.Key, now time.Time) *PSK {
	n := &PSK{BridgeKEMKey: bridgeKEMKey, BridgeKey: bridgeKey, Ciphertext: ciphertext, Current: key.String(), Created: now}
	if p != nil && p.BridgeKEMKey == bridgeKEMKey && (p.BridgeKey == "" || p.BridgeKey == bridgeKey) {
		n.Previous = p.Active()
	}
	return n
}

// RotateAfter is how long a key lives; RetryAfterFallback is the wait before trying a new one after a fallback.
const (
	RotateAfter        = psk.RotationDays * 24 * time.Hour
	RetryAfterFallback = time.Hour
)

// Due reports whether the Client should make a new encapsulation to the Bridge with these keys, given the ciphertext Admin holds.
func (p *PSK) Due(bridgeKEMKey, bridgeKey, adminCiphertext string, now time.Time) bool {
	switch {
	case bridgeKEMKey == "":
		return false // the Bridge has not published a key yet
	case p == nil || p.BridgeKEMKey != bridgeKEMKey || p.BridgeKey != bridgeKey || p.Ciphertext != adminCiphertext:
		return true
	case !p.FellBackAt.IsZero():
		return now.Sub(p.FellBackAt) >= RetryAfterFallback
	}
	return now.Sub(p.Created) >= RotateAfter
}

// errNoPSK means the Device has no preshared key yet.
var errNoPSK = errors.New("no preshared key yet: Admin has no Bridge key to exchange with, or could not be reached")
