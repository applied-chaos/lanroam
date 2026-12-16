// Package psk is the post-quantum key exchange behind the WireGuard preshared key.
// The Client encapsulates to the Bridge's ML-KEM-768 public key; both sides derive the same key with HKDF-SHA256.
package psk

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// RotationDays is how often a Client makes a new encapsulation.
const RotationDays = 30

// Key is a WireGuard preshared key.
type Key [32]byte

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// ParseKey decodes a base64 preshared key.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, errors.New("not a base64 32-byte preshared key")
	}
	copy(k[:], b)
	return k, nil
}

const label = "lanroam wireguard psk v1"

// Generate makes an ML-KEM-768 keypair. private is the base64 seed and never leaves the machine; public goes to Admin.
func Generate() (private, public string, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return "", "", err
	}
	return b64(dk.Bytes()), b64(dk.EncapsulationKey().Bytes()), nil
}

// PublicKey derives the base64 public key from a private seed.
func PublicKey(private string) (string, error) {
	dk, err := decapsulationKey(private)
	if err != nil {
		return "", err
	}
	return b64(dk.EncapsulationKey().Bytes()), nil
}

// Peers are the two WireGuard public keys a preshared key is bound to.
type Peers struct{ Device, Bridge [32]byte }

// Encapsulate makes a fresh ciphertext to the Bridge's public key and the preshared key it carries.
// Both WireGuard public keys bind the key to this pair of peers.
func Encapsulate(bridgePublic string, peers Peers) (ciphertext string, key Key, err error) {
	raw, err := base64.StdEncoding.DecodeString(bridgePublic)
	if err != nil {
		return "", Key{}, fmt.Errorf("bridge ML-KEM key: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(raw)
	if err != nil {
		return "", Key{}, fmt.Errorf("bridge ML-KEM key: %w", err)
	}
	shared, ct := ek.Encapsulate()
	key, err = derive(shared, peers)
	return b64(ct), key, err
}

// Decapsulate recovers the preshared key from a Client's ciphertext. A ciphertext made for another key does not
// fail here: ML-KEM yields an unrelated key, so the handshake is what rejects it.
func Decapsulate(private, ciphertext string, peers Peers) (Key, error) {
	dk, err := decapsulationKey(private)
	if err != nil {
		return Key{}, err
	}
	ct, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return Key{}, fmt.Errorf("ciphertext: %w", err)
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		return Key{}, fmt.Errorf("ciphertext: %w", err)
	}
	return derive(shared, peers)
}

// ValidCiphertext reports whether s is a base64 ML-KEM-768 ciphertext of the right size.
func ValidCiphertext(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == mlkem.CiphertextSize768
}

func derive(shared []byte, peers Peers) (Key, error) {
	salt := append(append([]byte{}, peers.Device[:]...), peers.Bridge[:]...)
	b, err := hkdf.Key(sha256.New, shared, salt, label, len(Key{}))
	var k Key
	copy(k[:], b)
	return k, err
}

func decapsulationKey(private string) (*mlkem.DecapsulationKey768, error) {
	seed, err := base64.StdEncoding.DecodeString(private)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM private key: %w", err)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM private key: %w", err)
	}
	return dk, nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
