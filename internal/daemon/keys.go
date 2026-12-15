package daemon

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
)

// newKeypair returns a clamped WireGuard (X25519) keypair, base64 encoded.
func newKeypair() (priv, pub string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] = (b[31] & 127) | 64
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
