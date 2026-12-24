package update

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// DefaultPublicKey is the pinned minisign public key that signs SHA256SUMS.
const DefaultPublicKey = "RWRYcyVzqBin6GOZ5qoOl/moTwwM9qMYGQMU0m5u50v762mEFDy1+q9b"

const (
	minisignKeyLen = 2 + 8 + ed25519.PublicKeySize
	minisignSigLen = 2 + 8 + ed25519.SignatureSize
)

type minisignKey struct {
	id  [8]byte
	pub ed25519.PublicKey
}

func parseMinisignPublicKey(encoded string) (minisignKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return minisignKey{}, fmt.Errorf("decode release public key: %w", err)
	}
	if len(raw) != minisignKeyLen || raw[0] != 'E' || raw[1] != 'd' {
		return minisignKey{}, errors.New("malformed release public key")
	}
	var k minisignKey
	copy(k.id[:], raw[2:10])
	k.pub = ed25519.PublicKey(raw[10:minisignKeyLen])
	return k, nil
}

func verifyMinisign(pubKey string, message, sigFile []byte) error {
	key, err := parseMinisignPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("release signature verification failed: %w; nothing installed", err)
	}
	trimmed := strings.TrimRight(string(sigFile), "\r\n")
	lines := strings.Split(trimmed, "\n")
	if len(lines) != 4 {
		return errors.New("invalid release signature: malformed format; nothing installed")
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	if !strings.HasPrefix(lines[0], "untrusted comment: ") {
		return errors.New("invalid release signature: missing untrusted comment; nothing installed")
	}
	sigBin, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(sigBin) != minisignSigLen {
		return errors.New("invalid release signature: malformed signature block; nothing installed")
	}
	alg := string(sigBin[:2])
	if alg != "ED" && alg != "Ed" {
		return errors.New("invalid release signature: unsupported algorithm; nothing installed")
	}
	if !bytes.Equal(sigBin[2:10], key.id[:]) {
		return errors.New("invalid release signature: key ID mismatch; nothing installed")
	}
	sig := sigBin[10:minisignSigLen]

	if !strings.HasPrefix(lines[2], "trusted comment: ") {
		return errors.New("invalid release signature: missing trusted comment; nothing installed")
	}
	trustedComment := strings.TrimPrefix(lines[2], "trusted comment: ")

	globalSig, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil || len(globalSig) != ed25519.SignatureSize {
		return errors.New("invalid release signature: malformed global signature; nothing installed")
	}

	var payload []byte
	if alg == "ED" {
		digest := blake2b.Sum512(message)
		payload = digest[:]
	} else {
		payload = message
	}
	if !ed25519.Verify(key.pub, payload, sig) {
		return errors.New("invalid release signature; nothing installed")
	}

	globalMsg := make([]byte, len(sig)+len(trustedComment))
	copy(globalMsg, sig)
	copy(globalMsg[len(sig):], trustedComment)
	if !ed25519.Verify(key.pub, globalMsg, globalSig) {
		return errors.New("invalid release signature: trusted comment verification failed; nothing installed")
	}
	return nil
}
