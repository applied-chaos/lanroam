package update

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"strings"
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
		digest := blake2b512(message)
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

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

// blake2b512 computes unkeyed BLAKE2b-512 (RFC 7693) without external crypto dependencies.
func blake2b512(msg []byte) [64]byte {
	h := blake2bIV
	h[0] ^= 0x01010040 // fanout=1, depth=1, keylen=0, digestlen=64
	var t uint64
	for len(msg) > 128 {
		t += 128
		blake2bCompress(&h, msg[:128], t, false)
		msg = msg[128:]
	}
	var last [128]byte
	copy(last[:], msg)
	t += uint64(len(msg))
	blake2bCompress(&h, last[:], t, true)
	var out [64]byte
	for i, w := range h {
		binary.LittleEndian.PutUint64(out[i*8:], w)
	}
	return out
}

func blake2bCompress(h *[8]uint64, block []byte, t uint64, final bool) {
	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], blake2bIV[:])
	v[12] ^= t
	if final {
		v[14] = ^v[14]
	}
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[i*8:])
	}
	mix := func(a, b, c, d int, x, y uint64) {
		v[a] += v[b] + x
		v[d] = bits.RotateLeft64(v[d]^v[a], -32)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -24)
		v[a] += v[b] + y
		v[d] = bits.RotateLeft64(v[d]^v[a], -16)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -63)
	}
	for r := range 12 {
		s := blake2bSigma[r%10]
		mix(0, 4, 8, 12, m[s[0]], m[s[1]])
		mix(1, 5, 9, 13, m[s[2]], m[s[3]])
		mix(2, 6, 10, 14, m[s[4]], m[s[5]])
		mix(3, 7, 11, 15, m[s[6]], m[s[7]])
		mix(0, 5, 10, 15, m[s[8]], m[s[9]])
		mix(1, 6, 11, 12, m[s[10]], m[s[11]])
		mix(2, 7, 8, 13, m[s[12]], m[s[13]])
		mix(3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := range h {
		h[i] ^= v[i] ^ v[i+8]
	}
}
