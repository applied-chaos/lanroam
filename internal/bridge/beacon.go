package bridge

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const beaconKeyLabel = "lanroam loop guard beacon v2"

const (
	ethHeaderLen   = 14
	beaconMagicLen = 5
	beaconKeyLen   = 32
	beaconVNILen   = 4
	beaconTimeLen  = 8
)

var (
	// Beacons go to a local group address, flooded like any unknown multicast: bridges drop 01:80:C2:00:00:0X, and
	// group_fwd_mask cannot pass 00 to 02, so a beacon there would never come back round a loop.
	beaconDst   = net.HardwareAddr{0x03, 0x6c, 0x72, 0x6c, 0x67, 0x00}
	beaconMagic = []byte("LRLG\x02")
)

// beaconSecret is the MAC key for a tunnel: HKDF of the X25519 secret two WireGuard keys share, which only the two
// nodes can compute, so a MAC under it proves the sender holds one of the two private keys.
func beaconSecret(self, peer wgtypes.Key) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(self[:])
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, shared, nil, beaconKeyLabel, sha256.Size)
}

func beaconMAC(secret, signed []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(signed)
	return m.Sum(nil)[:beaconMACLen]
}

// A port's own address coming back through a loop makes the kernel log "own address as source address" per frame.
func beaconFrame(sender wgtypes.Key, secret []byte, vni int, now time.Time) []byte {
	f := make([]byte, beaconLen)
	copy(f, beaconDst)
	f[6] = 0x02
	copy(f[7:12], sender[:5])
	binary.BigEndian.PutUint16(f[12:], beaconEtherType)
	body := copy(f[ethHeaderLen:], beaconMagic) + ethHeaderLen
	body += copy(f[body:], sender[:])
	binary.BigEndian.PutUint32(f[body:], uint32(vni))
	binary.BigEndian.PutUint64(f[body+4:], uint64(now.UnixMilli()))
	copy(f[beaconSignedEnd:], beaconMAC(secret, f[ethHeaderLen:beaconSignedEnd]))
	return f
}

type unverifiedBeacon struct {
	sender wgtypes.Key
	vni    int
	at     time.Time
	signed []byte
	mac    []byte
}

func parseBeacon(f []byte) (unverifiedBeacon, bool) {
	body := ethHeaderLen + len(beaconMagic)
	if len(f) < beaconLen || !bytes.Equal(f[:6], beaconDst) ||
		binary.BigEndian.Uint16(f[12:]) != beaconEtherType || !bytes.Equal(f[ethHeaderLen:body], beaconMagic) {
		return unverifiedBeacon{}, false
	}
	keyEnd := body + len(wgtypes.Key{})
	return unverifiedBeacon{
		sender: wgtypes.Key(f[body:keyEnd]),
		vni:    int(binary.BigEndian.Uint32(f[keyEnd:])),
		at:     time.UnixMilli(int64(binary.BigEndian.Uint64(f[keyEnd+4:]))),
		signed: f[ethHeaderLen:beaconSignedEnd],
		mac:    f[beaconSignedEnd:beaconLen],
	}, true
}

type beaconPeer struct {
	key    wgtypes.Key
	secret []byte
}

func (g *LoopGuard) beaconFrame(vni int, now time.Time) ([]byte, bool) {
	g.mu.Lock()
	p, ok := g.peers[vni]
	g.mu.Unlock()
	if !ok {
		return nil, false
	}
	return beaconFrame(g.senderKey, p.secret, vni, now), true
}

var (
	errBeaconUnknownSender = errors.New("sender is not this tunnel's peer or this node")
	errBeaconBadMAC        = errors.New("MAC does not verify")
	errBeaconStale         = errors.New("timestamp outside the allowed clock skew")
)

func (g *LoopGuard) verify(b unverifiedBeacon, now time.Time) error {
	g.mu.Lock()
	p, ok := g.peers[b.vni]
	g.mu.Unlock()
	if !ok || (b.sender != g.senderKey && b.sender != p.key) {
		return errBeaconUnknownSender
	}
	if !hmac.Equal(b.mac, beaconMAC(p.secret, b.signed)) {
		return errBeaconBadMAC
	}
	if d := now.Sub(b.at); d > beaconMaxSkew || d < -beaconMaxSkew {
		return errBeaconStale
	}
	return nil
}
