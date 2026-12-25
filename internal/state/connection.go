package state

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
)

// Defaults for Profile fields Admin leaves at zero.
const (
	DefaultMTU       = 1420
	DefaultKeepalive = 25
)

// Key is a WireGuard key.
type Key [32]byte

// ParseKey decodes a base64 WireGuard key.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, errors.New("not a base64 32-byte WireGuard key")
	}
	copy(k[:], b)
	return k, nil
}

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Connection is a Device's Profile parsed once, so backends never re-parse strings.
type Connection struct {
	PrivateKey Key
	BridgeKey  Key
	PSK        Key            // WireGuard preshared key from the ML-KEM exchange
	Endpoint   netip.AddrPort // IPv4 or IPv6 literal
	Device     netip.Addr
	Bridge     netip.Addr
	MTU        int
	Keepalive  uint16
}

// Connection parses the Device's key and cached Profile. The endpoint must already be an IP literal.
func (d Device) Connection() (Connection, error) {
	p := d.Profile
	var c Connection
	var err error
	if c.PrivateKey, err = ParseKey(d.PrivateKey); err != nil {
		return c, fmt.Errorf("device key: %w", err)
	}
	if c.BridgeKey, err = ParseKey(p.BridgePublicKey); err != nil {
		return c, fmt.Errorf("bridge public key: %w", err)
	}
	if c.Endpoint, err = netip.ParseAddrPort(p.Endpoint); err != nil {
		return c, fmt.Errorf("bridge endpoint %q is not an IP literal host:port", p.Endpoint)
	}
	c.Endpoint = netip.AddrPortFrom(c.Endpoint.Addr().Unmap(), c.Endpoint.Port())
	if c.Device, err = parseV4(p.DeviceAddress); err != nil {
		return c, fmt.Errorf("device address: %w", err)
	}
	if c.Bridge, err = parseV4(p.BridgeAddress); err != nil {
		return c, fmt.Errorf("bridge address: %w", err)
	}
	if c.MTU = p.MTU; c.MTU == 0 {
		c.MTU = DefaultMTU
	}
	if c.MTU < 1280 || c.MTU > 1500 {
		return c, fmt.Errorf("mtu %d is outside 1280-1500", c.MTU)
	}
	if p.Keepalive < 0 || p.Keepalive > 3600 {
		return c, fmt.Errorf("keepalive %d is outside 0-3600", p.Keepalive)
	}
	if c.Keepalive = uint16(p.Keepalive); c.Keepalive == 0 {
		c.Keepalive = DefaultKeepalive
	}
	if d.PSK == nil {
		return c, errNoPSK
	}
	if c.PSK, err = ParseKey(d.PSK.Active()); err != nil {
		return c, fmt.Errorf("preshared key: %w", err)
	}
	return c, nil
}

// parseV4 accepts an IPv4 address with or without a prefix length.
func parseV4(s string) (netip.Addr, error) {
	if pf, err := netip.ParsePrefix(s); err == nil {
		s = pf.Addr().String()
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	return a, nil
}
