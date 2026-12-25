// Package macos is the macOS data plane backend: a feth pair, userspace VXLAN over embedded WireGuard, ipconfig DHCP and scutil DNS.
package macos

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// PlaneConfig describes one VXLAN-over-WireGuard session to the Bridge.
type PlaneConfig struct {
	FrameInterface string           // feth peer the plane reads and writes Ethernet frames on
	Endpoint       netip.AddrPort   // Bridge WireGuard endpoint
	Local, Remote  netip.Addr       // VTEP addresses: this Device and the Bridge
	PrivateKey     string           // base64
	PeerPublicKey  string           // base64
	PresharedKey   string           // base64
	Keepalive      uint16           // seconds
	MAC            net.HardwareAddr // the feth host side's, so the plane drops its own frames coming back
}

// Plane moves frames between a feth peer and the Bridge. The real one needs root, cgo and boringtun.
type Plane interface {
	// Start launches the packet loops and sends the first handshake.
	Start() error
	// Stop ends the loops and closes the descriptors. It is safe to call more than once.
	Stop()
	// Reconnect replaces the UDP socket, picking up the current source address.
	Reconnect() error
	// Bind keeps the UDP socket on one interface, whatever the routes say, and reconnects it.
	Bind(iface string) error
	// SourceAddressStale reports that the socket's source address no longer matches the route to the endpoint.
	SourceAddressStale() bool
	// HandshakeAge is the time since the last WireGuard handshake; false if none has completed.
	HandshakeAge() (time.Duration, bool)
	// Stats are frame bytes delivered to the feth (rx) and sent to the Bridge (tx).
	Stats() (rx, tx uint64)
	// Ping sends one ICMP echo to the Bridge's VTEP address through WireGuard and returns the round-trip time.
	Ping(ctx context.Context) (time.Duration, error)
}
