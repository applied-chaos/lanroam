// Package vxlan frames Ethernet for the Bridge: IPv4/UDP/VXLAN (RFC 7348) carried inside WireGuard.
package vxlan

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

const (
	Port           = 4789
	VNI            = 10
	HeaderLen      = 8
	InnerHeaderLen = ipv4Len + udpLen + HeaderLen
	// Overhead is what VXLAN costs per frame against the WireGuard MTU.
	Overhead = InnerHeaderLen + ethernetLen

	ipv4Len     = 20
	udpLen      = 8
	ethernetLen = 14
)

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		s += w
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// WriteInnerHeaders writes InnerHeaderLen bytes of IPv4/UDP/VXLAN in front of a frame of frameLen bytes.
// The UDP checksum is zero, which RFC 7348 allows over IPv4.
func WriteInnerHeaders(p []byte, src, dst netip.Addr, frameLen int) {
	udp := udpLen + HeaderLen + frameLen
	p = p[:InnerHeaderLen]
	clear(p)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(ipv4Len+udp))
	p[6] = 0x40
	p[8], p[9] = 64, 17
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], checksum(p[:ipv4Len]))
	binary.BigEndian.PutUint16(p[20:], Port)
	binary.BigEndian.PutUint16(p[22:], Port)
	binary.BigEndian.PutUint16(p[24:], uint16(udp))
	p[28] = 0x08
	p[32], p[33], p[34] = byte(VNI>>16), byte(VNI>>8), byte(VNI)
}

// InnerFrame returns the Ethernet frame in an unfragmented IPv4/UDP/VXLAN packet from src, or false for anything else,
// including a frame from self: the Bridge floods a Device's broadcasts back to it.
func InnerFrame(p []byte, src netip.Addr, self net.HardwareAddr) ([]byte, bool) {
	if len(p) < ipv4Len || p[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(p[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(p[2:]))
	// Fragments are dropped; the home VTEP would have to send inner packets over the WireGuard MTU to produce one.
	if ihl < ipv4Len || total > len(p) || total < ihl+udpLen+HeaderLen+1 || p[9] != 17 || p[6]&0x3f != 0 || p[7] != 0 {
		return nil, false
	}
	if s := src.As4(); [4]byte(p[12:16]) != s || binary.BigEndian.Uint16(p[ihl+2:]) != Port {
		return nil, false
	}
	v := p[ihl+udpLen : total]
	if v[0]&0x08 == 0 || uint32(v[4])<<16|uint32(v[5])<<8|uint32(v[6]) != VNI {
		return nil, false
	}
	f := v[HeaderLen:]
	if len(f) < ethernetLen || bytes.Equal(f[6:12], self) {
		return nil, false
	}
	return f, true
}

// EchoReply answers an ICMP echo request from bridge to local (the Bridge's latency probe), or returns nil for any other packet.
func EchoReply(p []byte, bridge, local netip.Addr) []byte {
	if len(p) < ipv4Len+8 || p[0]>>4 != 4 {
		return nil
	}
	ihl := int(p[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(p[2:]))
	b, l := bridge.As4(), local.As4()
	if ihl < ipv4Len || total > len(p) || total < ihl+8 || p[9] != 1 || p[6]&0x3f != 0 || p[7] != 0 ||
		[4]byte(p[12:16]) != b || [4]byte(p[16:20]) != l || p[ihl] != 8 || p[ihl+1] != 0 {
		return nil
	}
	r := make([]byte, ipv4Len+total-ihl)
	copy(r[ipv4Len:], p[ihl:total])
	r[ipv4Len], r[ipv4Len+2], r[ipv4Len+3] = 0, 0, 0
	binary.BigEndian.PutUint16(r[ipv4Len+2:], checksum(r[ipv4Len:]))
	r[0] = 0x45
	binary.BigEndian.PutUint16(r[2:], uint16(len(r)))
	r[6], r[8], r[9] = 0x40, 64, 1
	copy(r[12:], l[:])
	copy(r[16:], b[:])
	binary.BigEndian.PutUint16(r[10:], checksum(r[:ipv4Len]))
	return r
}

// EchoRequest builds an IPv4 ICMP echo request from src to dst with the given identifier and sequence number.
func EchoRequest(src, dst netip.Addr, id, seq uint16) []byte {
	p := make([]byte, ipv4Len+8)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[6], p[8], p[9] = 0x40, 64, 1
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], checksum(p[:ipv4Len]))
	p[ipv4Len] = 8
	binary.BigEndian.PutUint16(p[ipv4Len+4:], id)
	binary.BigEndian.PutUint16(p[ipv4Len+6:], seq)
	binary.BigEndian.PutUint16(p[ipv4Len+2:], checksum(p[ipv4Len:]))
	return p
}

// EchoReplySeq returns the sequence number if p is an IPv4 ICMP echo reply from src to dst matching id.
func EchoReplySeq(p []byte, src, dst netip.Addr, id uint16) (uint16, bool) {
	if len(p) < ipv4Len+8 || p[0]>>4 != 4 {
		return 0, false
	}
	ihl := int(p[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(p[2:]))
	s, d := src.As4(), dst.As4()
	if ihl < ipv4Len || total > len(p) || total < ihl+8 || p[9] != 1 || p[6]&0x3f != 0 || p[7] != 0 ||
		[4]byte(p[12:16]) != s || [4]byte(p[16:20]) != d || p[ihl] != 0 || p[ihl+1] != 0 ||
		binary.BigEndian.Uint16(p[ihl+4:]) != id {
		return 0, false
	}
	return binary.BigEndian.Uint16(p[ihl+6:]), true
}
