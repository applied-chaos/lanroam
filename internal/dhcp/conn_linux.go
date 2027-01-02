package dhcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/packet"
)

const (
	clientPort   = 68
	serverPort   = 67
	fragmentBits = 0x3fff // "more fragments" and the offset
)

// UDPConn is the real Conn: raw IPv4 on one interface, so a link with no address can send from 0.0.0.0
// (a UDP socket would pick another interface's address as source).
type UDPConn struct {
	fd      int
	ifindex int
}

// clientFilter passes unfragmented IPv4 UDP to port 68. A SOCK_DGRAM packet socket's filter sees the packet from its IP header.
func clientFilter() []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 9, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: 6},
		bpf.LoadAbsolute{Off: 6, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: fragmentBits, SkipTrue: 4},
		bpf.LoadMemShift{Off: 0},
		bpf.LoadIndirect{Off: 2, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: clientPort, SkipTrue: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	}
}

// Listen opens the link-layer socket for iface.
func Listen(iface string) (*UDPConn, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	// With no protocol nothing arrives until Bind, when the filter is in place.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("dhcp socket on %s: %w", iface, err)
	}
	if err := packet.AttachFilter(fd, clientFilter()); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("dhcp socket on %s: %w", iface, err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: packet.Htons(unix.ETH_P_IP), Ifindex: ifi.Index}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("dhcp socket on %s: %w", iface, err)
	}
	return &UDPConn{fd: fd, ifindex: ifi.Index}, nil
}

// Send broadcasts payload from 0.0.0.0:68 to 255.255.255.255:67.
func (c *UDPConn) Send(payload []byte) error {
	pkt := make([]byte, 28+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8], pkt[9] = 64, unix.IPPROTO_UDP
	copy(pkt[16:20], []byte{255, 255, 255, 255})
	binary.BigEndian.PutUint16(pkt[10:], packet.Checksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:], clientPort)
	binary.BigEndian.PutUint16(pkt[22:], serverPort)
	binary.BigEndian.PutUint16(pkt[24:], uint16(8+len(payload)))
	copy(pkt[28:], payload) // UDP checksum 0: not computed, allowed over IPv4
	to := &unix.SockaddrLinklayer{Protocol: packet.Htons(unix.ETH_P_IP), Ifindex: c.ifindex, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	return unix.Sendto(c.fd, pkt, 0, to)
}

// ReadFrom returns the next UDP payload addressed to port 68, or os.ErrDeadlineExceeded.
func (c *UDPConn) ReadFrom(p []byte, deadline time.Time) (int, error) {
	buf := make([]byte, 2048)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		tv := unix.NsecToTimeval(max(left, time.Millisecond).Nanoseconds()) // zero would wait for ever
		if err := unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return 0, err
		}
		n, from, err := unix.Recvfrom(c.fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if payload, ok := clientPayload(buf[:n]); ok {
			return copy(p, payload), nil
		}
	}
}

// clientPayload is the UDP payload of an unfragmented IPv4 packet to port 68.
func clientPayload(p []byte) ([]byte, bool) {
	if len(p) < 20 || p[0]>>4 != 4 || p[9] != unix.IPPROTO_UDP || binary.BigEndian.Uint16(p[6:])&fragmentBits != 0 {
		return nil, false
	}
	ihl, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:]))
	if ihl < 20 || total > len(p) || total < ihl+8 {
		return nil, false
	}
	udp := p[ihl:total]
	size := int(binary.BigEndian.Uint16(udp[4:]))
	if binary.BigEndian.Uint16(udp[2:]) != clientPort || size < 8 || size > len(udp) {
		return nil, false
	}
	return udp[8:size], true
}

// Close releases the socket.
func (c *UDPConn) Close() error { return unix.Close(c.fd) }
