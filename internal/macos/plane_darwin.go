//go:build darwin && cgo

package macos

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

const (
	pollInterval = 500 * time.Millisecond
	batchSize    = 64
	slotSize     = 16384
	socketBuffer = 4 << 20
	bpfBuffer    = 1 << 20
)

type plane struct {
	*link
	bpf    int
	bpfLen int // BIOCSBLEN clamps the request; reads must use the size the kernel settled on
	rx, tx atomic.Uint64
}

// NewPlane opens the BPF device on the feth peer and the UDP socket to the Bridge; Start runs the loops.
func NewPlane(cfg PlaneConfig) (Plane, error) {
	if !cfg.Local.Is4() || !cfg.Remote.Is4() {
		return nil, errors.New("the VXLAN tunnel addresses must be IPv4")
	}
	tun, err := newWGTunnel(cfg.PrivateKey, cfg.PeerPublicKey, cfg.PresharedKey, cfg.Keepalive)
	if err != nil {
		return nil, err
	}
	p := &plane{link: newLink(cfg, tun, dialUDP)}
	if p.bpf, p.bpfLen, err = openBPF(cfg.FrameInterface); err != nil {
		tun.free()
		return nil, err
	}
	if err := p.Reconnect(); err != nil {
		_ = unix.Close(p.bpf)
		tun.free()
		return nil, err
	}
	return p, nil
}

// openBPF returns a BPF descriptor bound to iface that sees only received frames and writes frames verbatim.
func openBPF(iface string) (fd, bufLen int, err error) {
	fd = -1
	for i := range 256 {
		if fd, err = unix.Open(fmt.Sprintf("/dev/bpf%d", i), unix.O_RDWR, 0); err == nil || err != unix.EBUSY {
			break
		}
	}
	if err != nil {
		return -1, 0, fmt.Errorf("open bpf: %w", err)
	}
	blen, one, zero := uint32(bpfBuffer), uint32(1), uint32(0)
	var ifr [32]byte
	copy(ifr[:unix.IFNAMSIZ-1], iface)
	tv := unix.NsecToTimeval(int64(pollInterval))
	for _, s := range []struct {
		req uint
		arg unsafe.Pointer
	}{
		{unix.BIOCSBLEN, unsafe.Pointer(&blen)}, {unix.BIOCSETIF, unsafe.Pointer(&ifr)},
		{unix.BIOCIMMEDIATE, unsafe.Pointer(&one)}, {unix.BIOCSHDRCMPLT, unsafe.Pointer(&one)},
		{unix.BIOCSSEESENT, unsafe.Pointer(&zero)}, {unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)},
	} {
		if err := ioctl(fd, s.req, s.arg); err != nil {
			_ = unix.Close(fd)
			return -1, 0, fmt.Errorf("bpf setup on %s: %w", iface, err)
		}
	}
	return fd, int(blen), nil
}

// dialUDP opens a UDP socket of the endpoint's family, connected to it. The underlay may be IPv4 or IPv6.
func dialUDP(ep netip.AddrPort, iface int) (int, error) {
	family, sa := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Port: int(ep.Port()), Addr: ep.Addr().As16()})
	if ep.Addr().Is4() {
		family, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(ep.Port()), Addr: ep.Addr().As4()}
	}
	s, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return -1, fmt.Errorf("socket: %w", err)
	}
	tv := unix.NsecToTimeval(int64(pollInterval))
	opts := []error{
		unix.SetsockoptTimeval(s, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv),
		unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBuffer),
		unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_SNDBUF, socketBuffer),
	}
	if iface != 0 && family == unix.AF_INET {
		opts = append(opts, unix.SetsockoptInt(s, unix.IPPROTO_IP, unix.IP_BOUND_IF, iface))
	}
	opts = append(opts, unix.Connect(s, sa))
	if family == unix.AF_INET { // UDP over IPv6 must be checksummed
		opts = append(opts, unix.SetsockoptInt(s, unix.IPPROTO_UDP, udpNoChecksum, 1))
	}
	if err := errors.Join(opts...); err != nil {
		_ = unix.Close(s)
		return -1, err
	}
	return s, nil
}

func (p *plane) Stats() (rx, tx uint64) { return p.rx.Load(), p.tx.Load() }

func (p *plane) Start() error {
	frames, err := newBatch(batchSize, slotSize)
	if err != nil {
		return err
	}
	packets, err := newBatch(batchSize, slotSize)
	if err != nil {
		frames.free()
		return err
	}
	err = p.start(
		func() { defer frames.free(); p.frameLoop(frames) },
		func() { defer packets.free(); p.packetLoop(packets) },
		p.timerLoop,
	)
	if err != nil {
		frames.free()
		packets.free()
	}
	return err
}

func (p *plane) Stop() {
	p.stop(func() {
		if p.bpf >= 0 {
			_ = unix.Close(p.bpf)
		}
	})
}

// walkBPF calls fn with each captured frame of at most room bytes in a BPF read buffer.
func walkBPF(buf []byte, room int, fn func(frame []byte)) {
	for off := 0; off+bpfHdrMin <= len(buf); {
		caplen := int(binary.NativeEndian.Uint32(buf[off+bpfCapLenOff:]))
		hdrlen := int(binary.NativeEndian.Uint16(buf[off+bpfHdrLenOff:]))
		start := off + hdrlen
		if hdrlen < bpfHdrMin || start+caplen > len(buf) {
			return
		}
		off += (hdrlen + caplen + 3) &^ 3
		if caplen <= room {
			fn(buf[start : start+caplen])
		}
	}
}

func (p *plane) frameLoop(b *batch) {
	buf := make([]byte, p.bpfLen)
	inner := make([]byte, slotSize)
	room := slotSize - vxlan.InnerHeaderLen - 64
	queued, frameBytes := 0, 0
	flush := func(s int) {
		if n, _ := b.send(s, queued); n > 0 {
			p.tx.Add(uint64(frameBytes))
		}
		queued, frameBytes = 0, 0
	}
	for p.running.Load() {
		n, err := unix.Read(p.bpf, buf)
		if n == 0 || err == unix.EINTR {
			continue
		}
		if err != nil {
			slog.Error("BPF read failed", "err", err)
			return
		}
		s := p.socket()
		if s == nil {
			return
		}
		walkBPF(buf[:n], room, func(frame []byte) {
			vxlan.WriteInnerHeaders(inner, p.cfg.Local, p.cfg.Remote, len(frame))
			copy(inner[vxlan.InnerHeaderLen:], frame)
			// No session yet: boringtun queues the packet and hands back a handshake initiation instead.
			r := p.tun.encrypt(inner[:vxlan.InnerHeaderLen+len(frame)], b.slot(queued))
			if r.op != opNetwork {
				return
			}
			b.lengths[queued] = r.size
			frameBytes += len(frame)
			if queued++; queued == b.n {
				flush(s.fd)
			}
		})
		flush(s.fd)
		s.release()
	}
}

func (p *plane) packetLoop(b *batch) {
	plain := make([]byte, slotSize)
	echo := make([]byte, slotSize)
	for p.running.Load() {
		s := p.socket()
		if s == nil {
			return
		}
		n, err := b.receive(s.fd)
		for i := range max(n, 0) {
			r := p.tun.decrypt(b.slot(i)[:b.lengths[i]], plain)
			for r.op == opNetwork {
				_, _ = unix.Write(s.fd, plain[:r.size])
				r = p.tun.decrypt(nil, plain)
			}
			if r.op != opTunnelV4 {
				continue
			}
			packet := plain[:r.size]
			if frame, ok := vxlan.InnerFrame(packet, p.cfg.Remote, p.cfg.MAC); ok {
				if w, _ := unix.Write(p.bpf, frame); w > 0 {
					p.rx.Add(uint64(len(frame)))
				}
			} else if seq, ok := vxlan.EchoReplySeq(packet, p.cfg.Remote, p.cfg.Local, pingID); ok {
				p.pong(seq)
			} else if reply := vxlan.EchoReply(packet, p.cfg.Remote, p.cfg.Local); reply != nil {
				if e := p.tun.encrypt(reply, echo); e.op == opNetwork {
					_, _ = unix.Write(s.fd, echo[:e.size])
				}
			}
		}
		s.release()
		if n <= 0 && err != unix.EAGAIN && err != unix.EINTR {
			time.Sleep(100 * time.Millisecond)
		}
	}
}
