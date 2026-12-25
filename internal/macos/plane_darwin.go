//go:build darwin && cgo

package macos

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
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
	pingID       = 0x4c52
)

type plane struct {
	cfg    PlaneConfig
	tun    *wgTunnel
	tunMu  sync.RWMutex // keeps Ping from touching tun while Stop frees it
	bpf    int
	bpfLen int // BIOCSBLEN clamps the request; reads must use the size the kernel settled on

	mu    sync.Mutex // guards udp
	udp   int
	bound int // index of the interface the socket stays on; 0 lets routes choose

	running atomic.Bool
	done    chan struct{}
	loops   sync.WaitGroup
	stopped sync.Once
	rx, tx  atomic.Uint64

	pingMu  sync.Mutex
	pingSeq uint16
	pings   map[uint16]chan struct{}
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
	p := &plane{cfg: cfg, tun: tun, udp: -1, done: make(chan struct{}), pings: map[uint16]chan struct{}{}}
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

func (p *plane) fd() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.udp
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

func (p *plane) Bind(iface string) error {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.bound = i.Index
	p.mu.Unlock()
	return p.Reconnect()
}

func (p *plane) boundIndex() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bound
}

func (p *plane) Reconnect() error {
	s, err := dialUDP(p.cfg.Endpoint, p.boundIndex())
	if err != nil {
		return fmt.Errorf("WireGuard socket to %s: %w", p.cfg.Endpoint, err)
	}
	p.mu.Lock()
	old := p.udp
	p.udp = s
	p.mu.Unlock()
	if old < 0 {
		return nil
	}
	_ = unix.Shutdown(old, unix.SHUT_RDWR)
	_ = unix.Close(old)
	// The Bridge learns our new address from the next packet; a handshake also renews keys that expired in sleep.
	buf := make([]byte, 2048)
	if r := p.tun.forceHandshake(buf); r.op == opNetwork {
		if _, err := unix.Write(s, buf[:r.size]); err != nil {
			return fmt.Errorf("WireGuard handshake: %w", err)
		}
	}
	return nil
}

// SourceAddressStale: a connected UDP socket keeps the source address it had at connect, which a network change can take away.
func (p *plane) SourceAddressStale() bool {
	probe, err := dialUDP(p.cfg.Endpoint, p.boundIndex())
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(probe) }()
	return sourceOf(probe) != sourceOf(p.fd())
}

func sourceOf(fd int) netip.Addr {
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return netip.Addr{}
	}
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrFrom4(a.Addr)
	case *unix.SockaddrInet6:
		return netip.AddrFrom16(a.Addr)
	}
	return netip.Addr{}
}

func (p *plane) HandshakeAge() (time.Duration, bool) {
	s := p.tun.secondsSinceHandshake()
	return time.Duration(s) * time.Second, s >= 0
}

func (p *plane) Stats() (rx, tx uint64) { return p.rx.Load(), p.tx.Load() }

func (p *plane) Ping(ctx context.Context) (time.Duration, error) {
	p.pingMu.Lock()
	p.pingSeq++
	seq := p.pingSeq
	ch := make(chan struct{})
	p.pings[seq] = ch
	p.pingMu.Unlock()
	defer func() {
		p.pingMu.Lock()
		delete(p.pings, seq)
		p.pingMu.Unlock()
	}()

	req := vxlan.EchoRequest(p.cfg.Local, p.cfg.Remote, pingID, seq)
	out := make([]byte, 2048)
	start := time.Now()
	p.tunMu.RLock()
	if !p.running.Load() {
		p.tunMu.RUnlock()
		return 0, os.ErrClosed
	}
	r := p.tun.encrypt(req, out)
	s := p.fd()
	var werr error
	if r.op == opNetwork && s >= 0 {
		_, werr = unix.Write(s, out[:r.size])
	}
	p.tunMu.RUnlock()
	if werr != nil {
		return 0, werr
	}
	select {
	case <-ch:
		return time.Since(start), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-p.done:
		return 0, os.ErrClosed
	}
}

func (p *plane) Start() error {
	p.running.Store(true)
	for _, f := range []func(){p.frameLoop, p.packetLoop, p.timerLoop} {
		p.loops.Add(1)
		go func() { defer p.loops.Done(); f() }()
	}
	return nil
}

// Stop joins the loops before closing anything: closing a BPF descriptor while another thread blocks reading it hangs in the kernel.
func (p *plane) Stop() {
	p.stopped.Do(func() {
		p.running.Store(false)
		close(p.done)
		done := make(chan struct{})
		go func() { p.loops.Wait(); close(done) }()
		select {
		case <-done:
			p.tunMu.Lock()
			p.tun.free()
			p.tunMu.Unlock()
		case <-time.After(5 * time.Second):
			slog.Warn("data plane loops did not exit")
		}
		if p.bpf >= 0 {
			_ = unix.Close(p.bpf)
		}
		p.mu.Lock()
		if p.udp >= 0 {
			_ = unix.Close(p.udp)
			p.udp = -1
		}
		p.mu.Unlock()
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

func (p *plane) frameLoop() {
	buf := make([]byte, p.bpfLen)
	inner := make([]byte, slotSize)
	b := newBatch(batchSize, slotSize)
	defer b.free()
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
		s := p.fd()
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
				flush(s)
			}
		})
		flush(s)
	}
}

func (p *plane) packetLoop() {
	b := newBatch(batchSize, slotSize)
	defer b.free()
	plain := make([]byte, slotSize)
	echo := make([]byte, slotSize)
	for p.running.Load() {
		s := p.fd()
		if s < 0 {
			return
		}
		n, err := b.receive(s)
		if n <= 0 {
			if err != unix.EAGAIN && err != unix.EINTR && err != unix.EBADF {
				time.Sleep(100 * time.Millisecond)
			}
			continue
		}
		for i := range n {
			r := p.tun.decrypt(b.slot(i)[:b.lengths[i]], plain)
			for r.op == opNetwork {
				_, _ = unix.Write(s, plain[:r.size])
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
				p.pingMu.Lock()
				if ch := p.pings[seq]; ch != nil {
					delete(p.pings, seq)
					close(ch)
				}
				p.pingMu.Unlock()
			} else if reply := vxlan.EchoReply(packet, p.cfg.Remote, p.cfg.Local); reply != nil {
				if e := p.tun.encrypt(reply, echo); e.op == opNetwork {
					_, _ = unix.Write(s, echo[:e.size])
				}
			}
		}
	}
}

func (p *plane) timerLoop() {
	buf := make([]byte, 2048)
	transmit := func(r wgResult) {
		if r.op != opNetwork {
			return
		}
		if _, err := unix.Write(p.fd(), buf[:r.size]); err != nil {
			slog.Warn("WireGuard send failed", "err", err)
		}
	}
	transmit(p.tun.forceHandshake(buf))
	var lastForced time.Time
	for p.running.Load() {
		time.Sleep(250 * time.Millisecond)
		r := p.tun.tick(buf)
		// boringtun gives up after 90s without a handshake; keep trying, as the Bridge never initiates.
		if r.op == opError && r.size == errExpired && time.Since(lastForced) > 5*time.Second {
			lastForced = time.Now()
			r = p.tun.forceHandshake(buf)
		}
		transmit(r)
	}
}
