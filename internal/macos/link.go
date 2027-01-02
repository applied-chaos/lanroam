//go:build unix

package macos

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// BoringTun's result codes. The cgo build checks the first two against its header, which lacks the third.
const (
	opNetwork  = 1
	opError    = 2
	errExpired = 15
)

const (
	pingID      = 0x4c52
	tickEvery   = 250 * time.Millisecond
	stopTimeout = 5 * time.Second
)

type wgResult struct{ op, size int }

// tunnel is a WireGuard session in the C library: calls may overlap each other, but never free.
type tunnel interface {
	encrypt(src, dst []byte) wgResult
	decrypt(src, dst []byte) wgResult
	tick(dst []byte) wgResult
	forceHandshake(dst []byte) wgResult
	secondsSinceHandshake() int64
	free()
}

// udpSocket counts its users so that its number is not reused by another file while a syscall still holds it.
type udpSocket struct {
	fd   int
	refs atomic.Int32
}

func newUDPSocket(fd int) *udpSocket {
	s := &udpSocket{fd: fd}
	s.refs.Store(1)
	return s
}

func (s *udpSocket) release() {
	if s.refs.Add(-1) == 0 {
		_ = unix.Close(s.fd)
	}
}

// retire wakes blocked readers and drops the link's own reference.
func (s *udpSocket) retire() {
	_ = unix.Shutdown(s.fd, unix.SHUT_RDWR)
	s.release()
}

// link is the plane's WireGuard session and its UDP socket. Any method may run while stop tears it down.
type link struct {
	cfg  PlaneConfig
	dial func(ep netip.AddrPort, iface int) (int, error)

	tunMu sync.RWMutex // stop frees tun under it; the loops need no lock, as stop joins them first
	tun   tunnel

	mu      sync.Mutex // guards udp, bound and stopped
	udp     *udpSocket
	bound   int // index of the interface the socket stays on; 0 lets routes choose
	stopped bool

	running  atomic.Bool
	done     chan struct{}
	loops    sync.WaitGroup
	stopOnce sync.Once

	pingMu  sync.Mutex
	pingSeq uint16
	pings   map[uint16]chan struct{}
}

func newLink(cfg PlaneConfig, tun tunnel, dial func(netip.AddrPort, int) (int, error)) *link {
	return &link{cfg: cfg, tun: tun, dial: dial, done: make(chan struct{}), pings: map[uint16]chan struct{}{}}
}

// socket returns the current socket for the caller to release, or nil once stopped.
func (l *link) socket() *udpSocket {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.udp != nil {
		l.udp.refs.Add(1)
	}
	return l.udp
}

func (l *link) send(packet []byte) error {
	s := l.socket()
	if s == nil {
		return os.ErrClosed
	}
	defer s.release()
	_, err := unix.Write(s.fd, packet)
	return err
}

// withTunnel reports false, without calling fn, unless the link is running.
func (l *link) withTunnel(fn func(tunnel)) bool {
	l.tunMu.RLock()
	defer l.tunMu.RUnlock()
	if !l.running.Load() || l.tun == nil {
		return false
	}
	fn(l.tun)
	return true
}

func (l *link) Bind(iface string) error {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.bound = i.Index
	l.mu.Unlock()
	return l.Reconnect()
}

func (l *link) boundIndex() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bound
}

func (l *link) Reconnect() error {
	fd, err := l.dial(l.cfg.Endpoint, l.boundIndex())
	if err != nil {
		return fmt.Errorf("WireGuard socket to %s: %w", l.cfg.Endpoint, err)
	}
	s := newUDPSocket(fd)
	l.mu.Lock()
	if l.stopped {
		l.mu.Unlock()
		s.release()
		return os.ErrClosed
	}
	old := l.udp
	l.udp = s
	l.mu.Unlock()
	if old != nil {
		old.retire()
	}
	// The Bridge learns our new address from the next packet; a handshake also renews keys that expired in sleep.
	// Before start there is nothing to renew, and the timer loop sends the first one.
	buf := make([]byte, 2048)
	var r wgResult
	if l.withTunnel(func(t tunnel) { r = t.forceHandshake(buf) }) && r.op == opNetwork {
		if err := l.send(buf[:r.size]); err != nil {
			return fmt.Errorf("WireGuard handshake: %w", err)
		}
	}
	return nil
}

// SourceAddressStale: a connected UDP socket keeps the source address it had at connect, which a network change can take away.
func (l *link) SourceAddressStale() bool {
	s := l.socket()
	if s == nil {
		return false
	}
	defer s.release()
	probe, err := l.dial(l.cfg.Endpoint, l.boundIndex())
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(probe) }()
	return sourceOf(probe) != sourceOf(s.fd)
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

func (l *link) HandshakeAge() (time.Duration, bool) {
	s := int64(-1)
	l.withTunnel(func(t tunnel) { s = t.secondsSinceHandshake() })
	if s < 0 {
		return 0, false
	}
	return time.Duration(s) * time.Second, true
}

func (l *link) Ping(ctx context.Context) (time.Duration, error) {
	l.pingMu.Lock()
	l.pingSeq++
	seq := l.pingSeq
	ch := make(chan struct{})
	l.pings[seq] = ch
	l.pingMu.Unlock()
	defer func() {
		l.pingMu.Lock()
		delete(l.pings, seq)
		l.pingMu.Unlock()
	}()

	req := vxlan.EchoRequest(l.cfg.Local, l.cfg.Remote, pingID, seq)
	out := make([]byte, 2048)
	start := time.Now()
	var r wgResult
	if !l.withTunnel(func(t tunnel) { r = t.encrypt(req, out) }) {
		return 0, os.ErrClosed
	}
	if r.op == opNetwork {
		if err := l.send(out[:r.size]); err != nil {
			return 0, err
		}
	}
	select {
	case <-ch:
		return time.Since(start), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-l.done:
		return 0, os.ErrClosed
	}
}

// pong ends the Ping waiting for seq.
func (l *link) pong(seq uint16) {
	l.pingMu.Lock()
	defer l.pingMu.Unlock()
	if ch := l.pings[seq]; ch != nil {
		delete(l.pings, seq)
		close(ch)
	}
}

func (l *link) start(loops ...func()) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return os.ErrClosed
	}
	l.running.Store(true)
	for _, f := range loops {
		l.loops.Go(f)
	}
	return nil
}

// stop joins the loops before closing the device or freeing the tunnel: closing a BPF descriptor while another
// thread blocks reading it hangs in the kernel. A loop that outlives the timeout keeps both until it ends.
func (l *link) stop(closeDevice func()) {
	l.stopOnce.Do(func() {
		l.mu.Lock()
		l.stopped = true
		l.running.Store(false)
		s := l.udp
		l.udp = nil
		l.mu.Unlock()
		close(l.done)
		if s != nil {
			s.retire()
		}
		released := make(chan struct{})
		go func() {
			defer close(released)
			l.loops.Wait()
			closeDevice()
			l.tunMu.Lock()
			defer l.tunMu.Unlock()
			l.tun.free()
			l.tun = nil
		}()
		select {
		case <-released:
		case <-time.After(stopTimeout):
			slog.Warn("data plane loops did not exit")
		}
	})
}

func (l *link) timerLoop() {
	buf := make([]byte, 2048)
	transmit := func(r wgResult) {
		if r.op != opNetwork {
			return
		}
		if err := l.send(buf[:r.size]); err != nil && l.running.Load() {
			slog.Warn("WireGuard send failed", "err", err)
		}
	}
	transmit(l.tun.forceHandshake(buf))
	var lastForced time.Time
	ticker := time.NewTicker(tickEvery)
	defer ticker.Stop()
	for {
		select {
		case <-l.done:
			return
		case <-ticker.C:
		}
		r := l.tun.tick(buf)
		// boringtun gives up after 90s without a handshake; keep trying, as the Bridge never initiates.
		if r.op == opError && r.size == errExpired && time.Since(lastForced) > 5*time.Second {
			lastForced = time.Now()
			r = l.tun.forceHandshake(buf)
		}
		transmit(r)
	}
}
