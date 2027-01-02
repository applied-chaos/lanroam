//go:build unix

package macos

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// fakeTunnel's freed is deliberately unguarded: a call racing free is a data race, as it is in the C library.
type fakeTunnel struct {
	t     *testing.T
	freed bool

	mu         sync.Mutex
	handshakes int
	tickResult wgResult
}

func (f *fakeTunnel) use() {
	if f.freed {
		f.t.Error("tunnel used after free")
	}
}

func (f *fakeTunnel) encrypt(src, dst []byte) wgResult {
	f.use()
	return wgResult{opNetwork, copy(dst, src)}
}

func (f *fakeTunnel) decrypt(src, dst []byte) wgResult { return f.encrypt(src, dst) }

func (f *fakeTunnel) tick([]byte) wgResult {
	f.use()
	return f.tickResult
}

func (f *fakeTunnel) forceHandshake(dst []byte) wgResult {
	f.use()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handshakes++
	return wgResult{opNetwork, copy(dst, "handshake")}
}

func (f *fakeTunnel) secondsSinceHandshake() int64 {
	f.use()
	return 3
}

func (f *fakeTunnel) free() {
	f.use()
	f.freed = true
}

func (f *fakeTunnel) forced() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.handshakes
}

// dialler records every socket it opens by its local port, which tells it from a later one with the same number.
type dialler struct {
	mu     sync.Mutex
	opened []dialled
}

type dialled struct{ fd, port int }

func (d *dialler) dial(ep netip.AddrPort, _ int) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: int(ep.Port()), Addr: ep.Addr().As4()}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.opened = append(d.opened, dialled{fd, localPort(fd)})
	return fd, nil
}

func localPort(fd int) int {
	if sa, err := unix.Getsockname(fd); err == nil {
		if in4, ok := sa.(*unix.SockaddrInet4); ok {
			return in4.Port
		}
	}
	return 0
}

func (d dialled) open() bool { return localPort(d.fd) == d.port }

func (d *dialler) all() []dialled {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.opened)
}

func testLink(t *testing.T) (*link, *fakeTunnel, *dialler, *net.UDPConn) {
	t.Helper()
	bridge, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bridge.Close() })
	tun, d := &fakeTunnel{t: t}, &dialler{}
	l := newLink(PlaneConfig{
		Endpoint: bridge.LocalAddr().(*net.UDPAddr).AddrPort(),
		Local:    netip.MustParseAddr("100.96.0.2"), Remote: netip.MustParseAddr("100.96.0.1"),
	}, tun, d.dial)
	if err := l.Reconnect(); err != nil {
		t.Fatal(err)
	}
	return l, tun, d, bridge
}

func start(t *testing.T, l *link, loops ...func()) {
	t.Helper()
	if err := l.start(loops...); err != nil {
		t.Fatal(err)
	}
}

func TestReconnectKeepsTheOldSocketUntilItsReaderLetsGo(t *testing.T) {
	l, _, d, _ := testLink(t)
	start(t, l)
	defer l.stop(func() {})
	held := l.socket()
	woken := make(chan struct{})
	go func() {
		defer close(woken)
		_, _, _ = unix.Recvfrom(held.fd, make([]byte, 16), 0)
	}()
	if err := l.Reconnect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-woken:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader is still blocked on the replaced socket")
	}
	opened := d.all()
	if !opened[0].open() {
		t.Fatal("the replaced socket closed under its reader")
	}
	held.release()
	if opened[0].open() {
		t.Fatal("the replaced socket outlived its last user")
	}
	if !opened[1].open() {
		t.Fatal("the current socket is closed")
	}
}

func TestReconnectForcesAHandshakeOnlyWhileRunning(t *testing.T) {
	l, tun, _, bridge := testLink(t)
	if err := l.Reconnect(); err != nil {
		t.Fatal(err)
	}
	if n := tun.forced(); n != 0 {
		t.Fatalf("%d handshakes before start", n)
	}
	start(t, l)
	if err := l.Reconnect(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = bridge.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := bridge.ReadFromUDP(buf); err != nil || string(buf[:n]) != "handshake" {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
	l.stop(func() {})
}

func TestAStoppedLinkRefusesWork(t *testing.T) {
	l, tun, d, _ := testLink(t)
	start(t, l)
	if age, ok := l.HandshakeAge(); !ok || age != 3*time.Second {
		t.Fatalf("handshake age %v, %v", age, ok)
	}
	closes := 0
	for range 2 {
		l.stop(func() { closes++ })
	}
	if !tun.freed || closes != 1 {
		t.Fatalf("freed %v, device closed %d times", tun.freed, closes)
	}
	if _, ok := l.HandshakeAge(); ok {
		t.Error("handshake age after stop")
	}
	if l.SourceAddressStale() {
		t.Error("stale source address after stop")
	}
	if _, err := l.Ping(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("ping: %v", err)
	}
	if err := l.Reconnect(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("reconnect: %v", err)
	}
	if err := l.start(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("start: %v", err)
	}
	for _, s := range d.all() {
		if s.open() {
			t.Errorf("socket %d left open", s.fd)
		}
	}
}

func TestPingEndsWithItsReply(t *testing.T) {
	l, _, _, bridge := testLink(t)
	start(t, l)
	defer l.stop(func() {})
	go func() {
		buf := make([]byte, 2048)
		if n, _, err := bridge.ReadFromUDP(buf); err == nil {
			l.pings.Take(vxlan.EchoReply(buf[:n], l.cfg.Local, l.cfg.Remote))
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := l.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestStopRacesHealthChecks(t *testing.T) {
	for range 50 {
		l, tun, d, _ := testLink(t)
		reader := func() {
			buf := make([]byte, 64)
			for {
				s := l.socket()
				if s == nil {
					return
				}
				_, _, _ = unix.Recvfrom(s.fd, buf, 0)
				s.release()
			}
		}
		start(t, l, l.timerLoop, reader)
		ctx, cancel := context.WithCancel(t.Context())
		var callers sync.WaitGroup
		for _, call := range []func(){
			func() { _ = l.Reconnect() },
			func() { _, _ = l.HandshakeAge() },
			func() { _ = l.SourceAddressStale() },
			func() {
				pctx, done := context.WithTimeout(ctx, time.Millisecond)
				defer done()
				_, _ = l.Ping(pctx)
			},
		} {
			for range 2 {
				callers.Go(func() {
					for ctx.Err() == nil {
						call()
					}
				})
			}
		}
		time.Sleep(time.Millisecond)
		l.stop(func() {})
		if !tun.freed {
			t.Error("tunnel not freed")
		}
		cancel()
		callers.Wait()
		for _, s := range d.all() {
			if s.open() {
				t.Errorf("socket %d left open", s.fd)
			}
		}
	}
}

func TestStopFreesNothingUnderAStuckLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tun, release := &fakeTunnel{t: t}, make(chan struct{})
		l := newLink(PlaneConfig{}, tun, nil)
		start(t, l, func() { <-release })
		closed := false
		l.stop(func() { closed = true })
		if tun.freed || closed {
			t.Fatalf("freed %v, device closed %v while a loop still runs", tun.freed, closed)
		}
		close(release)
		synctest.Wait()
		if !tun.freed || !closed {
			t.Fatalf("freed %v, device closed %v after the loop ended", tun.freed, closed)
		}
	})
}

func TestTimerLoopEndsAtOnceAndRetriesAnExpiredSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tun := &fakeTunnel{t: t, tickResult: wgResult{opError, errExpired}}
		l := newLink(PlaneConfig{}, tun, nil)
		start(t, l, l.timerLoop)
		time.Sleep(11*time.Second + time.Millisecond)
		if n := tun.forced(); n != 4 {
			t.Errorf("%d handshakes in 11s, want the first, one on expiry and two retries", n)
		}
		before := time.Now()
		l.stop(func() {})
		if d := time.Since(before); d != 0 {
			t.Errorf("stop waited %v for the timer", d)
		}
	})
}
