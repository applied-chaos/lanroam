//go:build darwin && cgo

package macos

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

func keypair(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// testPSK is 32 bytes of 0x07.
const testPSK = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="

func TestWGTunnelRejectsBadKey(t *testing.T) {
	if _, err := newWGTunnel("nope", "nope", testPSK, 0); err == nil {
		t.Fatal("accepted a bad key")
	}
}

func bpfRecord(frame []byte) []byte {
	hdrlen := bpfHdrMin
	rec := make([]byte, (hdrlen+len(frame)+3)&^3)
	binary.NativeEndian.PutUint32(rec[bpfCapLenOff:], uint32(len(frame)))
	binary.NativeEndian.PutUint16(rec[bpfHdrLenOff:], uint16(hdrlen))
	copy(rec[hdrlen:], frame)
	return rec
}

func TestWalkBPF(t *testing.T) {
	f1, f2, big := bytes.Repeat([]byte{1}, 61), bytes.Repeat([]byte{2}, 14), bytes.Repeat([]byte{3}, 500)
	buf := append(append(bpfRecord(f1), bpfRecord(big)...), bpfRecord(f2)...)
	var got [][]byte
	walkBPF(buf, 100, func(f []byte) { got = append(got, bytes.Clone(f)) })
	if len(got) != 2 || !bytes.Equal(got[0], f1) || !bytes.Equal(got[1], f2) {
		t.Fatalf("got %d frames: %x", len(got), got)
	}
	got = nil
	walkBPF(buf[:len(buf)-5], 100, func(f []byte) { got = append(got, f) })
	if len(got) != 1 {
		t.Fatalf("truncated buffer should stop at the torn record, got %d", len(got))
	}
}

// Needs root for feth and BPF: LANROAM_E2E=1 sudo go test ./internal/macos -run Plane
func TestPlaneEncapsulatesFrames(t *testing.T) {
	if os.Getenv("LANROAM_E2E") != "1" || os.Geteuid() != 0 {
		t.Skip("set LANROAM_E2E=1 and run as root")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("/sbin/ifconfig", args...).CombinedOutput(); err != nil {
			t.Fatalf("ifconfig %v: %v: %s", args, err, out)
		}
	}
	for _, n := range []string{"feth190", "feth191"} {
		_ = exec.Command("/sbin/ifconfig", n, "destroy").Run()
		run(n, "create")
		defer func() { _ = exec.Command("/sbin/ifconfig", n, "destroy").Run() }()
	}
	run("feth190", "peer", "feth191")
	run("feth190", "up")
	run("feth191", "up")

	skP, pkP := keypair(t)
	skB, pkB := keypair(t)
	bridge, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bridge.Close() }()
	bt, err := newWGTunnel(skB, pkP, testPSK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer bt.free()

	local, remote := netip.MustParseAddr("100.96.0.2"), netip.MustParseAddr("100.96.0.1")
	p, err := NewPlane(PlaneConfig{
		FrameInterface: "feth191", Endpoint: bridge.LocalAddr().(*net.UDPAddr).AddrPort(), Local: local, Remote: remote,
		PrivateKey: skP, PeerPublicKey: pkB, PresharedKey: testPSK, Keepalive: 25,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	tx, _, err := openBPF("feth190")
	if err != nil {
		t.Fatal(err)
	}
	frame := append(bytes.Repeat([]byte{0xff}, 6), append([]byte{2, 0, 0, 0, 0, 1, 0x08, 0x06}, bytes.Repeat([]byte{7}, 40)...)...)
	_ = bridge.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf, plain := make([]byte, 2048), make([]byte, 2048)
	for range 10 {
		if _, err := unix.Write(tx, frame); err != nil {
			t.Fatal(err)
		}
		n, addr, err := bridge.ReadFromUDP(buf)
		if err != nil {
			age, ok := p.HandshakeAge()
			rx, txb := p.Stats()
			t.Fatalf("no datagram from plane: %v (handshake %v %v, rx %d tx %d)", err, age, ok, rx, txb)
		}
		r := bt.decrypt(buf[:n], plain)
		for r.op == opNetwork {
			_, _ = bridge.WriteToUDP(plain[:r.size], addr)
			r = bt.decrypt(nil, plain)
		}
		if r.op == opTunnelV4 {
			if got, ok := vxlan.InnerFrame(plain[:r.size], local, nil); ok && bytes.Equal(got, frame) {
				return
			}
		}
	}
	t.Fatal("the Bridge never received the VXLAN frame")
}

func TestDialUDPUsesTheEndpointsFamily(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		lo := map[string]net.IP{"udp4": net.IPv4(127, 0, 0, 1), "udp6": net.IPv6loopback}[network]
		l, err := net.ListenUDP(network, &net.UDPAddr{IP: lo})
		if err != nil {
			t.Skipf("%s loopback unavailable: %v", network, err)
		}
		defer func() { _ = l.Close() }()
		fd, err := dialUDP(l.LocalAddr().(*net.UDPAddr).AddrPort(), 0)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if got := sourceOf(fd); got != netip.AddrFrom16([16]byte(lo.To16())).Unmap() {
			t.Errorf("%s: source %v", network, got)
		}
		if _, err := unix.Write(fd, []byte("x")); err != nil {
			t.Errorf("%s: write: %v", network, err)
		}
		_ = unix.Close(fd)
	}
}

func TestAFreedTunnelRefusesCalls(t *testing.T) {
	priv, _ := keypair(t)
	_, pub := keypair(t)
	tun, err := newWGTunnel(priv, pub, testPSK, 0)
	if err != nil {
		t.Fatal(err)
	}
	tun.free()
	tun.free()
	buf := make([]byte, 2048)
	for name, r := range map[string]wgResult{
		"encrypt": tun.encrypt(buf[:20], buf), "decrypt": tun.decrypt(nil, buf), "tick": tun.tick(buf), "handshake": tun.forceHandshake(buf),
	} {
		if r.op != opError {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if s := tun.secondsSinceHandshake(); s != -1 {
		t.Errorf("handshake %ds ago", s)
	}
}

func TestIoctlReportsFailureByReturnValue(t *testing.T) {
	const fionread = 0x4004667f // from <sys/filio.h>
	if err := ioctl(-1, fionread, nil); err != unix.EBADF {
		t.Errorf("bad descriptor: %v", err)
	}
	fds := make([]int, 2)
	if err := unix.Pipe(fds); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = unix.Close(fds[0]), unix.Close(fds[1]) }()
	var n int32
	if err := ioctl(fds[0], fionread, unsafe.Pointer(&n)); err != nil {
		t.Errorf("good descriptor: %v", err)
	}
}

func TestBatchReceivesDatagrams(t *testing.T) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	fd, err := dialUDP(l.LocalAddr().(*net.UDPAddr).AddrPort(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err := unix.Write(fd, []byte("x")); err != nil {
		t.Fatal(err)
	}
	_, addr, err := l.ReadFromUDP(make([]byte, 1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBatch(4, 32)
	if err != nil {
		t.Fatal(err)
	}
	defer b.free()
	for _, size := range []int{5, 32, 100} {
		if _, err := l.WriteToUDP(make([]byte, size), addr); err != nil {
			t.Fatal(err)
		}
		if n, err := b.receive(fd); n != 1 || b.lengths[0] != min(size, 32) {
			t.Errorf("%d bytes: %d datagrams, length %d, %v", size, n, b.lengths[0], err)
		}
	}
}

func TestPlanePingsTheBridge(t *testing.T) {
	skP, pkP := keypair(t)
	skB, pkB := keypair(t)
	bridge, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bridge.Close() }()
	bt, err := newWGTunnel(skB, pkP, testPSK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer bt.free()
	pt, err := newWGTunnel(skP, pkB, testPSK, 0)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := netip.MustParseAddr("100.96.0.2"), netip.MustParseAddr("100.96.0.1")
	p := &plane{bpf: -1, link: newLink(
		PlaneConfig{Endpoint: bridge.LocalAddr().(*net.UDPAddr).AddrPort(), Local: local, Remote: remote}, pt, dialUDP,
	)}
	if err := p.Reconnect(); err != nil {
		pt.free()
		t.Fatal(err)
	}
	packets, err := newBatch(batchSize, slotSize)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.start(func() { defer packets.free(); p.packetLoop(packets) }, p.timerLoop); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	stopBridge := make(chan struct{})
	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		buf, plain, out := make([]byte, 2048), make([]byte, 2048), make([]byte, 2048)
		for {
			_ = bridge.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, addr, err := bridge.ReadFromUDP(buf)
			if err != nil {
				select {
				case <-stopBridge:
					return
				default:
					continue
				}
			}
			r := bt.decrypt(buf[:n], plain)
			for r.op == opNetwork {
				_, _ = bridge.WriteToUDP(plain[:r.size], addr)
				r = bt.decrypt(nil, plain)
			}
			if r.op == opTunnelV4 {
				if reply := vxlan.EchoReply(plain[:r.size], local, remote); reply != nil {
					if e := bt.encrypt(reply, out); e.op == opNetwork {
						_, _ = bridge.WriteToUDP(out[:e.size], addr)
					}
				}
			}
		}
	}()
	defer func() { close(stopBridge); <-bridgeDone }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := p.HandshakeAge(); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("handshake never completed")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rtt, err := p.Ping(ctx)
	if err != nil || rtt < 0 || rtt > time.Second {
		t.Fatalf("ping rtt=%v err=%v", rtt, err)
	}
}
