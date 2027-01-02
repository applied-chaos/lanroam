package windows_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/vxlan"
	"github.com/applied-chaos/lanroam/internal/windows"
)

// port is an in-memory TAP adapter.
type port struct {
	in, out chan []byte
	fail    chan error
	closed  chan struct{}
	once    sync.Once
	mu      sync.Mutex
	links   []bool
}

func newPort() *port {
	return &port{in: make(chan []byte, 8), out: make(chan []byte, 64), fail: make(chan error, 1), closed: make(chan struct{})}
}

func (p *port) Read(b []byte) (int, error) {
	select {
	case f := <-p.in:
		return copy(b, f), nil
	case err := <-p.fail:
		return 0, err
	case <-p.closed:
		return 0, os.ErrClosed
	}
}
func (p *port) Write(b []byte) (int, error) {
	select {
	case p.out <- bytes.Clone(b):
		return len(b), nil
	case <-p.closed:
		return 0, os.ErrClosed
	}
}
func (p *port) SetLink(up bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.links = append(p.links, up)
	return nil
}
func (p *port) Close() error { p.once.Do(func() { close(p.closed) }); return nil }

// bridge is a WireGuard peer that sees the inner packets.
type bridge struct {
	tun *tuntest.ChannelTUN
	key state.Key
	at  netip.AddrPort
}

func newBridge(t *testing.T, peer, psk state.Key, bind conn.Bind) *bridge {
	t.Helper()
	priv := state.Key{9: 7}
	b := &bridge{tun: tuntest.NewChannelTUN(), key: public(t, priv)}
	dev := device.NewDevice(b.tun.TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\npreshared_key=%s\nallowed_ip=100.96.0.2/32\n",
		hex.EncodeToString(priv[:]), hex.EncodeToString(peer[:]), hex.EncodeToString(psk[:]))); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	conf, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var listen uint16
	for _, l := range bytes.Split([]byte(conf), []byte{'\n'}) {
		_, _ = fmt.Sscanf(string(l), "listen_port=%d", &listen)
	}
	b.at = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), listen)
	return b
}

func public(t *testing.T, k state.Key) (p state.Key) {
	t.Helper()
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(p[:], priv.PublicKey().Bytes())
	return p
}

var (
	ourMAC   = vxlan.MAC("dev-1")
	lanMAC   = net.HardwareAddr{2, 0, 0, 0, 0, 9}
	local    = netip.MustParseAddr("100.96.0.2")
	remote   = netip.MustParseAddr("100.96.0.1")
	allNodes = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}
)

func frame(dst, src net.HardwareAddr, typ uint16, payload []byte) []byte {
	f := binary.BigEndian.AppendUint16(append(slices.Clone(dst), src...), typ)
	return append(f, payload...)
}

func encap(f []byte) []byte {
	p := make([]byte, vxlan.InnerHeaderLen, vxlan.InnerHeaderLen+len(f))
	vxlan.WriteInnerHeaders(p, remote, local, len(f))
	return append(p, f...)
}

func startPlane(t *testing.T) (windows.Plane, *port, *bridge) {
	t.Helper()
	return startPlaneOver(t, conn.NewDefaultBind(), conn.NewDefaultBind())
}

func startPlaneOver(t *testing.T, ours, bridges conn.Bind) (windows.Plane, *port, *bridge) {
	t.Helper()
	priv, psk := state.Key{5: 5}, state.Key{3}
	br := newBridge(t, public(t, priv), psk, bridges)
	pt := newPort()
	pl, err := windows.NewPlaneOn(windows.PlaneConfig{
		Endpoint: br.at, Local: local, Remote: remote, PrivateKey: priv, PeerPublicKey: br.key, PresharedKey: psk, Keepalive: 25, MTU: 1420, MAC: ourMAC,
	}, pt, ours, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pl.Stop)
	if err := pl.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "handshake", func() bool { _, ok := pl.HandshakeAge(); return ok })
	return pl, pt, br
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("no %s within 5s", what)
}

func recv(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-ch:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("nothing arrived within 5s")
		return nil
	}
}

func TestPlaneCarriesFramesBothWays(t *testing.T) {
	pl, pt, br := startPlane(t)
	up := frame(lanMAC, ourMAC, 0x0800, bytes.Repeat([]byte{0xaa}, 1370))
	pt.in <- frame(lanMAC, ourMAC, 0x0800, make([]byte, 1371)) // over the MTU: dropped
	pt.in <- up
	got := recv(t, br.tun.Inbound)
	if f, ok := vxlan.InnerFrame(got, local, lanMAC); !ok || !bytes.Equal(f, up) {
		t.Fatalf("the Bridge got %d bytes, ok=%v", len(f), ok)
	}
	down := frame(ourMAC, lanMAC, 0x0800, bytes.Repeat([]byte{0xbb}, 1370))
	br.tun.Outbound <- encap(frame(allNodes, ourMAC, 0x0806, make([]byte, 46))) // our own broadcast, flooded back
	br.tun.Outbound <- encap(down)
	if f := recv(t, pt.out); !bytes.Equal(f, down) {
		t.Fatalf("the adapter got %d bytes from %s", len(f), net.HardwareAddr(f[6:12]))
	}
	eventually(t, "counters", func() bool { rx, tx := pl.Stats(); return rx == uint64(len(down)) && tx == uint64(len(up)) })
}

// numbered is a frame whose whole body repeats its number, so that damage shows.
func numbered(dst, src net.HardwareAddr, i int) []byte {
	return frame(dst, src, 0x0800, bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 600))
}

// checkBurst reads numbered frames until it has all of them, in order and undamaged.
func checkBurst(total int, next func() ([]byte, error)) error {
	for want := range total {
		f, err := next()
		if err != nil {
			return fmt.Errorf("frame %d of %d: %w", want, total, err)
		}
		if len(f) != 14+1200 || !bytes.Equal(f[14:], bytes.Repeat(f[14:16], 600)) {
			return fmt.Errorf("frame %d arrived damaged", want)
		}
		if i := int(f[14]) | int(f[15])<<8; i != want {
			return fmt.Errorf("frame %d arrived in place of frame %d", i, want)
		}
	}
	return nil
}

func TestPlaneKeepsBurstsIntactBothWays(t *testing.T) {
	ours, bridges := newWires()
	_, pt, br := startPlaneOver(t, ours, bridges)
	// The Bridge can only send once it has heard from us with the new keys. Until then WireGuard keeps just a few packets.
	pt.in <- numbered(lanMAC, ourMAC, 0)
	recv(t, br.tun.Inbound)

	const total = 5000
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute) // only a hang takes this long
	defer cancel()
	take := func(ch <-chan []byte) ([]byte, error) {
		select {
		case b := <-ch:
			return b, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	send := func(ch chan<- []byte, packet func(i int) []byte) {
		for i := range total {
			select {
			case ch <- packet(i):
			case <-ctx.Done():
				return
			}
		}
	}
	go send(pt.in, func(i int) []byte { return numbered(lanMAC, ourMAC, i) })
	go send(br.tun.Outbound, func(i int) []byte { return encap(numbered(ourMAC, lanMAC, i)) })
	down := make(chan error, 1)
	go func() { down <- checkBurst(total, func() ([]byte, error) { return take(pt.out) }) }()
	if err := checkBurst(total, func() ([]byte, error) {
		p, err := take(br.tun.Inbound)
		f, _ := vxlan.InnerFrame(p, local, lanMAC)
		return f, err
	}); err != nil {
		t.Errorf("to the Bridge: %v", err)
	}
	if err := <-down; err != nil {
		t.Errorf("from the Bridge: %v", err)
	}
}

func TestPlaneAnswersTheBridgesPing(t *testing.T) {
	_, _, br := startPlane(t)
	ping := tuntest.Ping(local, remote)
	br.tun.Outbound <- ping
	got := recv(t, br.tun.Inbound)
	if got[9] != 1 || got[20] != 0 || !bytes.Equal(got[12:16], local.AsSlice()) {
		t.Fatalf("reply % x", got)
	}
}

func TestPlanePingsTheBridge(t *testing.T) {
	pl, _, br := startPlane(t)
	go func() {
		req := recv(t, br.tun.Inbound)
		if reply := vxlan.EchoReply(req, local, remote); reply != nil {
			br.tun.Outbound <- reply
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rtt, err := pl.Ping(ctx)
	if err != nil || rtt < 0 || rtt > time.Second {
		t.Fatalf("ping rtt=%v err=%v", rtt, err)
	}
	tctx, tcancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer tcancel()
	if _, err := pl.Ping(tctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded without reply, got %v", err)
	}
}

// advert is a router advertisement for prefix, a /64.
func advert(from netip.Addr, lifetime uint16, prefix string) []byte {
	option := []byte{3, 4, 64, 0xc0, 0, 0, 0x1c, 0x20, 0, 0, 7, 8, 0, 0, 0, 0}
	option = append(option, netip.MustParseAddr(prefix).AsSlice()...)
	ra := make([]byte, 16)
	ra[0] = 134
	binary.BigEndian.PutUint16(ra[6:], lifetime)
	ra = append(ra, option...)
	ip := make([]byte, 40)
	ip[0], ip[5], ip[6], ip[7] = 0x60, byte(len(ra)), 58, 255
	copy(ip[8:], from.AsSlice())
	copy(ip[24:], netip.MustParseAddr("ff02::1").AsSlice())
	return encap(frame(allNodes, lanMAC, 0x86dd, append(ip, ra...)))
}

func TestPlaneFollowsRouterAdvertisements(t *testing.T) {
	pl, pt, br := startPlane(t)
	const homePrefix = "2001:db8:5:1::"
	ours := netip.MustParseAddr("2001:db8:5:1::20")
	is := func(want string) func() bool {
		return func() bool {
			r, ok := pl.Router6(ours)
			return ok == (want != "") && (want == "" || r == netip.MustParseAddr(want))
		}
	}
	one, two := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::2")
	send := func(b []byte) { br.tun.Outbound <- b; recv(t, pt.out) }
	send(advert(netip.MustParseAddr("2001:db8::1"), 1800, homePrefix))
	send(advert(two, 0, homePrefix))
	send(advert(two, 1800, "fd00:7::"))
	if !is("")() {
		t.Fatal("took a router that is not one, or not ours")
	}
	send(advert(one, 1800, homePrefix))
	eventually(t, "router", is("fe80::1"))
	send(advert(two, 1800, homePrefix))
	if !is("fe80::1")() {
		t.Error("a second router displaced the first")
	}
	send(advert(one, 0, homePrefix))
	eventually(t, "the router that is left", is("fe80::2"))
	send(advert(two, 0, homePrefix))
	eventually(t, "withdrawal", is(""))
}

func TestPlaneReportsALostAdapterAndStops(t *testing.T) {
	pl, pt, _ := startPlane(t)
	gone := errors.New("device gone")
	pt.fail <- gone
	eventually(t, "failure", func() bool { return errors.Is(pl.Err(), gone) })
	if _, ok := pl.HandshakeAge(); !ok {
		t.Error("the tunnel should outlive the adapter until the session is rebuilt")
	}
	pl.Stop()
	pl.Stop()
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if !slices.Equal(pt.links, []bool{false}) {
		t.Errorf("link changes %v", pt.links)
	}
}
