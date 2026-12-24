package windows

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// PlaneConfig describes one VXLAN-over-WireGuard session to the Bridge.
type PlaneConfig struct {
	Adapter       string         // GUID of the TAP adapter
	Endpoint      netip.AddrPort // Bridge WireGuard endpoint
	Local, Remote netip.Addr     // VTEP addresses: this Device and the Bridge
	PrivateKey    state.Key
	PeerPublicKey state.Key
	PresharedKey  state.Key
	Keepalive     uint16           // seconds
	MTU           int              // of the WireGuard tunnel
	MAC           net.HardwareAddr // the adapter's, so the plane drops its own frames coming back
}

// Plane moves frames between the TAP adapter and the Bridge.
type Plane interface {
	// Start launches the packet loops and sends the first handshake. The adapter's link stays down.
	Start() error
	// Stop takes the link down, ends the loops and closes the adapter. It is safe to call more than once.
	Stop()
	// SetLink plugs or unplugs the adapter's virtual cable; plugging it in starts Windows' DHCP client.
	SetLink(up bool) error
	// Rebind holds the UDP socket to a physical interface and starts a new handshake.
	Rebind(ifIndex uint32) error
	// HandshakeAge is the time since the last WireGuard handshake; false if none has completed.
	HandshakeAge() (time.Duration, bool)
	// Router6 is the LAN's IPv6 default router, from its router advertisements.
	Router6() (netip.Addr, bool)
	// Stats are frame bytes delivered to the adapter (rx) and sent to the Bridge (tx).
	Stats() (rx, tx uint64)
	// Ping sends one ICMP echo to the Bridge's VTEP address through WireGuard and returns the round-trip time.
	Ping(ctx context.Context) (time.Duration, error)
	// Err is why the adapter stopped delivering frames, or nil.
	Err() error
}

// FramePort is an open TAP adapter. Read and Write move whole Ethernet frames; Close ends a Read in progress.
type FramePort interface {
	Read(frame []byte) (int, error)
	Write(frame []byte) (int, error)
	SetLink(up bool) error
	Close() error
}

const (
	frameRoom  = 2048
	queueDepth = 256
	batchSize  = 32
	pingID     = 0x4c52
)

type packet struct {
	buf []byte
	n   int
}

type plane struct {
	cfg  PlaneConfig
	port FramePort
	bind conn.Bind
	log  *slog.Logger
	dev  *device.Device

	events  chan tun.Event
	out     chan packet // inner packets for WireGuard
	free    sync.Pool
	done    chan struct{}
	closed  sync.Once
	stopped sync.Once
	reader  sync.WaitGroup

	rx, tx  atomic.Uint64
	failure atomic.Pointer[error]
	router  atomic.Pointer[router6]

	pingMu  sync.Mutex
	pingSeq uint16
	pings   map[uint16]chan struct{}
}

type router6 struct {
	addr    netip.Addr
	expires time.Time
}

// NewPlaneOn returns a Plane over an open adapter and a UDP bind. It owns port from here on.
func NewPlaneOn(cfg PlaneConfig, port FramePort, bind conn.Bind, log *slog.Logger) (Plane, error) {
	if !cfg.Local.Is4() || !cfg.Remote.Is4() {
		_ = port.Close()
		return nil, errors.New("the VXLAN tunnel addresses must be IPv4")
	}
	if log == nil {
		log = slog.Default()
	}
	return &plane{
		cfg: cfg, port: port, bind: bind, log: log,
		events: make(chan tun.Event, 1), out: make(chan packet, queueDepth), done: make(chan struct{}),
		free:  sync.Pool{New: func() any { b := make([]byte, frameRoom); return &b }},
		pings: map[uint16]chan struct{}{},
	}, nil
}

func (p *plane) Start() error {
	p.dev = device.NewDevice((*innerTun)(p), p.bind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(f string, a ...any) { p.log.Error("wireguard", "detail", fmt.Sprintf(f, a...)) }})
	if err := p.dev.IpcSet(fmt.Sprintf(
		"private_key=%s\nreplace_peers=true\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=%d\n",
		hex.EncodeToString(p.cfg.PrivateKey[:]), hex.EncodeToString(p.cfg.PeerPublicKey[:]), hex.EncodeToString(p.cfg.PresharedKey[:]),
		p.cfg.Endpoint, p.cfg.Remote, p.cfg.Keepalive)); err != nil {
		return fmt.Errorf("configure WireGuard: %w", err)
	}
	if err := p.dev.Up(); err != nil {
		return fmt.Errorf("start WireGuard: %w", err)
	}
	p.reader.Go(p.readFrames)
	return p.handshake()
}

func (p *plane) handshake() error {
	peer := p.dev.LookupPeer(device.NoisePublicKey(p.cfg.PeerPublicKey))
	if peer == nil {
		return errors.New("WireGuard lost its peer")
	}
	return peer.SendHandshakeInitiation(false)
}

func (p *plane) Stop() {
	p.stopped.Do(func() {
		_ = p.port.SetLink(false)
		if p.dev != nil {
			p.dev.Close()
		}
		_ = (*innerTun)(p).Close()
		p.reader.Wait()
	})
}

func (p *plane) SetLink(up bool) error { return p.port.SetLink(up) }

func (p *plane) Rebind(ifIndex uint32) error {
	if b, ok := p.bind.(conn.BindSocketToInterface); ok {
		var err error
		if p.cfg.Endpoint.Addr().Unmap().Is4() {
			err = b.BindSocketToInterface4(ifIndex, false)
		} else {
			err = b.BindSocketToInterface6(ifIndex, false)
		}
		if err != nil {
			return fmt.Errorf("bind the WireGuard socket to interface %d: %w", ifIndex, err)
		}
	}
	// The Bridge learns our new address from the next packet; a handshake also renews keys that expired in sleep.
	if err := p.handshake(); err != nil {
		p.log.Warn("WireGuard handshake initiation failed", "err", err)
	}
	return nil
}

func (p *plane) HandshakeAge() (time.Duration, bool) {
	s, err := p.dev.IpcGet()
	if err != nil {
		return 0, false
	}
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, "last_handshake_time_sec="); ok {
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				return max(0, time.Since(time.Unix(sec, 0))), true
			}
		}
	}
	return 0, false
}

func (p *plane) Router6() (netip.Addr, bool) {
	r := p.router.Load()
	if r == nil || time.Now().After(r.expires) {
		return netip.Addr{}, false
	}
	return r.addr, true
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
	buf := *p.free.Get().(*[]byte)
	n := copy(buf, req)
	start := time.Now()
	select {
	case p.out <- packet{buf, n}:
	case <-ctx.Done():
		p.free.Put(&buf)
		return 0, ctx.Err()
	case <-p.done:
		p.free.Put(&buf)
		return 0, os.ErrClosed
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

func (p *plane) Err() error {
	if e := p.failure.Load(); e != nil {
		return *e
	}
	return nil
}

// readFrames queues the adapter's frames for WireGuard, each behind room for its VXLAN headers.
func (p *plane) readFrames() {
	for {
		b := *p.free.Get().(*[]byte)
		n, err := p.port.Read(b[vxlan.InnerHeaderLen:])
		select {
		case <-p.done:
			return
		default:
		}
		if err != nil {
			p.log.Error("read from network adapter failed", "err", err)
			p.failure.Store(&err)
			return
		}
		if n == 0 || vxlan.InnerHeaderLen+n > p.cfg.MTU {
			p.free.Put(&b)
			continue
		}
		vxlan.WriteInnerHeaders(b, p.cfg.Local, p.cfg.Remote, n)
		p.tx.Add(uint64(n))
		select {
		case p.out <- packet{b, vxlan.InnerHeaderLen + n}:
		case <-p.done:
			return
		}
	}
}

func (p *plane) deliver(inner []byte) {
	frame, ok := vxlan.InnerFrame(inner, p.cfg.Remote, p.cfg.MAC)
	if !ok {
		if seq, ok := vxlan.EchoReplySeq(inner, p.cfg.Remote, p.cfg.Local, pingID); ok {
			p.pingMu.Lock()
			if ch := p.pings[seq]; ch != nil {
				delete(p.pings, seq)
				close(ch)
			}
			p.pingMu.Unlock()
		} else if reply := vxlan.EchoReply(inner, p.cfg.Remote, p.cfg.Local); reply != nil && len(reply) <= frameRoom {
			select {
			case p.out <- packet{append(make([]byte, 0, frameRoom), reply...)[:frameRoom], len(reply)}:
			default:
			}
		}
		return
	}
	p.noteRouter(frame)
	if n, err := p.port.Write(frame); err == nil {
		p.rx.Add(uint64(n))
	}
}

// noteRouter follows the LAN's IPv6 router advertisements. Our adapter ignores the default routes in them, so Windows
// does not keep the router anywhere we could read it.
func (p *plane) noteRouter(f []byte) {
	const ethIPv6 = 14 + 40
	if len(f) < ethIPv6+16 || f[12] != 0x86 || f[13] != 0xdd || f[14+6] != 58 {
		return
	}
	life, ok := plan.RouterAdvertLifetime(f[ethIPv6:], int(f[14+7]))
	src := netip.AddrFrom16([16]byte(f[14+8:]))
	if !ok || !src.IsLinkLocalUnicast() {
		return
	}
	cur := p.router.Load()
	if life == 0 {
		if cur != nil && cur.addr == src {
			p.router.CompareAndSwap(cur, nil)
		}
		return
	}
	// A second router does not displace one that still advertises.
	if cur == nil || cur.addr == src || time.Now().After(cur.expires) {
		p.router.Store(&router6{src, time.Now().Add(life)})
	}
}

// innerTun is the plane as wireguard-go's layer 3 device.
type innerTun plane

func (t *innerTun) File() *os.File           { return nil }
func (t *innerTun) MTU() (int, error)        { return t.cfg.MTU, nil }
func (t *innerTun) Name() (string, error)    { return "lanroam", nil }
func (t *innerTun) Events() <-chan tun.Event { return t.events }
func (t *innerTun) BatchSize() int           { return batchSize }

func (t *innerTun) Close() error {
	var err error
	t.closed.Do(func() {
		close(t.done)
		close(t.events)
		err = t.port.Close()
	})
	return err
}

// Read never returns an adapter's error: wireguard-go would shut itself down. Err reports it instead.
func (t *innerTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var first packet
	select {
	case first = <-t.out:
	case <-t.done:
		return 0, os.ErrClosed
	}
	n := 0
	for pk, ok := first, true; ok; {
		sizes[n] = copy(bufs[n][offset:], pk.buf[:pk.n])
		buf := pk.buf // the pool must not point at pk, which the next packet goes into
		t.free.Put(&buf)
		if n++; n == len(bufs) {
			break
		}
		select {
		case pk = <-t.out:
		default:
			ok = false
		}
	}
	return n, nil
}

func (t *innerTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		(*plane)(t).deliver(b[offset:])
	}
	return len(bufs), nil
}
