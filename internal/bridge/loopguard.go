package bridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	BeaconInterval  = 250 * time.Millisecond
	beaconEtherType = 0x88b5
	beaconLen       = 60
	// Paused sites hear nothing from each other; up to loopHold of jitter makes one resume first and keep the other paused.
	loopHold = 3 * time.Second
)

var (
	// Beacons go to a local group address, flooded like any unknown multicast: bridges drop 01:80:C2:00:00:0X, and
	// group_fwd_mask cannot pass 00 to 02, so a beacon there would never come back round a loop.
	beaconDst   = net.HardwareAddr{0x03, 0x6c, 0x72, 0x6c, 0x67, 0x00}
	beaconMagic = []byte("LRLG\x01")
)

// A port's own address coming back through a loop makes the kernel log "own address as source address" per frame.
func beaconFrame(senderKey wgtypes.Key, vni int) []byte {
	f := make([]byte, beaconLen)
	copy(f, beaconDst)
	f[6] = 0x02
	copy(f[7:12], senderKey[:5])
	binary.BigEndian.PutUint16(f[12:], beaconEtherType)
	copy(f[14:], beaconMagic)
	body := 14 + len(beaconMagic)
	copy(f[body:], senderKey[:])
	binary.BigEndian.PutUint32(f[body+len(senderKey):], uint32(vni))
	return f
}

// beacon is who sent a beacon and the tunnel it was sent into.
type beacon struct {
	sender wgtypes.Key
	vni    int
}

func parseBeacon(f []byte) (beacon, bool) {
	body := 14 + len(beaconMagic)
	keyEnd := body + len(wgtypes.Key{})
	if len(f) < keyEnd+4 || !bytes.Equal(f[:6], beaconDst) ||
		binary.BigEndian.Uint16(f[12:]) != beaconEtherType || !bytes.Equal(f[14:body], beaconMagic) {
		return beacon{}, false
	}
	return beacon{wgtypes.Key(f[body:keyEnd]), int(binary.BigEndian.Uint32(f[keyEnd:]))}, true
}

type loopState struct {
	hold    time.Duration
	jitter  func() time.Duration
	paused  bool
	release time.Time
}

func newLoopState() loopState {
	return loopState{hold: loopHold, jitter: func() time.Duration { return rand.N(loopHold) }}
}

func (s *loopState) heard(now time.Time) (started bool) {
	s.release = now.Add(s.hold + s.jitter())
	started = !s.paused
	s.paused = true
	return started
}

func (s *loopState) tick(now time.Time) (ended bool) {
	ended = s.paused && !now.Before(s.release)
	if ended {
		s.paused = false
	}
	return ended
}

// LoopGuard: only a Remote bridge pauses. Every loop crosses some Remote bridge's only tunnel port, while the Bridge
// cannot tell which of its ports closed the loop.
type LoopGuard struct {
	hostBridge       string
	senderKey        wgtypes.Key
	log              *slog.Logger
	remote, detected atomic.Bool
	changed          chan struct{}
	mu               sync.Mutex
	looped           map[int]bool // the Bridge's tunnels by VNI that brought its own beacon back to its LAN
}

func NewLoopGuard(hostBridge string, senderKey wgtypes.Key, log *slog.Logger) *LoopGuard {
	return &LoopGuard{hostBridge: hostBridge, senderKey: senderKey, log: log, changed: make(chan struct{}, 1)}
}

func (g *LoopGuard) SetRole(r Role) { g.remote.Store(r == RoleRemoteBridge) }

func (g *LoopGuard) Detected() bool { return g.detected.Load() }

// Changed fires after Detected flips, so a status frame can go out at once.
func (g *LoopGuard) Changed() <-chan struct{} { return g.changed }

// LoopedTunnels is the Bridge's report: Remote bridge ports, by VNI, its own beacons came back through.
func (g *LoopGuard) LoopedTunnels() map[int]bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return maps.Clone(g.looped)
}

func (g *LoopGuard) set(v bool) {
	if g.detected.Swap(v) != v {
		g.signal()
	}
}

func (g *LoopGuard) setLooped(vnis map[int]bool) {
	g.mu.Lock()
	same := maps.Equal(g.looped, vnis)
	g.looped = maps.Clone(vnis)
	g.mu.Unlock()
	if !same {
		g.signal()
	}
}

func (g *LoopGuard) signal() {
	select {
	case g.changed <- struct{}{}:
	default:
	}
}

// Supervise runs the loop guard. If it cannot run, a plain Bridge carries on without it; a Remote bridge, whose only
// protection against a loop it is, stops with the error, now or once it takes the role.
func (g *LoopGuard) Supervise(ctx context.Context) error {
	return g.supervise(ctx, g.Run, BeaconInterval)
}

func (g *LoopGuard) supervise(ctx context.Context, run func(context.Context) error, every time.Duration) error {
	err := run(ctx)
	if err == nil || ctx.Err() != nil {
		return nil
	}
	err = fmt.Errorf("a Remote bridge needs the loop guard: %w", err)
	if !g.remote.Load() {
		g.log.Warn("loop guard not running; carrying on as a Bridge", "err", err)
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for !g.remote.Load() {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
	return err
}

type tunnelPort struct {
	name       string
	index, vni int
}

type loopView struct {
	remote  bool
	tunnels []tunnelPort
	lan     map[int]bool
}

type forwardedSincePause map[int]bool

var errLoopRecvTimeout = errors.New("loop guard: no frame yet")

// loopIO is the loop guard's view of the host bridge; recv returns errLoopRecvTimeout when nothing arrives in time,
// and only frames that came in on a port, never ones sent from this host.
type loopIO interface {
	view() (loopView, error)
	send(p tunnelPort, frame []byte) error
	recv(buf []byte) (n, ifindex int, err error)
	setPortState(p tunnelPort, forwarding bool) error
}

func (g *LoopGuard) run(ctx context.Context, io loopIO) error {
	st, buf := newLoopState(), make([]byte, 256)
	tunnelLoops := map[int]*loopState{}
	var view loopView
	var next time.Time
	var err error
	fwd := forwardedSincePause{}
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(next) {
			next = now.Add(BeaconInterval)
			if view, err = io.view(); err != nil {
				g.log.Warn("loop guard: reading the host bridge failed", "err", err)
			}
			view.remote = g.remote.Load()
			if st.tick(now) {
				g.log.Info("loop cleared: resuming forwarding on the tunnel")
			}
			g.enforce(io, view, st.paused, fwd)
			g.tickTunnelLoops(tunnelLoops, now)
			for _, p := range view.tunnels {
				if err := io.send(p, beaconFrame(g.senderKey, p.vni)); err != nil {
					g.log.Warn("loop guard: sending a beacon failed", "port", p.name, "err", err)
				}
			}
		}
		n, ifindex, err := io.recv(buf)
		if errors.Is(err, errLoopRecvTimeout) {
			continue
		} else if err != nil {
			return fmt.Errorf("loop guard: %w", err)
		}
		if !view.lan[ifindex] {
			continue
		}
		b, ok := parseBeacon(buf[:n])
		switch {
		case !ok:
		case view.remote:
			if st.heard(time.Now()) {
				g.log.Warn("loop detected: pausing forwarding on the tunnel until it clears", "beacon_from", b.sender.String(), "lan_ifindex", ifindex)
				g.enforce(io, view, true, fwd)
			}
		case b.sender == g.senderKey:
			s := tunnelLoops[b.vni]
			if s == nil {
				ns := newLoopState()
				s = &ns
				tunnelLoops[b.vni] = s
			}
			if s.heard(time.Now()) {
				g.log.Warn("loop detected through a Remote bridge's tunnel", "port", PortName(b.vni), "lan_ifindex", ifindex)
				g.publishTunnelLoops(tunnelLoops)
			}
		}
	}
	return nil
}

func (g *LoopGuard) tickTunnelLoops(loops map[int]*loopState, now time.Time) {
	for vni, s := range loops {
		if s.tick(now) {
			delete(loops, vni)
			g.log.Info("loop cleared through a Remote bridge's tunnel", "port", PortName(vni))
		}
	}
	g.publishTunnelLoops(loops)
}

func (g *LoopGuard) publishTunnelLoops(loops map[int]*loopState) {
	vnis := map[int]bool{}
	for vni := range loops {
		vnis[vni] = true
	}
	g.setLooped(vnis)
}

func (g *LoopGuard) enforce(io loopIO, v loopView, paused bool, fwd forwardedSincePause) {
	paused = paused && v.remote
	if paused {
		clear(fwd)
	}
	for _, t := range v.tunnels {
		switch {
		case paused:
			g.setPortState(io, t, false)
		case !fwd[t.index]:
			fwd[t.index] = true
			g.setPortState(io, t, true)
		}
	}
	g.set(paused)
}

func (g *LoopGuard) setPortState(io loopIO, t tunnelPort, forwarding bool) {
	if err := io.setPortState(t, forwarding); err != nil {
		g.log.Error("loop guard: setting the tunnel port state failed", "port", t.name, "err", err)
	}
}
