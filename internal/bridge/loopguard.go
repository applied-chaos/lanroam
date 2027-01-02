package bridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	BeaconInterval  = 250 * time.Millisecond
	beaconEtherType = 0x88b5
	// Paused sites hear nothing from each other; up to loopHold of jitter makes one resume first and keep the other paused.
	loopHold = 3 * time.Second
	// listenFor is several beacons long, so losing one does not hide a loop.
	listenFor = 4 * BeaconInterval
	// tunnelDownAfter leaves time for a Bridge to restart without cutting its Remote bridges off.
	tunnelDownAfter = 10 * time.Second
	noBeaconsAfter  = 10 * time.Second
	// beaconMaxSkew is how far a beacon's timestamp may be from the receiver's clock, which bounds replay.
	beaconMaxSkew   = 5 * time.Second
	beaconMACLen    = 16
	beaconSignedEnd = ethHeaderLen + beaconMagicLen + beaconKeyLen + beaconVNILen + beaconTimeLen
	beaconLen       = beaconSignedEnd + beaconMACLen
	beaconRejectLog = time.Minute
)

type rateLimit struct {
	every   time.Duration
	last    time.Time
	skipped int
}

func (r *rateLimit) allow(now time.Time) (ok bool, skipped int) {
	if !r.last.IsZero() && now.Sub(r.last) < r.every {
		r.skipped++
		return false, 0
	}
	skipped, r.skipped, r.last = r.skipped, 0, now
	return true, skipped
}

// LoopGuard: only a Remote bridge pauses. Every loop crosses some Remote bridge's only tunnel port, while the Bridge
// cannot tell which of its ports closed the loop.
type LoopGuard struct {
	hostBridge       string
	privateKey       wgtypes.Key
	senderKey        wgtypes.Key
	log              *slog.Logger
	remote, detected atomic.Bool
	roleKnown        atomic.Bool
	changed          chan struct{}
	mu               sync.Mutex
	looped           map[int]bool // the Bridge's tunnels by VNI that brought its own beacon back to its LAN
	peers            map[int]beaconPeer
}

func NewLoopGuard(hostBridge string, privateKey wgtypes.Key, log *slog.Logger) *LoopGuard {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &LoopGuard{hostBridge: hostBridge, privateKey: privateKey, senderKey: privateKey.PublicKey(), log: log, changed: make(chan struct{}, 1)}
}

// SetPeers tells the guard which nodes sit at the far end of each tunnel port, by VNI. Beacons are only sent into
// and only trusted from those.
func (g *LoopGuard) SetPeers(d Desired) {
	peers := map[int]beaconPeer{}
	for _, p := range d.Peers {
		if p.Link == nil {
			continue
		}
		secret, err := beaconSecret(g.privateKey, p.Key)
		if err != nil {
			g.log.Warn("loop guard: no shared secret with a peer; its beacons are ignored", "peer", p.Key.String(), "err", err)
			continue
		}
		peers[p.Link.portVNI()] = beaconPeer{p.Key, secret}
	}
	g.mu.Lock()
	g.peers = peers
	g.mu.Unlock()
}

// SetRole lets the guard start setting port states; until then it leaves them as it found them.
func (g *LoopGuard) SetRole(r Role) {
	g.remote.Store(r == RoleRemoteBridge)
	g.roleKnown.Store(true)
}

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
	remote   bool
	tunnels  []tunnelPort
	lan      map[int]bool
	up       []int  // LAN ports with a link
	received uint64 // packets the tunnels have brought in
	// deafWhenPaused: a paused port carries no beacons either, so listening on it would prove nothing.
	deafWhenPaused bool
}

func (v loopView) hasTunnel(ifindex int) bool {
	return slices.ContainsFunc(v.tunnels, func(t tunnelPort) bool { return t.index == ifindex })
}

// checksFirst: only a Remote bridge closes its tunnel, and only where beacons still cross a closed port.
func (v loopView) checksFirst() bool { return v.remote && !v.deafWhenPaused }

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
	fwd := forwardedSincePause{}
	var check loopCheck
	rejects := rateLimit{every: beaconRejectLog}
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(next) {
			next = now.Add(BeaconInterval)
			v, err := io.view()
			if err == nil {
				view = v
			}
			view.remote = g.remote.Load()
			if st.tick(now) {
				g.log.Info("loop cleared")
				check.loopEnded(now)
			}
			switch {
			case err != nil: // an old view cannot show that a new LAN port needs checking, so the check waits
				g.log.Warn("loop guard: reading the host bridge failed", "err", err)
			case view.checksFirst():
				check.tick(view, now)
			default:
				check = loopCheck{phase: checked}
			}
			g.set(st.paused && view.remote)
			g.enforce(io, view, st.paused || check.phase != checked, fwd)
			g.tickTunnelLoops(tunnelLoops, now)
			for _, p := range view.tunnels {
				frame, ok := g.beaconFrame(p.vni, now)
				if !ok {
					continue
				}
				if err := io.send(p, frame); err != nil {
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
		fromTunnel := view.hasTunnel(ifindex)
		if !view.lan[ifindex] && !fromTunnel {
			continue
		}
		b, ok := parseBeacon(buf[:n])
		if !ok {
			continue
		}
		if err := g.verify(b, time.Now()); err != nil {
			if fromTunnel {
				continue
			}
			if ok, skipped := rejects.allow(time.Now()); ok {
				g.log.Warn("ignoring a loop guard beacon that did not authenticate", "err", err, "claimed_sender", b.sender.String(), "lan_ifindex", ifindex, "also_ignored", skipped)
			}
			continue
		}
		switch {
		case fromTunnel:
			if view.checksFirst() && b.sender != g.senderKey {
				check.heardFarEnd(time.Now())
				g.enforce(io, view, st.paused || check.phase != checked, fwd)
			}
		case view.remote && b.sender != g.senderKey:
			// The Bridge's beacons flood out of a Remote bridge's LAN, so a LAN host can replay one; only its own count.
			g.log.Debug("ignoring another node's beacon on the LAN", "beacon_from", b.sender.String(), "lan_ifindex", ifindex)
		case view.remote:
			if st.heard(time.Now()) {
				g.log.Warn("loop detected: pausing forwarding on the tunnel until it clears", "beacon_from", b.sender.String(), "lan_ifindex", ifindex)
				g.set(true)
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
	ended := false
	for vni, s := range loops {
		if s.tick(now) {
			delete(loops, vni)
			ended = true
			g.log.Info("loop cleared through a Remote bridge's tunnel", "port", PortName(vni))
		}
	}
	if ended {
		g.publishTunnelLoops(loops)
	}
}

func (g *LoopGuard) publishTunnelLoops(loops map[int]*loopState) {
	vnis := map[int]bool{}
	for vni := range loops {
		vnis[vni] = true
	}
	g.setLooped(vnis)
}

func (g *LoopGuard) enforce(io loopIO, v loopView, closed bool, fwd forwardedSincePause) {
	if !g.roleKnown.Load() {
		return
	}
	closed = closed && v.remote
	if closed {
		clear(fwd)
	}
	for _, t := range v.tunnels {
		if closed || !fwd[t.index] {
			fwd[t.index] = g.setPortState(io, t, !closed) && !closed
		}
	}
}

func (g *LoopGuard) setPortState(io loopIO, t tunnelPort, forwarding bool) bool {
	err := io.setPortState(t, forwarding)
	if err != nil {
		g.log.Error("loop guard: setting the tunnel port state failed", "port", t.name, "err", err)
	}
	return err == nil
}
