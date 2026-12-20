package bridge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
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

const beaconKeyLabel = "lanroam loop guard beacon v2"

const (
	BeaconInterval  = 250 * time.Millisecond
	beaconEtherType = 0x88b5
	// Paused sites hear nothing from each other; up to loopHold of jitter makes one resume first and keep the other paused.
	loopHold = 3 * time.Second
	// beaconMaxSkew is how far a beacon's timestamp may be from the receiver's clock, which bounds replay.
	beaconMaxSkew = 5 * time.Second
	beaconMACLen  = 16
	// frame: Ethernet header, magic, sender key, VNI, Unix milliseconds, MAC over everything from the magic on.
	beaconSignedEnd = 14 + 5 + 32 + 4 + 8
	beaconLen       = beaconSignedEnd + beaconMACLen
	beaconRejectLog = time.Minute
)

var (
	// Beacons go to a local group address, flooded like any unknown multicast: bridges drop 01:80:C2:00:00:0X, and
	// group_fwd_mask cannot pass 00 to 02, so a beacon there would never come back round a loop.
	beaconDst   = net.HardwareAddr{0x03, 0x6c, 0x72, 0x6c, 0x67, 0x00}
	beaconMagic = []byte("LRLG\x02")
)

// beaconSecret is the MAC key for a tunnel: HKDF of the X25519 secret two WireGuard keys share, which only the two
// nodes can compute, so a MAC under it proves the sender holds one of the two private keys.
func beaconSecret(self, peer wgtypes.Key) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(self[:])
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, shared, nil, beaconKeyLabel, sha256.Size)
}

func beaconMAC(secret, signed []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(signed)
	return m.Sum(nil)[:beaconMACLen]
}

// A port's own address coming back through a loop makes the kernel log "own address as source address" per frame.
func beaconFrame(sender wgtypes.Key, secret []byte, vni int, now time.Time) []byte {
	f := make([]byte, beaconLen)
	copy(f, beaconDst)
	f[6] = 0x02
	copy(f[7:12], sender[:5])
	binary.BigEndian.PutUint16(f[12:], beaconEtherType)
	body := copy(f[14:], beaconMagic) + 14
	body += copy(f[body:], sender[:])
	binary.BigEndian.PutUint32(f[body:], uint32(vni))
	binary.BigEndian.PutUint64(f[body+4:], uint64(now.UnixMilli()))
	copy(f[beaconSignedEnd:], beaconMAC(secret, f[14:beaconSignedEnd]))
	return f
}

// beacon is a parsed beacon frame, not yet authenticated: who claims to have sent it, the tunnel it names and when.
type beacon struct {
	sender wgtypes.Key
	vni    int
	at     time.Time
	signed []byte
	mac    []byte
}

func parseBeacon(f []byte) (beacon, bool) {
	body := 14 + len(beaconMagic)
	if len(f) < beaconLen || !bytes.Equal(f[:6], beaconDst) ||
		binary.BigEndian.Uint16(f[12:]) != beaconEtherType || !bytes.Equal(f[14:body], beaconMagic) {
		return beacon{}, false
	}
	keyEnd := body + len(wgtypes.Key{})
	return beacon{
		sender: wgtypes.Key(f[body:keyEnd]),
		vni:    int(binary.BigEndian.Uint32(f[keyEnd:])),
		at:     time.UnixMilli(int64(binary.BigEndian.Uint64(f[keyEnd+4:]))),
		signed: f[14:beaconSignedEnd],
		mac:    f[beaconSignedEnd:beaconLen],
	}, true
}

// beaconPeer is the node on the other end of one tunnel and the secret shared with it.
type beaconPeer struct {
	key    wgtypes.Key
	secret []byte
}

// rateLimit lets one event through per interval and counts those it held back.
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
	privateKey       wgtypes.Key
	senderKey        wgtypes.Key
	log              *slog.Logger
	remote, detected atomic.Bool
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

// beaconFrame is this node's beacon for the tunnel with that VNI; false if no peer is known there.
func (g *LoopGuard) beaconFrame(vni int, now time.Time) ([]byte, bool) {
	g.mu.Lock()
	p, ok := g.peers[vni]
	g.mu.Unlock()
	if !ok {
		return nil, false
	}
	return beaconFrame(g.senderKey, p.secret, vni, now), true
}

var (
	errBeaconUnknownSender = errors.New("sender is not this tunnel's peer or this node")
	errBeaconBadMAC        = errors.New("MAC does not verify")
	errBeaconStale         = errors.New("timestamp outside the allowed clock skew")
)

// verify accepts a beacon only from this node or the far end of the tunnel it names, MACed under the secret the two
// share and stamped within beaconMaxSkew.
func (g *LoopGuard) verify(b beacon, now time.Time) error {
	g.mu.Lock()
	p, ok := g.peers[b.vni]
	g.mu.Unlock()
	if !ok || (b.sender != g.senderKey && b.sender != p.key) {
		return errBeaconUnknownSender
	}
	if !hmac.Equal(b.mac, beaconMAC(p.secret, b.signed)) {
		return errBeaconBadMAC
	}
	if d := now.Sub(b.at); d > beaconMaxSkew || d < -beaconMaxSkew {
		return errBeaconStale
	}
	return nil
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
	rejects := rateLimit{every: beaconRejectLog}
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
		if !view.lan[ifindex] {
			continue
		}
		b, ok := parseBeacon(buf[:n])
		if !ok {
			continue
		}
		if err := g.verify(b, time.Now()); err != nil {
			if ok, skipped := rejects.allow(time.Now()); ok {
				g.log.Warn("ignoring a loop guard beacon that did not authenticate", "err", err, "claimed_sender", b.sender.String(), "lan_ifindex", ifindex, "also_ignored", skipped)
			}
			continue
		}
		switch {
		case view.remote && b.sender != g.senderKey:
			// The Bridge's beacons flood out of a Remote bridge's LAN, so a LAN host can replay one; only its own count.
			g.log.Debug("ignoring another node's beacon on the LAN", "beacon_from", b.sender.String(), "lan_ifindex", ifindex)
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
