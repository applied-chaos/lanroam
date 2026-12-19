package bridge

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Beacons go to a local group address, flooded like any unknown multicast: bridges drop 01:80:C2:00:00:0X, and
// group_fwd_mask cannot pass 00 to 02, so a beacon there would never come back round a loop.
const (
	BeaconInterval  = time.Second
	beaconEtherType = 0x88b5
	beaconLen       = 60
	// Paused sites hear nothing from each other; up to loopHold of jitter makes one resume first and keep the other paused.
	loopHold = 3 * time.Second
)

var (
	beaconDst   = net.HardwareAddr{0x03, 0x6c, 0x72, 0x6c, 0x67, 0x00}
	beaconMagic = []byte("LRLG\x01")
)

// beaconFrame carries the sender's WireGuard public key as its ID. The source MAC is made up from the ID: a port's own
// address coming back through a loop makes the kernel log "own address as source address" for every frame.
func beaconFrame(id wgtypes.Key) []byte {
	f := make([]byte, beaconLen)
	copy(f, beaconDst)
	f[6] = 0x02
	copy(f[7:12], id[:5])
	binary.BigEndian.PutUint16(f[12:], beaconEtherType)
	copy(f[14:], beaconMagic)
	copy(f[14+len(beaconMagic):], id[:])
	return f
}

func parseBeacon(f []byte) (wgtypes.Key, bool) {
	body := 14 + len(beaconMagic)
	if len(f) < body+len(wgtypes.Key{}) || !bytes.Equal(f[:6], beaconDst) ||
		binary.BigEndian.Uint16(f[12:]) != beaconEtherType || !bytes.Equal(f[14:body], beaconMagic) {
		return wgtypes.Key{}, false
	}
	return wgtypes.Key(f[body : body+len(wgtypes.Key{})]), true
}

// loopState is a Remote bridge's pause: on at the first beacon heard on the LAN, off once none has been heard for the
// hold plus jitter.
type loopState struct {
	hold    time.Duration
	jitter  func() time.Duration
	paused  bool
	release time.Time
}

func newLoopState() loopState {
	return loopState{hold: loopHold, jitter: func() time.Duration { return rand.N(loopHold) }}
}

// heard reports whether this beacon starts a pause.
func (s *loopState) heard(now time.Time) bool {
	s.release = now.Add(s.hold + s.jitter())
	started := !s.paused
	s.paused = true
	return started
}

// tick reports whether the pause ended.
func (s *loopState) tick(now time.Time) bool {
	if s.paused && !now.Before(s.release) {
		s.paused = false
		return true
	}
	return false
}

// LoopGuard: only a Remote bridge pauses. Every loop crosses some Remote bridge's only tunnel port, while the Bridge
// cannot tell which of its ports closed the loop.
type LoopGuard struct {
	hostBridge, dataDir string
	id                  wgtypes.Key
	log                 *slog.Logger
	detected            atomic.Bool
	changed             chan struct{}
}

// NewLoopGuard reads the node's role from the cached desired state in dataDir.
func NewLoopGuard(hostBridge, dataDir string, id wgtypes.Key, log *slog.Logger) *LoopGuard {
	return &LoopGuard{hostBridge: hostBridge, dataDir: dataDir, id: id, log: log, changed: make(chan struct{}, 1)}
}

func (g *LoopGuard) Detected() bool { return g.detected.Load() }

// Changed fires after Detected flips, so a status frame can go out at once.
func (g *LoopGuard) Changed() <-chan struct{} { return g.changed }

func (g *LoopGuard) set(v bool) {
	if g.detected.Swap(v) != v {
		select {
		case g.changed <- struct{}{}:
		default:
		}
	}
}

func (g *LoopGuard) remote() bool {
	d, err := LoadCachedDesired(g.dataDir)
	return err == nil && d.Role() == RoleRemoteBridge
}
