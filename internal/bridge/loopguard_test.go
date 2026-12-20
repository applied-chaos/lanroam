package bridge

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func genKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// guardPair is a Bridge's and a Remote bridge's guard, each told the other's key for VNI 1001.
func guardPair(t *testing.T) (home, remote *LoopGuard, homeKey, remoteKey wgtypes.Key) {
	t.Helper()
	homeKey, remoteKey = genKey(t), genKey(t)
	home = NewLoopGuard("br0", homeKey, slog.New(slog.DiscardHandler))
	remote = NewLoopGuard("br0", remoteKey, slog.New(slog.DiscardHandler))
	home.SetPeers(Desired{Peers: []Peer{{Key: remoteKey.PublicKey(), Link: RemoteBridgeLink{VNI: 1001}}}})
	remote.SetPeers(Desired{Remote: &RemoteBridge{}, Peers: []Peer{{Key: homeKey.PublicKey(), Link: BridgeLink{VNI: 1001}}}})
	return
}

func TestBeaconCarriesItsSendersID(t *testing.T) {
	home, remote, homeKey, _ := guardPair(t)
	now := time.Unix(1000, 0)
	f, ok := home.beaconFrame(1001, now)
	if !ok || f[0]&0x03 != 0x03 || len(f) < 60 {
		t.Fatalf("not a minimum-size frame to a locally administered group address: % x", f[:6])
	}
	b, ok := parseBeacon(f)
	if !ok || b.sender != homeKey.PublicKey() || b.vni != 1001 {
		t.Fatalf("parse = %+v %v", b, ok)
	}
	if err := remote.verify(b, now); err != nil {
		t.Fatalf("a beacon from the Bridge: %v", err)
	}
	for name, mutate := range map[string]func([]byte){
		"other destination": func(b []byte) { b[0] = 0x01 },
		"other EtherType":   func(b []byte) { b[13] = 0x00 },
		"other magic":       func(b []byte) { b[14] = 'X' },
	} {
		g := append([]byte(nil), f...)
		mutate(g)
		if _, ok := parseBeacon(g); ok {
			t.Errorf("%s parsed as a beacon", name)
		}
	}
	if _, ok := parseBeacon(f[:50]); ok {
		t.Error("a truncated frame parsed as a beacon")
	}
}

func TestBeaconsOnlyAuthenticateForKnownNodes(t *testing.T) {
	home, remote, homeKey, remoteKey := guardPair(t)
	now := time.Unix(1000, 0)
	frameOf := func(g *LoopGuard, vni int, at time.Time) []byte {
		f, ok := g.beaconFrame(vni, at)
		if !ok {
			t.Fatal("no beacon")
		}
		return f
	}
	parse := func(f []byte) beacon {
		b, ok := parseBeacon(f)
		if !ok {
			t.Fatal("unparseable")
		}
		return b
	}
	good := frameOf(home, 1001, now)

	if err := remote.verify(parse(frameOf(remote, 1001, now)), now); err != nil {
		t.Errorf("a Remote bridge's own beacon: %v", err)
	}
	if err := home.verify(parse(frameOf(remote, 1001, now)), now); err != nil {
		t.Errorf("a Remote bridge's beacon at the Bridge: %v", err)
	}
	if err := home.verify(parse(frameOf(home, 1001, now)), now); err != nil {
		t.Errorf("the Bridge's own beacon: %v", err)
	}

	// a node without the keys can name any sender and VNI but cannot MAC it
	attackerGuard := NewLoopGuard("br0", genKey(t), nil)
	attackerGuard.SetPeers(Desired{Peers: []Peer{
		{Key: homeKey.PublicKey(), Link: RemoteBridgeLink{VNI: 1001}},
		{Key: remoteKey.PublicKey(), Link: RemoteBridgeLink{VNI: 1002}},
	}})
	mutated := func(at int) []byte { f := append([]byte(nil), good...); f[at] ^= 1; return f }
	claimingTheBridge := frameOf(attackerGuard, 1001, now)
	hk := homeKey.PublicKey()
	copy(claimingTheBridge[19:], hk[:])
	cases := map[string][]byte{
		"zero MAC":            append(append([]byte(nil), good[:len(good)-beaconMACLen]...), make([]byte, beaconMACLen)...),
		"flipped MAC":         mutated(len(good) - 1),
		"altered VNI":         mutated(19 + 32 + 3),
		"altered time":        mutated(19 + 32 + 4 + 7),
		"unknown sender":      frameOf(attackerGuard, 1001, now),
		"claiming the Bridge": claimingTheBridge,
		"older than the skew": frameOf(home, 1001, now.Add(-beaconMaxSkew-time.Second)),
		"newer than the skew": frameOf(home, 1001, now.Add(beaconMaxSkew+time.Second)),
	}
	for name, f := range cases {
		if err := remote.verify(parse(f), now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := remote.verify(parse(good), now.Add(beaconMaxSkew-time.Second)); err != nil {
		t.Errorf("a beacon within the clock skew: %v", err)
	}
}

func TestBeaconRejectsAreLoggedOncePerInterval(t *testing.T) {
	r := rateLimit{every: time.Minute}
	t0 := time.Unix(1000, 0)
	if ok, skipped := r.allow(t0); !ok || skipped != 0 {
		t.Fatal("first reject not logged")
	}
	for i := range 3 {
		if ok, _ := r.allow(t0.Add(time.Duration(i+1) * time.Second)); ok {
			t.Fatal("logged inside the interval")
		}
	}
	if ok, skipped := r.allow(t0.Add(time.Minute)); !ok || skipped != 3 {
		t.Fatalf("after the interval: %v, %d skipped", ok, skipped)
	}
}

func TestLoopPauseHoldsUntilBeaconsStop(t *testing.T) {
	jitter := time.Second
	s := loopState{hold: 3 * time.Second, jitter: func() time.Duration { return jitter }}
	t0 := time.Unix(1000, 0)
	if s.tick(t0) || s.paused {
		t.Fatal("paused before hearing anything")
	}
	if !s.heard(t0) || s.heard(t0.Add(time.Second)) {
		t.Fatal("only the first beacon starts a pause")
	}
	if s.tick(t0.Add(4*time.Second)) || !s.paused {
		t.Fatal("resumed before hold plus jitter after the last beacon")
	}
	if !s.tick(t0.Add(5*time.Second)) || s.paused {
		t.Fatal("still paused after hold plus jitter without a beacon")
	}
	if s.tick(t0.Add(6 * time.Second)) {
		t.Fatal("resumed twice")
	}
}

func TestLoopGuardReportsOnlyChanges(t *testing.T) {
	g := NewLoopGuard("br0", wgtypes.Key{1}, nil)
	g.set(false)
	select {
	case <-g.Changed():
		t.Fatal("changed without a change")
	default:
	}
	g.set(true)
	g.set(true)
	<-g.Changed()
	select {
	case <-g.Changed():
		t.Fatal("one change reported twice")
	default:
	}
	if !g.Detected() {
		t.Fatal("not detected")
	}
}

func TestStatusCarriesTheLoop(t *testing.T) {
	g := NewLoopGuard("br0", wgtypes.Key{1}, nil)
	s := NewSyncer(SyncConfig{Kernel: NewFake(), Loop: g})
	if s.status().LoopDetected {
		t.Fatal("loop reported before one was heard")
	}
	g.set(true)
	if !s.status().LoopDetected {
		t.Fatal("status misses the loop")
	}
	if NewSyncer(SyncConfig{Kernel: NewFake()}).status().LoopDetected {
		t.Fatal("no guard reported a loop")
	}
}

func TestSyncerTellsTheGuardItsRole(t *testing.T) {
	g := NewLoopGuard("br0", wgtypes.Key{1}, nil)
	s := NewSyncer(SyncConfig{Kernel: NewFake(), DataDir: t.TempDir(), Loop: g})
	s.reconcile(Desired{Remote: &RemoteBridge{}}, "test")
	if !g.remote.Load() {
		t.Fatal("guard not told it is a Remote bridge")
	}
	s.reconcile(Desired{}, "test")
	if g.remote.Load() {
		t.Fatal("guard still a Remote bridge after becoming the Bridge")
	}
}

func TestBridgeStatusNamesTheRemoteBridgeALoopCameBackThrough(t *testing.T) {
	g := NewLoopGuard("br0", wgtypes.Key{1}, nil)
	remoteKey, deviceKey := wgtypes.Key{1}, wgtypes.Key{2}
	k := NewFake()
	s := NewSyncer(SyncConfig{Kernel: k, DataDir: t.TempDir(), Loop: g})
	s.reconcile(Desired{Subnet: netip.MustParsePrefix("10.200.0.0/24"), MTU: 1420, Keepalive: 25, Peers: []Peer{
		{Key: remoteKey, Address: netip.MustParseAddr("10.200.0.9"), Link: RemoteBridgeLink{VNI: 1001}},
		{Key: deviceKey, Address: netip.MustParseAddr("10.200.0.2")},
	}}, "test")
	g.setLooped(map[int]bool{1001: true})
	got := map[string]bool{}
	for _, p := range s.status().Peers {
		got[p.PublicKey] = p.LoopDetected
	}
	if !got[remoteKey.String()] || got[deviceKey.String()] {
		t.Fatalf("peer loops %v", got)
	}
}

func TestLoopGuardFailureStopsOnlyARemoteBridge(t *testing.T) {
	broken := func(context.Context) error { return errors.New("no CAP_NET_RAW") }
	g := NewLoopGuard("br0", wgtypes.Key{1}, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.supervise(ctx, broken, time.Millisecond) }()
	select {
	case err := <-done:
		t.Fatalf("a plain Bridge stopped: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	g.SetRole(RoleRemoteBridge)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "Remote bridge needs the loop guard") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("a Remote bridge carried on without its loop guard")
	}
	cancel()

	g = NewLoopGuard("br0", wgtypes.Key{1}, slog.New(slog.DiscardHandler))
	g.SetRole(RoleRemoteBridge)
	if err := g.supervise(context.Background(), broken, time.Millisecond); err == nil {
		t.Fatal("a Remote bridge started without its loop guard")
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := NewLoopGuard("br0", wgtypes.Key{1}, slog.New(slog.DiscardHandler)).supervise(ctx, broken, time.Millisecond); err != nil {
		t.Fatalf("shutdown reported %v", err)
	}
}
