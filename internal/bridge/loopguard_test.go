package bridge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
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

const testVNI = 1001

func guardPair(t *testing.T) (home, remote *LoopGuard, homeKey, remoteKey wgtypes.Key) {
	t.Helper()
	homeKey, remoteKey = genKey(t), genKey(t)
	home = NewLoopGuard("br0", homeKey, slog.New(slog.DiscardHandler))
	remote = NewLoopGuard("br0", remoteKey, slog.New(slog.DiscardHandler))
	home.SetPeers(Desired{Peers: []Peer{{Key: remoteKey.PublicKey(), Link: RemoteBridgeLink{VNI: testVNI}}}})
	remote.SetPeers(Desired{Remote: &RemoteBridge{}, Peers: []Peer{{Key: homeKey.PublicKey(), Link: BridgeLink{VNI: testVNI}}}})
	return
}

func TestBeaconCarriesItsSendersID(t *testing.T) {
	home, remote, homeKey, _ := guardPair(t)
	now := time.Unix(1000, 0)
	f, ok := home.beaconFrame(testVNI, now)
	if !ok || f[0]&0x03 != 0x03 || len(f) < 60 {
		t.Fatalf("not a minimum-size frame to a locally administered group address: % x", f[:6])
	}
	b, ok := parseBeacon(f)
	if !ok || b.sender != homeKey.PublicKey() || b.vni != testVNI {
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
	parse := func(f []byte) unverifiedBeacon {
		b, ok := parseBeacon(f)
		if !ok {
			t.Fatal("unparseable")
		}
		return b
	}
	good := frameOf(home, testVNI, now)

	if err := remote.verify(parse(frameOf(remote, testVNI, now)), now); err != nil {
		t.Errorf("a Remote bridge's own beacon: %v", err)
	}
	if err := home.verify(parse(frameOf(remote, testVNI, now)), now); err != nil {
		t.Errorf("a Remote bridge's beacon at the Bridge: %v", err)
	}
	if err := home.verify(parse(frameOf(home, testVNI, now)), now); err != nil {
		t.Errorf("the Bridge's own beacon: %v", err)
	}

	t.Run("unkeyed node cannot MAC", func(t *testing.T) {
		attackerGuard := NewLoopGuard("br0", genKey(t), nil)
		attackerGuard.SetPeers(Desired{Peers: []Peer{
			{Key: homeKey.PublicKey(), Link: RemoteBridgeLink{VNI: testVNI}},
			{Key: remoteKey.PublicKey(), Link: RemoteBridgeLink{VNI: 1002}},
		}})
		mutated := func(at int) []byte { f := append([]byte(nil), good...); f[at] ^= 1; return f }
		claimingTheBridge := frameOf(attackerGuard, testVNI, now)
		hk := homeKey.PublicKey()
		copy(claimingTheBridge[19:], hk[:])
		cases := map[string][]byte{
			"zero MAC":            append(append([]byte(nil), good[:len(good)-beaconMACLen]...), make([]byte, beaconMACLen)...),
			"flipped MAC":         mutated(len(good) - 1),
			"altered VNI":         mutated(19 + 32 + 3),
			"altered time":        mutated(19 + 32 + 4 + 7),
			"unknown sender":      frameOf(attackerGuard, testVNI, now),
			"claiming the Bridge": claimingTheBridge,
			"older than the skew": frameOf(home, testVNI, now.Add(-beaconMaxSkew-time.Second)),
			"newer than the skew": frameOf(home, testVNI, now.Add(beaconMaxSkew+time.Second)),
		}
		for name, f := range cases {
			if err := remote.verify(parse(f), now); err == nil {
				t.Errorf("%s accepted", name)
			}
		}
	})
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
	s.reconcile(Desired{Remote: &RemoteBridge{}}, nil, "test", 0)
	if !g.remote.Load() {
		t.Fatal("guard not told it is a Remote bridge")
	}
	s.reconcile(Desired{}, nil, "test", 0)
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
		{Key: remoteKey, Address: netip.MustParseAddr("10.200.0.9"), Link: RemoteBridgeLink{VNI: testVNI}},
		{Key: deviceKey, Address: netip.MustParseAddr("10.200.0.2")},
	}}, nil, "test", 0)
	g.setLooped(map[int]bool{testVNI: true})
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

type fakeLoopIO struct {
	mu      sync.Mutex
	v       loopView
	frames  []loopFrame
	sent    []int
	forward map[int]bool
}

type loopFrame struct {
	ifindex int
	b       []byte
}

func (f *fakeLoopIO) view() (loopView, error) { return f.v, nil }

func (f *fakeLoopIO) send(p tunnelPort, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, p.index)
	return nil
}

func (f *fakeLoopIO) recv(buf []byte) (int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.frames) == 0 {
		f.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		f.mu.Lock()
		return 0, 0, errLoopRecvTimeout
	}
	fr := f.frames[0]
	f.frames = f.frames[1:]
	return copy(buf, fr.b), fr.ifindex, nil
}

func (f *fakeLoopIO) setPortState(t tunnelPort, forwarding bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forward[t.index] = forwarding
	return nil
}

func (f *fakeLoopIO) state(index int) (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.forward[index]
	return v, ok
}

func runOnFakeLAN(t *testing.T, g *LoopGuard, frames ...[]byte) *fakeLoopIO {
	t.Helper()
	io := &fakeLoopIO{
		v:       loopView{tunnels: []tunnelPort{{name: PortName(testVNI), index: 5, vni: testVNI}}, lan: map[int]bool{2: true}},
		forward: map[int]bool{},
	}
	for _, f := range frames {
		io.frames = append(io.frames, loopFrame{9, f}, loopFrame{2, f})
	}
	g.SetRole(RoleRemoteBridge)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- g.run(ctx, io) }()
	for ctx.Err() == nil && !g.Detected() {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return io
}

func TestLoopGuardRunPausesARemoteBridgeThatHearsItsOwnBeaconOnItsLAN(t *testing.T) {
	_, remote, _, _ := guardPair(t)
	f, _ := remote.beaconFrame(testVNI, time.Now())
	io := runOnFakeLAN(t, remote, f)
	if fwd, ok := io.state(5); !remote.Detected() || !ok || fwd {
		t.Fatalf("detected %v, port forwarding %v (set %v)", remote.Detected(), fwd, ok)
	}
	io.mu.Lock()
	defer io.mu.Unlock()
	if len(io.sent) == 0 || io.sent[0] != 5 {
		t.Fatalf("beacons sent on %v", io.sent)
	}
}

func TestLoopGuardRunIgnoresBeaconsThatDoNotAuthenticate(t *testing.T) {
	home, remote, homeKey, _ := guardPair(t)
	now := time.Now()
	attacker := NewLoopGuard("br0", genKey(t), nil)
	attacker.SetPeers(Desired{Peers: []Peer{{Key: homeKey.PublicKey(), Link: RemoteBridgeLink{VNI: testVNI}}}})
	unknown, _ := attacker.beaconFrame(testVNI, now)
	replayed, _ := home.beaconFrame(testVNI, now.Add(-beaconMaxSkew-time.Second))
	forged, _ := home.beaconFrame(testVNI, now)
	forged[len(forged)-1] ^= 1
	if runOnFakeLAN(t, remote, unknown, replayed, forged); remote.Detected() {
		t.Fatal("paused on a beacon that did not authenticate")
	}
}

func TestLoopGuardRunIgnoresAReplayedBridgeBeaconOnARemoteBridgeLAN(t *testing.T) {
	home, remote, _, _ := guardPair(t)
	f, _ := home.beaconFrame(testVNI, time.Now())
	if runOnFakeLAN(t, remote, f); remote.Detected() {
		t.Fatal("a fresh Bridge beacon replayed on the LAN paused the Remote bridge")
	}
}

func TestBeaconKeyIsDerivedNotTheRawSharedSecret(t *testing.T) {
	a, b := genKey(t), genKey(t)
	ka, err := beaconSecret(a, b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	kb, err := beaconSecret(b, a.PublicKey())
	if err != nil || !bytes.Equal(ka, kb) {
		t.Fatalf("the two ends derive different keys: %v", err)
	}
	priv, _ := ecdh.X25519().NewPrivateKey(a[:])
	pubKey := b.PublicKey()
	pub, _ := ecdh.X25519().NewPublicKey(pubKey[:])
	raw, _ := priv.ECDH(pub)
	if bytes.Equal(ka, raw) {
		t.Fatal("the MAC key is the raw X25519 secret")
	}
}
