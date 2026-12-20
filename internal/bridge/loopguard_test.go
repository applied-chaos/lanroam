package bridge

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestBeaconCarriesItsSendersID(t *testing.T) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := beaconFrame(k.PublicKey(), 1001)
	if len(f) != 60 || f[0]&0x03 != 0x03 {
		t.Fatalf("not a minimum-size frame to a locally administered group address: % x", f[:6])
	}
	if b, ok := parseBeacon(f); !ok || b.sender != k.PublicKey() || b.vni != 1001 {
		t.Fatalf("parse = %+v %v", b, ok)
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
	g := NewLoopGuard("br0", wgtypes.Key{}, nil)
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
	g := NewLoopGuard("br0", wgtypes.Key{}, nil)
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
	g := NewLoopGuard("br0", wgtypes.Key{}, nil)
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
	g := NewLoopGuard("br0", wgtypes.Key{}, nil)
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
	g := NewLoopGuard("br0", wgtypes.Key{}, slog.New(slog.DiscardHandler))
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

	g = NewLoopGuard("br0", wgtypes.Key{}, slog.New(slog.DiscardHandler))
	g.SetRole(RoleRemoteBridge)
	if err := g.supervise(context.Background(), broken, time.Millisecond); err == nil {
		t.Fatal("a Remote bridge started without its loop guard")
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := NewLoopGuard("br0", wgtypes.Key{}, slog.New(slog.DiscardHandler)).supervise(ctx, broken, time.Millisecond); err != nil {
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

func TestLoopGuardRunPausesARemoteBridgeThatHearsABeaconOnItsLAN(t *testing.T) {
	other, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	io := &fakeLoopIO{
		v:       loopView{tunnels: []tunnelPort{{name: PortName(11), index: 5, vni: 11}}, lan: map[int]bool{2: true}},
		frames:  []loopFrame{{9, beaconFrame(other.PublicKey(), 11)}, {2, beaconFrame(other.PublicKey(), 11)}},
		forward: map[int]bool{},
	}
	g := NewLoopGuard("br0", wgtypes.Key{1}, slog.New(slog.DiscardHandler))
	g.SetRole(RoleRemoteBridge)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- g.run(ctx, io) }()
	for ctx.Err() == nil && !g.Detected() {
		time.Sleep(5 * time.Millisecond)
	}
	if fwd, ok := io.state(5); !g.Detected() || !ok || fwd {
		t.Fatalf("detected %v, port forwarding %v (set %v)", g.Detected(), fwd, ok)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	io.mu.Lock()
	defer io.mu.Unlock()
	if len(io.sent) == 0 || io.sent[0] != 5 {
		t.Fatalf("beacons sent on %v", io.sent)
	}
}
