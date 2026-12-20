package bridge

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestBeaconCarriesItsSendersID(t *testing.T) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := beaconFrame(k.PublicKey())
	if len(f) != 60 || f[0]&0x03 != 0x03 {
		t.Fatalf("not a minimum-size frame to a locally administered group address: % x", f[:6])
	}
	if id, ok := parseBeacon(f); !ok || id != k.PublicKey() {
		t.Fatalf("parse = %v %v", id, ok)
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
	if _, ok := parseBeacon(f[:40]); ok {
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
