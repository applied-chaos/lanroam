package bridge

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakePinger struct {
	mu    sync.Mutex
	rtts  map[netip.Addr][]time.Duration // consumed in order; a negative value is a lost probe
	calls map[netip.Addr]int
	src   netip.Addr
}

func (f *fakePinger) Ping(_ context.Context, src, dst netip.Addr, _ time.Duration) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[netip.Addr]int{}
	}
	f.src = src
	f.calls[dst]++
	q := f.rtts[dst]
	if len(q) == 0 {
		return 0, errors.New("timeout")
	}
	f.rtts[dst] = q[1:]
	if q[0] < 0 {
		return 0, errors.New("timeout")
	}
	return q[0], nil
}

func probeRig(t *testing.T) (*Syncer, *Fake, *fakePinger, map[string]wgtypes.Key) {
	t.Helper()
	priv, _ := wgtypes.GeneratePrivateKey()
	k := NewFake()
	cfg := Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	d, err := ParseDesired([]byte(`{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]wgtypes.Key{}
	for i, name := range []string{"fresh", "stale", "never"} {
		p, _ := wgtypes.GeneratePrivateKey()
		keys[name] = p.PublicKey()
		d.Peers = append(d.Peers, Peer{Key: p.PublicKey(), Address: netip.AddrFrom4([4]byte{100, 96, 0, byte(2 + i)})})
	}
	if _, err := Reconcile(k, cfg, d); err != nil {
		t.Fatal(err)
	}
	k.SetStats(keys["fresh"], time.Now(), 0, 0)
	k.SetStats(keys["stale"], time.Now().Add(-10*time.Minute), 0, 0)
	pg := &fakePinger{rtts: map[netip.Addr][]time.Duration{}}
	return NewSyncer(SyncConfig{Kernel: k, Config: cfg, Pinger: pg}), k, pg, keys
}

func TestProbesCoverConnectedDevicesOnlyAndReportOncePerFrame(t *testing.T) {
	s, _, pg, keys := probeRig(t)
	fresh := netip.MustParseAddr("100.96.0.2")
	ms := time.Millisecond
	pg.rtts[fresh] = []time.Duration{10 * ms, -1, 30 * ms, 20 * ms}
	for range 4 {
		s.probeRound(t.Context())
	}
	if len(pg.calls) != 1 || pg.calls[fresh] != 4 {
		t.Fatalf("probed %v, want only the Connected Device 4 times", pg.calls)
	}
	if pg.src != netip.MustParseAddr("100.96.0.1") {
		t.Errorf("probe source %s, want the Bridge VTEP address", pg.src)
	}
	byKey := map[string]*struct {
		min, avg, max float64
		sent, lost    int
	}{}
	for _, p := range s.status().Peers {
		if p.Probe != nil {
			byKey[p.PublicKey] = &struct {
				min, avg, max float64
				sent, lost    int
			}{p.Probe.RttMin, p.Probe.RttAvg, p.Probe.RttMax, p.Probe.Sent, p.Probe.Lost}
		}
	}
	got := byKey[keys["fresh"].String()]
	if len(byKey) != 1 || got == nil || got.min != 10 || got.avg != 20 || got.max != 30 || got.sent != 4 || got.lost != 1 {
		t.Fatalf("probe report %+v", byKey)
	}
	for _, p := range s.status().Peers {
		if p.Probe != nil {
			t.Errorf("probe window not reset after a frame: %+v", p)
		}
	}
}

func TestAllLostProbesReportLossWithoutRTT(t *testing.T) {
	s, _, _, keys := probeRig(t)
	s.probeRound(t.Context())
	s.probeRound(t.Context())
	for _, p := range s.status().Peers {
		if p.PublicKey == keys["fresh"].String() && (p.Probe == nil || p.Probe.Sent != 2 || p.Probe.Lost != 2 || p.Probe.RttAvg != 0) {
			t.Fatalf("probe: %+v", p.Probe)
		}
	}
}

func TestStatusFrameCarriesSendTime(t *testing.T) {
	s, _, _, _ := probeRig(t)
	before := time.Now()
	at := s.status().SentAt
	if at.Before(before.Add(-time.Second)) || at.After(time.Now().Add(time.Second)) {
		t.Fatalf("sent_at %s, want about now", at)
	}
}
