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

type concurrencyCountingPinger struct {
	mu                      sync.Mutex
	waiting, mostWaiting, n int
	pinged                  map[netip.Addr]bool
	answeredAfter           time.Duration
}

func (p *concurrencyCountingPinger) Ping(ctx context.Context, _, dst netip.Addr, _ time.Duration) (time.Duration, error) {
	p.mu.Lock()
	p.waiting++
	p.n++
	p.mostWaiting = max(p.mostWaiting, p.waiting)
	p.pinged[dst] = true
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.waiting--; p.mu.Unlock() }()
	select {
	case <-time.After(p.answeredAfter):
		return time.Millisecond, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func manyConnected(t *testing.T, n int, p Pinger) *Syncer {
	t.Helper()
	k := NewFake()
	cfg := Config{ListenPort: 51820, HostBridge: "br0"}
	cfg.PrivateKey, _ = wgtypes.GeneratePrivateKey()
	d, err := ParseDesired([]byte(`{"subnet":"100.96.0.0/16","mtu":1420,"keepalive":25,"peers":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		d.Peers = append(d.Peers, Peer{Key: wgtypes.Key{byte(i), byte(i >> 8), 1}, Address: netip.AddrFrom4([4]byte{100, 96, byte(1 + i>>8), byte(i)})})
	}
	if _, err := Reconcile(k, cfg, d); err != nil {
		t.Fatal(err)
	}
	for _, peer := range d.Peers {
		k.SetStats(peer.Key, time.Now(), 0, 0)
	}
	return NewSyncer(SyncConfig{Kernel: k, Config: cfg, Pinger: p})
}

func TestProbesOfManyDevicesShareALimitedNumberOfSockets(t *testing.T) {
	p := &concurrencyCountingPinger{pinged: map[netip.Addr]bool{}, answeredAfter: 20 * time.Millisecond}
	s := manyConnected(t, 500, p)
	s.probeRound(t.Context())
	if len(p.pinged) != 500 || p.n != 500 {
		t.Errorf("%d pings to %d Devices, want each of the 500 once", p.n, len(p.pinged))
	}
	if p.mostWaiting > maxProbes {
		t.Errorf("%d pings at once, want at most %d", p.mostWaiting, maxProbes)
	}
}

func TestAProbeRoundEndsWithItsContext(t *testing.T) {
	p := &concurrencyCountingPinger{pinged: map[netip.Addr]bool{}, answeredAfter: time.Hour}
	s := manyConnected(t, 500, p)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	s.probeRound(ctx)
	if p.n > maxProbes {
		t.Errorf("%d pings, want none started after the context ended", p.n)
	}
}
