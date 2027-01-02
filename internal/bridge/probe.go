package bridge

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/syncproto"
)

// DefaultProbeInterval is the Latency probe cadence.
const DefaultProbeInterval = 2 * time.Second

// DefaultResolveInterval is how often the Syncer checks the kernel, and a Remote bridge its Bridge's endpoint name.
const DefaultResolveInterval = 10 * time.Second

const probeTimeout = time.Second

// maxProbes limits the sockets a round has open at once, as each ping has its own.
const maxProbes = 128

// Pinger sends one ICMP echo from src to dst and returns the round-trip time.
type Pinger interface {
	Ping(ctx context.Context, src, dst netip.Addr, timeout time.Duration) (time.Duration, error)
}

type probeSum struct {
	sent, lost int
	min, max   time.Duration
	total      time.Duration
}

// probeWindow collects results until the next status frame takes them.
type probeWindow struct {
	mu  sync.Mutex
	sum map[wgtypes.Key]*probeSum
}

func (w *probeWindow) add(k wgtypes.Key, rtt time.Duration, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sum == nil {
		w.sum = map[wgtypes.Key]*probeSum{}
	}
	s := w.sum[k]
	if s == nil {
		s = &probeSum{}
		w.sum[k] = s
	}
	s.sent++
	if !ok {
		s.lost++
		return
	}
	if s.sent-s.lost == 1 || rtt < s.min {
		s.min = rtt
	}
	s.max, s.total = max(s.max, rtt), s.total+rtt
}

func (w *probeWindow) drain() map[wgtypes.Key]*syncproto.Probe {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[wgtypes.Key]*syncproto.Probe, len(w.sum))
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	for k, s := range w.sum {
		p := &syncproto.Probe{Sent: s.sent, Lost: s.lost}
		if n := s.sent - s.lost; n > 0 {
			p.RttMin, p.RttAvg, p.RttMax = ms(s.min), ms(s.total)/float64(n), ms(s.max)
		}
		out[k] = p
	}
	w.sum = nil
	return out
}

func (s *Syncer) probeLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.ProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.probeRound(ctx)
		}
	}
}

// probeRound pings every Connected Device once. Disabled Devices are not
// peers, and Disconnected ones are skipped, so neither is probed.
func (s *Syncer) probeRound(ctx context.Context) {
	s.mu.Lock()
	cur, err := s.cfg.Kernel.Current()
	s.mu.Unlock()
	if err != nil || !cur.Address.IsValid() {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, maxProbes)
	for k, p := range cur.Peers {
		if !p.Address.IsValid() || time.Since(p.LastHandshake) >= syncproto.ConnectedWithin {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			return
		}
		wg.Go(func() {
			defer func() { <-slots }()
			rtt, err := s.cfg.Pinger.Ping(ctx, cur.Address.Addr(), p.Address, probeTimeout)
			if ctx.Err() != nil {
				return
			}
			s.probes.add(k, rtt, err == nil)
		})
	}
}
