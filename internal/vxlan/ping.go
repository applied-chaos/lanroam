package vxlan

import (
	"context"
	"net/netip"
	"os"
	"sync"
	"time"
)

const pingID = 0x4c52

// Pings measures round trips to the Bridge through the tunnel, matching each echo reply to the request waiting for it. Its
// methods may be called at the same time.
type Pings struct {
	local, bridge netip.Addr

	mu      sync.Mutex
	seq     uint16
	waiting map[uint16]chan struct{}
}

// NewPings returns Pings from local to bridge, both IPv4.
func NewPings(local, bridge netip.Addr) *Pings {
	return &Pings{local: local, bridge: bridge, waiting: map[uint16]chan struct{}{}}
}

// Ping gives send one echo request and waits for its reply. It fails with os.ErrClosed once done closes.
func (p *Pings) Ping(ctx context.Context, done <-chan struct{}, send func(request []byte) error) (time.Duration, error) {
	reply := make(chan struct{})
	p.mu.Lock()
	p.seq++
	seq := p.seq
	p.waiting[seq] = reply
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiting, seq)
		p.mu.Unlock()
	}()

	start := time.Now()
	if err := send(EchoRequest(p.local, p.bridge, pingID, seq)); err != nil {
		return 0, err
	}
	select {
	case <-reply:
		return time.Since(start), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-done:
		return 0, os.ErrClosed
	}
}

// Take ends the Ping that packet answers, and reports whether packet is a reply to one of ours.
func (p *Pings) Take(packet []byte) bool {
	seq, ok := EchoReplySeq(packet, p.bridge, p.local, pingID)
	if !ok {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if reply := p.waiting[seq]; reply != nil {
		delete(p.waiting, seq)
		close(reply)
	}
	return true
}
