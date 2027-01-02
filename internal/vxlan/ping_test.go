package vxlan_test

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

func TestPingsMatchEachReplyToItsRequest(t *testing.T) {
	p := vxlan.NewPings(local, bridge)
	sent := make(chan []byte, 2)
	send := func(req []byte) error { sent <- req; return nil }
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if rtt, err := p.Ping(t.Context(), nil, send); err != nil || rtt < 0 {
				t.Errorf("rtt %v, %v", rtt, err)
			}
		})
	}
	for range 2 {
		reply := vxlan.EchoReply(<-sent, local, bridge)
		for range 2 { // a repeat is still ours, and harmless
			if !p.Take(reply) {
				t.Error("a reply was not recognised")
			}
		}
	}
	wg.Wait()
	if p.Take(vxlan.EchoRequest(bridge, local, 1, 1)) || p.Take(nil) {
		t.Error("took a packet that is no reply")
	}
}

func TestPingsGiveUp(t *testing.T) {
	p := vxlan.NewPings(local, bridge)
	failed := errors.New("no session")
	if _, err := p.Ping(t.Context(), nil, func([]byte) error { return failed }); !errors.Is(err, failed) {
		t.Errorf("sending failed: %v", err)
	}
	quiet := func([]byte) error { return nil }
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	if _, err := p.Ping(ctx, nil, quiet); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no reply: %v", err)
	}
	done := make(chan struct{})
	close(done)
	if _, err := p.Ping(t.Context(), done, quiet); !errors.Is(err, os.ErrClosed) {
		t.Errorf("stopped: %v", err)
	}
}
