package bridge

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func TestICMPPingerMeasuresLoopbackRTT(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	rtt, err := (&ICMPPinger{}).Ping(t.Context(), lo, lo, time.Second)
	if err != nil {
		t.Skipf("ICMP sockets not permitted here: %v", err)
	}
	// The Windows clock can stand still for longer than a loopback reply takes.
	tooFast := rtt < 0 || (rtt == 0 && runtime.GOOS != "windows")
	if tooFast || rtt > time.Second {
		t.Fatalf("rtt %s", rtt)
	}
}

// echoSockets are UDP sockets standing in for ICMP ones, which need privileges: ours, and the pinged host's.
func echoSockets(t *testing.T) (ours, host net.PacketConn) {
	t.Helper()
	var cs [2]net.PacketConn
	for i := range cs {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		cs[i] = c
	}
	return cs[0], cs[1]
}

func TestAPingTakesOnlyTheReplyToItsOwnRequest(t *testing.T) {
	ours, host := echoSockets(t)
	const id, seq = 7, 3
	reply := func(id, seq int) {
		b, err := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: id, Seq: seq}}).Marshal(nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.WriteTo(b, ours.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	reply(id+1, seq)
	reply(id, seq+1)
	if _, err := exchangeEcho(t.Context(), ours, host.LocalAddr(), id, seq, 100*time.Millisecond); err == nil {
		t.Fatal("took the reply to another program's request, or to an earlier one of ours")
	}
	reply(id+1, seq)
	reply(id, seq)
	if _, err := exchangeEcho(t.Context(), ours, host.LocalAddr(), id, seq, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestAPingEndsWithItsContext(t *testing.T) {
	ours, host := echoSockets(t)
	for _, before := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		if before {
			cancel()
		} else {
			time.AfterFunc(20*time.Millisecond, cancel)
		}
		start := time.Now()
		_, err := exchangeEcho(ctx, ours, host.LocalAddr(), 7, 3, 10*time.Second)
		if took := time.Since(start); !errors.Is(err, context.Canceled) || took > 3*time.Second {
			t.Errorf("cancelled before the ping %v: %v after %v", before, err, took)
		}
		cancel()
	}
}
