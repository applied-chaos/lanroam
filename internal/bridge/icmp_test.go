package bridge

import (
	"net/netip"
	"testing"
	"time"
)

func TestICMPPingerMeasuresLoopbackRTT(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	rtt, err := (&ICMPPinger{}).Ping(t.Context(), lo, lo, time.Second)
	if err != nil {
		t.Skipf("ICMP sockets not permitted here: %v", err)
	}
	if rtt <= 0 || rtt > time.Second {
		t.Fatalf("rtt %s", rtt)
	}
}
