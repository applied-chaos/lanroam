package bridge

import (
	"net/netip"
	"runtime"
	"testing"
	"time"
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
