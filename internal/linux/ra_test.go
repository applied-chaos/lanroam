//go:build linux

package linux

import (
	"math"
	"net/netip"
	"testing"
	"time"
)

func TestRouterAdvertsKeepOneRouterUntilItLeaves(t *testing.T) {
	a, b := netip.MustParseAddr("fe80::a"), netip.MustParseAddr("fe80::b")
	now := time.Now()
	w := &raWatcher{}
	w.saw(b, 0, now) // a Thread border router: lifetime 0
	if w.router.IsValid() {
		t.Fatal("zero-lifetime router taken")
	}
	w.saw(a, time.Hour, now)
	w.saw(b, time.Hour, now)
	if w.router != a {
		t.Fatalf("switched away from a valid router: %s", w.router)
	}
	w.saw(b, time.Hour, now.Add(2*time.Hour))
	if w.router != b {
		t.Fatalf("expired router kept: %s", w.router)
	}
	w.saw(b, 0, now.Add(2*time.Hour))
	if w.router.IsValid() {
		t.Fatal("router kept after it withdrew")
	}
}

func TestRouterExpiresWithItsLifetime(t *testing.T) {
	a := netip.MustParseAddr("fe80::a")
	now := time.Now()
	w := &raWatcher{}
	w.saw(a, time.Minute, now)
	if w.routerAt(now.Add(59*time.Second)) != a {
		t.Fatal("router lost before its lifetime ran out")
	}
	if w.routerAt(now.Add(61 * time.Second)).IsValid() {
		t.Fatal("router kept past its lifetime")
	}
}

func TestAddressLifetimesFitASigned32BitInteger(t *testing.T) {
	for in, want := range map[uint32]int{0: 0, 7200: 7200, math.MaxInt32: math.MaxInt32, math.MaxInt32 + 1: math.MaxInt32, math.MaxUint32: math.MaxInt32} {
		if got := lifetime(in); got != want {
			t.Errorf("%d: got %d, want %d", in, got, want)
		}
	}
}
