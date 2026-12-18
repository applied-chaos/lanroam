//go:build linux

package linux

import (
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
