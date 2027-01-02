package state

import (
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/psk"
)

func TestPSKRotationKeepsOneFallbackAndFallsBackOnce(t *testing.T) {
	t0 := time.Now()
	a := (*PSK)(nil).Rotated("kem1", "wg1", "ct1", psk.Key{1}, t0)
	if a.Previous != "" || a.CanFallBack() {
		t.Fatal("a first key has no fallback")
	}
	b := a.Rotated("kem1", "wg1", "ct2", psk.Key{2}, t0)
	if b.Previous != a.Current || b.Active() != b.Current || !b.CanFallBack() {
		t.Fatalf("%+v", b)
	}
	b.FellBackAt = t0
	if b.Active() != b.Previous || b.CanFallBack() {
		t.Fatal("fallback must switch to the previous key, once")
	}
	// rotating after a fallback keeps the key that was working
	c := b.Rotated("kem1", "wg1", "ct3", psk.Key{3}, t0)
	if c.Previous != b.Previous {
		t.Fatal("the working key must become the fallback")
	}
	// a new Bridge key makes the old keys useless
	if d := c.Rotated("kem2", "wg1", "ct4", psk.Key{4}, t0); d.Previous != "" {
		t.Fatal("kept a fallback for another Bridge key")
	}
	if d := c.Rotated("kem1", "wg2", "ct4", psk.Key{4}, t0); d.Previous != "" {
		t.Fatal("kept a fallback bound to another Bridge WireGuard key")
	}
	c.BridgeKey = ""
	if d := c.Rotated("kem1", "wg1", "ct4", psk.Key{4}, t0); d.Previous != c.Active() {
		t.Fatal("a key stored without its Bridge WireGuard key may still be the working one")
	}
}

func TestPSKDue(t *testing.T) {
	now := time.Now()
	p := &PSK{BridgeKEMKey: "k", BridgeKey: "wg", Ciphertext: "ct", Created: now}
	for name, c := range map[string]struct {
		p              *PSK
		kem, wg, admin string
		now            time.Time
		due            bool
	}{
		"no bridge key yet":            {nil, "", "wg", "", now, false},
		"no key":                       {nil, "k", "wg", "", now, true},
		"fresh":                        {p, "k", "wg", "ct", now.Add(24 * time.Hour), false},
		"bridge key changed":           {p, "k2", "wg", "ct", now, true},
		"bridge wireguard key changed": {p, "k", "wg2", "ct", now, true},
		"bound to an unrecorded key":   {&PSK{BridgeKEMKey: "k", Ciphertext: "ct", Created: now}, "k", "wg", "ct", now, true},
		"admin lost it":                {p, "k", "wg", "", now, true},
		"after 30 days":                {p, "k", "wg", "ct", now.Add(30*24*time.Hour + time.Second), true},
		"fallback cools down":          {&PSK{BridgeKEMKey: "k", BridgeKey: "wg", Ciphertext: "ct", Created: now, FellBackAt: now}, "k", "wg", "ct", now.Add(time.Minute), false},
		"fallback tries again":         {&PSK{BridgeKEMKey: "k", BridgeKey: "wg", Ciphertext: "ct", Created: now, FellBackAt: now}, "k", "wg", "ct", now.Add(2 * time.Hour), true},
	} {
		if got := c.p.Due(c.kem, c.wg, c.admin, c.now); got != c.due {
			t.Errorf("%s: due = %v", name, got)
		}
	}
}
