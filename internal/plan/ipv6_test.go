package plan_test

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

func TestIPv6DefaultRoutes(t *testing.T) {
	if len(plan.IPv6Default) != 2 || plan.IPv6Default[0].Dest != "::/1" || plan.IPv6Default[1].Dest != "8000::/1" {
		t.Fatalf("%+v", plan.IPv6Default)
	}
}

func TestRouterAdvertLifetime(t *testing.T) {
	ra := []byte{134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}
	if d, ok := plan.RouterAdvertLifetime(ra, 255); !ok || d != 1800*time.Second {
		t.Fatalf("got %v %v", d, ok)
	}
	if d, ok := plan.RouterAdvertLifetime(append([]byte{134, 0, 0, 0, 64, 0, 0, 0}, make([]byte, 8)...), 255); !ok || d != 0 {
		t.Errorf("zero lifetime: %v %v", d, ok)
	}
	for name, c := range map[string]struct {
		msg []byte
		hop int
	}{
		"forwarded": {ra, 254}, "short": {ra[:15], 255}, "solicitation": {append([]byte{133}, ra[1:]...), 255},
		"bad code": {append([]byte{134, 1}, ra[2:]...), 255},
	} {
		if _, ok := plan.RouterAdvertLifetime(c.msg, c.hop); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLocalIPv6PolicyValidationAndJSON(t *testing.T) {
	if !plan.BlockIPv6.Valid() || !plan.AllowIPv6.Valid() || plan.LocalIPv6("").Valid() || plan.LocalIPv6("drop").Valid() {
		t.Fatal("unexpected Valid results")
	}
	var p plan.LocalIPv6
	if err := json.Unmarshal([]byte(`"block"`), &p); err != nil || p != plan.BlockIPv6 {
		t.Fatalf("block: %q %v", p, err)
	}
	if err := json.Unmarshal([]byte(`"allow"`), &p); err != nil || p != plan.AllowIPv6 {
		t.Fatalf("allow: %q %v", p, err)
	}
	if err := json.Unmarshal([]byte(`""`), &p); err != nil || p != "" {
		t.Fatalf("empty: %q %v", p, err)
	}
	if err := json.Unmarshal([]byte(`"drop"`), &p); err == nil {
		t.Fatal("accepted invalid local_ipv6")
	}
}

func TestIPv6BlockPrefixesExcludeLinkLocalMulticastAndLoopback(t *testing.T) {
	covered := func(s string) bool {
		a := netip.MustParseAddr(s)
		return slices.ContainsFunc(plan.IPv6BlockPrefixes, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	for _, wantBlocked := range []string{"2001:4860:4860::8888", "2606:4700:4700::1111", "64:ff9b::192.0.2.1", "fd12:3456::1"} {
		if !covered(wantBlocked) {
			t.Errorf("%s should be covered by IPv6BlockPrefixes", wantBlocked)
		}
	}
	for _, wantExempt := range []string{"::1", "fe80::1", "febf::1", "ff02::1", "ff02::2"} {
		if covered(wantExempt) {
			t.Errorf("%s must not be covered by IPv6BlockPrefixes", wantExempt)
		}
	}
}
