package plan_test

import (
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
