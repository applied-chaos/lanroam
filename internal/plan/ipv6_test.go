package plan_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

const ndpRouters = `fe80::a0ee:1aff:febb:a664%en0 if=en0, flags=OT, pref=medium, expire=2h29m12s
fe80::1%feth100 if=feth100, flags=, pref=high, expire=29m
fe80::%utun0 if=utun0, flags=IST, pref=medium, expire=Never
`

const ndpPrefixes = `fd1c:8f74:f851:b28a::/64 if=feth100
flags=ALO vltime=1800, pltime=1800, expire=29m56s, ref=1
  advertised by
    fe80::5d7f:3bb8:2b40:739e%feth100 (reachable)
    fe80::1053:9559:1ed8:e5c1%feth100 (reachable)
2a0f:85c1:d91:1000::/64 if=feth100
flags=ALO vltime=86400, pltime=14400, expire=23h, ref=1
  advertised by
    fe80::5a9c:fcff:fe10:2717%feth100 (reachable)
fe80::%feth100/64 if=feth100
flags=AILSO vltime=infinity, pltime=infinity, expire=Never, ref=0
  No advertising router
2a0f:85c1:d91:1000::/64 if=en0
flags=ALO vltime=1800, pltime=1800, expire=29m, ref=1
  advertised by
    fe80::1%en0 (reachable)
`

func TestNDPRouters(t *testing.T) {
	if got := plan.NDPRouters(ndpRouters, "feth100"); !reflect.DeepEqual(got, []string{"fe80::1%feth100"}) {
		t.Errorf("got %v", got)
	}
	if got := plan.NDPRouters(ndpRouters, "feth1"); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestNDPAdvertisers(t *testing.T) {
	if got := plan.NDPAdvertisers(ndpPrefixes, "2a0f:85c1:d91:1000:71:e678:8997:7881", "feth100"); !reflect.DeepEqual(got, []string{"fe80::5a9c:fcff:fe10:2717%feth100"}) {
		t.Errorf("global: %v", got)
	}
	if got := plan.NDPAdvertisers(ndpPrefixes, "fd1c:8f74:f851:b28a::5", "feth100"); len(got) != 2 {
		t.Errorf("ula: %v", got)
	}
	if got := plan.NDPAdvertisers(ndpPrefixes, "2001:db8::1", "feth100"); len(got) != 0 {
		t.Errorf("other: %v", got)
	}
}

func TestIfconfigAddresses(t *testing.T) {
	out := "feth100: flags=8863<UP> mtu 1370\n" +
		"\tinet6 fe80::14fe:672d:164b:1fbe%feth100 prefixlen 64 secured scopeid 0x32\n" +
		"\tinet6 2a0f:85c1:d91:1f00:fc08:b59e:3715:9d03 prefixlen 64 autoconf temporary\n" +
		"\tinet6 2a0f:85c1:d91:1f00:71:e678:8997:7881 prefixlen 64 autoconf secured\n"
	if got := plan.GlobalIPv6(out); got != "2a0f:85c1:d91:1f00:71:e678:8997:7881" {
		t.Errorf("global %q", got)
	}
	if got := plan.GlobalIPv6("\tinet6 fe80::1%lo0 prefixlen 64"); got != "" {
		t.Errorf("link-local counted: %q", got)
	}
	ula := "\tinet6 fd1c:8f74:f851:b28a:824:e6b7:2a35:766f prefixlen 64 autoconf secured"
	if plan.GlobalIPv6(ula) != "" || plan.ULAIPv6(ula) != "fd1c:8f74:f851:b28a:824:e6b7:2a35:766f" {
		t.Error("ULA classified as global")
	}
}

func TestIPv6DefaultRoutes(t *testing.T) {
	if len(plan.IPv6Default) != 2 || plan.IPv6Default[0].Dest != "::/1" || plan.IPv6Default[1].Dest != "8000::/1" {
		t.Fatalf("%+v", plan.IPv6Default)
	}
}

func TestPhysicalRouter(t *testing.T) {
	if got := plan.PhysicalRouter(ndpRouters); got != "fe80::a0ee:1aff:febb:a664%en0" {
		t.Errorf("got %q", got)
	}
	if got := plan.PhysicalRouter("fe80::1%feth100 if=feth100, flags=\nfe80::%utun0 if=utun0, flags=IST\n"); got != "" {
		t.Errorf("tunnel-only routers gave %q", got)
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
