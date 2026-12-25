package daemon_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func pinRoute(addr string) plan.Route {
	a := netip.MustParseAddr(addr)
	return plan.Route{Dest: netip.PrefixFrom(a, a.BitLen()), Via: plan.NextHop{Gateway: netip.MustParseAddr("192.168.1.1")}}
}

func TestDiagHidesTheBridgeAddressWhereverItAppears(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		endpoint string
		routes   []string
		forms    []string
	}{
		"IPv4": {"203.0.113.9:51820", []string{"203.0.113.9"},
			[]string{"203.0.113.9", "203.0.113.9:51820", "::ffff:203.0.113.9", "[::ffff:203.0.113.9]:51820", "::ffff:cb00:7109"}},
		"IPv6": {"[2001:db8::7]:51820", []string{"2001:db8::7"},
			[]string{"2001:db8::7", "[2001:db8::7]:51820", "2001:DB8::7", "2001:0db8:0000:0000:0000:0000:0000:0007",
				"udp6:2001:db8::7", "2001:db8::7:51820", "2001:db8::0.0.0.7", "2001:db8::7%eth0"}},
		"IPv4-mapped": {"[::ffff:203.0.113.9]:51820", []string{"::ffff:203.0.113.9"},
			[]string{"::ffff:203.0.113.9", "203.0.113.9", "203.0.113.9:51820"}},
		"host name": {"localhost:51820", []string{"127.0.0.1"},
			[]string{"localhost", "LocalHost:51820", "127.0.0.1", "127.0.0.1:51820", "::ffff:127.0.0.1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			all := strings.Join(tc.forms, " ")
			e := newEnv(t, func(c *daemon.Config) {
				c.OS = driverOS{c.OS.(*fakeOS), errors.New("adapter lost, peers: " + all + ".")}
			})
			e.admin.Endpoint = tc.endpoint
			for _, r := range tc.routes {
				e.os.routes = append(e.os.routes, pinRoute(r))
			}
			e.os.routes = append(e.os.routes, plan.Route{Dest: netip.MustParsePrefix("10.9.0.0/16"), Via: plan.NextHop{Interface: all}})
			e.login()
			assertHidden := func(state string) {
				t.Helper()
				b, err := e.client.Diag(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range tc.forms {
					if strings.Contains(strings.ToLower(string(b)), strings.ToLower(f)) {
						t.Errorf("%s: bundle leaks %q: %s", state, f, b)
					}
				}
				if !strings.Contains(string(b), "adapter lost") {
					t.Errorf("%s: driver error dropped: %s", state, b)
				}
			}
			if _, err := e.client.Up(context.Background(), testadmin.DefaultNetworkID); err != nil {
				t.Fatal(err)
			}
			assertHidden("connected")
			b, _ := e.client.Diag(context.Background())
			if strings.Contains(string(b), `"dest":"\u003credacted`) {
				t.Errorf("Bridge route kept: %s", b)
			}
			for _, kept := range []string{"192.168.160.0/22", "192.168.161.50", "redacted", ":51820"} {
				if !strings.Contains(string(b), kept) {
					t.Errorf("bundle missing %q: %s", kept, b)
				}
			}
			if err := e.client.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			e.os.failOnce = errors.New("no handshake at " + all + ": gateway 192.168.77.1, fe80::1%eth0")
			if _, err := e.client.Up(context.Background(), testadmin.DefaultNetworkID); err == nil {
				t.Fatal("connect succeeded")
			}
			assertHidden("failed connect")
			b, _ = e.client.Diag(context.Background())
			for _, addr := range []string{"192.168.77.1", "fe80::1"} {
				if strings.Contains(string(b), addr) {
					t.Errorf("error keeps address %q: %s", addr, b)
				}
			}
			if !strings.Contains(string(b), "no handshake at") {
				t.Errorf("error dropped: %s", b)
			}
		})
	}
}
