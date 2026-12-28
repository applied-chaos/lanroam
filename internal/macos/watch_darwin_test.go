package macos

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

type netstatByFamily map[string]string

func (t netstatByFamily) Run(_ context.Context, _, _ string, args ...string) (string, error) {
	return t[args[len(args)-1]], nil
}

func TestCurrentUnderlay(t *testing.T) {
	const (
		tunnel4 = "default 192.168.160.1 UGScIg feth100\n0/1 192.168.160.1 UGSc feth100\n"
		others6 = "default fe80::%utun0 UGcIg utun0\ndefault fe80::9%feth100 UGcIg feth100\n"
	)
	addrs := map[string][]netip.Addr{
		"en0": {netip.MustParseAddr("fe80::2"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("192.168.1.23")},
		"en7": {netip.MustParseAddr("192.168.7.23")},
		"en5": {netip.MustParseAddr("fe80::5")},
	}
	for name, tc := range map[string]struct {
		routes netstatByFamily
		want   daemon.Underlay
	}{
		"ipv4":                      {netstatByFamily{"inet": tunnel4 + "default 192.168.1.1 UGScg en0\n", "inet6": others6}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("192.168.1.1"), Source: netip.MustParseAddr("192.168.1.23")}},
		"ipv6 only":                 {netstatByFamily{"inet": tunnel4, "inet6": others6 + "default fe80::1%en0 UGcg en0\n"}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("fe80::1%en0"), Source: netip.MustParseAddr("2001:db8::2")}},
		"ipv4, not primary":         {netstatByFamily{"inet": tunnel4 + "default 192.168.1.1 UGScIg en0\n", "inet6": others6}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("192.168.1.1"), Source: netip.MustParseAddr("192.168.1.23")}},
		"ipv6 only, not primary":    {netstatByFamily{"inet": tunnel4, "inet6": others6 + "default fe80::1%en0 UGcIg en0\n"}, daemon.Underlay{Interface: "en0", Gateway: netip.MustParseAddr("fe80::1%en0"), Source: netip.MustParseAddr("2001:db8::2")}},
		"two networks, not primary": {netstatByFamily{"inet": "default 192.168.1.1 UGScIg en0\ndefault 192.168.7.1 UGScIg en7\n", "--nwi": "Network interfaces: feth100 en7 en0\n"}, daemon.Underlay{Interface: "en7", Gateway: netip.MustParseAddr("192.168.7.1"), Source: netip.MustParseAddr("192.168.7.23")}},
		"offline":                   {netstatByFamily{"inet": tunnel4, "inet6": others6}, daemon.Underlay{}},
		"no address yet":            {netstatByFamily{"inet": "default 10.0.0.1 UGScg en5\n"}, daemon.Underlay{}},
		"netstat says no row":       {netstatByFamily{}, daemon.Underlay{}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := currentUnderlay(t.Context(), tc.routes, func(iface string) []netip.Addr { return addrs[iface] }); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRouteChangesIgnoresLookups(t *testing.T) {
	for typ, want := range map[byte]bool{unix.RTM_GET: false, unix.RTM_MISS: false, unix.RTM_ADD: true, unix.RTM_DELETE: true, unix.RTM_NEWADDR: true, unix.RTM_IFINFO: true} {
		if got := isChange([]byte{4, 0, unix.RTM_VERSION, typ}); got != want {
			t.Errorf("type %#x: %v", typ, got)
		}
	}
	if isChange(nil) {
		t.Error("an empty message is a change")
	}
}

func TestRouteChangesEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, err := routeChanges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cmdRoute, "-n", "get", "127.0.0.1").CombinedOutput(); err != nil || !strings.Contains(string(out), "lo0") {
		t.Fatalf("%v: %s", err, out)
	}
	cancel()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-raw:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("still reading the routing socket")
		}
	}
}
