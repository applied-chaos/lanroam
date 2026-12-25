//go:build linux

package linux

import (
	"net/netip"
	"strings"
	"testing"
)

func TestNetlinkHealthStopsFightingOverResolvConf(t *testing.T) {
	f := newDNSVisitor(t)
	const theirs = "nameserver 10.20.0.1\n"
	checks := 0
	for h := f.s.Health(t.Context()); !h.DNSContested; h = f.s.Health(t.Context()) {
		if checks++; checks > 10 {
			t.Fatal("still rewriting after 10 checks")
		}
		f.rewriteResolvConf(t, theirs)
	}
	if checks < 3 || f.resolvConf(t) != theirs {
		t.Fatalf("gave up after %d checks with %q", checks, f.resolvConf(t))
	}
	f.wantFlows(t, false, flow{"udp", 0, netip.AddrPortFrom(visitedRouter, 53)})
	f.undoAll(t)
	if got := f.resolvConf(t); got != theirs {
		t.Fatalf("restored %q", got)
	}
}

func TestParseLinksReadsContinuedLists(t *testing.T) {
	got := parseLinks("Global: 9.9.9.9\nLink 2 (eth0): 10.0.0.1 10.0.0.2\n               10.0.0.3\nLink 3 (wlan0):\n")
	if strings.Join(got["eth0"], " ") != "10.0.0.1 10.0.0.2 10.0.0.3" || len(got["wlan0"]) != 0 || len(got) != 2 {
		t.Fatalf("%v", got)
	}
}
