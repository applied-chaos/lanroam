package e2e

import (
	"os"
	"strings"
	"testing"
)

func TestFullModeKeepsTheLocalNetworkOut(t *testing.T) {
	r := newRig(t)
	r.conf = "nameserver " + localServer + "\n"
	r.enrol()
	const (
		visited = "198.51.100.0/24" // the LAN host 198.51.100.7 answers inside it
		names   = "port 53 or port 5353 or port 5355 or port 137"
		others  = "(ip or ip6) and not (udp dst port 51820) and not icmp6 and not (ip6[6] = 0)"
	)
	route := func(verb string) {
		t.Helper()
		sh(t, "ip", "-n", nsClient, "route", verb, visited, "via", localServer, "dev", "cu0")
	}
	hasRoute := func() bool {
		return strings.Contains(sh(t, "ip", "-n", nsClient, "route", "show", visited), "dev cu0")
	}
	seen := r.localNetworkSees(names)
	r.browse()
	eventually(t, "lookups before connecting", func() bool { return len(packets(seen)) > 0 })
	route("add")
	r.mustCLI("up", "Home")
	leaks := r.localNetworkSees(others)

	if hasRoute() || !r.ping("198.51.100.7") {
		t.Error("a route from before connecting still takes traffic")
	}
	r.browse()
	route("add")
	_, _ = r.client("ping", "-c", "1", "-W", "1", "198.51.100.7")
	eventually(t, "the added route to go", func() bool { return !hasRoute() })
	if !r.ping("198.51.100.7") {
		t.Error("the diverted address does not use the tunnel")
	}

	const theirs = "nameserver " + localServer + "\nsearch new.example\n"
	if err := os.WriteFile(r.resolv, []byte(theirs), 0o644); err != nil {
		t.Fatal(err)
	}
	r.browse()
	eventually(t, "the home DNS server to come back", func() bool { return strings.Contains(r.read(r.resolv), "nameserver 192.168.160.1") })
	if out := r.mustCLI("status"); !strings.Contains(out, " connected ") {
		t.Errorf("status:\n%s", out)
	}
	r.browse()

	r.daemon.kill()
	r.browse()
	if got := packets(leaks); len(got) > 0 {
		t.Errorf("left outside the tunnel:\n%s", strings.Join(got, "\n"))
	}
	r.startDaemon()
	r.mustCLI("down")
	if !hasRoute() || r.read(r.resolv) != theirs {
		t.Errorf("not restored: route %v, resolv.conf %q", hasRoute(), r.read(r.resolv))
	}
	seen = r.localNetworkSees(names)
	r.browse()
	eventually(t, "lookups after disconnecting", func() bool { return len(packets(seen)) > 0 })
}
