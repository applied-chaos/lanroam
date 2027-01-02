//go:build linux

package linux

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func TestLocalDNSLastsUntilALeaseBringsAServer(t *testing.T) {
	dir := t.TempDir()
	j, err := journal.Open(filepath.Join(dir, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	conf := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 172.20.10.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &session{b: &Backend{DNS: DNSResolvConf, ResolvConf: conf, StateDir: dir}, spec: daemon.Spec{Mode: plan.Full, Journal: j}, localDNS: true}
	s.followDNS(context.Background(), dhcp.Lease{})
	if !s.localDNS {
		t.Fatal("cleared with no DNS server")
	}
	s.followDNS(context.Background(), dhcp.Lease{DNS: []netip.Addr{netip.MustParseAddr("192.168.160.1")}})
	b, err := os.ReadFile(conf)
	if s.localDNS || err != nil || !strings.Contains(string(b), "nameserver 192.168.160.1") {
		t.Fatalf("local %v, resolv.conf %q, %v", s.localDNS, b, err)
	}
}

func TestAFilterCountsAsActiveOnlyOnceLoaded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root could load the filter")
	}
	j, err := journal.Open(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	s := &session{b: &Backend{}, spec: daemon.Spec{Mode: plan.Full, Journal: j}}
	s.p.Endpoint = netip.MustParseAddrPort("203.0.113.9:51820")
	if err := s.keepFilter(nil, netip.MustParsePrefix("192.168.160.0/24")); err == nil {
		t.Fatal("setup: the filter was loaded without the right to")
	}
	if s.b.filtering.Load() {
		t.Fatal("a filter that failed to load counts as active")
	}
}

func TestLocalDNSServersAreFoundBehindALocalStub(t *testing.T) {
	dir := t.TempDir()
	write := func(name, servers string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(servers), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stub := write("stub", "nameserver 127.0.0.1\n")
	behind := write("behind", "nameserver 10.20.0.1\nnameserver 8.8.8.8\n")
	other := write("other", "nameserver 8.8.8.8\nnameserver fe80::1%eth0\n")
	got := fmt.Sprint(nameserversInAny(stub, behind, filepath.Join(dir, "missing"), other))
	if want := "[10.20.0.1:53 8.8.8.8:53 [fe80::1%eth0]:53]"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// stubResolvectl puts a stand-in first in PATH that logs its arguments and then runs script.
func stubResolvectl(t *testing.T, script string) (calls func() string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte("#!/bin/sh\necho \"$@\" >> "+log+"\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return func() string { b, _ := os.ReadFile(log); return string(b) }
}

func TestAHomeDomainFixedDuringASessionIsTakenUp(t *testing.T) {
	calls := stubResolvectl(t, "")
	s := &session{b: &Backend{DNS: DNSResolved}, spec: daemon.Spec{Mode: plan.Subnet}}
	l := dhcp.Lease{DNS: []netip.Addr{netip.MustParseAddr("192.168.160.1")}, Domain: "com"}
	s.followDNS(t.Context(), l)
	if got := calls(); got != "" {
		t.Fatalf("a refused domain was set: %s", got)
	}
	l.Domain = "home.lan"
	for range 2 {
		s.followDNS(t.Context(), l)
	}
	if got := calls(); strings.Count(got, "dns "+VXLANInterface+" 192.168.160.1") != 1 || !strings.Contains(got, "domain "+VXLANInterface+" ~home.lan") {
		t.Fatalf("got %q", got)
	}
}

func TestAStuckResolverDoesNotHoldUpDisconnecting(t *testing.T) {
	stubResolvectl(t, "exec sleep 60")
	start := time.Now()
	err := (&Backend{DNS: DNSResolved}).Undo(t.Context(), journal.Op{Kind: string(opLinkDNS), Args: map[string]string{"dev": "lo", "dns": "10.20.0.1"}})
	if took := time.Since(start); err == nil || !strings.Contains(err.Error(), "does not answer") || took > 10*time.Second {
		t.Fatalf("%v after %s", err, took)
	}
}

func TestARouteToAServerInTheLeaseIsStillOffered(t *testing.T) {
	const lease = "ADDRESS=10.20.0.5\nROUTER=10.20.0.1\nDNS=8.8.8.8 10.20.0.1\nNTP=203.0.113.4\nROUTES=198.51.100.0/24,10.20.0.1\n"
	for dst, want := range map[string]bool{
		"8.8.8.8/32": true, "203.0.113.4/32": true, "198.51.100.0/24": true, "9.9.9.9/32": false, "8.8.8.8/31": false,
	} {
		if got := offers(lease, netip.MustParsePrefix(dst)); got != want {
			t.Errorf("%s offered: %v", dst, got)
		}
	}
}
