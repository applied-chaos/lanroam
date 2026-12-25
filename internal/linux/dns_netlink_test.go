//go:build linux

package linux

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func newDNSVisitor(t *testing.T) *fullIPv6Host {
	t.Helper()
	f := newVisitor(t, plan.BlockIPv6)
	f.s.localDNS = true // the first health check sets the home DNS server
	f.healthy(t)
	return f
}

func (f *fullIPv6Host) resolvConf(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.s.b.ResolvConf)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *fullIPv6Host) rewriteResolvConf(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(f.s.b.ResolvConf, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNetlinkHealthReportsNoHomeDNSUntilALeaseBringsAServer(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	withDNS := f.s.lease
	without := withDNS
	without.DNS = nil
	f.s.setLease(without)
	addrs, err := f.h.AddrList(f.vx, netlink.FAMILY_V4)
	if err != nil || len(addrs) != 1 {
		t.Fatalf("addresses %v, %v", addrs, err)
	}
	if err := f.h.AddrDel(f.vx, &addrs[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.s.applyLease(t.Context(), f.vx, without); err != nil {
		t.Fatal(err)
	}
	if h := f.s.Health(t.Context()); h.State != daemon.SessionConnected || !h.LocalDNS {
		t.Fatalf("lease without a DNS server: %+v", h)
	}
	f.s.setLease(withDNS)
	if h := f.s.Health(t.Context()); h.State != daemon.SessionConnected || h.LocalDNS {
		t.Fatalf("lease with a DNS server: %+v", h)
	}
}

func TestNetlinkHealthPutsTheHomeDNSServerBackAndUndoRestoresTheLatestFile(t *testing.T) {
	f := newDNSVisitor(t)
	const newest = "domain changed.example\nnameserver 10.20.0.2\n"
	for _, text := range []string{"nameserver 10.20.0.1\nsearch visited.example\n", newest} {
		f.rewriteResolvConf(t, text)
		f.healthy(t)
		if got := f.resolvConf(t); !strings.Contains(got, "nameserver 192.168.160.1\nsearch home.lan\n") || strings.Contains(got, "10.20.0.") {
			t.Fatalf("resolv.conf %q", got)
		}
	}
	f.undoAll(t)
	if got := f.resolvConf(t); got != newest {
		t.Fatalf("restored %q", got)
	}
}

const fakeResolvectl = `#!/bin/sh
# Keeps settings per interface and prints them as resolvectl does.
set -e
what=$1; shift
index() { cat /sys/class/net/$1/ifindex 2>/dev/null || echo 9; }
show() { printf 'Link %s (%s):' "$(index $1)" $1; [ -s $STATE/$what.$1 ] && printf ' %s' "$(cat $STATE/$what.$1)"; echo; }
if [ $# = 0 ]; then echo Global:; for f in $STATE/$what.*; do show ${f##*.}; done; exit; fi
dev=$1; shift
if [ $# = 0 ]; then show $dev; else echo "$*" | sed 's/^ *$//' | grep . > $STATE/$what.$dev || : ; fi
`

func TestNetlinkFullModeSilencesTheVisitedLinkInSystemdResolved(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte(fakeResolvectl), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("STATE", dir)
	set := func(what, dev, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, what+"."+dev), []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what, dev, value string) {
		t.Helper()
		if b, _ := os.ReadFile(filepath.Join(dir, what+"."+dev)); strings.TrimSpace(string(b)) != value {
			t.Errorf("%s of %s is %q, want %q", what, dev, b, value)
		}
	}
	f := newVisitor(t, plan.BlockIPv6)
	f.s.b.DNS = DNSResolved
	f.rewriteResolvConf(t, "nameserver 127.0.0.53\n")
	f.s.localDNS = true
	set("dns", "phys0", "10.20.0.1")
	set("domain", "phys0", "visited.example")
	set("default-route", "phys0", "yes")
	f.healthy(t)
	want("dns", VXLANInterface, "192.168.160.1")
	want("domain", VXLANInterface, "~. home.lan")
	want("dns", "phys0", "")

	// NetworkManager applies a renewed lease.
	set("dns", "phys0", "10.20.0.2 10.20.0.3")
	set("domain", "phys0", "com ~org")
	f.healthy(t)
	want("dns", "phys0", "")
	if n := strings.Count(journalKinds(f), string(opLinkDNS)); n != 1 {
		t.Errorf("%d journal entries for one interface", n)
	}
	if got := f.resolvConf(t); got != "nameserver 127.0.0.53\n" {
		t.Errorf("resolv.conf %q", got)
	}
	f.undoAll(t)
	want("dns", "phys0", "10.20.0.2 10.20.0.3")
	want("domain", "phys0", "com ~org")
	want("default-route", "phys0", "yes")
}

func journalKinds(f *fullIPv6Host) string {
	var kinds []string
	for _, op := range f.s.spec.Journal.Pending() {
		kinds = append(kinds, op.Kind)
	}
	return strings.Join(kinds, " ")
}
