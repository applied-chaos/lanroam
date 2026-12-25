//go:build linux

package linux

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
