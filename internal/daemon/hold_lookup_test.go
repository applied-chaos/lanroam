package daemon

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/applied-chaos/lanroam/internal/journal"
)

type heldOS struct {
	OS
	nameservers []netip.AddrPort
	last        Hold
}

func (o *heldOS) Hold(_ context.Context, h Hold, _ *journal.Journal) error { o.last = h; return nil }
func (o *heldOS) Nameservers(context.Context) []netip.AddrPort             { return o.nameservers }

// nameserver answers every A question with addr, and refuses the rest.
func nameserver(t *testing.T, addr netip.Addr) (at netip.AddrPort, asked func() []string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	names := make(chan string, 64)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				close(names)
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			q := m.Questions[0]
			names <- q.Name.String()
			m.Response, m.Additionals = true, nil
			if q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1}, Body: &dnsmessage.AResource{A: addr.As4()}}}
			}
			out, _ := m.Pack()
			_, _ = pc.WriteTo(out, from)
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	return netip.MustParseAddrPort(pc.LocalAddr().String()), func() []string {
		_ = pc.Close()
		var out []string
		for n := range names {
			out = append(out, n)
		}
		return out
	}
}

func TestNamesAreAskedOfTheLocalNetworkOnlyWhileBlocked(t *testing.T) {
	t.Parallel()
	want := netip.MustParseAddr("203.0.113.77")
	at, asked := nameserver(t, want)
	o := &heldOS{nameservers: []netip.AddrPort{at}}
	h := &hold{os: o, log: slog.New(slog.DiscardHandler)}
	h.start(t.Context())
	got, err := h.lookup(t.Context(), "bridge.example.com")
	if err != nil || !slices.Equal(got, []netip.Addr{want}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if !slices.Equal(o.last.Nameservers, o.nameservers) {
		t.Fatalf("the DNS server is not let through: %+v", o.last)
	}
	for _, n := range asked() {
		if n != "bridge.example.com." {
			t.Errorf("the local network saw the name %q", n)
		}
	}
}

func TestLastKnownAddressIsUsedWhenNoDNSServerAnswers(t *testing.T) {
	t.Parallel()
	want := netip.MustParseAddr("203.0.113.77")
	at, stop := nameserver(t, want)
	o := &heldOS{nameservers: []netip.AddrPort{at}}
	h := &hold{os: o, log: slog.New(slog.DiscardHandler)}
	h.start(t.Context())
	if _, err := h.lookup(t.Context(), "bridge.example.com"); err != nil {
		t.Fatal(err)
	}
	stop()
	for _, ns := range [][]netip.AddrPort{{at}, nil} {
		o.nameservers = ns
		if got, err := h.lookup(t.Context(), "bridge.example.com"); err != nil || !slices.Equal(got, []netip.Addr{want}) {
			t.Fatalf("with DNS servers %v: got %v, %v", ns, got, err)
		}
	}
	if _, err := h.lookup(t.Context(), "other.example.com"); err == nil {
		t.Fatal("made up an address")
	}
}
