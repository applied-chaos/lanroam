package daemon

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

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

func TestATrailingDotNamesTheSameHost(t *testing.T) {
	t.Parallel()
	want := netip.MustParseAddr("203.0.113.77")
	at, asked := nameserver(t, want)
	o := &heldOS{nameservers: []netip.AddrPort{at}}
	h := &hold{os: o, log: slog.New(slog.DiscardHandler)}
	h.start(t.Context())
	if got, err := h.lookup(t.Context(), "admin.example.com."); err != nil || !slices.Equal(got, []netip.Addr{want}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, n := range asked() {
		if n != "admin.example.com." {
			t.Errorf("asked for %q", n)
		}
	}
	o.nameservers = nil
	if got, err := h.lookup(t.Context(), "admin.example.com"); err != nil || !slices.Equal(got, []netip.Addr{want}) {
		t.Fatalf("not remembered without the dot: %v, %v", got, err)
	}
}

func TestSilentDNSServersLeaveTimeForTheLastKnownAddress(t *testing.T) {
	t.Parallel()
	var silent []netip.AddrPort
	for range maxNameservers {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		silent = append(silent, netip.MustParseAddrPort(pc.LocalAddr().String()))
	}
	want := []netip.Addr{netip.MustParseAddr("203.0.113.77")}
	h := &hold{os: &heldOS{nameservers: silent}, log: slog.New(slog.DiscardHandler)}
	h.known.Store("admin.example.com", want)
	h.start(t.Context())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got, err := h.lookup(ctx, "admin.example.com"); err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v", got, err)
	}
}

// bothFamilies listens on one port of each loopback address in listen.
func bothFamilies(t *testing.T, listen ...string) (port string) {
	t.Helper()
	port = "0"
	for _, a := range listen {
		ln, err := net.Listen("tcp", net.JoinHostPort(a, port))
		if err != nil {
			t.Skipf("cannot listen on %s: %v", a, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		_, port, _ = net.SplitHostPort(ln.Addr().String())
	}
	return port
}

func TestAdminIsDialledOverIPv4FirstWhileBlocked(t *testing.T) {
	t.Parallel()
	v6, v4 := netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")
	for name, tc := range map[string]struct {
		listen []string
		want   netip.Addr
	}{
		"both answer":    {[]string{"::1", "127.0.0.1"}, v4},
		"only IPv6 does": {[]string{"::1"}, v6},
		"only IPv4 does": {[]string{"127.0.0.1"}, v4},
	} {
		t.Run(name, func(t *testing.T) {
			port := bothFamilies(t, tc.listen...)
			h := &hold{os: &heldOS{}, log: slog.New(slog.DiscardHandler)}
			known := []netip.Addr{v6, netip.AddrFrom16(v4.As16())} // IPv4-mapped, as the system's resolver may answer
			h.known.Store("admin.example.com", known)
			h.start(t.Context())
			c, err := h.dial(t.Context(), "tcp", "admin.example.com:"+port)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if got := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(); got != tc.want {
				t.Fatalf("dialled %v", got)
			}
			if known[0] != v6 {
				t.Fatal("changed the remembered addresses")
			}
		})
	}
}

func TestAHungAddressLeavesTimeForTheNext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		if got := dialBudget(t.Context(), 1); got != dialTimeout {
			t.Errorf("the only address gets %v", got)
		}
		if got := dialBudget(t.Context(), 2); got != nextAddressAfter {
			t.Errorf("the first of two gets %v", got)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		if got := dialBudget(ctx, 2); got != 2*time.Second {
			t.Errorf("the first of two gets %v of 4s", got)
		}
		if got := dialBudget(ctx, 1); got != 4*time.Second {
			t.Errorf("the last gets %v of 4s", got)
		}
	})
}

func TestSilentDNSServersFitInsideARequestWhoseDeadlineIsNotPassedOn(t *testing.T) {
	t.Parallel()
	var silent []netip.AddrPort
	for range maxNameservers {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		silent = append(silent, netip.MustParseAddrPort(pc.LocalAddr().String()))
	}
	port := bothFamilies(t, "127.0.0.1")
	h := &hold{os: &heldOS{nameservers: silent}, log: slog.New(slog.DiscardHandler)}
	h.known.Store("admin.example.com", []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	h.start(t.Context())
	began := time.Now()
	c, err := h.dial(t.Context(), "tcp", net.JoinHostPort("admin.example.com", port))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if took := time.Since(began); took > profileTimeout-time.Second {
		t.Fatalf("connected after %v, too late for a request with %v", took, profileTimeout)
	}
}
