package dhcp_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/dhcp"
)

var mac = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}

// fakeServer answers DHCP like a home router; it is the Conn boundary the real UDP socket sits behind.
type fakeServer struct {
	replies  [][]byte
	nakFirst bool
	seen     []byte // message types received, in order
	lastReq  []byte
	wrongXID bool
	mask     []byte  // option 1 override
	yiaddr   []byte  // leased address override
	domain   *string // option 15 override
}

func opt(code byte, v ...byte) []byte { return append([]byte{code, byte(len(v))}, v...) }

func (s *fakeServer) reply(req []byte, typ byte, xid []byte) []byte {
	r := make([]byte, 240)
	r[0], r[1], r[2] = 2, 1, 6
	copy(r[4:8], xid)
	copy(r[16:20], []byte{192, 168, 161, 50})
	if s.yiaddr != nil {
		copy(r[16:20], s.yiaddr)
	}
	copy(r[28:34], req[28:34])
	copy(r[236:240], []byte{99, 130, 83, 99})
	mask, domain := []byte{255, 255, 252, 0}, "home.lan"
	if s.mask != nil {
		mask = s.mask
	}
	if s.domain != nil {
		domain = *s.domain
	}
	for _, o := range [][]byte{
		opt(53, typ), opt(54, 192, 168, 160, 1), opt(1, mask...), opt(3, 192, 168, 160, 1, 192, 168, 160, 2),
		opt(6, 192, 168, 160, 1, 1, 1, 1, 1), opt(15, []byte(domain)...), opt(51, 0, 0, 14, 16), {255},
	} {
		r = append(r, o...)
	}
	return r
}

func msgType(p []byte) byte {
	for o := p[240:]; len(o) >= 2 && o[0] != 255; o = o[2+int(o[1]):] {
		if o[0] == 53 {
			return o[2]
		}
	}
	return 0
}

func (s *fakeServer) Send(p []byte) error {
	xid := p[4:8]
	if s.wrongXID {
		s.wrongXID = false
		s.replies = append(s.replies, s.reply(p, 2, []byte{9, 9, 9, 9}))
	}
	typ := msgType(p)
	s.seen = append(s.seen, typ)
	switch typ {
	case 1:
		s.replies = append(s.replies, s.reply(p, 2, xid))
	case 3:
		s.lastReq = p
		if s.nakFirst {
			s.nakFirst = false
			s.replies = append(s.replies, s.reply(p, 6, xid))
			return nil
		}
		s.replies = append(s.replies, s.reply(p, 5, xid))
	}
	return nil
}

func (s *fakeServer) ReadFrom(p []byte, _ time.Time) (int, error) {
	if len(s.replies) == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(p, s.replies[0])
	s.replies = s.replies[1:]
	return n, nil
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestAcquireReturnsTheLeaseTheServerGave(t *testing.T) {
	c := &dhcp.Client{Conn: &fakeServer{}, MAC: mac}
	l, err := c.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if l.Address != ip("192.168.161.50") || l.Subnet != netip.MustParsePrefix("192.168.160.0/22") || l.Router != ip("192.168.160.1") ||
		l.Server != ip("192.168.160.1") || l.Domain != "home.lan" || l.Duration != time.Hour ||
		len(l.DNS) != 2 || l.DNS[1] != ip("1.1.1.1") {
		t.Fatalf("%+v", l)
	}
	if l.RenewAfter() != 30*time.Minute {
		t.Fatalf("renew %v", l.RenewAfter())
	}
}

func TestAcquireRestartsAfterNAKAndIgnoresForeignReplies(t *testing.T) {
	s := &fakeServer{nakFirst: true, wrongXID: true}
	c := &dhcp.Client{Conn: s, MAC: mac}
	if _, err := c.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []byte{1, 3, 1, 3}; string(s.seen) != string(want) {
		t.Fatalf("exchange %v, want %v", s.seen, want)
	}
}

func TestAcquireGivesUpWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	c := &dhcp.Client{Conn: &silent{}, MAC: mac, Timeout: time.Millisecond}
	if _, err := c.Acquire(ctx); err == nil {
		t.Fatal("no error")
	}
}

type silent struct{}

func (*silent) Send([]byte) error { return nil }
func (*silent) ReadFrom(_ []byte, deadline time.Time) (int, error) {
	time.Sleep(time.Until(deadline))
	return 0, os.ErrDeadlineExceeded
}

func TestRenewKeepsAddressViaCiaddr(t *testing.T) {
	s := &fakeServer{}
	c := &dhcp.Client{Conn: s, MAC: mac}
	l, _ := c.Acquire(context.Background())
	nl, err := c.Renew(context.Background(), l)
	if err != nil || nl.Address != l.Address {
		t.Fatalf("%+v %v", nl, err)
	}
	if got := netip.AddrFrom4([4]byte(s.lastReq[12:16])); got != l.Address {
		t.Fatalf("ciaddr %v", got)
	}
	if binary.BigEndian.Uint16(s.lastReq[10:12]) != 0 {
		t.Fatal("broadcast flag set on renew")
	}
}

func TestAcquireRejectsUnsafeMasks(t *testing.T) {
	for _, mask := range [][]byte{{0, 0, 0, 0}, {255, 0, 255, 0}, {255, 255, 255, 254}, {255, 255, 255, 255}} {
		s := &fakeServer{mask: mask}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		c := &dhcp.Client{Conn: s, MAC: mac}
		if l, err := c.Acquire(ctx); err == nil {
			t.Errorf("mask %v accepted: %+v", mask, l)
		}
		cancel()
	}
}

func TestAcquireRejectsNonsensicalAddresses(t *testing.T) {
	for _, a := range [][]byte{
		{0, 0, 0, 0}, {127, 0, 0, 1}, {224, 0, 0, 1}, {169, 254, 1, 1}, {255, 255, 255, 255},
		{192, 168, 160, 0}, {192, 168, 163, 255}, // network and broadcast of 192.168.160.0/22
	} {
		s := &fakeServer{yiaddr: a}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		c := &dhcp.Client{Conn: s, MAC: mac}
		if l, err := c.Acquire(ctx); err == nil {
			t.Errorf("address %v accepted: %+v", a, l)
		}
		cancel()
	}
}

func TestAcquireDropsInvalidDomainButKeepsLease(t *testing.T) {
	for _, d := range []string{"x.test\nnameserver 192.0.2.1", ".", "a.test com", "~.", "-a.test", "a..test", "a_b.test", ""} {
		c := &dhcp.Client{Conn: &fakeServer{domain: &d}, MAC: mac}
		l, err := c.Acquire(context.Background())
		if err != nil || l.Domain != "" || l.Address != ip("192.168.161.50") {
			t.Errorf("domain %q: %+v %v", d, l, err)
		}
	}
}

func TestAcquireNormalisesDomainCase(t *testing.T) {
	d := "Home.LAN"
	c := &dhcp.Client{Conn: &fakeServer{domain: &d}, MAC: mac}
	if l, err := c.Acquire(context.Background()); err != nil || l.Domain != "home.lan" {
		t.Fatalf("%+v %v", l, err)
	}
}

func TestAnExchangeEndsSoonAfterItsContext(t *testing.T) {
	c := &dhcp.Client{Conn: &silent{}, MAC: mac, Timeout: time.Hour}
	for name, run := range map[string]func(context.Context) error{
		"acquire": func(ctx context.Context) error { _, err := c.Acquire(ctx); return err },
		"renew": func(ctx context.Context) error {
			_, err := c.Renew(ctx, dhcp.Lease{Address: ip("192.168.161.50")})
			return err
		},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() { result <- run(ctx) }()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: still waiting for a reply", name)
		}
	}
}

// broken is a socket whose interface has gone.
type broken struct{}

var errBroken = errors.New("network is down")

func (broken) Send([]byte) error                       { return nil }
func (broken) ReadFrom([]byte, time.Time) (int, error) { return 0, errBroken }

func TestASocketErrorEndsTheExchangeAtOnce(t *testing.T) {
	c := &dhcp.Client{Conn: broken{}, MAC: mac}
	start := time.Now()
	if _, err := c.Acquire(t.Context()); !errors.Is(err, errBroken) {
		t.Errorf("acquire: %v", err)
	}
	if _, err := c.Renew(t.Context(), dhcp.Lease{Address: ip("192.168.161.50")}); !errors.Is(err, errBroken) {
		t.Errorf("renew: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v", took)
	}
}

func TestRenewalStartsBeforeTheLeaseExpires(t *testing.T) {
	for _, c := range []struct{ t1, want time.Duration }{
		{0, 30 * time.Minute},
		{20 * time.Minute, 20 * time.Minute},
		{59 * time.Minute, 59 * time.Minute},
		{time.Hour, 30 * time.Minute},
		{1<<32*time.Second - time.Second, 30 * time.Minute},
	} {
		if got := (dhcp.Lease{Duration: time.Hour, Renew: c.t1}).RenewAfter(); got != c.want {
			t.Errorf("T1 %v: renews after %v, want %v", c.t1, got, c.want)
		}
	}
}
