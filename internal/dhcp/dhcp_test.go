package dhcp_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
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
}

func opt(code byte, v ...byte) []byte { return append([]byte{code, byte(len(v))}, v...) }

func (s *fakeServer) reply(req []byte, typ byte, xid []byte) []byte {
	r := make([]byte, 240)
	r[0], r[1], r[2] = 2, 1, 6
	copy(r[4:8], xid)
	copy(r[16:20], []byte{192, 168, 161, 50})
	copy(r[28:34], req[28:34])
	copy(r[236:240], []byte{99, 130, 83, 99})
	for _, o := range [][]byte{
		opt(53, typ), opt(54, 192, 168, 160, 1), opt(1, 255, 255, 252, 0), opt(3, 192, 168, 160, 1, 192, 168, 160, 2),
		opt(6, 192, 168, 160, 1, 1, 1, 1, 1), opt(15, []byte("home.lan")...), opt(51, 0, 0, 14, 16), {255},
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

func (s *fakeServer) WriteTo(p []byte, _ netip.Addr) error {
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

var errTimeout = errors.New("timeout")

func (s *fakeServer) ReadFrom(p []byte, _ time.Time) (int, error) {
	if len(s.replies) == 0 {
		return 0, errTimeout
	}
	n := copy(p, s.replies[0])
	s.replies = s.replies[1:]
	return n, nil
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestAcquireReturnsTheLeaseTheServerGave(t *testing.T) {
	c := &dhcp.Client{Conn: &fakeServer{}, MAC: mac, Timeout: time.Millisecond}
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
	c := &dhcp.Client{Conn: s, MAC: mac, Timeout: time.Millisecond}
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

func (*silent) WriteTo([]byte, netip.Addr) error { return nil }
func (*silent) ReadFrom([]byte, time.Time) (int, error) {
	time.Sleep(time.Millisecond)
	return 0, errTimeout
}

func TestRenewKeepsAddressViaCiaddr(t *testing.T) {
	s := &fakeServer{}
	c := &dhcp.Client{Conn: s, MAC: mac, Timeout: time.Millisecond}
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
