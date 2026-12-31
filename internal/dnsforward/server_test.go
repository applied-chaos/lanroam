package dnsforward

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

const (
	typeA    = dnsmessage.TypeA
	typeAAAA = dnsmessage.TypeAAAA
	typeTXT  = dnsmessage.TypeTXT
	typePTR  = dnsmessage.TypePTR
	notFound = dnsmessage.RCodeNameError
	servFail = dnsmessage.RCodeServerFailure
	success  = dnsmessage.RCodeSuccess
)

// loopbackPort is random because Windows hands out free ports in order, and can reserve a whole run of them for TCP or UDP.
func loopbackPort() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(20000+rand.IntN(40000)))
}

func pair(t testing.TB) (*net.UDPConn, *net.TCPListener) {
	t.Helper()
	var err error
	for range 50 {
		a := loopbackPort()
		var u *net.UDPConn
		if u, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(a)); err != nil {
			continue
		}
		var l *net.TCPListener
		if l, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(a)); err == nil {
			t.Cleanup(func() { _ = u.Close(); _ = l.Close() })
			return u, l
		}
		_ = u.Close()
	}
	t.Fatalf("no port free for both UDP and TCP: %v", err)
	return nil, nil
}

func port(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

// upstream is a DNS server that sends whatever reply returns for a query.
type upstream struct {
	addr  netip.AddrPort
	mu    sync.Mutex
	seen  [][]byte
	ports map[uint16]bool
}

func (u *upstream) note(q []byte, from netip.AddrPort) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seen = append(u.seen, q)
	u.ports[from.Port()] = true
}

func (u *upstream) count() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.seen) }

func newUpstream(t testing.TB, reply func(q []byte, tcp bool) [][]byte) *upstream {
	t.Helper()
	c, l := pair(t)
	u := &upstream{addr: port(c), ports: map[uint16]bool{}}
	go func() {
		buf := make([]byte, maxMessage)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				if isClosed(err) {
					return
				}
				continue
			}
			q := bytes.Clone(buf[:n])
			u.note(q, from)
			go func() {
				for _, a := range reply(q, false) {
					_, _ = c.WriteToUDPAddrPort(a, from)
				}
			}()
		}
	}()
	go func() {
		for {
			tc, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = tc.Close() }()
				q, err := readFramed(tc)
				if err != nil {
					return
				}
				u.note(q, tc.RemoteAddr().(*net.TCPAddr).AddrPort())
				for _, a := range reply(q, true) {
					_ = writeFramed(tc, a)
				}
			}()
		}
	}()
	return u
}

func query(t testing.TB, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// respond turns q into an answer with code and any extra bytes after the question.
func respond(q []byte, code dnsmessage.RCode, extra ...byte) []byte {
	a := append(bytes.Clone(q), extra...)
	a[2] |= 0x80
	a[3] = a[3]&0xf0 | byte(code)
	return a
}

func record(name string, body dnsmessage.ResourceBody) dnsmessage.Resource {
	r := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET | cacheFlush, TTL: 4500}, Body: body}
	switch body.(type) {
	case *dnsmessage.AResource:
		r.Header.Type = typeA
	case *dnsmessage.AAAAResource:
		r.Header.Type = typeAAAA
	case *dnsmessage.TXTResource:
		r.Header.Type = typeTXT
	case *dnsmessage.PTRResource:
		r.Header.Type = typePTR
	}
	return r
}

func a4(last byte) *dnsmessage.AResource { return &dnsmessage.AResource{A: [4]byte{192, 0, 2, last}} }

func pack(t testing.TB, id uint16, rs ...dnsmessage.Resource) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, Response: true, Authoritative: true}, Answers: rs}
	b, err := m.Pack()
	if err != nil {
		t.Error(err)
	}
	return b
}

// newDevices is the multicast group: every device answers there for the records it has.
func newDevices(t testing.TB, rs ...dnsmessage.Resource) *upstream {
	return newUpstream(t, deviceReplies(t, rs...))
}

func deviceReplies(t testing.TB, rs ...dnsmessage.Resource) func([]byte, bool) [][]byte {
	return func(q []byte, _ bool) [][]byte {
		qu, err := parseQuestion(q)
		if err != nil {
			t.Error(err)
			return nil
		}
		var out [][]byte
		for _, r := range rs {
			if r.Header.Type == qu.qtype && strings.EqualFold(r.Header.Name.String(), strings.Join(qu.labels, ".")+".") {
				out = append(out, pack(t, binary.BigEndian.Uint16(q), r))
			}
		}
		return out
	}
}

func loopback(t testing.TB) Link {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return Link{Index: i.Index, Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
		}
	}
	t.Fatal("no loopback interface")
	return Link{}
}

func run(t testing.TB, n *Network, devices *upstream) *Server {
	t.Helper()
	if n.Link.Index == 0 {
		n.Link = loopback(t)
	}
	if devices == nil {
		devices = newDevices(t)
	}
	var err error
	for range 50 { // the port may be taken
		var s *Server
		if s, err = start([]netip.AddrPort{loopbackPort()}, n, []netip.AddrPort{devices.addr}); err == nil {
			t.Cleanup(s.Close)
			return s
		}
	}
	t.Fatal(err)
	return nil
}

func ask(t testing.TB, s *Server, network string, q []byte) ([]byte, error) {
	t.Helper()
	c, err := net.Dial(network, s.Addr().String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if network == "tcp" {
		if err := writeFramed(c, q); err != nil {
			return nil, err
		}
		return readFramed(c)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, maxMessage)
	n, err := c.Read(b)
	return b[:n], err
}

func lookup(t testing.TB, s *Server, network, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	b, err := ask(t, s, network, query(t, name, typ))
	if err != nil {
		t.Fatalf("%s %v: %v", name, typ, err)
	}
	return unpackAnswer(t, name, b)
}

func unpackAnswer(t testing.TB, name string, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	if m.ID != 0x1234 || !m.Response || len(m.Questions) != 1 {
		t.Fatalf("%s: %+v", name, m)
	}
	return m
}

func servers(us ...*upstream) []netip.AddrPort {
	var out []netip.AddrPort
	for _, u := range us {
		out = append(out, u.addr)
	}
	return out
}

func echo(code dnsmessage.RCode) func([]byte, bool) [][]byte {
	return func(q []byte, _ bool) [][]byte { return [][]byte{respond(q, code)} }
}

func silent([]byte, bool) [][]byte { return nil }

func TestQueriesAndAnswersPassThroughUnchanged(t *testing.T) {
	t.Parallel()
	// Not real records: nothing after the question may be interpreted.
	tail := bytes.Repeat([]byte{0xc0, 0xff, 0x00, 0x41}, 9000)
	up := newUpstream(t, func(q []byte, tcp bool) [][]byte {
		if tcp {
			return [][]byte{respond(q, success, tail...)}
		}
		return [][]byte{respond(q, success, tail[:3000]...)}
	})
	s := run(t, &Network{Servers: servers(up)}, nil)
	ids := map[string]bool{}
	for i := range 20 {
		q := query(t, "MiXed.Example.com.", dnsmessage.Type(65))
		q = append(q, 0, 0, 41, 0xff, 0xff, 0, 0, 0x80, 0, 0, 3, 'x', 'y', 'z') // an OPT record with DNSSEC OK and an odd option
		q[11] = 1
		network, want := "udp", tail[:3000]
		if i%2 == 1 {
			network, want = "tcp", tail
		}
		a, err := ask(t, s, network, q)
		if err != nil || !bytes.Equal(a, respond(q, success, want...)) {
			t.Fatalf("%s: %d bytes, %v", network, len(a), err)
		}
		up.mu.Lock()
		got := up.seen[len(up.seen)-1]
		up.mu.Unlock()
		if !bytes.Equal(got[2:], q[2:]) {
			t.Fatalf("server got %x", got)
		}
		ids[string(got[:2])] = true
	}
	if len(ids) < 15 || len(up.ports) < 10 {
		t.Errorf("only %d query IDs and %d source ports in 20 queries", len(ids), len(up.ports))
	}
}

func TestTruncatedAnswerLetsTheClientRetryOverTCP(t *testing.T) {
	t.Parallel()
	up := newUpstream(t, func(q []byte, tcp bool) [][]byte {
		a := respond(q, success)
		if !tcp {
			a[2] |= 2
		}
		return [][]byte{a}
	})
	s := run(t, &Network{Servers: servers(up)}, nil)
	if m := lookup(t, s, "udp", "big.example.com.", typeTXT); !m.Truncated {
		t.Fatal("truncation hidden from the client")
	}
	if m := lookup(t, s, "tcp", "big.example.com.", typeTXT); m.Truncated {
		t.Fatal("asked over UDP again")
	}
}

func TestNextServerIsTriedAndTheGoodOneRemembered(t *testing.T) {
	t.Parallel()
	closed, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	dead := &upstream{addr: port(closed)}
	_ = closed.Close()
	slow, failing, good := newUpstream(t, silent), newUpstream(t, echo(servFail)), newUpstream(t, echo(success))
	s := run(t, &Network{Servers: servers(dead, slow, failing, good)}, nil)
	for _, network := range []string{"udp", "tcp"} {
		if m := lookup(t, s, network, "example.com.", typeA); m.RCode != success {
			t.Fatalf("%s: %v", network, m.RCode)
		}
	}
	before, begin := slow.count(), time.Now()
	lookup(t, s, "udp", "example.org.", typeA)
	if d := time.Since(begin); d > time.Second || slow.count() != before {
		t.Fatalf("took %v and asked the slow server again", d)
	}
}

func TestARefusalIsPassedOnOnlyWhenNoServerDoesBetter(t *testing.T) {
	t.Parallel()
	refusing := newUpstream(t, echo(dnsmessage.RCodeRefused))
	s := run(t, &Network{Servers: servers(refusing, newUpstream(t, echo(notFound)))}, nil)
	if m := lookup(t, s, "udp", "example.com.", typeA); m.RCode != notFound {
		t.Fatal(m.RCode)
	}
	s.SetNetwork(&Network{Servers: servers(refusing), Link: loopback(t)})
	if m := lookup(t, s, "udp", "example.com.", typeA); m.RCode != dnsmessage.RCodeRefused {
		t.Fatal(m.RCode)
	}
	s.SetNetwork(&Network{Link: loopback(t)})
	if m := lookup(t, s, "udp", "example.com.", typeA); m.RCode != servFail {
		t.Fatal(m.RCode)
	}
}

func TestLiesAreIgnoredAndTheRealAnswerStillAccepted(t *testing.T) {
	t.Parallel()
	stranger, _ := pair(t)
	lies := func(q []byte) [][]byte {
		id, name, typ, notAnswer := respond(q, notFound), respond(q, notFound), respond(q, notFound), bytes.Clone(q)
		id[0] ^= 0xff
		name[headerLen+1] = 'z'
		typ[len(typ)-3] = 28
		return [][]byte{id, name, typ, notAnswer, {}, {1, 2, 3}}
	}
	up := newUpstream(t, func(q []byte, tcp bool) [][]byte {
		if tcp {
			return lies(q)[:1]
		}
		return append(lies(q), respond(q, success))
	})
	s := run(t, &Network{Servers: servers(up)}, nil)
	if m := lookup(t, s, "udp", "example.com.", typeA); m.RCode != success {
		t.Fatal(m.RCode)
	}
	if n := s.Stats().BadAnswers; n < 4 {
		t.Errorf("%d bad answers counted", n)
	}
	if m := lookup(t, s, "tcp", "example.com.", typeA); m.RCode != servFail {
		t.Fatalf("lie over TCP: %v", m.RCode)
	}

	// The right answer from the wrong address.
	var target atomic.Pointer[netip.AddrPort]
	quiet, _ := pair(t)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := quiet.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			target.Store(&from)
			_, _ = stranger.WriteToUDPAddrPort(respond(buf[:n], success), from)
		}
	}()
	s.SetNetwork(&Network{Servers: []netip.AddrPort{port(quiet)}, Link: loopback(t)})
	if m := lookup(t, s, "udp", "example.com.", typeA); m.RCode != servFail || target.Load() == nil {
		t.Fatalf("stranger's answer: %v", m.RCode)
	}
}

func TestALostQueryIsSentAgainWithAFreshID(t *testing.T) {
	t.Parallel()
	const never = -1
	for name, tc := range map[string]struct {
		answers []time.Duration // how long the server takes to answer each attempt
		queries int
		took    time.Duration
		err     error
	}{
		"none lost":                  {[]time.Duration{0}, 1, 0, nil},
		"one lost":                   {[]time.Duration{never, 0}, 2, 400 * time.Millisecond, nil},
		"two lost":                   {[]time.Duration{never, never, 0}, 3, time.Second, nil},
		"all lost":                   {[]time.Duration{never, never, never}, 3, 2500 * time.Millisecond, errNoServer},
		"a late answer to the first": {[]time.Duration{700 * time.Millisecond, never}, 2, 700 * time.Millisecond, nil},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				var seen [][]byte
				s := &Server{connect: func(context.Context, string, string) (net.Conn, error) {
					ours, theirs := net.Pipe()
					go func() {
						defer func() { _ = theirs.Close() }()
						b := make([]byte, maxMessage)
						n, err := theirs.Read(b)
						if err != nil {
							return
						}
						mu.Lock()
						wait := tc.answers[len(seen)]
						seen = append(seen, b[:n])
						mu.Unlock()
						if wait == never {
							_, _ = theirs.Read(b) // until the attempt ends
							return
						}
						time.Sleep(wait)
						_, _ = theirs.Write(respond(b[:n], success))
					}()
					return ours, nil
				}}
				raw := query(t, "example.com.", typeA)
				q, err := parseQuestion(raw)
				if err != nil {
					t.Fatal(err)
				}
				begin := time.Now()
				_, err = s.forward(t.Context(), &Network{Servers: []netip.AddrPort{loopbackPort()}}, raw, q, false)
				if took := time.Since(begin); !errors.Is(err, tc.err) || took != tc.took {
					t.Errorf("%v after %v", err, took)
				}
				mu.Lock()
				defer mu.Unlock()
				ids := map[string]bool{}
				for _, q := range seen {
					ids[string(q[:2])] = true
				}
				if len(seen) != tc.queries || len(ids) != tc.queries {
					t.Errorf("%d queries with %d IDs", len(seen), len(ids))
				}
			})
		})
	}
}

func TestADeadServerIsAskedFromAFreshPortEachTime(t *testing.T) {
	t.Parallel()
	up := newUpstream(t, silent)
	s := run(t, &Network{Servers: servers(up)}, nil)
	m := lookup(t, s, "udp", "example.com.", typeA)
	up.mu.Lock()
	defer up.mu.Unlock()
	if m.RCode != servFail || len(up.seen) != 3 || len(up.ports) != 3 {
		t.Fatalf("%v after %d attempts from %d ports", m.RCode, len(up.seen), len(up.ports))
	}
}

// pipeLink is an in-memory socket to the group, as real ones do not work in virtual time.
type pipeLink struct {
	net.Conn
	from netip.AddrPort
}

func (p pipeLink) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, err := p.Read(b)
	if errors.Is(err, io.ErrClosedPipe) {
		err = net.ErrClosed
	}
	return n, p.from, err
}

func (p pipeLink) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) { return p.Write(b) }

func inMemory(t *testing.T, devices func(q []byte, tcp bool) [][]byte) *Server {
	group := netip.MustParseAddrPort("127.0.0.1:5353")
	s := &Server{ctx: t.Context(), groups: []netip.AddrPort{group}}
	s.open = func(Link, netip.AddrPort) (packetConn, netip.AddrPort, error) {
		ours, theirs := net.Pipe()
		go func() {
			defer func() { _ = theirs.Close() }()
			b := make([]byte, maxMessage)
			for {
				n, err := theirs.Read(b)
				if err != nil {
					return
				}
				q := bytes.Clone(b[:n])
				// Apart from the reading, as a pipe holds nothing and the server sends all its queries before it reads.
				go func() {
					for _, a := range devices(q, false) {
						_, _ = theirs.Write(a)
					}
				}()
			}
		}()
		return pipeLink{ours, group}, group, nil
	}
	s.connect = func(context.Context, string, string) (net.Conn, error) {
		t.Error("a DNS server was asked")
		return nil, errNoServer
	}
	s.SetNetwork(&Network{Servers: []netip.AddrPort{loopbackPort()}, Link: Link{Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}})
	return s
}

func timedLookup(t *testing.T, s *Server, name string, typ dnsmessage.Type, tcp bool) (dnsmessage.Message, time.Duration) {
	t.Helper()
	raw := query(t, name, typ)
	begin := time.Now()
	b := s.answer(raw, tcp)
	took := time.Since(begin)
	return unpackAnswer(t, name, b), took
}

func TestLocalNamesAreAskedOfDevicesOnly(t *testing.T) {
	t.Parallel()
	v6 := &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::7").As16()}
	devices := deviceReplies(t,
		record("printer.local.", a4(1)), record("printer.local.", a4(2)), record("printer.local.", a4(1)),
		record("nas.local.", a4(3)), record("nas.local.", v6), record("nas.local.", &dnsmessage.TXTResource{TXT: []string{"a=b"}}))
	synctest.Test(t, func(t *testing.T) {
		s := inMemory(t, devices)
		for _, tc := range []struct {
			name    string
			typ     dnsmessage.Type
			code    dnsmessage.RCode
			answers int
		}{
			{"printer.local.", typeA, success, 2},
			{"PRINTER.Local.", typeA, success, 2},
			{"printer.local.", typeAAAA, success, 0},
			{"printer.local.", dnsmessage.Type(65), success, 0},
			{"nas.local.", typeAAAA, success, 1},
			{"nas.local.", typeTXT, success, 1},
			{"nobody.local.", typeA, notFound, 0},
			{"nobody.local.", typeTXT, notFound, 0},
		} {
			for _, tcp := range []bool{false, true} {
				want := mdnsSettle
				if tc.code == notFound {
					want = mdnsWait
				}
				m, took := timedLookup(t, s, tc.name, tc.typ, tcp)
				if took != want {
					t.Errorf("%s %v took %v", tc.name, tc.typ, took)
				}
				if m.RCode != tc.code || len(m.Answers) != tc.answers {
					t.Errorf("%s %v tcp %v: %v with %d answers, want %v with %d", tc.name, tc.typ, tcp, m.RCode, len(m.Answers), tc.code, tc.answers)
				}
				for _, r := range m.Answers {
					if r.Header.Type != tc.typ || r.Header.Class != dnsmessage.ClassINET || r.Header.TTL > mdnsTTL {
						t.Errorf("%s: %+v", tc.name, r.Header)
					}
				}
			}
		}
	})
}

// reply answers a device query for name with r, whatever the type asked.
func reply(t testing.TB, q []byte, r dnsmessage.Resource) [][]byte {
	return [][]byte{pack(t, binary.BigEndian.Uint16(q), r)}
}

func TestSlowAndMissedDevicesAreStillFound(t *testing.T) {
	t.Parallel()
	isA := func(q []byte) bool { qu, err := parseQuestion(q); return err == nil && qu.qtype == typeA }
	for name, tc := range map[string]struct {
		answer func(t *testing.T, q []byte, nth int) [][]byte
		took   time.Duration
	}{
		"answers late": {func(t *testing.T, q []byte, nth int) [][]byte {
			if nth > 1 {
				return nil
			}
			time.Sleep(1200 * time.Millisecond)
			return reply(t, q, record("tv.local.", a4(4)))
		}, 1200*time.Millisecond + mdnsSettle},
		"misses two rounds": {func(t *testing.T, q []byte, nth int) [][]byte {
			if nth <= 2 {
				return nil
			}
			return reply(t, q, record("tv.local.", a4(4)))
		}, mdnsGaps[0] + mdnsGaps[1] + mdnsSettle},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var n atomic.Int32
				s := inMemory(t, func(q []byte, _ bool) [][]byte {
					if !isA(q) {
						return nil
					}
					return tc.answer(t, q, int(n.Add(1)))
				})
				if m, took := timedLookup(t, s, "tv.local.", typeA, false); m.RCode != success || len(m.Answers) != 1 || took != tc.took {
					t.Errorf("%v %v after %v", m.RCode, m.Answers, took)
				}
			})
		})
	}
}

func TestAMissedAddressIsAskedForAgainWhenTheOtherKindArrives(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var asked atomic.Int32
		s := inMemory(t, func(q []byte, _ bool) [][]byte {
			qu, err := parseQuestion(q)
			switch {
			case err != nil:
				return nil
			case qu.qtype == typeAAAA:
				return reply(t, q, record("nas.local.", &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8, 15: 7}}))
			case qu.qtype == typeA && asked.Add(1) > 1:
				return reply(t, q, record("nas.local.", a4(3)))
			}
			return nil
		})
		if m, took := timedLookup(t, s, "nas.local.", typeA, false); len(m.Answers) != 1 || took != mdnsGaps[0]+mdnsSettle {
			t.Errorf("%v %v after %v", m.RCode, m.Answers, took)
		}
	})
}

func TestDevicesThatAnswerAtOnceAreNotWaitedFor(t *testing.T) {
	t.Parallel()
	for typ, answers := range map[dnsmessage.Type]int{typeA: 1, typeAAAA: 0} {
		t.Run(typ.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := inMemory(t, deviceReplies(t, record("tv.local.", a4(4))))
				if m, took := timedLookup(t, s, "tv.local.", typ, false); m.RCode != success || len(m.Answers) != answers || took != mdnsSettle {
					t.Errorf("%v with %d answers after %v", m.RCode, len(m.Answers), took)
				}
			})
		})
	}
}

func TestLargeLocalAnswerIsTruncatedOverUDP(t *testing.T) {
	t.Parallel()
	var rs []dnsmessage.Resource
	for i := range 50 {
		rs = append(rs, record("many.local.", a4(byte(i))))
	}
	synctest.Test(t, func(t *testing.T) {
		s := inMemory(t, deviceReplies(t, rs...))
		if m, _ := timedLookup(t, s, "many.local.", typeA, false); !m.Truncated || len(m.Answers) != 0 {
			t.Errorf("truncated=%v with %d answers", m.Truncated, len(m.Answers))
		}
		if m, _ := timedLookup(t, s, "many.local.", typeA, true); m.Truncated || len(m.Answers) != 50 {
			t.Errorf("truncated=%v with %d answers", m.Truncated, len(m.Answers))
		}
	})
}

func TestRepliesFromElsewhereAreDroppedAndCounted(t *testing.T) {
	t.Parallel()
	group, _ := pair(t)
	stranger, _ := pair(t)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := group.ReadFromUDPAddrPort(buf)
			if err != nil {
				if isClosed(err) {
					return
				}
				continue
			}
			_, _ = stranger.WriteToUDPAddrPort(pack(t, binary.BigEndian.Uint16(buf[:n]), record("x.local.", a4(9))), from)
			_, _ = group.WriteToUDPAddrPort(pack(t, ^binary.BigEndian.Uint16(buf[:n]), record("x.local.", a4(9))), from)
		}
	}()
	s := run(t, &Network{}, &upstream{addr: port(group)})
	if m := lookup(t, s, "udp", "x.local.", typeA); m.RCode != notFound {
		t.Fatalf("%v %v", m.RCode, m.Answers)
	}
	if st := s.Stats(); st.OffLink == 0 || st.BadAnswers == 0 {
		t.Fatalf("%+v", st)
	}
}

func TestLinkLocalReplyMustComeFromTheLink(t *testing.T) {
	t.Parallel()
	l := loopback(t)
	l.Prefixes = append(l.Prefixes, netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("2001:db8::1/64"))
	ifi, err := net.InterfaceByIndex(l.Index)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"fe80::2%" + fmt.Sprint(l.Index): true, "fe80::2%" + fmt.Sprint(l.Index+1): false, "fe80::2": false,
		"2001:db8::9": true, "2001:db8:1::9": false, "127.9.9.9": true, "::ffff:127.0.0.2": true, "192.0.2.1": false,
	} {
		if got := l.sent(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
	if a := netip.MustParseAddr("fe80::2").WithZone(ifi.Name); !l.sent(a) {
		t.Errorf("%s refused", a)
	}
}

func TestLocalDomainsOfTheDNSServer(t *testing.T) {
	t.Parallel()
	up := newUpstream(t, func(q []byte, _ bool) [][]byte {
		if bytes.Contains(q, []byte("known")) {
			return [][]byte{respond(q, success)}
		}
		return [][]byte{respond(q, notFound)}
	})
	devices := newDevices(t, record("tv.local.", a4(4)), record("tv.home.local.", a4(5)), record("tv.myhome.local.", a4(6)))
	for _, tc := range []struct {
		domain, name  string
		code          dnsmessage.RCode
		answers       int
		server, multi bool
	}{
		{"home.local", "tv.home.local.", notFound, 0, true, false},
		{"Home.Local.", "known.home.local.", success, 0, true, false},
		{"home.local", "tv.myhome.local.", success, 1, false, true},
		{"home.local", "tv.local.", success, 1, false, true},
		{"local", "known.local.", success, 0, true, false},
		{"local", "tv.local.", success, 1, true, true},
		{"local", "nobody.local.", notFound, 0, true, true},
		{"lan", "tv.local.", success, 1, false, true},
		{"", "local.", notFound, 0, true, false},
		{"", "tv.", notFound, 0, true, false},
	} {
		s := run(t, &Network{Servers: servers(up), LocalDomains: []string{tc.domain}}, devices)
		u, d := up.count(), devices.count()
		m := lookup(t, s, "udp", tc.name, typeA)
		if m.RCode != tc.code || len(m.Answers) != tc.answers || (up.count() > u) != tc.server || (devices.count() > d) != tc.multi {
			t.Errorf("%q %s: %v with %d answers, server asked %v, devices asked %v", tc.domain, tc.name, m.RCode, len(m.Answers), up.count() > u, devices.count() > d)
		}
	}
}

func TestReverseLookupsAskTheServerFirst(t *testing.T) {
	t.Parallel()
	const near, known, far = "7.0.0.127.in-addr.arpa.", "8.0.0.127.in-addr.arpa.", "7.2.0.192.in-addr.arpa."
	up := newUpstream(t, func(q []byte, _ bool) [][]byte {
		if q[headerLen+1] == '8' {
			return [][]byte{respond(q, success)}
		}
		return [][]byte{respond(q, notFound)}
	})
	tv := &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("tv.local.")}
	devices := newDevices(t, record(near, tv), record(known, tv), record(far, tv))
	s := run(t, &Network{Servers: servers(up)}, devices)
	if m := lookup(t, s, "udp", near, typePTR); m.RCode != success || len(m.Answers) != 1 {
		t.Errorf("near: %v %v", m.RCode, m.Answers)
	}
	asked := devices.count()
	if m := lookup(t, s, "udp", known, typePTR); m.RCode != success || len(m.Answers) != 0 {
		t.Errorf("known: %v %v", m.RCode, m.Answers)
	}
	if m := lookup(t, s, "udp", far, typePTR); m.RCode != notFound {
		t.Errorf("far: %v", m.RCode)
	}
	if devices.count() != asked {
		t.Error("devices asked about an address the server knew or that is not on the link")
	}
}

func TestManyQueriesAtOnce(t *testing.T) {
	t.Parallel()
	up := newUpstream(t, func(q []byte, _ bool) [][]byte {
		time.Sleep(20 * time.Millisecond)
		return [][]byte{respond(q, success)}
	})
	s := run(t, &Network{Servers: servers(up)}, newDevices(t, record("tv.local.", a4(4))))
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			name, network := fmt.Sprintf("host%d.example.com.", i), "udp"
			if i%4 == 0 {
				name = "tv.local."
			}
			if i%10 == 0 {
				network = "tcp"
			}
			q := query(t, name, typeA)
			binary.BigEndian.PutUint16(q, uint16(i))
			a, err := ask(t, s, network, q)
			if qu, perr := parseQuestion(q); err != nil || perr != nil || !qu.asks(a) || binary.BigEndian.Uint16(a) != uint16(i) {
				t.Errorf("query %d over %s: %x %v", i, network, a, err)
			}
		})
	}
	wg.Wait()
	if n := s.Stats().Dropped; n != 0 {
		t.Errorf("%d dropped", n)
	}
}

func TestTooManyQueriesAreDroppedAndServiceRecovers(t *testing.T) {
	t.Parallel()
	s := run(t, &Network{Servers: servers(newUpstream(t, silent))}, nil)
	c, err := net.Dial("udp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	q := query(t, "example.com.", typeA)
	// Paced, as a full socket buffer loses queries before the server can count them.
	for deadline := time.Now().Add(5 * time.Second); s.Stats().Dropped == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no limit on queries under way")
		}
		for range 16 {
			_, _ = c.Write(q)
		}
	}
	if n := len(s.active); n > maxActive {
		t.Fatalf("%d under way", n)
	}
	s.SetNetwork(&Network{Servers: servers(newUpstream(t, echo(success))), Link: loopback(t)})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if len(s.active) < maxActive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("still full")
		}
	}
	if m := lookup(t, s, "udp", "example.com.", typeA); m.RCode != success {
		t.Fatal(m.RCode)
	}
}

func TestCloseCutsShortQueriesUnderWay(t *testing.T) {
	t.Parallel()
	up := newUpstream(t, silent)
	s := run(t, &Network{Servers: servers(up)}, nil)
	idle, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = idle.Close() }()
	for _, network := range []string{"udp", "tcp"} {
		go func() { _, _ = ask(t, s, network, query(t, "example.com.", typeA)) }()
	}
	go func() { _, _ = ask(t, s, "udp", query(t, "nobody.local.", typeA)) }()
	for up.count() < 2 {
		time.Sleep(time.Millisecond)
	}
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	begin := time.Now()
	s.Close()
	if d := time.Since(begin); d > 500*time.Millisecond {
		t.Errorf("took %v", d)
	}
	<-s.Done()
	if s.Err() != nil {
		t.Error(s.Err())
	}
	s.Close()
	if _, err := ask(t, s, "tcp", query(t, "example.com.", typeA)); err == nil {
		t.Error("still answering")
	}
}

func TestUnexpectedStopIsReportedPromptly(t *testing.T) {
	t.Parallel()
	s := run(t, &Network{Servers: servers(newUpstream(t, silent))}, nil)
	want := errors.New("broken")
	begin := time.Now()
	s.stop(want)
	<-s.Done()
	if d := time.Since(begin); !errors.Is(s.Err(), want) || d > 500*time.Millisecond {
		t.Fatalf("%v after %v", s.Err(), d)
	}
}

func TestStartRefusesAnythingButLoopback(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[fe80::1]:0", "128.0.0.1:0"} {
		s, err := Start([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort(a)}, &Network{})
		if err == nil {
			s.Close()
			t.Errorf("listening on %s", a)
		} else if errors.Is(err, ErrPortInUse) {
			t.Errorf("%s: %v", a, err)
		}
	}
	if _, err := Start(nil, &Network{}); err == nil || errors.Is(err, ErrPortInUse) {
		t.Errorf("no addresses: %v", err)
	}
}

func TestStartTriesTheNextAddressAndSaysWhenAllAreTaken(t *testing.T) {
	t.Parallel()
	first := run(t, &Network{}, nil)
	taken := first.Addr()
	udpOnly, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpOnly.Close() }()
	if _, err := Start([]netip.AddrPort{taken, port(udpOnly)}, &Network{}); !errors.Is(err, ErrPortInUse) {
		t.Fatalf("err = %v", err)
	}
	s, err := Start([]netip.AddrPort{taken, loopbackPort(), loopbackPort(), loopbackPort()}, &Network{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Addr() == taken {
		t.Fatal("shares an address")
	}
}

func TestBadInputNeitherStopsNorConfusesTheServer(t *testing.T) {
	t.Parallel()
	s := run(t, &Network{Servers: servers(newUpstream(t, echo(success)))}, nil)
	good := query(t, "example.com.", typeA)
	opcode, two, pointer, long := bytes.Clone(good), bytes.Clone(good), bytes.Clone(good), bytes.Clone(good[:headerLen])
	opcode[2] |= 0x28
	two[5] = 2
	pointer[headerLen] = 0xc0
	for range 5 {
		long = append(long, 63)
		long = append(long, bytes.Repeat([]byte{'a'}, 63)...)
	}
	long = append(long, 0, 0, 1, 0, 1)
	for name, tc := range map[string]struct {
		q    []byte
		code dnsmessage.RCode
	}{
		"opcode": {opcode, dnsmessage.RCodeNotImplemented}, "two questions": {two, dnsmessage.RCodeFormatError},
		"pointer": {pointer, dnsmessage.RCodeFormatError}, "long name": {long, dnsmessage.RCodeFormatError},
		"cut": {good[:len(good)-3], dnsmessage.RCodeFormatError}, "transfer": {query(t, "example.com.", dnsmessage.TypeAXFR), dnsmessage.RCodeRefused},
	} {
		if a, err := ask(t, s, "tcp", tc.q); err != nil || rcode(a) != tc.code || !bytes.Equal(a[:2], tc.q[:2]) {
			t.Errorf("%s: %x %v", name, a, err)
		}
	}
	// These get no answer. The large one is more than some systems receive in one piece.
	c, err := net.Dial("udp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{{}, {1}, good[:11], respond(good, success), make([]byte, 9000)} {
		_, _ = c.Write(b)
	}
	_ = c.Close()
	// Clients that are gone before the answer comes.
	for range 3 * maxReadFailures {
		c, err := net.Dial("udp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(good)
		_ = c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if m := lookup(t, s, "udp", "example.com.", typeA); m.RCode != success {
		t.Fatal(m.RCode)
	}
}

// Exercises the socket options for real multicast, which the other tests replace with a plain address.
func TestRealMulticastOnLoopback(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("loopback does not carry multicast everywhere")
	}
	l := loopback(t)
	ifi, err := net.InterfaceByIndex(l.Index)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := ipv4.NewPacketConn(c).JoinGroup(ifi, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251)}); err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDPAddrPort(pack(t, binary.BigEndian.Uint16(buf[:n]), record("tv.local.", a4(4))), from)
		}
	}()
	group := netip.AddrPortFrom(mdnsGroups[0].Addr(), port(c).Port())
	s, err := start([]netip.AddrPort{loopbackPort(), loopbackPort(), loopbackPort()}, &Network{Link: l}, []netip.AddrPort{group})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if m := lookup(t, s, "udp", "tv.local.", typeA); m.RCode != success || len(m.Answers) != 1 {
		t.Fatalf("%v %v %+v", m.RCode, m.Answers, s.Stats())
	}
}

func TestStandardResolverUnderstandsTheAnswers(t *testing.T) {
	t.Parallel()
	s := run(t, &Network{}, newDevices(t, record("tv.local.", a4(4))))
	r := &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network[:3], s.Addr().String())
	}}
	ips, err := r.LookupHost(t.Context(), "tv.local.")
	if err != nil || len(ips) != 1 || ips[0] != "192.0.2.4" {
		t.Fatalf("%v %v", ips, err)
	}
	var de *net.DNSError
	if _, err := r.LookupHost(t.Context(), "nobody.local."); !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("err = %v", err)
	}
}
