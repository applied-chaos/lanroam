package dnsforward

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNamesOfDifferentLengthsAreNotEqual(t *testing.T) {
	t.Parallel()
	for _, tc := range [][2]string{{"nas.local.evil.", "nas.local."}, {"nas.local.", "nas.local.evil."}} {
		if equalFold([]byte(tc[0]), []byte(tc[1])) {
			t.Errorf("%q equals %q", tc[0], tc[1])
		}
	}
}

func TestAnAnswerForALongerNameIsIgnored(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := inMemory(t, func(q []byte, _ bool) [][]byte {
			return [][]byte{pack(t, binary.BigEndian.Uint16(q), record("nas.local.evil.", a4(9)), record("nas.local.", a4(1)))}
		})
		if m, _ := timedLookup(t, s, "nas.local.", typeA, false); m.RCode != success || len(m.Answers) != 1 {
			t.Errorf("%v %v", m.RCode, m.Answers)
		}
	})
}

// unknown is a record whose body is sent as given, however it should have been formed.
func unknown(name string, typ dnsmessage.Type, data ...byte) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: 120},
		Body:   &dnsmessage.UnknownResource{Type: typ, Data: data},
	}
}

func TestUnsupportedRecordsDoNotLoseTheAddresses(t *testing.T) {
	t.Parallel()
	const nsec, hinfo, svcb, https, all = dnsmessage.Type(47), dnsmessage.Type(13), dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS, dnsmessage.TypeALL
	synctest.Test(t, func(t *testing.T) {
		s := inMemory(t, func(q []byte, _ bool) [][]byte {
			return [][]byte{pack(t, binary.BigEndian.Uint16(q),
				unknown("nas.local.", nsec, 0xc0, 0x0c, 0, 1, 0x40), unknown("nas.local.", hinfo, 9), unknown("nas.local.", svcb, 1),
				unknown("nas.local.", https), record("nas.local.", a4(1)))}
		})
		for _, typ := range []dnsmessage.Type{typeA, all} {
			m, _ := timedLookup(t, s, "nas.local.", typ, false)
			if m.RCode != success || len(m.Answers) != 1 || m.Answers[0].Header.Type != typeA {
				t.Errorf("%v: %v %v", typ, m.RCode, m.Answers)
			}
		}
		for _, typ := range []dnsmessage.Type{nsec, hinfo, svcb, https} {
			if m, _ := timedLookup(t, s, "nas.local.", typ, false); m.RCode != success || len(m.Answers) != 0 {
				t.Errorf("%v: %v %v", typ, m.RCode, m.Answers)
			}
		}
	})
}

func TestNoNetworkIsAnEmptyOne(t *testing.T) {
	t.Parallel()
	s := run(t, &Network{}, nil)
	for _, set := range []func(){func() {}, func() { s.SetNetwork(nil) }} {
		set()
		for _, network := range []string{"udp", "tcp"} {
			if m := lookup(t, s, network, "example.com.", typeA); m.RCode != dnsmessage.RCodeServerFailure {
				t.Errorf("%s: %v", network, m.RCode)
			}
		}
	}
	started, err := Start([]netip.AddrPort{loopbackPort()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer started.Close()
	if m := lookup(t, started, "udp", "example.com.", typeA); m.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("started without a network: %v", m.RCode)
	}
}

func TestNoAttemptIsMadeOnceTheTimeIsUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		s := &Server{connect: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dials.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		n := &Network{Servers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")}}
		raw := query(t, "example.com.", typeA)
		q, err := parseQuestion(raw)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if _, err := s.forwardUDP(ctx, n, raw, q); err == nil {
			t.Fatal("answered")
		}
		synctest.Wait()
		if dials.Load() != 1 || s.Stats().ServerFailures != 1 {
			t.Errorf("%d attempts, %d failures", dials.Load(), s.Stats().ServerFailures)
		}
		if _, err := s.forwardUDP(ctx, n, raw, q); err == nil || dials.Load() != 1 {
			t.Errorf("expired: %v, %d attempts", err, dials.Load())
		}
	})
}

func TestFallingBackToDevicesIsCountedAndOnlyForTheInternetClass(t *testing.T) {
	t.Parallel()
	up := newUpstream(t, echo(notFound))
	devices := newDevices(t, record("tv.local.", a4(4)))
	s := run(t, &Network{Servers: servers(up), LocalDomains: []string{"local"}}, devices)
	if m := lookup(t, s, "udp", "tv.local.", typeA); m.RCode != success || len(m.Answers) != 1 {
		t.Fatalf("%v %v", m.RCode, m.Answers)
	}
	if st := s.Stats(); st.Local != 1 || st.Forwarded != 1 {
		t.Errorf("found: %+v", st)
	}
	chaos := query(t, "tv.local.", typeA)
	chaos[len(chaos)-1] = byte(dnsmessage.ClassCHAOS)
	asked := devices.count()
	b, err := ask(t, s, "udp", chaos)
	if err != nil {
		t.Fatal(err)
	}
	if m := unpackAnswer(t, "tv.local.", b); m.RCode != notFound || devices.count() != asked {
		t.Errorf("CHAOS: %v, devices asked %v", m.RCode, devices.count() != asked)
	}
	if st := s.Stats(); st.Local != 1 {
		t.Errorf("CHAOS: %+v", st)
	}
}
