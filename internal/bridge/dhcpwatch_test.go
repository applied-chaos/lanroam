package bridge_test

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

var (
	serverMAC = net.HardwareAddr{0xb8, 0x27, 0xeb, 0x4a, 0x91, 0x0c}
	at        = time.Date(2026, 5, 4, 8, 12, 0, 0, time.UTC)
)

func bootp(op, msgType byte) []byte {
	b := make([]byte, 240, 300)
	b[0] = op
	binary.BigEndian.PutUint32(b[236:], 0x63825363)
	return append(b, 53, 1, msgType, 255)
}

func udp(sport, dport uint16, payload []byte) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(payload)))
	return append(h, payload...)
}

func frame4(src net.IP, sport, dport uint16, payload []byte, mod func(ip []byte)) []byte {
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	copy(ip[12:], src.To4())
	copy(ip[16:], net.IPv4bcast.To4())
	if mod != nil {
		mod(ip)
	}
	eth := append(append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, serverMAC...), 0x08, 0x00)
	return append(append(eth, ip...), udp(sport, dport, payload)...)
}

func frame6(src net.IP, sport, dport uint16, payload []byte) []byte {
	ip := make([]byte, 40)
	ip[0], ip[6], ip[7] = 0x60, 17, 64
	copy(ip[8:], src.To16())
	eth := append(append([]byte{0x33, 0x33, 0, 1, 0, 2}, serverMAC...), 0x86, 0xdd)
	return append(append(eth, ip...), udp(sport, dport, payload)...)
}

func TestParseDHCPServerRecognisesOffersAcksAdvertisesAndReplies(t *testing.T) {
	srv := net.ParseIP("192.168.50.1")
	ll := net.ParseIP("fe80::1")
	ok := map[string][]byte{
		"offer":     frame4(srv, 67, 68, bootp(2, 2), nil),
		"ack":       frame4(srv, 67, 68, bootp(2, 5), nil),
		"advertise": frame6(ll, 547, 546, []byte{2, 0, 0, 1}),
		"reply":     frame6(ll, 547, 546, []byte{7, 0, 0, 1}),
	}
	for name, f := range ok {
		got, found := bridge.ParseDHCPServer(f, at)
		wantIP := srv.String()
		if name == "advertise" || name == "reply" {
			wantIP = ll.String()
		}
		if want := (syncproto.DHCPServer{IP: wantIP, MAC: "b8:27:eb:4a:91:0c", LastOffer: at}); !found || got != want {
			t.Errorf("%s: got %+v %v, want %+v", name, got, found, want)
		}
	}

	bad := map[string][]byte{
		"discover from a client":     frame4(net.IPv4zero, 68, 67, bootp(1, 1), nil),
		"reply that is not an offer": frame4(srv, 67, 68, bootp(2, 6), nil),
		"offer with no cookie":       frame4(srv, 67, 68, append(bootp(2, 2)[:236], 0, 0, 0, 0, 53, 1, 2, 255), nil),
		"relay to server":            frame4(srv, 67, 67, bootp(2, 2), nil),
		"not UDP":                    frame4(srv, 67, 68, bootp(2, 2), func(ip []byte) { ip[9] = 6 }),
		"fragment":                   frame4(srv, 67, 68, bootp(2, 2), func(ip []byte) { ip[6] = 0x00; ip[7] = 0x10 }),
		"short IP header":            frame4(srv, 67, 68, bootp(2, 2), func(ip []byte) { ip[0] = 0x44 }),
		"solicit":                    frame6(ll, 547, 546, []byte{1, 0, 0, 1}),
		"client port":                frame6(ll, 546, 547, []byte{2, 0, 0, 1}),
		"empty":                      nil,
		"truncated offer":            frame4(srv, 67, 68, bootp(2, 2), nil)[:60],
		"truncated option":           frame4(srv, 67, 68, append(bootp(2, 2)[:240], 53, 9), nil),
	}
	for name, f := range bad {
		if got, found := bridge.ParseDHCPServer(f, at); found {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}

func TestDHCPLedgerKeepsServersForADayNewestFirst(t *testing.T) {
	var l bridge.DHCPLedger
	s := func(ip string, ago time.Duration) syncproto.DHCPServer {
		return syncproto.DHCPServer{IP: ip, MAC: "b8:27:eb:4a:91:0c", LastOffer: at.Add(-ago)}
	}
	l.Observe(s("192.168.50.1", 2*time.Hour))
	l.Observe(s("192.168.50.2", time.Hour))
	l.Observe(s("192.168.50.1", 30*time.Minute))
	l.Observe(s("192.168.50.3", bridge.DHCPServerMemory))
	got := l.Servers(at)
	if len(got) != 2 || got[0].IP != "192.168.50.1" || got[0].LastOffer != at.Add(-30*time.Minute) || got[1].IP != "192.168.50.2" {
		t.Fatalf("servers %+v", got)
	}
	if got := l.Servers(at.Add(bridge.DHCPServerMemory)); len(got) != 0 {
		t.Fatalf("servers after a day: %+v", got)
	}
}

func TestDHCPLedgerStaysBoundedUnderASprayOfOffers(t *testing.T) {
	var l bridge.DHCPLedger
	real := syncproto.DHCPServer{IP: "192.168.1.1", MAC: serverMAC.String(), LastOffer: at.Add(time.Hour)}
	l.Observe(real)
	for i := range 100_000 {
		l.Observe(syncproto.DHCPServer{IP: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), LastOffer: at.Add(time.Duration(i) * time.Millisecond)})
	}
	if n := l.Len(); n > bridge.MaxDHCPLedger {
		t.Fatalf("ledger holds %d servers, want at most %d", n, bridge.MaxDHCPLedger)
	}
	got := l.Servers(at.Add(2 * time.Hour))
	if len(got) != syncproto.MaxDHCPServers || got[0].LastOffer.Before(at.Add(99*time.Second)) {
		t.Fatalf("not the newest offers: %+v", got[0])
	}
}
