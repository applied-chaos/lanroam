package dnsforward

import (
	"bytes"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestReverseNames(t *testing.T) {
	for name, want := range map[string]string{
		"1.2.0.192.in-addr.arpa.": "192.0.2.1", "2.0.192.in-addr.arpa.": "", "x.2.0.192.in-addr.arpa.": "", "300.2.0.192.in-addr.arpa.": "",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.": "2001:db8::1", "1.0.ip6.arpa.": "", "arpa.": "", "example.com.": "",
	} {
		q, err := parseQuestion(query(t, name, dnsmessage.TypePTR))
		if err != nil {
			t.Fatal(err)
		}
		a, ok := q.reverse()
		if ok != (want != "") || (ok && a != netip.MustParseAddr(want)) {
			t.Errorf("%s: %v %v", name, a, ok)
		}
	}
}

func FuzzQuery(f *testing.F) {
	f.Add(query(f, "tv.local.", typeA))
	f.Add(query(f, "4.0.0.127.in-addr.arpa.", typePTR))
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', '.', 'b', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, msg []byte) {
		q, err := parseQuestion(msg)
		udpLimit(msg)
		if err != nil {
			return
		}
		q.reverse()
		q.under("home.local")
		if !q.asks(respond(msg, success)) {
			t.Fatal("does not recognise its own answer")
		}
		for _, exists := range []bool{false, true} {
			a := localAnswer(msg, q, []dnsmessage.Resource{record("tv.local.", a4(1))}, exists, true)
			if len(a) < headerLen || !bytes.Equal(a[:2], msg[:2]) || a[2]&0x80 == 0 {
				t.Fatalf("%x", a)
			}
		}
	})
}

func FuzzDeviceReply(f *testing.F) {
	q, err := parseQuestion(query(f, "tv.local.", typeA))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pack(f, 7, record("tv.local.", a4(1)), record("TV.local.", a4(2))))
	f.Add(pack(f, 7, record("tv.local.", &dnsmessage.TXTResource{TXT: []string{"x"}})))
	f.Fuzz(func(t *testing.T, msg []byte) {
		found, exists, err := parseLocal(msg, map[uint16]bool{7: true}, q)
		if err != nil && (len(found) > 0 || exists) {
			t.Fatal("used part of a malformed reply")
		}
		for _, r := range found {
			if !exists || r.Header.TTL > mdnsTTL || (r.Header.Type != typeA && r.Header.Type != dnsmessage.TypeCNAME) {
				t.Fatalf("%+v", r)
			}
		}
		if a := localAnswer(query(t, "tv.local.", typeA), q, found, exists, true); rcode(a) == servFail {
			t.Fatalf("cannot answer with %+v", found)
		}
	})
}

func FuzzServerAnswer(f *testing.F) {
	ask := query(f, "example.com.", typeA)
	q, err := parseQuestion(ask)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(respond(ask, success))
	f.Fuzz(func(t *testing.T, msg []byte) {
		if q.asks(msg) {
			rcode(msg)
		}
	})
}
