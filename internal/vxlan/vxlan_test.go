package vxlan_test

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

var (
	local  = netip.MustParseAddr("100.96.0.2")
	bridge = netip.MustParseAddr("100.96.0.1")
	self   = vxlan.MAC("seed")
)

func TestInnerHeadersRoundTrip(t *testing.T) {
	frame := bytes.Repeat([]byte{0xab}, 60)
	pkt := make([]byte, vxlan.InnerHeaderLen+len(frame))
	vxlan.WriteInnerHeaders(pkt, local, bridge, len(frame))
	copy(pkt[vxlan.InnerHeaderLen:], frame)

	got, ok := vxlan.InnerFrame(pkt, local, self)
	if !ok || !bytes.Equal(got, frame) {
		t.Fatalf("round trip: ok=%v got=%x", ok, got)
	}
	if _, ok := vxlan.InnerFrame(pkt, bridge, self); ok {
		t.Fatal("accepted a packet from the wrong source")
	}
}

func TestInnerFrameEndsWhereTheUDPLengthSays(t *testing.T) {
	frame := bytes.Repeat([]byte{0xab}, 60)
	pkt := make([]byte, vxlan.InnerHeaderLen+len(frame)+4)
	vxlan.WriteInnerHeaders(pkt, bridge, local, len(frame))
	copy(pkt[vxlan.InnerHeaderLen:], frame)
	pkt[3] += 4 // the IP packet has 4 more bytes than the datagram
	if got, ok := vxlan.InnerFrame(pkt, bridge, self); !ok || !bytes.Equal(got, frame) {
		t.Fatalf("ok %v, got %x", ok, got)
	}
}

// Header bytes worked out by hand from RFC 791, 768 and 7348 for a 60-byte frame, 100.96.0.2 -> 100.96.0.1, VNI 10.
func TestInnerHeadersKnownBytes(t *testing.T) {
	pkt := make([]byte, vxlan.InnerHeaderLen)
	vxlan.WriteInnerHeaders(pkt, local, bridge, 60)
	want := []byte{
		0x45, 0, 0, 96, 0, 0, 0x40, 0, 64, 17, 0x71, 0xca, 100, 96, 0, 2, 100, 96, 0, 1,
		0x12, 0xb5, 0x12, 0xb5, 0, 76, 0, 0,
		0x08, 0, 0, 0, 0, 0, 10, 0,
	}
	if !bytes.Equal(pkt, want) {
		t.Fatalf("got  %x\nwant %x", pkt, want)
	}
}

func TestInnerFrameRejects(t *testing.T) {
	frame := make([]byte, 40)
	good := make([]byte, vxlan.InnerHeaderLen+len(frame))
	vxlan.WriteInnerHeaders(good, bridge, local, len(frame))
	if _, ok := vxlan.InnerFrame(good, bridge, self); !ok {
		t.Fatal("good packet rejected")
	}
	for name, mut := range map[string]func([]byte){
		"fragment":                            func(p []byte) { p[6] = 0x20 },
		"not udp":                             func(p []byte) { p[9] = 6 },
		"wrong port":                          func(p []byte) { p[23] = 1 },
		"wrong vni":                           func(p []byte) { p[34] = 11 },
		"no I flag":                           func(p []byte) { p[28] = 0 },
		"truncated":                           func(p []byte) { p[3] = 250 },
		"no UDP length":                       func(p []byte) { p[25] = 0 },
		"UDP length without room for a frame": func(p []byte) { p[25] = 8 + vxlan.HeaderLen + 13 },
		"UDP length past the IP packet":       func(p []byte) { p[25]++ },
		"own frame":                           func(p []byte) { copy(p[vxlan.InnerHeaderLen+6:], self) },
	} {
		p := bytes.Clone(good)
		mut(p)
		if _, ok := vxlan.InnerFrame(p, bridge, self); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := vxlan.InnerFrame(good[:10], bridge, self); ok {
		t.Error("short packet accepted")
	}
}

func echoRequest(src, dst netip.Addr) []byte {
	icmp := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1, 'p', 'i', 'n', 'g'}
	sum := checksum(icmp)
	icmp[2], icmp[3] = byte(sum>>8), byte(sum)
	p := append(make([]byte, 20), icmp...)
	p[0], p[3], p[6], p[8], p[9] = 0x45, byte(len(p)), 0x40, 64, 1
	copy(p[12:], src.AsSlice())
	copy(p[16:], dst.AsSlice())
	h := checksum(p[:20])
	p[10], p[11] = byte(h>>8), byte(h)
	return p
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func TestEchoReply(t *testing.T) {
	r := vxlan.EchoReply(echoRequest(bridge, local), bridge, local)
	if r == nil {
		t.Fatal("no reply")
	}
	if r[9] != 1 || r[20] != 0 || !bytes.Equal(r[12:16], local.AsSlice()) || !bytes.Equal(r[16:20], bridge.AsSlice()) {
		t.Fatalf("bad reply %x", r)
	}
	if checksum(r[:20]) != 0 || checksum(r[20:]) != 0 {
		t.Fatalf("bad checksum %x", r)
	}
	if !bytes.Equal(r[24:], []byte{0x12, 0x34, 0, 1, 'p', 'i', 'n', 'g'}) {
		t.Fatalf("payload not echoed %x", r[24:])
	}
	if vxlan.EchoReply(echoRequest(local, local), bridge, local) != nil {
		t.Fatal("replied to a packet from the wrong source")
	}
	notEcho := echoRequest(bridge, local)
	notEcho[20] = 0
	if vxlan.EchoReply(notEcho, bridge, local) != nil {
		t.Fatal("replied to an echo reply")
	}
}

func TestEchoRequestAndReplyMatch(t *testing.T) {
	req := vxlan.EchoRequest(local, bridge, 0x4c52, 7)
	if len(req) != 28 || req[9] != 1 || req[20] != 8 || req[21] != 0 {
		t.Fatalf("bad request %x", req)
	}
	if checksum(req[:20]) != 0 || checksum(req[20:]) != 0 {
		t.Fatalf("bad checksum %x", req)
	}
	reply := vxlan.EchoReply(req, local, bridge)
	if reply == nil {
		t.Fatal("bridge did not reply to request")
	}
	if seq, ok := vxlan.EchoReplySeq(reply, bridge, local, 0x4c52); !ok || seq != 7 {
		t.Fatalf("got seq=%d ok=%v, want 7 true", seq, ok)
	}
	if _, ok := vxlan.EchoReplySeq(reply, bridge, local, 0x9999); ok {
		t.Fatal("matched wrong id")
	}
	if _, ok := vxlan.EchoReplySeq(reply, local, bridge, 0x4c52); ok {
		t.Fatal("matched wrong addresses")
	}
	if _, ok := vxlan.EchoReplySeq(req, local, bridge, 0x4c52); ok {
		t.Fatal("matched echo request as reply")
	}
	frag := bytes.Clone(reply)
	frag[6] = 0x20
	if _, ok := vxlan.EchoReplySeq(frag, bridge, local, 0x4c52); ok {
		t.Fatal("matched fragmented reply")
	}
	if _, ok := vxlan.EchoReplySeq(reply[:10], bridge, local, 0x4c52); ok {
		t.Fatal("matched truncated reply")
	}
}
