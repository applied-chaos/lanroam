package dnsforward

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	mdnsWait   = 2 * time.Second        // how long nobody answering means there is no such name
	mdnsSettle = 100 * time.Millisecond // for more answers after the first
	// mdnsMissed is long enough for the first repeat to bring an IPv4 address when only an IPv6 one has arrived.
	mdnsMissed = 400 * time.Millisecond
	// mdnsTTL is short because we do not hear of changes after answering.
	mdnsTTL     = 60
	maxRecords  = 64
	maxMDNSSize = 9000
	// cacheFlush is the class bit with which a responder says its answer replaces older ones.
	cacheFlush = 1 << 15
)

// mdnsGaps are the waits before each repeat of an unanswered question.
var mdnsGaps = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 750 * time.Millisecond}

var mdnsGroups = []netip.AddrPort{netip.MustParseAddrPort("224.0.0.251:5353"), netip.MustParseAddrPort("[ff02::fb]:5353")}

type packet struct {
	data []byte
	from netip.AddrPort
}

type packetConn interface {
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
	SetReadDeadline(time.Time) error
	Close() error
}

// askLocal asks the link's devices for q from a random port, which they must answer directly, so it needs no share of port
// 5353. One that answers only the group is not found. exists means the name has a record, if not one of q's type.
func (s *Server) askLocal(ctx context.Context, n *Network, q question) (found []dnsmessage.Resource, exists bool) {
	ctx, cancel := context.WithTimeout(ctx, mdnsWait)
	defer cancel()
	// Ask for addresses too: a name that has one exists, and saying otherwise would make the client forget the address.
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if !slices.Contains(types, q.qtype) {
		types = append(types, q.qtype)
	}
	ids := map[uint16]bool{}
	var queries [][]byte
	for _, t := range types {
		id := uint16(rand.Uint32())
		ids[id] = true
		m := make([]byte, headerLen, headerLen+len(q.wire))
		binary.BigEndian.PutUint16(m, id)
		m[5] = 1
		m = append(m, q.wire...)
		binary.BigEndian.PutUint16(m[len(m)-4:], uint16(t))
		queries = append(queries, m)
	}

	packets := make(chan packet)
	var sends []func()
	for _, group := range s.groups {
		c, to, err := s.open(n.Link, group)
		if err != nil {
			continue
		}
		defer func() { _ = c.Close() }()
		sends = append(sends, func() {
			for _, m := range queries {
				_, _ = c.WriteToUDPAddrPort(m, to)
			}
		})
		go receive(ctx, c, packets)
	}
	if len(sends) == 0 {
		s.stats.noLink.Add(1)
		return nil, false
	}
	send := func() {
		for _, f := range sends {
			f()
		}
	}
	send()
	gaps := mdnsGaps
	resend := time.After(gaps[0])
	var settled <-chan time.Time
	seen := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return found, exists
		case <-settled:
			return found, exists
		case <-resend:
			if !exists || (q.qtype == dnsmessage.TypeA && len(found) == 0) {
				send()
			}
			resend = nil
			if gaps = gaps[1:]; len(gaps) > 0 {
				resend = time.After(gaps[0])
			}
		case p := <-packets:
			if p.from.Port() != s.groups[0].Port() || !n.Link.sent(p.from.Addr()) {
				s.stats.offLink.Add(1)
				continue
			}
			rs, some, err := parseLocal(p.data, ids, q)
			if err != nil {
				s.stats.badAnswers.Add(1)
				continue
			}
			first := len(found) == 0
			for _, r := range rs {
				if k := r.Body.GoString(); !seen[k] && len(found) < maxRecords {
					seen[k] = true
					found = append(found, r)
				}
			}
			switch {
			case first && len(found) > 0:
				settled = time.After(mdnsSettle)
			case some && settled == nil && q.qtype == dnsmessage.TypeA:
				settled = time.After(mdnsMissed)
			case some && settled == nil:
				settled = time.After(mdnsSettle)
			}
			exists = exists || some
		}
	}
}

func receive(ctx context.Context, c packetConn, out chan<- packet) {
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, maxMDNSSize)
	for ctx.Err() == nil {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || isClosed(err) {
				return
			}
			time.Sleep(time.Millisecond) // Windows reports an unreachable peer or an oversized packet here
			continue
		}
		select {
		case out <- packet{append([]byte(nil), buf[:n]...), from}:
		case <-ctx.Done():
			return
		}
	}
}

// openLink binds to the link's own address, so that only packets sent to it there arrive.
func openLink(l Link, group netip.AddrPort) (packetConn, netip.AddrPort, error) {
	local, ok := l.source(group.Addr())
	if !ok {
		return nil, group, errNoAddress
	}
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil || !group.Addr().IsMulticast() {
		return c, group, err
	}
	ifi, err := net.InterfaceByIndex(l.Index)
	if err == nil && group.Addr().Is4() {
		p := ipv4.NewPacketConn(c)
		if err = p.SetMulticastInterface(ifi); err == nil {
			err = p.SetMulticastTTL(255)
		}
	} else if err == nil {
		p := ipv6.NewPacketConn(c)
		if err = p.SetMulticastInterface(ifi); err == nil {
			err = p.SetMulticastHopLimit(255)
		}
		group = netip.AddrPortFrom(group.Addr().WithZone(strconv.Itoa(l.Index)), group.Port())
	}
	if err != nil {
		_ = c.Close()
		return nil, group, err
	}
	return c, group, nil
}

// source is the link's address to ask group from. IPv6 uses the link-local one, as the group does.
func (l Link) source(group netip.Addr) (netip.Addr, bool) {
	for _, p := range l.Prefixes {
		a := p.Addr()
		if a.Is4() != group.Is4() {
			continue
		}
		if a.Is4() {
			return a, true
		}
		if a.IsLinkLocalUnicast() {
			return a.WithZone(strconv.Itoa(l.Index)), true
		}
	}
	return netip.Addr{}, false
}

func (l Link) contains(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range l.Prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// sent reports whether a packet from a came over the link. Every interface has fe80::/64, so the zone must match too.
func (l Link) sent(a netip.Addr) bool {
	if a.Is6() && !a.Is4In6() && a.IsLinkLocalUnicast() && a.Zone() != strconv.Itoa(l.Index) {
		ifi, err := net.InterfaceByIndex(l.Index)
		if err != nil || a.Zone() != ifi.Name {
			return false
		}
	}
	return l.contains(a)
}

// supported excludes types such as NSEC and HTTPS, whose data may not parse or may point into the reply it came in.
func supported(t dnsmessage.Type) bool {
	switch t {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeCNAME, dnsmessage.TypePTR, dnsmessage.TypeSRV,
		dnsmessage.TypeTXT, dnsmessage.TypeNS, dnsmessage.TypeMX, dnsmessage.TypeSOA:
		return true
	default:
		return false
	}
}

// parseLocal returns the records in an mDNS response that answer q. exists means it has any address or record of q's name.
func parseLocal(msg []byte, ids map[uint16]bool, q question) (found []dnsmessage.Resource, exists bool, err error) {
	name, ok := q.name()
	if !ok {
		return nil, false, errMalformed
	}
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil, false, err
	}
	if !h.Response || h.OpCode != 0 || h.RCode != dnsmessage.RCodeSuccess || !ids[h.ID] {
		return nil, false, errMalformed
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, false, err
	}
	for range maxRecords {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		wanted := rh.Type == q.qtype || rh.Type == dnsmessage.TypeCNAME || q.qtype == dnsmessage.TypeALL
		if rh.Class&^cacheFlush != dnsmessage.ClassINET || !equalFold([]byte(rh.Name.String()), []byte(name.String())) {
			if err := p.SkipAnswer(); err != nil {
				return nil, false, err
			}
			continue
		}
		exists = true
		if !wanted || !supported(rh.Type) {
			if err := p.SkipAnswer(); err != nil {
				return nil, false, err
			}
			continue
		}
		r, err := p.Answer()
		if err != nil {
			return nil, false, err
		}
		r.Header = dnsmessage.ResourceHeader{Name: name, Type: rh.Type, Class: dnsmessage.ClassINET, TTL: min(rh.TTL, mdnsTTL)}
		found = append(found, r)
	}
	return found, exists, nil
}
