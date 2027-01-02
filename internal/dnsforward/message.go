package dnsforward

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	headerLen = 12
	maxName   = 255

	flagResponse  = 1 << 15
	flagTruncated = 1 << 9
	flagRecurse   = 1 << 8
	flagRecursion = 1 << 7 // available
	opcodeMask    = 0xf << 11
	rcodeMask     = 0xf
)

var errMalformed = errors.New("malformed message")

// question is the only question of a query. The rest of the query stays opaque, so unknown types and options pass through.
type question struct {
	wire   []byte // name, type and class as sent
	labels []string
	qtype  dnsmessage.Type
	class  dnsmessage.Class
}

func parseQuestion(msg []byte) (question, error) {
	if len(msg) < headerLen || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return question{}, errMalformed
	}
	var q question
	i := headerLen
	for {
		if i >= len(msg) {
			return question{}, errMalformed
		}
		n := int(msg[i])
		i++
		if n == 0 {
			break
		}
		// Larger values are compression pointers, which have nothing to point at in a question.
		if n > 63 || i+n > len(msg) || i+n-headerLen >= maxName {
			return question{}, errMalformed
		}
		q.labels = append(q.labels, strings.ToLower(string(msg[i:i+n])))
		i += n
	}
	if i+4 > len(msg) {
		return question{}, errMalformed
	}
	q.qtype = dnsmessage.Type(binary.BigEndian.Uint16(msg[i:]))
	q.class = dnsmessage.Class(binary.BigEndian.Uint16(msg[i+2:]))
	q.wire = msg[headerLen : i+4]
	return q, nil
}

// name is q's name for dnsmessage, which cannot hold a dot inside a label.
func (q question) name() (dnsmessage.Name, bool) {
	for _, l := range q.labels {
		if strings.Contains(l, ".") {
			return dnsmessage.Name{}, false
		}
	}
	n, err := dnsmessage.NewName(strings.Join(q.labels, ".") + ".")
	return n, err == nil
}

// under reports whether q's name is domain or below it.
func (q question) under(domain string) bool {
	d := strings.Split(strings.ToLower(strings.Trim(domain, ".")), ".")
	if d[0] == "" || len(d) > len(q.labels) {
		return false
	}
	for i, l := range q.labels[len(q.labels)-len(d):] {
		if l != d[i] {
			return false
		}
	}
	return true
}

// asks reports whether answer is a response to q: the same name in any case, and the same type and class.
func (q question) asks(answer []byte) bool {
	n := len(q.wire)
	if len(answer) < headerLen+n || binary.BigEndian.Uint16(answer[2:])&flagResponse == 0 || binary.BigEndian.Uint16(answer[4:]) != 1 {
		return false
	}
	got := answer[headerLen : headerLen+n]
	return bytes.Equal(got[n-4:], q.wire[n-4:]) && equalFold(got[:n-4], q.wire[:n-4])
}

// equalFold ignores ASCII case. Length bytes are below 64, so they are never taken for letters.
func equalFold(a, b []byte) bool {
	lower := func(c byte) byte {
		if 'A' <= c && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// reverse returns the address a PTR question under in-addr.arpa or ip6.arpa asks about.
func (q question) reverse() (netip.Addr, bool) {
	n := len(q.labels) - 2
	if q.qtype != dnsmessage.TypePTR || n < 0 || q.labels[n+1] != "arpa" {
		return netip.Addr{}, false
	}
	parts := make([]string, n)
	for i := range parts {
		parts[i] = q.labels[n-1-i]
	}
	switch {
	case q.labels[n] == "in-addr" && n == 4:
		a, err := netip.ParseAddr(strings.Join(parts, "."))
		return a, err == nil && a.Is4()
	case q.labels[n] == "ip6" && n == 32:
		var b strings.Builder
		for i, p := range parts {
			if len(p) != 1 {
				return netip.Addr{}, false
			}
			if i > 0 && i%4 == 0 {
				b.WriteByte(':')
			}
			b.WriteString(p)
		}
		a, err := netip.ParseAddr(b.String())
		return a, err == nil && a.Is6()
	}
	return netip.Addr{}, false
}

// failure answers query with an error code. It repeats the question when there was a readable one.
func failure(query []byte, q question, code dnsmessage.RCode) []byte {
	out := make([]byte, headerLen, headerLen+len(q.wire))
	copy(out, query[:2])
	flags := binary.BigEndian.Uint16(query[2:])
	binary.BigEndian.PutUint16(out[2:], flagResponse|flagRecursion|flags&(opcodeMask|flagRecurse)|uint16(code))
	if len(q.wire) > 0 {
		out[5] = 1
	}
	return append(out, q.wire...)
}

func rcode(answer []byte) dnsmessage.RCode {
	return dnsmessage.RCode(binary.BigEndian.Uint16(answer[2:]) & rcodeMask)
}

// settles reports whether answer is one that asking another server would not improve on.
func settles(answer []byte) bool {
	code := rcode(answer)
	return code == dnsmessage.RCodeSuccess || code == dnsmessage.RCodeNameError
}

// udpLimit is the largest UDP answer the sender of query takes, and whether it speaks EDNS.
func udpLimit(query []byte) (limit int, edns bool) {
	limit = 512
	var p dnsmessage.Parser
	if _, err := p.Start(query); err != nil || p.SkipAllQuestions() != nil || p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return limit, false
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return limit, false
		}
		if h.Type == dnsmessage.TypeOPT {
			return max(limit, int(h.Class)), true
		}
		if p.SkipAdditional() != nil {
			return limit, false
		}
	}
}

// localAnswer builds the answer to a .local query. Over UDP, one that is too large is cut, so the client retries over TCP.
func localAnswer(query []byte, q question, found []dnsmessage.Resource, exists, tcp bool) []byte {
	name, ok := q.name()
	if !ok {
		return failure(query, q, dnsmessage.RCodeNameError)
	}
	limit, edns := udpLimit(query)
	if tcp {
		limit = maxMessage
	}
	h := dnsmessage.Header{
		ID: binary.BigEndian.Uint16(query), Response: true, Authoritative: true, RecursionAvailable: true,
		RecursionDesired: binary.BigEndian.Uint16(query[2:])&flagRecurse != 0,
	}
	if !exists {
		h.RCode = dnsmessage.RCodeNameError
	}
	m := dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{{Name: name, Type: q.qtype, Class: q.class}}}
	if edns {
		var o dnsmessage.ResourceHeader
		if err := o.SetEDNS0(ednsSize, h.RCode, false); err == nil {
			m.Additionals = []dnsmessage.Resource{{Header: o, Body: &dnsmessage.OPTResource{}}}
		}
	}
	m.Answers = found
	out, err := m.Pack()
	if err == nil && len(out) > limit {
		m.Truncated, m.Answers = true, nil
		out, err = m.Pack()
	}
	if err != nil {
		return failure(query, q, dnsmessage.RCodeServerFailure)
	}
	return out
}
