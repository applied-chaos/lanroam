package dnsforward

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	serverWait = 1500 * time.Millisecond
	totalWait  = 6 * time.Second
)

var (
	errNoServer  = errors.New("no DNS server answered")
	errNoAddress = errors.New("no usable address")
	buffers      = sync.Pool{New: func() any { b := make([]byte, maxMessage); return &b }}
)

// forward asks each server in turn and returns the first real answer unchanged but for the ID. A server's refusal or
// failure is returned only when no other server does better.
func (s *Server) forward(ctx context.Context, n *Network, query []byte, q question, tcp bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, totalWait)
	defer cancel()
	ask := s.askUDP
	if tcp {
		ask = s.askTCP
	}
	var refusal []byte
	first := int(n.good.Load())
	for i := range n.Servers {
		k := (first + i) % len(n.Servers)
		answer, err := ask(ctx, n.Servers[k], query, q)
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			s.stats.serverFailures.Add(1)
			continue
		}
		switch rcode(answer) {
		case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
			n.good.Store(int32(k))
			return answer, nil
		}
		if refusal == nil {
			refusal = answer
		}
	}
	if refusal != nil {
		return refusal, nil
	}
	return nil, errNoServer
}

// dial connects, so the system drops packets from anyone else and picks a fresh source port.
func dial(ctx context.Context, network string, server netip.AddrPort) (net.Conn, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, serverWait)
	c, err := (&net.Dialer{}).DialContext(ctx, network, server.String())
	if err != nil {
		cancel()
		return nil, nil, err
	}
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	return c, func() { stop(); cancel(); _ = c.Close() }, nil
}

func withID(query []byte) ([]byte, uint16) {
	id := uint16(rand.Uint32())
	m := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(m, id)
	return m, id
}

// accept checks an answer and gives it the client's ID.
func accept(answer []byte, id uint16, query []byte, q question) bool {
	if !q.asks(answer) || binary.BigEndian.Uint16(answer) != id {
		return false
	}
	copy(answer, query[:2])
	return true
}

func (s *Server) askUDP(ctx context.Context, server netip.AddrPort, query []byte, q question) ([]byte, error) {
	c, done, err := dial(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer done()
	m, id := withID(query)
	if _, err := c.Write(m); err != nil {
		return nil, err
	}
	b := buffers.Get().(*[]byte)
	defer buffers.Put(b)
	for {
		n, err := c.Read(*b)
		if err != nil {
			return nil, err
		}
		answer := append([]byte(nil), (*b)[:n]...)
		if accept(answer, id, query, q) {
			return answer, nil
		}
		s.stats.badAnswers.Add(1) // keep listening: the real answer may still come
	}
}

func (s *Server) askTCP(ctx context.Context, server netip.AddrPort, query []byte, q question) ([]byte, error) {
	c, done, err := dial(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer done()
	m, id := withID(query)
	if err := writeFramed(c, m); err != nil {
		return nil, err
	}
	answer, err := readFramed(c)
	if err != nil {
		return nil, err
	}
	if !accept(answer, id, query, q) {
		s.stats.badAnswers.Add(1)
		return nil, errMalformed
	}
	return answer, nil
}

func writeFramed(w io.Writer, m []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
	return err
}

func readFramed(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	m := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, m)
	return m, err
}
