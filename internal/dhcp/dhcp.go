// Package dhcp is a small DHCPv4 client for the tunnel's Ethernet link.
package dhcp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// Conn carries DHCP payloads for one link. Send broadcasts to the server port from 0.0.0.0, which is how a
// client without an address (or one renewing) reaches any server; ReadFrom returns the next payload sent to
// the client port, or os.ErrDeadlineExceeded at the deadline. Any other error ends the exchange.
type Conn interface {
	Send(p []byte) error
	ReadFrom(p []byte, deadline time.Time) (int, error)
}

// Lease is what the server granted.
type Lease struct {
	Address  netip.Addr
	Subnet   netip.Prefix
	Router   netip.Addr
	DNS      []netip.Addr
	Domain   string
	Server   netip.Addr
	Duration time.Duration
	Renew    time.Duration // server's T1, as sent; zero if it gave none
}

// RenewAfter is when to start renewing, always before the lease expires.
func (l Lease) RenewAfter() time.Duration {
	if l.Renew > 0 && l.Renew < l.Duration {
		return l.Renew
	}
	return l.Duration / 2
}

// Client runs the DHCP exchange. Timeout is the per-attempt wait (default 3s).
type Client struct {
	Conn    Conn
	MAC     net.HardwareAddr
	Timeout time.Duration
}

const (
	typeDiscover = 1
	typeOffer    = 2
	typeRequest  = 3
	typeNak      = 6
	typeAck      = 5
	headerLen    = 240
)

var magic = [4]byte{99, 130, 83, 99}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 3 * time.Second
}

type msg struct {
	typ     byte
	xid     [4]byte
	yiaddr  netip.Addr
	lease   Lease
	hasMask bool
}

func (c *Client) build(typ byte, xid [4]byte, ciaddr netip.Addr, bcast bool, extra ...[]byte) []byte {
	p := make([]byte, headerLen)
	p[0], p[1], p[2] = 1, 1, byte(len(c.MAC))
	copy(p[4:8], xid[:])
	if bcast {
		p[10] = 0x80
	}
	if ciaddr.IsValid() {
		a := ciaddr.As4()
		copy(p[12:16], a[:])
	}
	copy(p[28:44], c.MAC)
	copy(p[236:240], magic[:])
	p = append(p, 53, 1, typ, 55, 5, 1, 3, 6, 15, 58)
	for _, e := range extra {
		p = append(p, e...)
	}
	return append(p, 255)
}

func parse(p []byte) (msg, bool) {
	if len(p) < headerLen || p[0] != 2 || [4]byte(p[236:240]) != magic {
		return msg{}, false
	}
	m := msg{xid: [4]byte(p[4:8]), yiaddr: netip.AddrFrom4([4]byte(p[16:20]))}
	var mask netip.Addr
	for o := p[headerLen:]; len(o) >= 1 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return msg{}, false
		}
		code, v := o[0], o[2:2+int(o[1])]
		o = o[2+int(o[1]):]
		switch code {
		case 53:
			if len(v) == 1 {
				m.typ = v[0]
			}
		case 54:
			m.lease.Server = addr(v)
		case 1:
			mask = addr(v)
		case 3:
			m.lease.Router = addr(v)
		case 6:
			for ; len(v) >= 4; v = v[4:] {
				m.lease.DNS = append(m.lease.DNS, addr(v))
			}
		case 15:
			m.lease.Domain, _ = plan.LeaseDomain(string(v))
		case 51:
			m.lease.Duration = secs(v)
		case 58:
			m.lease.Renew = secs(v)
		}
	}
	m.lease.Address = m.yiaddr
	if mask.IsValid() {
		m.lease.Subnet, m.hasMask = plan.LeaseSubnet(m.yiaddr, mask)
	}
	return m, true
}

func addr(v []byte) netip.Addr {
	if len(v) < 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(v[:4]))
}

func secs(v []byte) time.Duration {
	if len(v) != 4 {
		return 0
	}
	return time.Duration(uint32(v[0])<<24|uint32(v[1])<<16|uint32(v[2])<<8|uint32(v[3])) * time.Second
}

func ipOpt(code byte, a netip.Addr) []byte {
	b := a.As4()
	return append([]byte{code, 4}, b[:]...)
}

// cancelCheck is how often a wait for a reply looks at its context.
const cancelCheck = 200 * time.Millisecond

// wait reads until a reply with our xid and one of want arrives, or the attempt times out.
func (c *Client) wait(ctx context.Context, xid [4]byte, want ...byte) (msg, bool, error) {
	deadline := time.Now().Add(c.timeout())
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		now := time.Now()
		if !now.Before(deadline) {
			return msg{}, false, nil
		}
		until := now.Add(cancelCheck)
		if deadline.Before(until) {
			until = deadline
		}
		n, err := c.Conn.ReadFrom(buf, until)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return msg{}, false, fmt.Errorf("read DHCP reply: %w", err)
		}
		m, ok := parse(buf[:n])
		if !ok || m.xid != xid {
			continue
		}
		for _, w := range want {
			if m.typ == w {
				return m, true, nil
			}
		}
	}
	return msg{}, false, ctx.Err()
}

// Acquire runs DISCOVER, OFFER, REQUEST, ACK, retrying until ctx ends.
func (c *Client) Acquire(ctx context.Context) (Lease, error) {
	for ctx.Err() == nil {
		var xid [4]byte
		_, _ = rand.Read(xid[:])
		if err := c.Conn.Send(c.build(typeDiscover, xid, netip.Addr{}, true)); err != nil {
			return Lease{}, err
		}
		offer, ok, err := c.wait(ctx, xid, typeOffer)
		if err != nil {
			return Lease{}, err
		}
		if !ok || !offer.lease.Server.IsValid() {
			continue
		}
		req := c.build(typeRequest, xid, netip.Addr{}, true, ipOpt(50, offer.yiaddr), ipOpt(54, offer.lease.Server))
		if err := c.Conn.Send(req); err != nil {
			return Lease{}, err
		}
		ack, ok, err := c.wait(ctx, xid, typeAck, typeNak)
		if err != nil {
			return Lease{}, err
		}
		if ok && ack.typ == typeAck {
			return finish(ack)
		}
	}
	return Lease{}, fmt.Errorf("no DHCP lease: %w", ctx.Err())
}

func finish(m msg) (Lease, error) {
	if !m.hasMask || !m.lease.Router.IsValid() || m.lease.Duration <= 0 {
		return Lease{}, errors.New("DHCP lease lacks a subnet mask, router or lease time")
	}
	return m.lease, nil
}

// Renew extends l. The request is broadcast with the lease address in ciaddr, so any server that knows the lease can answer.
func (c *Client) Renew(ctx context.Context, l Lease) (Lease, error) {
	var xid [4]byte
	_, _ = rand.Read(xid[:])
	if err := c.Conn.Send(c.build(typeRequest, xid, l.Address, false)); err != nil {
		return Lease{}, err
	}
	ack, ok, err := c.wait(ctx, xid, typeAck, typeNak)
	switch {
	case err != nil:
		return Lease{}, err
	case !ok:
		return Lease{}, errors.New("DHCP server did not answer the renewal")
	case ack.typ == typeNak:
		return Lease{}, errors.New("DHCP server refused to renew the lease")
	}
	return finish(ack)
}
