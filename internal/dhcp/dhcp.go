// Package dhcp is a small DHCPv4 client for the tunnel's Ethernet link.
package dhcp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Conn carries DHCP datagrams for one link. WriteTo sends to dst on the server port;
// ReadFrom returns the next datagram, or an error at the deadline.
type Conn interface {
	WriteTo(p []byte, dst netip.Addr) error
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
	Renew    time.Duration // server's T1; zero means half the lease
}

// RenewAfter is when to start renewing.
func (l Lease) RenewAfter() time.Duration {
	if l.Renew > 0 {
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

var (
	broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	magic     = [4]byte{99, 130, 83, 99}
)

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
			m.lease.Domain = string(v)
		case 51:
			m.lease.Duration = secs(v)
		case 58:
			m.lease.Renew = secs(v)
		}
	}
	m.lease.Address = m.yiaddr
	if mask.IsValid() {
		ones, _ := net.IPMask(mask.AsSlice()).Size()
		m.lease.Subnet = netip.PrefixFrom(m.yiaddr, ones).Masked()
		m.hasMask = true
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

// wait reads until a reply with our xid and one of want arrives, or the attempt times out.
func (c *Client) wait(ctx context.Context, xid [4]byte, want ...byte) (msg, bool, error) {
	deadline := time.Now().Add(c.timeout())
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		n, err := c.Conn.ReadFrom(buf, deadline)
		if err != nil {
			if time.Now().Before(deadline) {
				continue
			}
			return msg{}, false, nil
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
		if err := c.Conn.WriteTo(c.build(typeDiscover, xid, netip.Addr{}, true), broadcast); err != nil {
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
		if err := c.Conn.WriteTo(req, broadcast); err != nil {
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

// Renew extends l with the server that granted it, falling back to broadcast.
func (c *Client) Renew(ctx context.Context, l Lease) (Lease, error) {
	var xid [4]byte
	_, _ = rand.Read(xid[:])
	for _, dst := range []netip.Addr{l.Server, broadcast} {
		if err := c.Conn.WriteTo(c.build(typeRequest, xid, l.Address, false), dst); err != nil {
			return Lease{}, err
		}
		ack, ok, err := c.wait(ctx, xid, typeAck, typeNak)
		if err != nil {
			return Lease{}, err
		}
		if ok && ack.typ == typeNak {
			return Lease{}, errors.New("DHCP server refused to renew the lease")
		}
		if ok {
			return finish(ack)
		}
	}
	return Lease{}, errors.New("DHCP server did not answer the renewal")
}
