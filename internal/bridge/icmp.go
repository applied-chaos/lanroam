package bridge

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// ICMPPinger sends echo requests from a socket bound to the source address.
// It needs CAP_NET_RAW, or a ping group covering the process.
type ICMPPinger struct{ seq atomic.Uint32 }

func (p *ICMPPinger) Ping(ctx context.Context, src, dst netip.Addr, timeout time.Duration) (time.Duration, error) {
	network := "ip4:icmp"
	c, err := icmp.ListenPacket(network, src.String())
	if err != nil && errors.Is(err, os.ErrPermission) {
		network = "udp4"
		c, err = icmp.ListenPacket(network, src.String())
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = c.Close() }()

	id, seq := os.Getpid()&0xffff, int(p.seq.Add(1)&0xffff)
	var to net.Addr = &net.IPAddr{IP: dst.AsSlice()}
	if network == "udp4" {
		to = &net.UDPAddr{IP: dst.AsSlice()}
		// Linux sends the socket's port as the ID, whatever the message says.
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.Port != 0 {
			id = a.Port
		}
	}
	return exchangeEcho(ctx, c, to, id, seq, timeout)
}

// exchangeEcho sends an echo request on c, which no other exchange uses, and waits for the reply with its ID and sequence number.
func exchangeEcho(ctx context.Context, c net.PacketConn, to net.Addr, id, seq int, timeout time.Duration) (time.Duration, error) {
	b, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq}}).Marshal(nil)
	if err != nil {
		return 0, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	start := time.Now()
	if _, err := c.WriteTo(b, to); err != nil {
		return 0, cmp.Or(ctx.Err(), err)
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return 0, cmp.Or(ctx.Err(), err)
		}
		if ip := addrOf(from); ip != addrOf(to) {
			continue
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); !ok || e.ID != id || e.Seq != seq {
			continue
		}
		return time.Since(start), nil
	}
}

func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch a := a.(type) {
	case *net.IPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}
