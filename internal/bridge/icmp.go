package bridge

import (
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
	b, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq}}).Marshal(nil)
	if err != nil {
		return 0, err
	}
	var to net.Addr = &net.IPAddr{IP: dst.AsSlice()}
	if network == "udp4" {
		to = &net.UDPAddr{IP: dst.AsSlice()}
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	start := time.Now()
	if _, err := c.WriteTo(b, to); err != nil {
		return 0, err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		if ip := addrOf(from); ip != dst {
			continue
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); !ok || e.Seq != seq {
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
