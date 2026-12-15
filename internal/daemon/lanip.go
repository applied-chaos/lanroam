package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/applied-chaos/lanroam/internal/admin"
)

// DefaultLANIP is the address of the default-route interface: a private IPv4, else a global unicast IPv6.
// Dialling UDP sends nothing; it only makes the OS pick the source address.
func DefaultLANIP() netip.Addr {
	if a := routeSource("udp4", "192.0.2.1:9"); a.IsPrivate() {
		return a
	}
	if a := routeSource("udp6", "[2001:db8::1]:9"); a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
		return a
	}
	return netip.Addr{}
}

func routeSource(network, target string) netip.Addr {
	c, err := net.Dial(network, target)
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = c.Close() }()
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// reportLANIP tells Admin the Client's LAN address. A 409 (Device not registered) re-registers and retries once.
// The address counts as sent on any answer from Admin, and is retried on the next tick after a transport error.
func (d *Daemon) reportLANIP(ctx context.Context, at, publicKey string) {
	ip := d.cfg.LANIP()
	if !ip.IsValid() {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	err := d.admin.ReportLANIP(rctx, at, ip.String())
	if admin.IsCode(err, "not_registered") {
		if _, err = d.admin.RegisterDevice(rctx, at, publicKey); err == nil {
			err = d.admin.ReportLANIP(rctx, at, ip.String())
		}
	}
	var ae *admin.Error
	if err == nil || errors.As(err, &ae) {
		d.lastLANIP.Store(&ip)
	}
}

func (d *Daemon) lanIPChanged() bool {
	ip := d.cfg.LANIP()
	last := d.lastLANIP.Load()
	return ip.IsValid() && (last == nil || *last != ip)
}
