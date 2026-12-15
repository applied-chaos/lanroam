package daemon

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/state"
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

// reported is what Admin was last told for a Network's Device.
type reported struct {
	network string
	admin.LANReport
}

// wantReport is what Admin should hold for network's Device now: the Client's LAN address, plus the session's
// addresses on the Network's LAN while that Network is connected.
func (d *Daemon) wantReport(network string) reported {
	w := reported{network: network}
	if ip := d.cfg.LANIP(); ip.IsValid() {
		w.LANIP = ip.String()
	}
	if v := d.sess.Load(); v != nil && v.network == network {
		w.NetworkIPv4, w.NetworkIPv6 = v.h.Lease, v.h.IPv6
	}
	return w
}

// reportLANIP tells Admin the Client's addresses. A 409 (Device not registered) re-registers and retries once.
// The report counts as sent on any answer from Admin, and is retried on the next tick after a transport error.
func (d *Daemon) reportLANIP(ctx context.Context, at, publicKey, network string) {
	w := d.wantReport(network)
	if w.LANIP == "" {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	err := d.adm().ReportLANIP(rctx, at, w.LANReport)
	if admin.IsCode(err, "not_registered") {
		if _, err = d.adm().RegisterDevice(rctx, at, publicKey); err == nil {
			err = d.adm().ReportLANIP(rctx, at, w.LANReport)
		}
	}
	var ae *admin.Error
	if err == nil || errors.As(err, &ae) {
		d.lastReport.Store(&w)
	}
}

// reportChanged says whether Admin holds something other than what network's Device should show now.
func (d *Daemon) reportChanged(network string) bool {
	w, last := d.wantReport(network), d.lastReport.Load()
	return w.LANIP != "" && (last == nil || *last != w)
}

// reportSession sends the connected session's addresses, or clears them after it ended. Caller holds d.mu.
func (d *Daemon) reportSession(ctx context.Context, r state.Device) {
	if !d.reportChanged(r.NetworkID) {
		return
	}
	at, err := d.access(ctx, &r)
	if err != nil {
		log.Printf("%s: cannot report the Network addresses: %v", r.NetworkName, err)
		return
	}
	d.reportLANIP(ctx, at, r.PublicKey, r.NetworkID)
}
