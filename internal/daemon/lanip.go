package daemon

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// DefaultLANIP is the Client's address on the network it is physically on: a private IPv4, else a global unicast
// IPv6. While connected the default route runs through the tunnel, so it asks the route to the Bridge, which stays
// pinned to the physical network. Dialling UDP sends nothing; it only makes the OS pick the source address.
func DefaultLANIP(bridge netip.Addr) netip.Addr {
	if bridge.IsValid() {
		return routeSource("udp", netip.AddrPortFrom(bridge, 9).String())
	}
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
	var bridge netip.Addr
	live := d.live.Load()
	if live != nil && live.sess != nil {
		bridge = live.sess.bridge
	}
	if ip := d.cfg.LANIP(bridge); ip.IsValid() {
		w.LANIP = ip.String()
	}
	if live != nil && live.sess != nil && live.network == network {
		w.NetworkIPv4, w.NetworkIPv6 = live.sess.h.Lease, live.sess.h.IPv6
		if r, ok, _ := d.store.Get(network); ok && r.MACSeed != "" {
			w.MAC = vxlan.MAC(r.MACSeed).String()
		}
	}
	return w
}

// reportLANIP tells Admin the Client's addresses. A 409 (Device not registered) re-registers and retries once.
// The report counts as sent on any answer from Admin except 429, which is retried once its window has passed;
// a transport error is retried on the next tick.
func (d *Daemon) reportLANIP(ctx context.Context, a *admin.Client, at, publicKey, network, kemPublicKey string) {
	w := d.wantReport(network)
	if w.LANIP == "" {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	err := a.ReportLANIP(rctx, at, w.LANReport)
	if admin.IsCode(err, "not_registered") {
		if _, err = a.RegisterDevice(rctx, at, publicKey, kemPublicKey); err == nil {
			err = a.ReportLANIP(rctx, at, w.LANReport)
		}
	}
	var ae *admin.Error
	switch {
	case errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests:
		wait := cmp.Or(ae.RetryAfter, defaultReportWindow)
		d.reportRetryAt.Store(time.Now().Add(wait).UnixNano())
	case err == nil || ae != nil:
		d.lastReport.Store(&w)
	}
}

// defaultReportWindow is how long to wait after a 429 that names no delay.
const defaultReportWindow = 10 * time.Second

func (d *Daemon) reportChanged(network string) bool {
	w, last := d.wantReport(network), d.lastReport.Load()
	return w.LANIP != "" && (last == nil || *last != w) && time.Now().UnixNano() >= d.reportRetryAt.Load()
}

// reportSession sends the connected session's addresses, or clears them after it ended. Caller holds d.mu.
func (d *Daemon) reportSession(ctx context.Context, r state.Device) {
	if !d.reportChanged(r.NetworkID) {
		return
	}
	at, err := d.accessLocked(ctx, &r)
	if err != nil {
		d.log().Warn("cannot report network addresses", "network", r.NetworkName, "err", err)
		return
	}
	d.reportLANIP(ctx, d.adm(), at, r.PublicKey, r.NetworkID, r.KEMPublic)
}
