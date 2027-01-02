//go:build linux

package linux

import (
	"context"
	"log/slog"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

// Watch reports the physical network now, after each change to it and after each change of DNS settings, until ctx ends.
func (b *Backend) Watch(ctx context.Context) <-chan daemon.Underlay {
	routes, addrs := make(chan netlink.RouteUpdate), make(chan netlink.AddrUpdate)
	if err := netlink.RouteSubscribe(routes, ctx.Done()); err != nil {
		slog.Warn("cannot watch for route changes", "err", err)
		routes = nil
	}
	if err := netlink.AddrSubscribe(addrs, ctx.Done()); err != nil {
		slog.Warn("cannot watch for address changes", "err", err)
		addrs = nil
	}
	files, err := watchFiles(ctx, b.resolvConfPath(), realPath(b.resolvConfPath()), resolvedUplinks)
	if err != nil {
		slog.Warn("cannot watch for DNS changes", "err", err)
	}
	raw := make(chan struct{}, 1)
	go func() {
		defer close(raw)
		// Reads until both close, even after ctx ends: a subscription blocked on sending would never exit.
		for routes != nil || addrs != nil || files != nil {
			var ok bool
			select {
			case _, ok = <-routes:
				if !ok {
					routes = nil
				}
			case _, ok = <-addrs:
				if !ok {
					addrs = nil
				}
			case _, ok = <-files:
				if !ok {
					files = nil
				}
			}
			if ok {
				select {
				case raw <- struct{}{}:
				default:
				}
			} else if ctx.Err() == nil {
				slog.Warn("network change subscription ended")
			}
		}
	}()
	return daemon.Debounce(ctx, raw, func() daemon.Underlay { return CurrentUnderlay(ctx) })
}

// CurrentUnderlay is the physical network with the preferred default route, IPv4 before IPv6, or zero while offline.
func CurrentUnderlay(context.Context) daemon.Underlay {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rs, err := netlink.RouteList(nil, family)
		if err != nil {
			continue
		}
		var best daemon.Underlay
		metric := 0
		for _, r := range rs {
			if r.Table != unix.RT_TABLE_MAIN || !isDefault(r.Dst) || (best.Interface != "" && r.Priority >= metric) {
				continue
			}
			l, err := netlink.LinkByIndex(r.LinkIndex)
			if err != nil || l.Attrs().Name == WGInterface || l.Attrs().Name == VXLANInterface {
				continue
			}
			if src := sourceOn(l, family); src.IsValid() {
				best, metric = daemon.Underlay{Interface: l.Attrs().Name, Gateway: netipAddr(r.Gw), Source: src}, r.Priority
			}
		}
		if best.Interface != "" {
			return best
		}
	}
	return daemon.Underlay{}
}

func sourceOn(l netlink.Link, family int) netip.Addr {
	as, err := netlink.AddrList(l, family)
	if err != nil {
		return netip.Addr{}
	}
	for _, a := range as {
		if ip := netipAddr(a.IP); ip.IsGlobalUnicast() {
			return ip
		}
	}
	return netip.Addr{}
}
