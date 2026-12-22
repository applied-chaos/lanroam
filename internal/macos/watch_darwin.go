package macos

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// Watch reports the physical network now and after each change to it, until ctx ends.
func Watch(ctx context.Context) <-chan daemon.Underlay {
	raw, err := routeChanges(ctx)
	if err != nil {
		log.Printf("cannot watch for network changes: %v", err)
		return nil
	}
	return daemon.Debounce(ctx, raw, func() daemon.Underlay { return currentUnderlay(ctx, execRunner{}, interfaceAddrs) })
}

// routeChanges signals each change to the system's routes, addresses and links. It closes when ctx ends.
func routeChanges(ctx context.Context) (<-chan struct{}, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("routing socket: %w", err)
	}
	unix.CloseOnExec(fd)
	// Only a non-blocking descriptor lets Close end a Read in progress.
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("routing socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "route")
	context.AfterFunc(ctx, func() { _ = f.Close() })
	raw := make(chan struct{}, 1)
	go func() {
		defer close(raw)
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			overflowed := errors.Is(err, unix.ENOBUFS)
			if err != nil && !overflowed {
				if ctx.Err() == nil {
					log.Printf("no longer watching for network changes: %v", err)
				}
				return
			}
			if overflowed || isChange(buf[:n]) {
				select {
				case raw <- struct{}{}:
				default:
				}
			}
		}
	}()
	return raw, nil
}

// isChange skips lookups: every routing socket sees the answer to any process's `route get`, and Health runs one.
func isChange(msg []byte) bool {
	const typeOffset = 3
	return len(msg) > typeOffset && msg[typeOffset] != unix.RTM_GET && msg[typeOffset] != unix.RTM_MISS
}

// currentUnderlay is the network of the physical default route, IPv4 first, once it has an address.
func currentUnderlay(ctx context.Context, r Runner, addrs func(iface string) []netip.Addr) daemon.Underlay {
	for _, family := range []string{"inet", "inet6"} {
		out, _ := r.Run(ctx, "", cmdNetstat, "-rn", "-f", family)
		for _, ro := range plan.ParseRoutes(out) {
			// macOS keeps an IPv6 default on every utun, online or not.
			if ro.Dest.Bits() != 0 || strings.HasPrefix(ro.Interface, "feth") || (family == "inet6" && strings.HasPrefix(ro.Interface, "utun")) {
				continue
			}
			as := addrs(ro.Interface)
			i := slices.IndexFunc(as, func(a netip.Addr) bool { return a.IsGlobalUnicast() && a.Is4() == (family == "inet") })
			if i >= 0 {
				return daemon.Underlay{Interface: ro.Interface, Gateway: ro.Gateway, Source: as[i]}
			}
		}
	}
	return daemon.Underlay{}
}

func interfaceAddrs(name string) []netip.Addr {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	as, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}
