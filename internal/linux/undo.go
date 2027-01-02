//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/journal"
)

// opKind is a journal op kind.
type opKind string

const (
	opLink       opKind = "link"       // name, type
	opRoute      opKind = "route"      // an added route to delete
	opShadow     opKind = "shadow"     // a removed route to restore
	opBlock6     opKind = "block6"     // dst
	opFilter6    opKind = "filter6"    // the IPv6 firewall table; no args
	opFilter     opKind = "filter"     // the session's firewall table; no args
	opResolvConf opKind = "resolvconf" // path, backup, existed
	opLinkDNS    opKind = "linkdns"    // dev, dns, domain, default-route
)

// routeOp is a route journalled with everything needed to delete or restore it.
type routeOp struct {
	dst      netip.Prefix
	dev      string
	gw, src  netip.Addr
	metric   int
	scope    int
	protocol int
	onlink   bool // the gateway needs no route of its own
}

func (r routeOp) args() map[string]string {
	a := map[string]string{
		"dst": r.dst.String(), "dev": r.dev, "metric": strconv.Itoa(r.metric),
		"scope": strconv.Itoa(r.scope), "proto": strconv.Itoa(r.protocol),
	}
	if r.gw.IsValid() {
		a["gw"] = r.gw.String()
	}
	if r.src.IsValid() {
		a["src"] = r.src.String()
	}
	if r.onlink {
		a["onlink"] = "true"
	}
	return a
}

func routeOpOf(r netlink.Route, dev string) (routeOp, error) {
	if r.Dst == nil {
		return routeOp{}, errors.New("route has no destination")
	}
	dst, ok := netip.AddrFromSlice(r.Dst.IP)
	if !ok {
		return routeOp{}, fmt.Errorf("route destination %v is not an IP", r.Dst)
	}
	ones, _ := r.Dst.Mask.Size()
	return routeOp{
		dst: netip.PrefixFrom(dst.Unmap(), ones), dev: dev, gw: netipAddr(r.Gw), src: netipAddr(r.Src),
		metric: r.Priority, scope: int(r.Scope), protocol: int(r.Protocol),
		onlink: r.Flags&unix.RTNH_F_ONLINK != 0,
	}, nil
}

func decodeRoute(a map[string]string) (routeOp, error) {
	r := routeOp{onlink: a["onlink"] == "true"}
	var err error
	if r.dst, err = netip.ParsePrefix(a["dst"]); err != nil {
		return r, fmt.Errorf("journal route dst %q: %w", a["dst"], err)
	}
	if r.dev = a["dev"]; r.dev == "" {
		return r, errors.New("journal route lacks dev")
	}
	for k, v := range map[string]*netip.Addr{"gw": &r.gw, "src": &r.src} {
		if a[k] == "" {
			continue
		}
		if *v, err = netip.ParseAddr(a[k]); err != nil {
			return r, fmt.Errorf("journal route %s %q: %w", k, a[k], err)
		}
	}
	for k, v := range map[string]*int{"metric": &r.metric, "scope": &r.scope, "proto": &r.protocol} {
		if a[k] == "" {
			continue
		}
		if *v, err = strconv.Atoi(a[k]); err != nil {
			return r, fmt.Errorf("journal route %s %q: %w", k, a[k], err)
		}
	}
	return r, nil
}

// Undo reverses one journalled change. Every kind is safe to repeat and succeeds when its target is already gone.
func (b *Backend) Undo(ctx context.Context, op journal.Op) error {
	switch opKind(op.Kind) {
	case opLink:
		return undoLink(op.Args)
	case opRoute, opShadow:
		r, err := decodeRoute(op.Args)
		if err != nil {
			return err
		}
		if opKind(op.Kind) == opShadow && withdrawn(ctx, r) {
			return nil
		}
		return undoRoute(r, opKind(op.Kind) == opShadow)
	case opBlock6:
		return undoBlock6(op.Args)
	case opFilter6:
		return removeIPv6Filter()
	case opFilter:
		return b.removeSessionFilter()
	case opResolvConf:
		return undoResolvConf(op.Args)
	case opLinkDNS:
		return b.undoLinkDNS(ctx, op.Args)
	}
	return fmt.Errorf("unknown journal op %q", op.Kind)
}

func decodeBlock6(a map[string]string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(a["dst"])
	if err != nil || !p.Addr().Is6() {
		return netip.Prefix{}, fmt.Errorf("journal block6 dst %q: must be an IPv6 prefix", a["dst"])
	}
	return p, nil
}

func undoBlock6(a map[string]string) error {
	dst, err := decodeBlock6(a)
	if err != nil {
		return err
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer h.Close()
	nr := netlink.Route{
		Family: netlink.FAMILY_V6,
		Dst:    prefixNet(dst),
		Type:   unix.RTN_UNREACHABLE,
	}
	if err := h.RouteDel(&nr); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EAFNOSUPPORT) && !errors.Is(err, syscall.EOPNOTSUPP) {
		return err
	}
	return nil
}

func undoLink(a map[string]string) error {
	if a["name"] == "" || a["type"] == "" {
		return errors.New("journal link lacks name or type")
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer h.Close()
	l, err := h.LinkByName(a["name"])
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}
	if err != nil {
		return err
	}
	if l.Type() != a["type"] {
		return fmt.Errorf("%s is a %s device, not ours: leaving it", a["name"], l.Type())
	}
	return h.LinkDel(l)
}

func undoRoute(r routeOp, restore bool) error {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer h.Close()
	l, err := h.LinkByName(r.dev)
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}
	if err != nil {
		return err
	}
	nr := netlink.Route{
		Dst:       &net.IPNet{IP: r.dst.Addr().AsSlice(), Mask: net.CIDRMask(r.dst.Bits(), r.dst.Addr().BitLen())},
		LinkIndex: l.Attrs().Index, Gw: r.gw.AsSlice(), Scope: netlink.Scope(r.scope),
	}
	if !restore {
		if err := h.RouteDel(&nr); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
		return nil
	}
	nr.Src, nr.Priority, nr.Protocol = r.src.AsSlice(), r.metric, netlink.RouteProtocol(r.protocol)
	if r.onlink {
		nr.Flags = unix.RTNH_F_ONLINK
	}
	// Not RouteReplace: a route in its place now is the current network's, or ours and gone soon.
	err = h.RouteAdd(&nr)
	if errors.Is(err, syscall.EEXIST) && r.dst.Addr().Is4() {
		if ours, lerr := onlyOursInPlace(h, nr); lerr != nil || !ours {
			return lerr
		}
		err = h.RouteAppend(&nr)
	}
	if err != nil && !errors.Is(err, syscall.EEXIST) && !r.unfit(err) {
		return err
	}
	return nil
}

func onlyOursInPlace(h *netlink.Handle, r netlink.Route) (bool, error) {
	rs, err := h.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Dst: r.Dst}, netlink.RT_FILTER_DST)
	if err != nil {
		return false, err
	}
	for _, o := range rs {
		if o.Priority != r.Priority {
			continue
		}
		if l, err := h.LinkByIndex(o.LinkIndex); err != nil || !isOurs(l.Attrs().Name) {
			return false, err
		}
	}
	return true, nil
}

// unfit reports whether err is the kernel refusing to restore r because its link or network has since changed.
func (r routeOp) unfit(err error) bool {
	for _, e := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.ENODEV} {
		if errors.Is(err, e) {
			return true
		}
	}
	// The refusal when src is no longer our address, or gw has become one.
	return errors.Is(err, syscall.EINVAL) && (r.src.IsValid() || r.gw.IsValid())
}

// undoResolvConf puts back what other software last wrote to resolv.conf, or removes it if there was no file. A file that
// is not the daemon's is newer, and stays.
func undoResolvConf(a map[string]string) error {
	path, backup := a["path"], a["backup"]
	if path == "" || backup == "" {
		return errors.New("journal resolvconf lacks path or backup")
	}
	cur, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !isOurResolvConf(cur) {
		return removeIfThere(backup)
	}
	orig, err := os.ReadFile(backup)
	switch {
	case errors.Is(err, os.ErrNotExist) && a["existed"] == "false":
		return removeIfThere(realPath(path))
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	if err := atomicfile.Write(realPath(path), orig, 0o644); err != nil {
		return err
	}
	return removeIfThere(backup)
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// realPath follows a symlinked resolv.conf so the file it points at is replaced, not the link.
func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}
