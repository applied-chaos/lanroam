//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"

	"github.com/vishvananda/netlink"

	"github.com/applied-chaos/lanroam/internal/journal"
)

// Undo reverses one journalled change. Every kind is safe to repeat and succeeds when its target is already gone.
func (b *Backend) Undo(_ context.Context, op journal.Op) error {
	switch op.Kind {
	case "link":
		return undoLink(op.Args)
	case "route":
		return undoRoute(op.Args, false)
	case "shadow":
		return undoRoute(op.Args, true)
	case "resolvconf":
		return b.undoResolvConf(op.Args)
	}
	return fmt.Errorf("unknown journal op %q", op.Kind)
}

func undoLink(a map[string]string) error {
	h, err := netlink.NewHandle()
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

func undoRoute(a map[string]string, restore bool) error {
	h, err := netlink.NewHandle()
	if err != nil {
		return err
	}
	defer h.Close()
	l, err := h.LinkByName(a["dev"])
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}
	if err != nil {
		return err
	}
	_, dst, err := net.ParseCIDR(a["dst"])
	if err != nil {
		return err
	}
	r := netlink.Route{Dst: dst, LinkIndex: l.Attrs().Index, Gw: net.ParseIP(a["gw"])}
	scope, _ := strconv.Atoi(a["scope"])
	r.Scope = netlink.Scope(scope)
	if !restore {
		if err := h.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
		return nil
	}
	r.Src = net.ParseIP(a["src"])
	r.Priority, _ = strconv.Atoi(a["metric"])
	proto, _ := strconv.Atoi(a["proto"])
	r.Protocol = netlink.RouteProtocol(proto)
	return h.RouteReplace(&r)
}

func (b *Backend) undoResolvConf(a map[string]string) error {
	orig, err := os.ReadFile(a["backup"])
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(a["path"], orig, 0o644); err != nil {
		return err
	}
	return os.Remove(a["backup"])
}
