package windows

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/applied-chaos/lanroam/internal/journal"
)

// opKind is a journal op kind; each has the Args that undo it.
type opKind string

const (
	opAdapter opKind = "adapter" // guid: our adapter's addresses and routes
	opRoute   opKind = "route"   // an added route to delete
	opShadow  opKind = "shadow"  // a removed route to restore
	opDNS     opKind = "dns"     // our name resolution rule
)

func routeArgs(r Route) map[string]string {
	a := map[string]string{"dest": r.Dest.String(), "interface": r.Iface, "metric": strconv.Itoa(r.Metric)}
	if r.Gateway.IsValid() {
		a["gateway"] = r.Gateway.String()
	}
	return a
}

func decodeRoute(a map[string]string) (Route, error) {
	r := Route{Iface: a["interface"]}
	if r.Iface == "" {
		return r, fmt.Errorf("journal route lacks %q", "interface")
	}
	var err error
	if r.Dest, err = netip.ParsePrefix(a["dest"]); err != nil {
		return r, fmt.Errorf("journal route dest %q: %w", a["dest"], err)
	}
	if gw := a["gateway"]; gw != "" {
		if r.Gateway, err = netip.ParseAddr(gw); err != nil {
			return r, fmt.Errorf("journal route gateway %q: %w", gw, err)
		}
	}
	if r.Metric, err = strconv.Atoi(a["metric"]); err != nil {
		return r, fmt.Errorf("journal route metric %q: %w", a["metric"], err)
	}
	return r, nil
}

// Undo reverses one journalled change. Changes that are already gone are not errors, so replay can be retried.
func (b *Backend) Undo(_ context.Context, op journal.Op) error {
	switch opKind(op.Kind) {
	case opAdapter:
		if op.Args["guid"] == "" {
			return fmt.Errorf("journal adapter lacks %q", "guid")
		}
		return b.System.Reset(op.Args["guid"])
	case opDNS:
		return b.System.UnrouteDNS()
	case opRoute:
		r, err := decodeRoute(op.Args)
		if err != nil {
			return err
		}
		_, err = b.System.DeleteRoute(r)
		return err
	case opShadow:
		r, err := decodeRoute(op.Args)
		if err != nil {
			return err
		}
		return b.restore(r)
	}
	return fmt.Errorf("unknown journal op %q", op.Kind)
}

// restore puts a shadowed route back, unless its interface has since moved to another network.
func (b *Backend) restore(r Route) error {
	addrs, err := b.System.Addresses(r.Iface)
	if err != nil {
		return err
	}
	on := func(a Address) bool {
		if r.Gateway.IsValid() {
			return a.Prefix.Masked().Contains(r.Gateway)
		}
		return a.Prefix.Masked().Overlaps(r.Dest)
	}
	if !slices.ContainsFunc(addrs, on) {
		return nil
	}
	return b.System.AddRoute(r)
}
