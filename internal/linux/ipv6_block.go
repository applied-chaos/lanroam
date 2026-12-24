package linux

import (
	"fmt"
	"net/netip"

	"github.com/applied-chaos/lanroam/internal/plan"
)

const kindBlock6 = "block6"

// fullIPv6Ops is the routing and journal surface for Full-mode IPv6 routing and local IPv6 blocking.
type fullIPv6Ops interface {
	LANRouter() netip.Addr
	ReplaceDefault(dst netip.Prefix, router netip.Addr) (uint64, error)
	DeleteDefault(dst netip.Prefix, router netip.Addr, journalID uint64) error
	AddBlock(dst netip.Prefix) (uint64, error)
	RemoveBlock(dst netip.Prefix, journalID uint64) error
}

// fullIPv6 tracks the home LAN IPv6 default routes and steady-state local IPv6 block routes for one session.
type fullIPv6 struct {
	mode       plan.Mode
	localIPv6  plan.LocalIPv6
	router     netip.Addr
	defaultIDs map[netip.Prefix]uint64
	blockIDs   map[netip.Prefix]uint64
}

func newFullIPv6(mode plan.Mode, localIPv6 plan.LocalIPv6) *fullIPv6 {
	return &fullIPv6{
		mode:       mode,
		localIPv6:  localIPv6,
		defaultIDs: map[netip.Prefix]uint64{},
		blockIDs:   map[netip.Prefix]uint64{},
	}
}

func (f *fullIPv6) sync(ops fullIPv6Ops) {
	if f.mode != plan.Full {
		return
	}
	gw := ops.LANRouter()
	if gw.IsValid() {
		if gw != f.router {
			nextIDs := make(map[netip.Prefix]uint64, len(plan.IPv6Default))
			for _, d := range plan.IPv6Default {
				dst := netip.MustParsePrefix(d.Dest)
				id, err := ops.ReplaceDefault(dst, gw)
				if err != nil {
					return
				}
				nextIDs[dst] = id
			}
			f.defaultIDs = nextIDs
			f.router = gw
		}
		f.removeBlocks(ops)
		return
	}
	if f.localIPv6 != plan.AllowIPv6 {
		// Install block routes before withdrawing stale home defaults so local IPv6 cannot leak in between.
		for _, p := range plan.IPv6BlockPrefixes {
			if _, ok := f.blockIDs[p]; ok {
				continue
			}
			id, err := ops.AddBlock(p)
			if err != nil {
				continue
			}
			f.blockIDs[p] = id
		}
	}
	if f.router.IsValid() {
		ok := true
		for _, d := range plan.IPv6Default {
			dst := netip.MustParsePrefix(d.Dest)
			if err := ops.DeleteDefault(dst, f.router, f.defaultIDs[dst]); err != nil {
				ok = false
				continue
			}
			delete(f.defaultIDs, dst)
		}
		if ok {
			f.router = netip.Addr{}
		}
	}
	if f.localIPv6 == plan.AllowIPv6 {
		f.removeBlocks(ops)
	}
}

func (f *fullIPv6) removeBlocks(ops fullIPv6Ops) {
	for _, p := range plan.IPv6BlockPrefixes {
		id, ok := f.blockIDs[p]
		if !ok {
			continue
		}
		if err := ops.RemoveBlock(p, id); err == nil {
			delete(f.blockIDs, p)
		}
	}
}

func decodeBlock6(a map[string]string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(a["dst"])
	if err != nil || !p.Addr().Is6() {
		return netip.Prefix{}, fmt.Errorf("journal block6 dst %q: must be an IPv6 prefix", a["dst"])
	}
	return p, nil
}
