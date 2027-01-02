package linux

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// fullIPv6Ops are the changes fullIPv6 asks of an operating system. A journal entry ID returned with an error is for a
// change that was not made. An ID of 0 means there is no entry.
type fullIPv6Ops interface {
	// ReplaceDefault sends dst to router instead of old, which is invalid when dst has no route of ours yet.
	ReplaceDefault(dst netip.Prefix, old, router netip.Addr) (journalID uint64, err error)
	DeleteDefault(dst netip.Prefix, router netip.Addr) error
	AddBlock(dst netip.Prefix) (journalID uint64, err error)
	RemoveBlock(dst netip.Prefix) error
	// KeepFilter loads the filter, or repairs it. journalID is what it returned last time, and is kept when it fails.
	KeepFilter(journalID uint64) (uint64, error)
	RemoveFilter() error
	Complete(journalID uint64) error
}

// fullIPv6 keeps Full mode's IPv6 in the tunnel, or blocked. The block routes give applications an immediate error; the
// filter holds when the local network advertises more specific ones. The zero value blocks local IPv6 and is ready.
type fullIPv6 struct {
	Local plan.LocalIPv6

	followed bool
	router   netip.Addr
	defaults map[netip.Prefix]homeDefault
	blocks   map[netip.Prefix]uint64
	filtered bool
	filterID uint64
}

// homeDefault is one of our default routes. They can differ while a change of router is half done.
type homeDefault struct {
	router    netip.Addr
	journalID uint64
}

// Router is the home LAN's router that every IPv6 default goes through, or invalid.
func (f *fullIPv6) Router() netip.Addr { return f.router }

// Hold is for while the home LAN's router is not known: what is open stays open and what is blocked stays blocked. Before
// the first Follow everything is blocked. filter is why a filter that is needed is not in place.
func (f *fullIPv6) Hold(ops fullIPv6Ops) (filter, rest error) {
	if !f.followed || f.filtered || f.Local != plan.AllowIPv6 {
		filter = f.keepFilter(ops)
	}
	if f.Local != plan.AllowIPv6 && !f.router.IsValid() {
		rest = f.addBlocks(ops)
	}
	return filter, rest
}

// Follow sends IPv6 to router, or blocks or opens it when the home LAN has none. filter is why a filter that is needed is
// not in place. What failed otherwise is tried again at the next call.
func (f *fullIPv6) Follow(ops fullIPv6Ops, router netip.Addr) (filter, rest error) {
	f.followed = true
	open := !router.IsValid() && f.Local == plan.AllowIPv6
	if !open {
		filter = f.keepFilter(ops)
	}
	if router.IsValid() {
		rest = f.routeVia(ops, router)
	} else {
		rest = f.withdraw(ops)
	}
	if open && (f.filtered || f.filterID != 0) {
		if err := ops.RemoveFilter(); err != nil {
			return nil, errors.Join(rest, fmt.Errorf("open local IPv6: %w", err))
		}
		rest = errors.Join(rest, complete(ops, f.filterID))
		f.filtered, f.filterID = false, 0
	}
	return filter, rest
}

func (f *fullIPv6) keepFilter(ops fullIPv6Ops) error {
	id, err := ops.KeepFilter(f.filterID)
	f.filterID = id
	if err != nil {
		return err
	}
	f.filtered = true
	return nil
}

func (f *fullIPv6) routeVia(ops fullIPv6Ops, router netip.Addr) error {
	if f.defaults == nil {
		f.defaults = map[netip.Prefix]homeDefault{}
	}
	for _, d := range plan.IPv6Default {
		dst := netip.MustParsePrefix(d.Dest)
		old := f.defaults[dst]
		if old.router == router {
			continue
		}
		id, err := ops.ReplaceDefault(dst, old.router, router)
		if err != nil {
			return errors.Join(fmt.Errorf("route %s: %w", dst, err), complete(ops, id))
		}
		f.defaults[dst] = homeDefault{router, id}
		if err := complete(ops, old.journalID); err != nil {
			return err
		}
	}
	f.router = router
	return f.removeBlocks(ops)
}

// withdraw blocks before it removes the routes home, so that local IPv6 cannot leak in between.
func (f *fullIPv6) withdraw(ops fullIPv6Ops) error {
	var errs []error
	if f.Local != plan.AllowIPv6 {
		errs = append(errs, f.addBlocks(ops))
	}
	for _, r := range plan.IPv6Default {
		dst := netip.MustParsePrefix(r.Dest)
		d, ok := f.defaults[dst]
		if !ok {
			continue
		}
		if err := ops.DeleteDefault(dst, d.router); err != nil {
			errs = append(errs, fmt.Errorf("remove route %s: %w", dst, err))
			continue
		}
		delete(f.defaults, dst)
		errs = append(errs, complete(ops, d.journalID))
	}
	if len(f.defaults) == 0 {
		f.router = netip.Addr{}
	}
	return errors.Join(errs...)
}

func (f *fullIPv6) addBlocks(ops fullIPv6Ops) error {
	if f.blocks == nil {
		f.blocks = map[netip.Prefix]uint64{}
	}
	var errs []error
	for _, p := range plan.IPv6BlockPrefixes {
		if _, ok := f.blocks[p]; ok {
			continue
		}
		id, err := ops.AddBlock(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("block local IPv6 to %s: %w", p, err), complete(ops, id))
			continue
		}
		f.blocks[p] = id
	}
	return errors.Join(errs...)
}

func (f *fullIPv6) removeBlocks(ops fullIPv6Ops) error {
	var errs []error
	for _, p := range plan.IPv6BlockPrefixes {
		id, ok := f.blocks[p]
		if !ok {
			continue
		}
		if err := ops.RemoveBlock(p); err != nil {
			errs = append(errs, fmt.Errorf("stop blocking IPv6 to %s: %w", p, err))
			continue
		}
		delete(f.blocks, p)
		errs = append(errs, complete(ops, id))
	}
	return errors.Join(errs...)
}

func complete(ops fullIPv6Ops, journalID uint64) error {
	if journalID == 0 {
		return nil
	}
	return ops.Complete(journalID)
}
