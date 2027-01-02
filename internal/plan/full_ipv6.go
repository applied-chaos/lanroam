package plan

import (
	"errors"
	"fmt"
	"net/netip"
)

// FullIPv6Ops are the changes FullIPv6 asks of an operating system. A journal entry ID returned with an error is for a
// change that was not made. An ID of 0 means there is no entry.
type FullIPv6Ops interface {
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

// FullIPv6 keeps Full mode's IPv6 in the tunnel, or blocked. The block routes give applications an immediate error; the
// filter holds when the local network advertises more specific ones. The zero value blocks local IPv6 and is ready.
type FullIPv6 struct {
	Local LocalIPv6

	followed bool
	offered  bool // the home LAN had a router at the last Follow
	router   netip.Addr
	defaults map[netip.Prefix]homeDefault
	blocks   map[netip.Prefix]uint64
	filtered bool
	filterID uint64

	uncompleted []uint64
}

// homeDefault is one of our default routes. They can differ while a change of router is half done.
type homeDefault struct {
	router    netip.Addr
	journalID uint64
}

// Router is the last router that both IPv6 defaults went through, until both are gone; else invalid.
func (f *FullIPv6) Router() netip.Addr { return f.router }

// Offered reports whether the home LAN has IPv6, as far as is known, even if the routes to it could not be added.
func (f *FullIPv6) Offered() bool { return f.offered || f.router.IsValid() }

// Hold leaves IPv6 as it is while the home LAN's router is not known. Before the first Follow it blocks whatever the setting,
// where the system has a filter for that. filter is why a filter that is needed is not in place.
func (f *FullIPv6) Hold(ops FullIPv6Ops) (filter, rest error) {
	rest = f.retryCompleting(ops)
	if !f.followed || f.filtered || f.Local != AllowIPv6 {
		filter = f.keepFilter(ops)
	}
	if f.Local != AllowIPv6 && !f.router.IsValid() {
		rest = errors.Join(rest, f.addBlocks(ops))
	}
	return filter, rest
}

// Follow sends IPv6 to router, or blocks or opens it when the home LAN has none. filter is why a filter that is needed is
// not in place. What failed otherwise is tried again at the next call.
func (f *FullIPv6) Follow(ops FullIPv6Ops, router netip.Addr) (filter, rest error) {
	f.followed, f.offered = true, router.IsValid()
	retried := f.retryCompleting(ops)
	open := !router.IsValid() && f.Local == AllowIPv6
	if !open {
		filter = f.keepFilter(ops)
	}
	if router.IsValid() {
		rest = f.routeVia(ops, router)
	} else {
		rest = f.withdraw(ops)
	}
	rest = errors.Join(retried, rest)
	if open && (f.filtered || f.filterID != 0) {
		if err := ops.RemoveFilter(); err != nil {
			return nil, errors.Join(rest, fmt.Errorf("open local IPv6: %w", err))
		}
		rest = errors.Join(rest, f.complete(ops, f.filterID))
		f.filtered, f.filterID = false, 0
	}
	return filter, rest
}

func (f *FullIPv6) keepFilter(ops FullIPv6Ops) error {
	id, err := ops.KeepFilter(f.filterID)
	f.filterID = id
	if err != nil {
		return err
	}
	f.filtered = true
	return nil
}

func (f *FullIPv6) routeVia(ops FullIPv6Ops, router netip.Addr) error {
	if f.defaults == nil {
		f.defaults = map[netip.Prefix]homeDefault{}
	}
	var errs []error
	for _, d := range IPv6Default {
		dst := netip.MustParsePrefix(d.Dest)
		old := f.defaults[dst]
		if old.router == router {
			continue
		}
		id, err := ops.ReplaceDefault(dst, old.router, router)
		if err != nil {
			return errors.Join(append(errs, fmt.Errorf("route %s: %w", dst, err), f.complete(ops, id))...)
		}
		f.defaults[dst] = homeDefault{router, id}
		errs = append(errs, f.complete(ops, old.journalID))
	}
	f.router = router
	return errors.Join(append(errs, f.removeBlocks(ops))...)
}

// withdraw blocks before it removes the routes home, so that local IPv6 cannot leak in between.
func (f *FullIPv6) withdraw(ops FullIPv6Ops) error {
	var errs []error
	if f.Local != AllowIPv6 {
		errs = append(errs, f.addBlocks(ops))
	}
	for _, r := range IPv6Default {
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
		errs = append(errs, f.complete(ops, d.journalID))
	}
	if len(f.defaults) == 0 {
		f.router = netip.Addr{}
	}
	return errors.Join(errs...)
}

func (f *FullIPv6) addBlocks(ops FullIPv6Ops) error {
	if f.blocks == nil {
		f.blocks = map[netip.Prefix]uint64{}
	}
	var errs []error
	for _, p := range IPv6BlockPrefixes {
		if _, ok := f.blocks[p]; ok {
			continue
		}
		id, err := ops.AddBlock(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("block local IPv6 to %s: %w", p, err), f.complete(ops, id))
			continue
		}
		f.blocks[p] = id
	}
	return errors.Join(errs...)
}

func (f *FullIPv6) removeBlocks(ops FullIPv6Ops) error {
	var errs []error
	for _, p := range IPv6BlockPrefixes {
		id, ok := f.blocks[p]
		if !ok {
			continue
		}
		if err := ops.RemoveBlock(p); err != nil {
			errs = append(errs, fmt.Errorf("stop blocking IPv6 to %s: %w", p, err))
			continue
		}
		delete(f.blocks, p)
		errs = append(errs, f.complete(ops, id))
	}
	return errors.Join(errs...)
}

// complete keeps an entry the journal could not complete, to try again at the next call.
func (f *FullIPv6) complete(ops FullIPv6Ops, journalIDs ...uint64) error {
	var errs []error
	for _, id := range journalIDs {
		if id == 0 {
			continue
		}
		if err := ops.Complete(id); err != nil {
			f.uncompleted = append(f.uncompleted, id)
			errs = append(errs, fmt.Errorf("complete journal entry %d: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func (f *FullIPv6) retryCompleting(ops FullIPv6Ops) error {
	ids := f.uncompleted
	f.uncompleted = nil
	return f.complete(ops, ids...)
}
