package windows

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// ipv6Wait is how long Full mode holds IPv6 back for the LAN's router to appear. Without one, IPv6 stays on the local network.
const ipv6Wait = 5 * time.Second

func (s *session) blockLocalIPv6() bool {
	return s.spec.Mode == plan.Full && s.spec.LocalIPv6 != plan.AllowIPv6
}

// holdIPv6 blocks IPv6 while it is not known whether the home LAN has any, unless it is the user's to use and there is none.
func (s *session) holdIPv6() error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	if !s.blockLocalIPv6() {
		table, err := s.b.System.Routes()
		if err != nil {
			return err
		}
		public := netip.MustParseAddr(plan.IPv6Default[0].Probe)
		if !slices.ContainsFunc(table, func(r Route) bool { return r.Iface != s.adapter.GUID && r.Dest.Contains(public) }) {
			return nil
		}
		s.v6.until = s.b.Now().Add(ipv6Wait)
	}
	filter, _ := s.v6.full.Hold(ipv6Ops{s})
	return filter
}

// followIPv6 sends IPv6 to the home LAN's router. filter is why a block that is needed is not in place.
func (s *session) followIPv6() (filter, rest error) {
	ours, err := s.address6()
	if err != nil {
		s.b.log().Warn("cannot tell whether the home LAN has IPv6; leaving IPv6 as it is", "err", err)
		if s.spec.Mode != plan.Full {
			return nil, nil
		}
		return s.v6.full.Hold(ipv6Ops{s})
	}
	s.v6.addr = ours
	router := s.desiredRouter6()
	if s.spec.Mode != plan.Full {
		return nil, s.route6(router)
	}
	if !router.IsValid() && s.b.Now().Before(s.v6.until) {
		return s.v6.full.Hold(ipv6Ops{s})
	}
	held := s.v6.release != nil
	filter, rest = s.v6.full.Follow(ipv6Ops{s}, router)
	if held && s.v6.release == nil {
		s.b.log().Info("no IPv6 router on LAN; IPv6 internet stays on local network")
	}
	return filter, rest
}

// ipv6Ops are Full mode's IPv6 changes. The filter blocks on its own, so there are no block routes.
type ipv6Ops struct{ s *session }

func (o ipv6Ops) ReplaceDefault(dst netip.Prefix, old, router netip.Addr) (uint64, error) {
	s := o.s
	if s.covered([]netip.Prefix{dst}) {
		if err := s.pin(); err != nil {
			return 0, err
		}
	}
	if old.IsValid() {
		if err := o.DeleteDefault(dst, old); err != nil {
			return 0, err
		}
	}
	return s.addRouteID(Route{Dest: dst, Iface: s.adapter.GUID, Gateway: router})
}

func (o ipv6Ops) DeleteDefault(dst netip.Prefix, router netip.Addr) error {
	_, err := o.s.b.System.DeleteRoute(Route{Dest: dst, Iface: o.s.adapter.GUID, Gateway: router})
	return err
}

func (ipv6Ops) AddBlock(netip.Prefix) (uint64, error) { return 0, nil }
func (ipv6Ops) RemoveBlock(netip.Prefix) error        { return nil }

// KeepFilter needs no journal entry: the filter ends with the process.
func (o ipv6Ops) KeepFilter(uint64) (uint64, error) {
	if o.s.v6.release != nil {
		return 0, nil
	}
	release, err := o.s.b.System.BlockIPv6(o.s.adapter.GUID, o.s.endpoint)
	if err != nil {
		return 0, fmt.Errorf("block local IPv6: %w", err)
	}
	o.s.v6.release = release
	return 0, nil
}

func (o ipv6Ops) RemoveFilter() error {
	o.s.releaseIPv6()
	return nil
}

func (o ipv6Ops) Complete(id uint64) error { return o.s.spec.Journal.Complete(id) }

func (s *session) releaseIPv6() {
	if s.v6.release != nil {
		s.v6.release()
		s.v6.release = nil
	}
}

// address6 is our stable IPv6 address on the LAN, public before unique-local, or "".
func (s *session) address6() (string, error) {
	as, err := s.b.System.Addresses(s.adapter.GUID)
	if err != nil {
		return "", err
	}
	var local string
	for _, a := range as {
		ip := a.Prefix.Addr()
		if !ip.Is6() || !a.Preferred || a.Temporary || !ip.IsGlobalUnicast() {
			continue
		}
		if !ip.IsPrivate() {
			return ip.String(), nil
		}
		local = ip.String()
	}
	return local, nil
}

func (s *session) desiredRouter6() netip.Addr {
	ours, err := netip.ParseAddr(s.v6.addr)
	if err != nil || (s.spec.Mode == plan.Full && ours.IsPrivate()) {
		return netip.Addr{}
	}
	router, _ := s.plane.Router6(ours)
	return router
}

// route6 sends Subnet mode's IPv6 prefixes to router.
func (s *session) route6(router netip.Addr) error {
	if len(s.v6.wanted) == 0 {
		return nil
	}
	if router == s.v6.router {
		return nil
	}
	if router.IsValid() && s.covered(s.v6.wanted) {
		if err := s.pin(); err != nil {
			return err
		}
	}
	for _, p := range s.v6.wanted {
		if s.v6.router.IsValid() {
			if _, err := s.b.System.DeleteRoute(Route{Dest: p, Iface: s.adapter.GUID, Gateway: s.v6.router}); err != nil {
				return err
			}
		}
		if router.IsValid() {
			if err := s.addRoute(Route{Dest: p, Iface: s.adapter.GUID, Gateway: router}); err != nil {
				return err
			}
		}
	}
	s.b.log().Info("IPv6 router changed", "from", s.v6.router, "to", router)
	s.v6.router = router
	return nil
}
