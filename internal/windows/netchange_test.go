package windows_test

import (
	"context"
	"slices"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/windows"
)

func TestUnrelatedNetworkChangesKeepTheSession(t *testing.T) {
	const otherGUID = "{OTHER}"
	onLink := windows.Route{Dest: pfx("10.200.0.0/24"), Iface: otherGUID, Metric: 256, IfaceMetric: 5}
	routed := windows.Route{Dest: pfx("10.201.0.0/16"), Iface: otherGUID, Gateway: addr("10.200.0.1"), IfaceMetric: 5}
	v6 := windows.Route{Dest: pfx("fd00:200::/64"), Iface: otherGUID, Metric: 256, IfaceMetric: 5}
	address := func(p string) windows.Address { return windows.Address{Prefix: pfx(p), Preferred: true} }

	changes := []struct {
		name  string
		apply func(*system)
	}{
		{"another adapter appears", func(s *system) {
			s.addrs[otherGUID] = []windows.Address{address("10.200.0.2/24"), address("fd00:200::2/64")}
			s.table = append(s.table, onLink, v6)
		}},
		{"it adds a route", func(s *system) { s.table = append(s.table, routed) }},
		{"the physical adapter gains an address", func(s *system) {
			s.addrs[ethGUID] = append(s.addrs[ethGUID], address("172.20.10.9/28"))
		}},
		{"the physical adapter loses it", func(s *system) { s.addrs[ethGUID] = s.addrs[ethGUID][:1] }},
		{"the other adapter goes", func(s *system) {
			delete(s.addrs, otherGUID)
			s.table = slices.DeleteFunc(s.table, func(r windows.Route) bool { return r.Iface == otherGUID })
		}},
	}

	for name, mode := range map[string]plan.Mode{"full": plan.Full, "subnet": plan.Subnet} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			s := r.connect(r.spec(mode))
			before := s.Health(context.Background())
			underlay := windows.CurrentUnderlay(r.sys)
			if before.State != daemon.SessionConnected || underlay.Interface != ethGUID {
				t.Fatalf("setup: health %+v, underlay %+v", before, underlay)
			}
			bound := slices.Clone(r.plane.bound)
			for _, c := range changes {
				r.sys.edit(func() { c.apply(r.sys) })
				h := s.Health(context.Background())
				if h.State != daemon.SessionConnected || h.Lease != before.Lease || !slices.Equal(h.Routes, before.Routes) {
					t.Fatalf("%s: health %+v", c.name, h)
				}
				if got := windows.CurrentUnderlay(r.sys); got != underlay {
					t.Fatalf("%s: underlay moved from %+v to %+v", c.name, underlay, got)
				}
				if !slices.Equal(r.plane.bound, bound) || !r.plane.link {
					t.Fatalf("%s: socket bound %v, link up %v", c.name, r.plane.bound, r.plane.link)
				}
			}
		})
	}
}
