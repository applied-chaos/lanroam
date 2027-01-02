package windows

import (
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// Limits on what anything on the home LAN can make us remember.
const (
	maxRouters6  = 16
	maxPrefixes6 = 32
)

// routers6 are the home LAN's IPv6 routers, from their advertisements. Our adapter ignores the default routes in them, so
// Windows does not keep the routers anywhere we could read them. The zero value is ready.
type routers6 struct {
	mu       sync.Mutex
	seen     []router6
	arrivals int
}

type router6 struct {
	addr     netip.Addr
	expires  time.Time
	prefixes map[netip.Prefix]validity
}

// validity is when a prefix ends. Arrivals are counted, not timed, as two can share a tick of the Windows clock.
type validity struct {
	arrival int
	until   time.Time
}

// saw notes an advertisement. One may leave out prefixes that an earlier one gave, which stay.
func (rs *routers6) saw(from netip.Addr, life time.Duration, prefixes []plan.HomePrefix, now time.Time) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.seen = slices.DeleteFunc(rs.seen, func(r router6) bool { return now.After(r.expires) || life == 0 && r.addr == from })
	if life == 0 {
		return
	}
	i := slices.IndexFunc(rs.seen, func(r router6) bool { return r.addr == from })
	if i < 0 {
		if len(rs.seen) == maxRouters6 {
			return
		}
		i = len(rs.seen)
		rs.seen = append(rs.seen, router6{addr: from, prefixes: map[netip.Prefix]validity{}})
	}
	r := &rs.seen[i]
	r.expires = now.Add(life)
	maps.DeleteFunc(r.prefixes, func(_ netip.Prefix, v validity) bool { return now.After(v.until) })
	for _, p := range prefixes {
		v, known := r.prefixes[p.Prefix]
		switch {
		case p.Valid == 0:
			delete(r.prefixes, p.Prefix)
			continue
		case !known && len(r.prefixes) == maxPrefixes6:
			continue
		case !known:
			rs.arrivals++
			v.arrival = rs.arrivals
		}
		v.until = now.Add(time.Duration(p.Valid) * time.Second)
		r.prefixes[p.Prefix] = v
	}
}

// routerFor is the router that advertised the prefix a is in. Others, such as Thread border routers, lead elsewhere. Of two it
// is the one that did so first, so that a second router does not displace one that still advertises.
func (rs *routers6) routerFor(a netip.Addr, now time.Time) (router netip.Addr, ok bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	var first int
	for _, r := range rs.seen {
		if now.After(r.expires) {
			continue
		}
		for p, v := range r.prefixes {
			if p.Contains(a) && !now.After(v.until) && (!ok || v.arrival < first) {
				router, first, ok = r.addr, v.arrival, true
			}
		}
	}
	return router, ok
}

// noteFrame takes up the router advertisement in an Ethernet frame, if it is one.
func (rs *routers6) noteFrame(f []byte, now time.Time) {
	const ethLen, ipLen = 14, 40
	if len(f) < ethLen+ipLen || f[12] != 0x86 || f[13] != 0xdd {
		return
	}
	ip := f[ethLen:]
	end := ipLen + int(binary.BigEndian.Uint16(ip[4:]))
	if ip[6] != 58 || end > len(ip) {
		return
	}
	msg := ip[ipLen:end]
	src := netip.AddrFrom16([16]byte(ip[8:]))
	if life, ok := plan.RouterAdvertLifetime(msg, int(ip[7])); ok && src.IsLinkLocalUnicast() {
		rs.saw(src, life, plan.AdvertisedPrefixes(msg), now)
	}
}
