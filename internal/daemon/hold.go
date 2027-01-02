package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/journal"
)

const (
	nameserverTimeout = 2 * time.Second
	maxNameservers    = 3
	// lookupTimeout is for all of them together, and like nextAddressAfter leaves time for the rest of a request.
	lookupTimeout = 3 * time.Second
	dialTimeout       = 10 * time.Second
	// nextAddressAfter is how long one of several addresses may take. An HTTP request's deadline does not reach the
	// dialler, so it leaves time for the next address within profileTimeout.
	nextAddressAfter = 3 * time.Second
)

// share is the most that the next of left steps may take, so that each gets part of the time ctx has left.
func share(ctx context.Context, most time.Duration, left int) time.Duration {
	if end, ok := ctx.Deadline(); ok {
		return min(most, time.Until(end)/time.Duration(left))
	}
	return most
}

// dialBudget is how long to try an address when left addresses, itself included, are untried.
func dialBudget(ctx context.Context, left int) time.Duration {
	if left > 1 {
		return share(ctx, nextAddressAfter, left)
	}
	return share(ctx, dialTimeout, left)
}

// hold keeps traffic blocked between Full mode sessions, and finds Admin and the Bridge while the system's resolver is
// blocked too. It has its own lock because Admin calls dial while d.mu is held.
type hold struct {
	os       OS
	journal  *journal.Journal
	log      *slog.Logger
	blocking atomic.Bool // the rules are in place

	system endpoint.Lookup // nil for the system resolver

	mu    sync.Mutex
	on    bool
	let   Hold
	known sync.Map // host to []netip.Addr: the addresses that last worked
}

func (h *hold) start(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ctx.Err() != nil {
		return // the user disconnected
	}
	if !h.on {
		h.log.Info("blocking traffic until reconnected")
	}
	h.on = true
	h.applyLocked(ctx)
}

// applyLocked also puts back rules another program removed, as each reconnect calls it.
func (h *hold) applyLocked(ctx context.Context) {
	err := h.os.Hold(context.WithoutCancel(ctx), h.let, h.journal)
	if err != nil {
		h.log.Error("cannot block traffic while reconnecting", "err", err)
	}
	h.blocking.Store(err == nil)
}

func (h *hold) stop(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.on {
		return nil
	}
	if err := h.os.Release(context.WithoutCancel(ctx)); err != nil {
		h.log.Error("cannot unblock traffic", "err", err)
		return fmt.Errorf("unblock traffic: %w", err)
	}
	h.on = false
	h.blocking.Store(false)
	return nil
}

func (h *hold) allow(ctx context.Context, change func(*Hold)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	was := h.let
	change(&h.let)
	if h.on && (was.Bridge != h.let.Bridge || !slices.Equal(was.Admin, h.let.Admin) || !slices.Equal(was.Nameservers, h.let.Nameservers)) {
		h.applyLocked(ctx)
	}
}

func (h *hold) allowBridge(ctx context.Context, ep netip.AddrPort) {
	h.allow(ctx, func(l *Hold) { l.Bridge = ep })
}

func (h *hold) isOn() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.on
}

// lookup finds a host's addresses. While blocked it asks the physical network's DNS servers directly, and falls back to
// the addresses that last worked.
func (h *hold) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	name := strings.TrimSuffix(host, ".")
	if !h.isOn() {
		system := h.system
		if system == nil {
			system = endpoint.SystemLookup
		}
		addrs, err := system(ctx, host)
		if err == nil && len(addrs) > 0 {
			h.known.Store(name, addrs)
		}
		return addrs, err
	}
	ns := h.os.Nameservers(ctx)
	ns = ns[:min(len(ns), maxNameservers)]
	h.allow(ctx, func(l *Hold) { l.Nameservers = ns })
	addrs, err := askNameservers(ctx, ns, name)
	if err == nil {
		h.known.Store(name, addrs)
		return addrs, nil
	}
	if old, ok := h.known.Load(name); ok && ctx.Err() == nil {
		return old.([]netip.Addr), nil
	}
	return nil, err
}

func askNameservers(ctx context.Context, servers []netip.AddrPort, host string) ([]netip.Addr, error) {
	err := errors.New("the local network has no DNS server")
	for i, s := range servers {
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, s.String())
		}}
		qctx, cancel := context.WithTimeout(ctx, share(ctx, nameserverTimeout, len(servers)-i+1)) // one share is for the dial
		var addrs []netip.Addr
		// The final dot keeps the resolver from also trying the host in the search domains.
		addrs, err = r.LookupNetIP(qctx, "ip", host+".")
		cancel()
		if err == nil && len(addrs) == 0 {
			err = fmt.Errorf("no address for %s", host)
		}
		if err == nil {
			for i := range addrs {
				addrs[i] = addrs[i].Unmap()
			}
			return addrs, nil
		}
	}
	return nil, err
}

// transport reaches Admin through the block as well as without one.
func (h *hold) transport() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = h.dial
	return t
}

func (h *hold) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !h.isOn() {
		c, err := d.DialContext(ctx, network, addr)
		if err == nil {
			h.reached(ctx, host, c)
		}
		return c, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("port %q: %w", port, err)
	}
	lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	addrs, err := h.lookup(lctx, host)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", host, err)
	}
	let := make([]netip.AddrPort, len(addrs))
	for i, a := range addrs {
		let[i] = netip.AddrPortFrom(a.Unmap(), uint16(p))
	}
	slices.SortStableFunc(let, func(a, b netip.AddrPort) int { return a.Addr().BitLen() - b.Addr().BitLen() }) // IPv4 first
	h.allow(ctx, func(l *Hold) { l.Admin = let })
	for i, a := range let {
		d.Timeout = dialBudget(ctx, len(let)-i)
		var c net.Conn
		if c, err = d.DialContext(ctx, network, a.String()); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// reached remembers where Admin answered, so that a block can let it through before any lookup.
func (h *hold) reached(ctx context.Context, host string, c net.Conn) {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	ap := a.AddrPort()
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	h.known.Store(strings.TrimSuffix(host, "."), []netip.Addr{ap.Addr()})
	h.allow(ctx, func(l *Hold) { l.Admin = []netip.AddrPort{ap} })
}
