package windows

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/dnsforward"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const (
	dnsPort = 53
	// maxRestarts within restartWindow are given to a forwarder that keeps stopping.
	maxRestarts   = 3
	restartWindow = time.Minute
)

// settleAfter are when to write a changed rule again, because Windows can miss a change made while names are looked up.
var settleAfter = []time.Duration{250 * time.Millisecond, time.Second}

// dnsState is where names go while connected. The forwarder can stop at any time, so its watcher shares it with the session.
type dnsState struct {
	mu        sync.Mutex
	active    bool // our name resolution rule is in
	domains   []string
	servers   []netip.Addr // the LAN's
	local     []string     // the lease's domain
	prefixes  []netip.Prefix
	forwarder Forwarder // nil when names go straight to servers
	changes   int       // to the rule, so that a repeat of an older one is dropped
	restarts  []time.Time
}

// applyDNS sends names to the LAN: in Full mode all of them, through the forwarder, which also finds .local names.
func (s *session) applyDNS(d plan.DNS) error {
	s.dns.mu.Lock()
	defer s.dns.mu.Unlock()
	s.dns.domains, s.dns.servers = d.Domains, d.Servers
	if d.Primary {
		// The block alone keeps names in, but Windows then waits 12s for the blocked servers before it believes that a name does not exist.
		s.dns.domains, s.dns.local, s.dns.prefixes = []string{"."}, d.Search, s.prefixes()
		s.dns.forwarder = s.startForwarder(dnsforward.DefaultAddrs)
	}
	if err := s.record(opDNS, nil); err != nil {
		return err
	}
	s.dns.active = true
	if err := s.writeRule(); err != nil {
		return fmt.Errorf("send names to the LAN's DNS: %w", err)
	}
	s.settleRule()
	if f := s.dns.forwarder; f != nil {
		go s.watchForwarder(f)
	}
	return nil
}

// startForwarder returns nil when there can be none. Everything but .local names works without it.
func (s *session) startForwarder(at []netip.AddrPort) Forwarder {
	n, err := s.dnsNetwork()
	if err == nil {
		var f Forwarder
		if f, err = s.b.Forward(at, n); err == nil {
			return f
		}
	}
	if errors.Is(err, dnsforward.ErrPortInUse) {
		s.b.log().Warn("DNS forwarder port in use; .local names will not resolve", "err", err)
	} else {
		s.b.log().Warn("cannot start DNS forwarder; .local names will not resolve", "err", err)
	}
	return nil
}

func (s *session) dnsNetwork() (*dnsforward.Network, error) {
	i, err := s.b.System.Index(s.adapter.GUID)
	if err != nil {
		return nil, err
	}
	n := &dnsforward.Network{Link: dnsforward.Link{Index: int(i), Prefixes: s.dns.prefixes}, LocalDomains: s.dns.local}
	for _, a := range s.dns.servers {
		n.Servers = append(n.Servers, netip.AddrPortFrom(a, dnsPort))
	}
	return n, nil
}

// prefixes are the adapter's own usable addresses, link-local ones included.
func (s *session) prefixes() []netip.Prefix {
	as, err := s.b.System.Addresses(s.adapter.GUID)
	if err != nil {
		s.b.log().Warn("cannot read adapter addresses", "err", err)
	}
	var ps []netip.Prefix
	for _, a := range as {
		if a.Preferred {
			ps = append(ps, a.Prefix)
		}
	}
	return ps
}

// watchForwarder starts a stopped forwarder again where it was, so that the rule need not change. Failing that, it sends names
// straight to the LAN's servers: with nothing listening, Windows says that no name exists.
func (s *session) watchForwarder(f Forwarder) {
	for {
		<-f.Done()
		next := s.replaceForwarder(f)
		if next == nil {
			return
		}
		f = next
	}
}

func (s *session) replaceForwarder(f Forwarder) Forwarder {
	s.dns.mu.Lock()
	defer s.dns.mu.Unlock()
	if s.dns.forwarder != f || !s.dns.active {
		return nil
	}
	s.b.log().Warn("DNS forwarder stopped", "err", f.Err())
	s.dns.forwarder = nil
	now := s.b.Now()
	s.dns.restarts = slices.DeleteFunc(s.dns.restarts, func(t time.Time) bool { return now.Sub(t) > restartWindow })
	if len(s.dns.restarts) < maxRestarts {
		s.dns.restarts = append(s.dns.restarts, now)
		if s.dns.forwarder = s.startForwarder([]netip.AddrPort{f.Addr()}); s.dns.forwarder != nil {
			return s.dns.forwarder
		}
	} else {
		s.b.log().Warn("DNS forwarder keeps stopping; .local names will not resolve")
	}
	s.routeDNS()
	return nil
}

// writeRule sends names to the forwarder, or to the LAN's servers without one.
func (s *session) writeRule() error {
	s.dns.changes++
	to := s.dns.servers
	if f := s.dns.forwarder; f != nil {
		to = []netip.Addr{f.Addr().Addr()}
	}
	return s.b.System.RouteDNS(s.dns.domains, to)
}

// settleRule repeats the last change to the rule.
func (s *session) settleRule() {
	change := s.dns.changes
	for _, d := range settleAfter {
		s.b.After(d, func() {
			s.dns.mu.Lock()
			defer s.dns.mu.Unlock()
			if !s.dns.active || s.dns.changes != change {
				return
			}
			if err := s.writeRule(); err != nil {
				s.b.log().Warn("cannot write DNS rule again", "err", err)
			}
			s.dns.changes = change
		})
	}
}

// routeDNS changes the rule while connected. Failing that it goes, which leaves names slow but working.
func (s *session) routeDNS() {
	err := s.writeRule()
	if err == nil {
		s.settleRule()
		return
	}
	s.b.log().Warn("cannot send names to LAN DNS", "err", err)
	if err := s.b.System.UnrouteDNS(); err != nil {
		s.b.log().Warn("cannot remove DNS rule", "err", err)
	}
}

// holdNames keeps Full mode's lookups in the tunnel, but for those to servers. The new block is in place before the old one
// ends, and the old one stays when that fails.
func (s *session) holdNames(servers []netip.AddrPort) error {
	allow := append([]Pass{{Loopback: true}, {Adapter: s.adapter.GUID}}, lookupPasses(servers)...)
	if s.unblock != nil && slices.Equal(allow, s.allowed) {
		return nil
	}
	release, err := s.b.System.OnlyDNS(allow)
	if err != nil {
		return err
	}
	s.releaseDNS()
	s.unblock, s.allowed = release, allow
	return nil
}

// followDNS takes up a DNS server or home domain the LAN first offers after connect.
func (s *session) followDNS() {
	s.dns.mu.Lock()
	active := s.dns.active
	s.dns.mu.Unlock()
	d := plan.DNSFor(s.spec.Mode, s.lease)
	if active || d == nil {
		return
	}
	var err error
	if d.Primary {
		err = s.holdNames(nil)
	}
	if err == nil {
		err = s.applyDNS(*d)
	}
	if err != nil {
		s.b.log().Warn("cannot send names to LAN DNS", "err", err)
		s.stopDNS()
		return // Health opens the local DNS servers again
	}
	s.localDNS = false
}

// updateDNS follows changes to the lease and the adapter's addresses.
func (s *session) updateDNS() {
	s.dns.mu.Lock()
	defer s.dns.mu.Unlock()
	if !s.dns.active || len(s.lease.DNS) == 0 {
		return
	}
	domains, local, prefixes := s.dns.domains, s.dns.local, s.dns.prefixes
	var domain []string
	if s.lease.Domain != "" && plan.RefusedDomain(s.spec.Mode, s.lease) == "" {
		domain = []string{s.lease.Domain}
	}
	if s.spec.Mode == plan.Full {
		local, prefixes = domain, s.prefixes()
	} else if domain != nil {
		domains = domain
	}
	moved := !slices.Equal(s.lease.DNS, s.dns.servers) || !slices.Equal(domains, s.dns.domains)
	if !moved && slices.Equal(local, s.dns.local) && slices.Equal(prefixes, s.dns.prefixes) {
		return
	}
	s.dns.servers, s.dns.domains, s.dns.local, s.dns.prefixes = s.lease.DNS, domains, local, prefixes
	if s.dns.forwarder == nil {
		if moved {
			s.routeDNS()
		}
		return
	}
	n, err := s.dnsNetwork()
	if err != nil {
		s.b.log().Warn("cannot update DNS forwarder", "err", err)
		return
	}
	s.dns.forwarder.SetNetwork(n)
}

// stopDNS removes the rule before what it points at. The journal still holds the rule in case this fails.
func (s *session) stopDNS() {
	s.dns.mu.Lock()
	f, active := s.dns.forwarder, s.dns.active
	s.dns.forwarder, s.dns.active = nil, false
	if active {
		if err := s.b.System.UnrouteDNS(); err != nil {
			s.b.log().Warn("cannot remove DNS rule", "err", err)
		}
	}
	s.dns.mu.Unlock()
	if f != nil {
		f.Close()
	}
}

func (s *session) releaseDNS() {
	if s.unblock != nil {
		s.unblock()
		s.unblock = nil
	}
}
