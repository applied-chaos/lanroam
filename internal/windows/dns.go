package windows

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/applied-chaos/lanroam/internal/dnsforward"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const dnsPort = 53

// dnsState is where names go while connected. The forwarder can stop at any time, so its watcher shares it with the session.
type dnsState struct {
	mu        sync.Mutex
	active    bool // our name resolution rule is in
	domains   []string
	servers   []netip.Addr // the LAN's
	local     []string     // the lease's domain
	prefixes  []netip.Prefix
	forwarder Forwarder // nil when names go straight to servers
}

// applyDNS sends names to the LAN: in Full mode all of them, through the forwarder, which also finds .local names.
func (s *session) applyDNS(d plan.DNS) error {
	s.dns.mu.Lock()
	defer s.dns.mu.Unlock()
	s.dns.domains, s.dns.servers = d.Domains, d.Servers
	to := d.Servers
	if d.Primary {
		// The block alone keeps names in, but Windows then waits 12s for the blocked servers before it believes that a name does not exist.
		s.dns.domains, s.dns.local, s.dns.prefixes = []string{"."}, d.Search, s.prefixes()
		if f := s.startForwarder(); f != nil {
			s.dns.forwarder, to = f, []netip.Addr{f.Addr().Addr()}
		}
	}
	if err := s.record(opDNS, nil); err != nil {
		return err
	}
	s.dns.active = true
	if err := s.b.System.RouteDNS(s.dns.domains, to); err != nil {
		return fmt.Errorf("send names to the LAN's DNS: %w", err)
	}
	if f := s.dns.forwarder; f != nil {
		go s.watchForwarder(f)
	}
	return nil
}

// startForwarder returns nil when there can be none. Everything but .local names works without it.
func (s *session) startForwarder() Forwarder {
	n, err := s.dnsNetwork()
	if err == nil {
		var f Forwarder
		if f, err = s.b.Forward(dnsforward.DefaultAddrs, n); err == nil {
			return f
		}
	}
	if errors.Is(err, dnsforward.ErrPortInUse) {
		s.b.Logf("%v; .local names will not resolve", err)
	} else {
		s.b.Logf("cannot start the DNS forwarder; .local names will not resolve: %v", err)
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
		s.b.Logf("read the adapter's addresses: %v", err)
	}
	var ps []netip.Prefix
	for _, a := range as {
		if a.Preferred {
			ps = append(ps, a.Prefix)
		}
	}
	return ps
}

// watchForwarder sends names straight to the LAN's servers once f stops: with nothing listening, Windows says no name exists.
func (s *session) watchForwarder(f Forwarder) {
	<-f.Done()
	s.dns.mu.Lock()
	defer s.dns.mu.Unlock()
	if s.dns.forwarder != f || !s.dns.active {
		return
	}
	s.dns.forwarder = nil
	s.b.Logf("the DNS forwarder stopped; .local names no longer resolve: %v", f.Err())
	s.routeDNS()
}

// routeDNS points the rule at the LAN's servers. Failing that it goes, which leaves names slow but working.
func (s *session) routeDNS() {
	err := s.b.System.RouteDNS(s.dns.domains, s.dns.servers)
	if err == nil {
		return
	}
	s.b.Logf("send names to the LAN's DNS: %v", err)
	if err := s.b.System.UnrouteDNS(); err != nil {
		s.b.Logf("remove the DNS rule: %v", err)
	}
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
	if s.lease.Domain != "" {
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
		s.b.Logf("update the DNS forwarder: %v", err)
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
			s.b.Logf("remove the DNS rule: %v", err)
		}
	}
	s.dns.mu.Unlock()
	if f != nil {
		f.Close()
	}
}
