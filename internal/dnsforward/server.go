// Package dnsforward is a DNS forwarder on a loopback address. It finds .local names by multicast DNS on one interface and
// passes everything else to the network's DNS servers unchanged. It never logs names.
package dnsforward

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxMessage = 65535
	ednsSize   = 1232
	maxActive  = 256
	maxClients = 64
	tcpIdle    = 10 * time.Second
	// maxReadFailures in a row mean the socket is broken, not that one client went away.
	maxReadFailures = 50
)

// ErrPortInUse means another program holds the DNS port on every address given to Start, or on all addresses at once, as
// Internet Connection Sharing, Docker Desktop and WSL can.
var ErrPortInUse = errors.New("another program is using the DNS port on this PC")

// DefaultAddrs are unlikely to be taken, in the order to try them.
var DefaultAddrs = []netip.AddrPort{
	netip.MustParseAddrPort("127.83.0.1:53"), netip.MustParseAddrPort("127.83.0.2:53"), netip.MustParseAddrPort("127.0.0.1:53"),
}

// Link is the interface to look for .local names on. Prefixes are its own addresses with their subnets' lengths.
type Link struct {
	Index    int
	Prefixes []netip.Prefix
}

// Network is where names are looked up. It can be replaced while running.
type Network struct {
	Servers []netip.AddrPort
	Link    Link
	// LocalDomains, such as home.local, end in .local but belong to the DNS servers, as when a router uses .local for its own
	// domain. For "local" itself, devices are asked only about names the servers do not know.
	LocalDomains []string

	good atomic.Int32 // index of the server that answered last
}

// Stats counts what happened, without names.
type Stats struct {
	Queries, Local, Forwarded, Failed, Dropped, Malformed uint64
	// ServerFailures are servers that did not answer; BadAnswers were discarded; NoLink means multicast was not possible.
	ServerFailures, BadAnswers, NoLink uint64
	// OffLink are multicast DNS replies from the wrong port or network, as from a device that ignores the direct-reply rule.
	OffLink uint64
}

type counters struct {
	queries, local, forwarded, failed, dropped, malformed, serverFailures, badAnswers, noLink, offLink atomic.Uint64
}

// Server is a running forwarder.
type Server struct {
	addr    netip.AddrPort
	udp     *net.UDPConn
	tcp     net.Listener
	network atomic.Pointer[Network]
	groups  []netip.AddrPort
	connect func(ctx context.Context, network, address string) (net.Conn, error) // to the LAN's servers
	open    func(Link, netip.AddrPort) (packetConn, netip.AddrPort, error)
	stats   counters
	active  chan struct{}
	clients chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
	err    error
	done   chan struct{}
}

// Start listens on the first of addrs that is free, over UDP and TCP. All of them must be loopback addresses. The error is
// ErrPortInUse when they are all taken.
func Start(addrs []netip.AddrPort, n *Network) (*Server, error) {
	return start(addrs, n, mdnsGroups)
}

func start(addrs []netip.AddrPort, n *Network, groups []netip.AddrPort) (*Server, error) {
	for _, a := range addrs {
		if !a.Addr().Unmap().IsLoopback() {
			return nil, fmt.Errorf("refusing to serve DNS on %s: not a loopback address", a)
		}
	}
	var errs []error
	taken := len(addrs) > 0
	for _, a := range addrs {
		udp, tcp, err := listen(a)
		if err != nil {
			errs = append(errs, err)
			taken = taken && inUse(err)
			continue
		}
		s := &Server{
			addr: udp.LocalAddr().(*net.UDPAddr).AddrPort(), udp: udp, tcp: tcp, groups: groups, connect: (&net.Dialer{}).DialContext, open: openLink,
			active: make(chan struct{}, maxActive), clients: make(chan struct{}, maxClients), done: make(chan struct{}),
		}
		s.ctx, s.cancel = context.WithCancel(context.Background())
		s.SetNetwork(n)
		s.wg.Add(2)
		go s.serveUDP()
		go s.serveTCP()
		go func() { s.wg.Wait(); close(s.done) }()
		return s, nil
	}
	if taken {
		errs = append([]error{ErrPortInUse}, errs...)
	}
	if len(errs) == 0 {
		errs = append(errs, errNoAddress)
	}
	return nil, errors.Join(errs...)
}

func listen(a netip.AddrPort) (*net.UDPConn, net.Listener, error) {
	lc := net.ListenConfig{Control: exclusive}
	pc, err := lc.ListenPacket(context.Background(), "udp", a.String())
	if err != nil {
		return nil, nil, err
	}
	udp := pc.(*net.UDPConn)
	tcp, err := lc.Listen(context.Background(), "tcp", udp.LocalAddr().String())
	if err != nil {
		_ = udp.Close()
		return nil, nil, err
	}
	return udp, tcp, nil
}

// Addr is where the server listens.
func (s *Server) Addr() netip.AddrPort { return s.addr }

// SetNetwork replaces where names are looked up. Queries under way finish on the old network. n must not change afterwards.
// A nil n is a network with no DNS servers and no link.
func (s *Server) SetNetwork(n *Network) {
	if n == nil {
		n = &Network{}
	}
	s.network.Store(n)
}

// Done is closed once the server has stopped, and Err then says why if Close was not called.
func (s *Server) Done() <-chan struct{} { return s.done }

// Err is nil until Done is closed.
func (s *Server) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// Close stops the server and waits for queries under way, which it cuts short.
func (s *Server) Close() { s.stop(nil); <-s.done }

func (s *Server) stop(err error) {
	s.once.Do(func() {
		s.err = err
		s.cancel()
		_ = s.udp.Close()
		_ = s.tcp.Close()
	})
}

// Stats returns the counters so far.
func (s *Server) Stats() Stats {
	c := &s.stats
	return Stats{
		Queries: c.queries.Load(), Local: c.local.Load(), Forwarded: c.forwarded.Load(), Failed: c.failed.Load(),
		Dropped: c.dropped.Load(), Malformed: c.malformed.Load(),
		ServerFailures: c.serverFailures.Load(), BadAnswers: c.badAnswers.Load(), NoLink: c.noLink.Load(), OffLink: c.offLink.Load(),
	}
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, maxMessage)
	failures := 0
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if isClosed(err) {
				return
			}
			// Any client can cause these at will, by going away or sending too much, so they must never add up to a stop.
			if clientFault(err) {
				continue
			}
			if failures++; failures >= maxReadFailures {
				s.stop(fmt.Errorf("read DNS queries: %w", err))
				return
			}
			time.Sleep(time.Millisecond)
			continue
		}
		failures = 0
		query := append([]byte(nil), buf[:n]...)
		if !s.begin() {
			continue // the client asks again
		}
		s.wg.Go(func() {
			defer s.end()
			if a := s.answer(query, false); a != nil {
				_, _ = s.udp.WriteToUDPAddrPort(a, from)
			}
		})
	}
}

func (s *Server) begin() bool {
	select {
	case s.active <- struct{}{}:
		return true
	default:
		s.stats.dropped.Add(1)
		return false
	}
}

func (s *Server) end() { <-s.active }

func (s *Server) serveTCP() {
	defer s.wg.Done()
	failures := 0
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			if isClosed(err) {
				return
			}
			if failures++; failures >= maxReadFailures {
				s.stop(fmt.Errorf("accept DNS clients: %w", err))
				return
			}
			time.Sleep(time.Millisecond)
			continue
		}
		failures = 0
		select {
		case s.clients <- struct{}{}:
		default:
			s.stats.dropped.Add(1)
			_ = c.Close()
			continue
		}
		s.wg.Go(func() {
			defer func() { <-s.clients }()
			s.serveClient(c)
		})
	}
}

func (s *Server) serveClient(c net.Conn) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(s.ctx, func() { _ = c.Close() })
	defer stop()
	for {
		_ = c.SetDeadline(time.Now().Add(tcpIdle))
		query, err := readFramed(c)
		if err != nil || !s.begin() {
			return
		}
		a := s.answer(query, true)
		s.end()
		_ = c.SetDeadline(time.Now().Add(tcpIdle))
		if a == nil || writeFramed(c, a) != nil {
			return
		}
	}
}

// answer returns the reply to query, or nil when it deserves none.
func (s *Server) answer(query []byte, tcp bool) []byte {
	s.stats.queries.Add(1)
	// Answering a response could start a loop.
	if len(query) < headerLen || binary.BigEndian.Uint16(query[2:])&flagResponse != 0 {
		s.stats.malformed.Add(1)
		return nil
	}
	if binary.BigEndian.Uint16(query[2:])&opcodeMask != 0 {
		s.stats.malformed.Add(1)
		return failure(query, question{}, dnsmessage.RCodeNotImplemented)
	}
	q, err := parseQuestion(query)
	if err != nil {
		s.stats.malformed.Add(1)
		return failure(query, question{}, dnsmessage.RCodeFormatError)
	}
	// Zone transfers are many messages long.
	if q.qtype == dnsmessage.TypeAXFR || q.qtype == 251 {
		return failure(query, q, dnsmessage.RCodeRefused)
	}
	n := s.network.Load()
	devices := n.asksDevices(q)
	if devices == instead {
		s.stats.local.Add(1)
		if q.class != dnsmessage.ClassINET {
			return failure(query, q, dnsmessage.RCodeNotImplemented)
		}
		found, exists := s.askLocal(s.ctx, n, q)
		return localAnswer(query, q, found, exists, tcp)
	}
	s.stats.forwarded.Add(1)
	a, err := s.forward(s.ctx, n, query, q, tcp)
	if devices == afterwards && q.class == dnsmessage.ClassINET && (err != nil || rcode(a) != dnsmessage.RCodeSuccess) {
		s.stats.local.Add(1)
		if found, exists := s.askLocal(s.ctx, n, q); exists {
			return localAnswer(query, q, found, exists, tcp)
		}
	}
	if err != nil {
		s.stats.failed.Add(1)
		return failure(query, q, dnsmessage.RCodeServerFailure)
	}
	return a
}

// asking says when to ask the devices on the link about a name.
type asking int

const (
	never asking = iota
	instead
	afterwards // when the DNS servers do not know it
)

func (n *Network) asksDevices(q question) asking {
	if addr, ok := q.reverse(); ok && n.Link.contains(addr) {
		return afterwards
	}
	if len(q.labels) < 2 || q.labels[len(q.labels)-1] != "local" {
		return never
	}
	when := instead
	for _, d := range n.LocalDomains {
		if !q.under(d) {
			continue
		}
		if !strings.EqualFold(strings.Trim(d, "."), "local") {
			return never
		}
		when = afterwards
	}
	return when
}
