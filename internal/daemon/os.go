package daemon

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

// ErrNoHandshake is wrapped by Connect when the Bridge never answered the WireGuard handshake.
var ErrNoHandshake = errors.New("no WireGuard handshake with the bridge")

// HandshakeStaleAfter is how old a WireGuard handshake gets before Health reports the underlay down.
// Sessions rekey every 120s while keepalives flow.
const HandshakeStaleAfter = 3 * time.Minute

// OS is the platform backend. Undo must be idempotent: it is retried after a crash.
type OS interface {
	// Connect builds the data plane and applies addresses, routes and DNS, recording each system change in spec.Journal before making it.
	// On error it stops anything it started; the caller replays the journal.
	Connect(ctx context.Context, spec Spec) (Session, error)
	Undo(ctx context.Context, op journal.Op) error
	// Hold blocks all traffic but h's, replacing any block already in place. Release ends it, and succeeds when there is
	// none, even one a crash left behind. Neither depends on a Session.
	Hold(ctx context.Context, h Hold, j *journal.Journal) error
	Release(ctx context.Context) error
	// Nameservers are the DNS servers of the physical network, never a local stub.
	Nameservers(ctx context.Context) []netip.AddrPort
}

// Hold is what a block lets through, besides loopback, the Client's own interfaces, DHCP and neighbour discovery.
type Hold struct {
	Bridge netip.AddrPort // UDP; zero until known
	// Only the daemon may use these: TCP to Admin, and either protocol to Nameservers.
	Admin       []netip.AddrPort
	Nameservers []netip.AddrPort
}

// DriverReporter is an OS whose network adapter needs a driver from outside the system, which support needs to know.
type DriverReporter interface {
	// NetworkDriver returns the driver's version and whether LANRoam is tested with it.
	NetworkDriver() (version string, tested bool, err error)
}

// Spec is what a backend needs to bring one Network up.
type Spec struct {
	Network string
	// MACSeed keeps the bridged MAC, and so the LAN's DHCP lease, stable for the Device.
	MACSeed   string
	Conn      state.Connection
	Mode      plan.Mode
	Routes    []netip.Prefix
	LocalIPv6 plan.LocalIPv6
	// BlockLocalLAN keeps Full mode off the visited network's own addresses. Subnet mode ignores it.
	BlockLocalLAN bool
	LANs          []netip.Prefix // the home LAN subnets a lease must be in, if known
	Journal       *journal.Journal
	// Progress, when set, is told which step of the connect is running, in words for a person.
	Progress func(step string)
}

// Report tells the daemon which connect step is starting.
func (s Spec) Report(step string) {
	if s.Progress != nil {
		s.Progress(step)
	}
}

// Session is a connected Network. Closing it stops the data plane only; the daemon then replays the journal.
type Session interface {
	// Health checks the connection and repairs what it can (re-pinning the endpoint, rebinding the socket).
	Health(ctx context.Context) Health
	Close()
}

// SessionState is what Health found.
type SessionState string

const (
	SessionConnected SessionState = "connected"
	// SessionUnderlayDown means the WireGuard handshake is stale; the session may recover by itself.
	SessionUnderlayDown SessionState = "underlay_down"
	// SessionLost means the lease or routes are gone; the daemon rebuilds the session.
	SessionLost SessionState = "lost"
)

// Health is one check of a Session.
type Health struct {
	State SessionState
	// Reason says which check failed when State is SessionLost.
	Reason string
	Lease  string
	IPv6   string
	// RefusedDomain is a home domain that Subnet mode does not look up at home, as it is a public suffix.
	RefusedDomain string
	// LocalDNS means a Full mode session has no LAN DNS server, so lookups still use the local network's.
	LocalDNS bool
	// DNSContested means another program keeps changing the DNS settings of a Full mode session. Names may not resolve.
	DNSContested bool
	Routes       []plan.Route // routes the session installed
	// PendingRoutes are IPv6 routes waiting for the home LAN's IPv6 router.
	PendingRoutes []netip.Prefix
	RxBytes       uint64
	TxBytes       uint64
	HandshakeAge  time.Duration
	Latency       *time.Duration
}
