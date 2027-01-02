// Package windows is the Windows data plane backend: a tap-windows6 adapter, userspace VXLAN over wireguard-go, and Windows' own DHCP client.
package windows

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// ErrNoAdapter means the LANRoam network adapter is not installed, or was removed.
var ErrNoAdapter = errors.New("the LANRoam network adapter is missing; reinstall LANRoam")

// ErrAdapterBusy means another program has the LANRoam adapter open. Only one can at a time.
var ErrAdapterBusy = errors.New("another program is using the LANRoam network adapter")

// Adapter is our TAP adapter. GUID outlives a reboot and a rename, so it is what the journal holds.
type Adapter struct {
	GUID   string
	Name   string
	Driver string // the driver's version
}

// AdapterConfig is how our adapter is set up before a session uses it.
type AdapterConfig struct {
	GUID string
	MAC  net.HardwareAddr
	MTU  int
	// NoGeneralDNS stops Windows asking the LAN's DNS servers for every name. RouteDNS still reaches them.
	NoGeneralDNS bool
}

// Route is one row of the routing table. Iface is an interface GUID; Gateway is zero for an on-link route.
type Route struct {
	Dest    netip.Prefix
	Iface   string
	Gateway netip.Addr
	Metric  int
	// IfaceMetric is the interface's own, which Windows adds to Metric to choose between routes. Only set when read.
	IfaceMetric int
}

func (r Route) same(o Route) bool {
	return r.Dest == o.Dest && r.Iface == o.Iface && r.Gateway == o.Gateway
}

// Address is an address on an interface.
type Address struct {
	Prefix    netip.Prefix
	Preferred bool // usable: duplicate detection passed and it is not deprecated
	Temporary bool // an IPv6 privacy address
}

// System is what the backend needs from Windows' network configuration.
type System interface {
	Adapter() (Adapter, error)
	// Prepare resets our adapter and applies c, or gives up when ctx ends. It leaves the link down.
	Prepare(ctx context.Context, c AdapterConfig) error
	// Reset removes every address and route on our adapter. A GUID that is no longer our adapter is left alone.
	Reset(guid string) error
	// Routes lists both families without the host routes Windows keeps for its own addresses.
	Routes() ([]Route, error)
	// AddRoute succeeds when the route is already there; DeleteRoute when it or its interface is gone.
	AddRoute(Route) error
	DeleteRoute(Route) (existed bool, err error)
	Addresses(guid string) ([]Address, error)
	Index(guid string) (uint32, error)
	// Lease is the DHCP lease in force on the adapter.
	Lease(guid string) (plan.Lease, bool)
	// RouteDNS sends names in domains, or every name for ".", to servers. A reboot must end it.
	// UnrouteDNS ends it, and succeeds when there is nothing to end.
	RouteDNS(domains []string, servers []netip.Addr) error
	UnrouteDNS() error
	// OnlyDNS blocks looking up names, but for what allow lets through, until release runs or the process ends.
	OnlyDNS(allow []Pass) (release func(), err error)
	// BlockIPv6 blocks IPv6 internet traffic through any other interface, except to endpoint, until release runs or the process ends.
	BlockIPv6(guid string, endpoint netip.Addr) (release func(), err error)
	// BlockAll blocks all traffic but except until release runs or the process ends.
	BlockAll(except []Pass) (release func(), err error)
	// BlockLocalLAN puts b in place until release runs or the process ends.
	BlockLocalLAN(b LANBlock) (release func(), err error)
	Interfaces() ([]Interface, error)
	// Nameservers are the DNS servers set on an interface.
	Nameservers(guid string) []netip.Addr
}
