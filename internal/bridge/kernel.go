package bridge

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Interface is the only kernel device the Bridge owns.
const Interface = "wg0"

// Fixed VXLAN parameters.
const (
	VXLANInterface = "vxlan10"

	// RemoteMTU is a Remote bridge link's L2 MTU; its VXLAN packets are fragmented inside WireGuard.
	RemoteMTU = 1500
	// Below 576 inner bytes the kernel's bridged-tunnel PMTU check lets full frames through to fragment inside WireGuard.
	PMTUCheckBypassMTU = 575 + vxlan.Overhead
	ownedPortPrefix    = "lrb"
)

func PortName(vni int) string { return fmt.Sprintf("%s%d", ownedPortPrefix, vni) }

// Port is one Remote bridge link: a VXLAN device with a single far VTEP, on the host bridge. Hairpin stays off, so
// a frame is never sent back into the LAN it came from.
type Port struct {
	VNI, DstPort  int
	Local, Remote netip.Addr
	Master        string
	MTU           int
	RouteMTU      int // of the route to Remote; zero if none
	Up, Hairpin   bool
	// Unredirected is a port the firewall never sends traffic to, as an earlier release made it.
	Unredirected bool
}

type Config struct {
	PrivateKey wgtypes.Key
	ListenPort int
	HostBridge string
	// BlockDHCP is this node's own config turning DHCP blocking on at a Remote bridge; it can only tighten Admin's setting.
	BlockDHCP bool
	// DataDir keeps the Bridge endpoint last applied. Without one, any other live endpoint is replaced.
	DataDir string
}

// DHCPDirection is which way a DHCPBlock drops DHCP server traffic on a Remote bridge link.
type DHCPDirection string

const (
	// DHCPFromPort drops what arrives on the port: the Bridge dropping a Remote bridge's LAN.
	DHCPFromPort DHCPDirection = "from"
	// DHCPToPort drops what is about to leave through the port: a Remote bridge dropping its own LAN towards the Bridge.
	DHCPToPort DHCPDirection = "to"
)

// DHCPBlock drops DHCP server traffic (UDP source port 67 over IPv4, 547 over IPv6) on one Remote bridge link.
type DHCPBlock struct {
	VNI int
	Dir DHCPDirection
}

func parseDHCPBlock(comment string) (DHCPBlock, bool) {
	f := strings.Fields(comment)
	if len(f) != 3 || f[0] != "lanroam" {
		return DHCPBlock{}, false
	}
	vni, err := strconv.Atoi(f[2])
	dir := DHCPDirection(f[1])
	if err != nil || (dir != DHCPFromPort && dir != DHCPToPort) {
		return DHCPBlock{}, false
	}
	return DHCPBlock{VNI: vni, Dir: dir}, true
}

func normaliseDHCPBlocks(b []DHCPBlock) []DHCPBlock {
	slices.SortFunc(b, func(x, y DHCPBlock) int {
		if c := cmp.Compare(x.VNI, y.VNI); c != 0 {
			return c
		}
		return cmp.Compare(x.Dir, y.Dir)
	})
	return slices.Compact(b)
}

// VXLANState is the kernel state of the shared vxlan device.
type VXLANState struct {
	Exists bool
	Up     bool
	MTU    int
	VNI    int
	Port   int
	Local  netip.Addr
	Master string
	// Hairpin sends frames back out the port they came in on: every Device sits behind this one port.
	Hairpin bool
	FDB     map[netip.Addr]bool // head-end replication entries by remote VTEP
}

type PeerState struct {
	Address   netip.Addr // invalid if the peer's allowed IPs are not a single /32
	Keepalive int
	PSK       wgtypes.Key // zero if none

	// For status reports; of these the reconciler reads only LastHandshake and Endpoint.
	LastHandshake time.Time // zero if never
	Rx, Tx        uint64
	Endpoint      netip.AddrPort // invalid if unknown
}

// Current is the kernel state of the owned device.
type Current struct {
	Exists     bool
	Up         bool
	MTU        int
	Address    netip.Prefix // invalid if none
	ListenPort int
	PublicKey  wgtypes.Key // zero if no private key set
	Peers      map[wgtypes.Key]PeerState
	HostBridge bool           // the configured host bridge exists
	LAN        []netip.Prefix // addresses on the host bridge, as configured
	VXLAN      VXLANState
	Ports      map[int]Port // owned Remote bridge ports by VNI
	Rules      BridgeRules
	// RulesDamaged is set when the kernel's rules are not exactly those Rules needs.
	RulesDamaged bool
	// NoBeaconDrop is a kernel that cannot drop beacons heard on LAN ports.
	NoBeaconDrop bool
	// NoTunnelFilter is a kernel whose tunnel devices each take only their own peer's traffic.
	NoTunnelFilter bool
	// PortPerDevice is a kernel with no shared vxlan device, so without Devices there is none to report.
	PortPerDevice bool
	// PFDisabled is a kernel whose tunnels need pf while it is turned off.
	PFDisabled bool
	// Dialled is the Bridge endpoint last applied, invalid if unknown. WireGuard moves the live one to wherever the
	// Bridge last answered from, so a difference from that one alone is no reason to reset it.
	Dialled netip.AddrPort
}

// TunnelPeer is the one source address allowed to send on a tunnel number.
type TunnelPeer struct {
	Address netip.Addr
	VNI     int
}

// TunnelFilter drops all VXLAN traffic to this computer except what arrives on Interface from Peers.
type TunnelFilter struct{ Peers []TunnelPeer }

func normaliseTunnelPeers(p []TunnelPeer) []TunnelPeer {
	slices.SortFunc(p, func(x, y TunnelPeer) int {
		return cmp.Or(x.Address.Compare(y.Address), cmp.Compare(x.VNI, y.VNI))
	})
	return slices.Compact(p)
}

// BridgeRules are this node's firewall rules.
type BridgeRules struct {
	DHCP []DHCPBlock
	// DropLANBeacons stops a loop guard beacon heard on a LAN port going round the loop again, which would flood it.
	DropLANBeacons bool
	// Tunnel is nil where the tunnel port is unfiltered.
	Tunnel *TunnelFilter
}

func (r BridgeRules) Equal(o BridgeRules) bool {
	return r.DropLANBeacons == o.DropLANBeacons && slices.Equal(r.DHCP, o.DHCP) &&
		(r.Tunnel == nil) == (o.Tunnel == nil) && (r.Tunnel == nil || slices.Equal(r.Tunnel.Peers, o.Tunnel.Peers))
}

type Action interface{ action() }

type (
	CreateLink      struct{}
	SetMTU          struct{ MTU int }
	SetAddress      struct{ Address netip.Prefix }
	ConfigureDevice Config
	SetPeer         struct {
		Key       wgtypes.Key
		Address   netip.Addr
		Keepalive int
		PSK       wgtypes.Key
		Endpoint  netip.AddrPort // zero leaves the peer to dial in
	}
	RemovePeer struct{ Key wgtypes.Key }
	LinkUp     struct{}

	CreateVXLAN struct {
		Local netip.Addr
		MTU   int
	}
	DeleteVXLAN  struct{}
	SetVXLANMTU  struct{ MTU int }
	EnslaveVXLAN struct{ Master string }
	VXLANHairpin struct{}
	VXLANUp      struct{}
	AddFDB       struct{ Dst netip.Addr }
	DelFDB       struct{ Dst netip.Addr }

	// CreatePort builds the whole port, so any drift is fixed by DeletePort then CreatePort.
	// Closed leaves it to the loop guard to open the port, where the OS can.
	CreatePort struct {
		Port   Port
		Closed bool
	}
	DeletePort struct{ Port Port }

	// SetBridgeRules replaces every firewall rule at once.
	SetBridgeRules struct{ Rules BridgeRules }
)

func (CreateLink) action()      {}
func (SetMTU) action()          {}
func (SetAddress) action()      {}
func (ConfigureDevice) action() {}
func (SetPeer) action()         {}
func (RemovePeer) action()      {}
func (LinkUp) action()          {}
func (CreateVXLAN) action()     {}
func (DeleteVXLAN) action()     {}
func (SetVXLANMTU) action()     {}
func (EnslaveVXLAN) action()    {}
func (VXLANHairpin) action()    {}
func (VXLANUp) action()         {}
func (AddFDB) action()          {}
func (DelFDB) action()          {}
func (CreatePort) action()      {}
func (DeletePort) action()      {}
func (SetBridgeRules) action()  {}

// Kernel is the reconciler's port to the OS: one implementation per kernel and an in-memory fake.
type Kernel interface {
	Current() (Current, error)
	// Peers lists the WireGuard peers alone, so they can be removed when the rest of Current cannot be read.
	Peers() ([]wgtypes.Key, error)
	Apply(Action) error
}

// OSKernel is the running OS's Kernel, opened by OpenKernel.
type OSKernel interface {
	Kernel
	Close() error
}
