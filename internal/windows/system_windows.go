package windows

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"unsafe"

	sys "golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// tapMetric puts the LAN ahead of the physical network where both have a route of the same length.
const tapMetric = 5

// winSystem is System on the running Windows.
type winSystem struct{}

func isGone(err error) bool {
	return errors.Is(err, sys.ERROR_NOT_FOUND) || errors.Is(err, sys.ERROR_FILE_NOT_FOUND)
}

// luidOf fails with ERROR_FILE_NOT_FOUND once the interface is gone.
func luidOf(guid string) (winipcfg.LUID, error) {
	g, err := sys.GUIDFromString(guid)
	if err != nil {
		return 0, fmt.Errorf("interface %q: %w", guid, err)
	}
	l, err := winipcfg.LUIDFromGUID(&g)
	if errors.Is(err, sys.ERROR_INVALID_PARAMETER) {
		err = sys.ERROR_FILE_NOT_FOUND
	}
	return l, err
}

func (winSystem) Adapter() (Adapter, error) {
	d, err := findAdapter()
	if err != nil {
		return Adapter{}, err
	}
	defer d.close()
	guid, err := d.guid()
	if err != nil {
		return Adapter{}, err
	}
	a := Adapter{GUID: guid, Name: adapterName, Driver: d.driverVersion()}
	if l, err := luidOf(guid); err == nil {
		if row, err := l.Interface(); err == nil {
			a.Name = row.Alias()
		}
	}
	return a, nil
}

func (w winSystem) Prepare(ctx context.Context, c AdapterConfig) error {
	l, err := luidOf(c.GUID)
	if err != nil {
		return err
	}
	if row, err := l.Interface(); err != nil || string(row.PhysicalAddress()) != string(c.MAC) {
		if err := setMAC(hex.EncodeToString(c.MAC)); err != nil {
			return fmt.Errorf("set the MAC address: %w", err)
		}
		if err := waitForMAC(ctx, func() bool {
			row, err := l.Interface()
			if err != nil || string(row.PhysicalAddress()) != string(c.MAC) {
				return false
			}
			_, err = l.IPInterface(sys.AF_INET)
			return err == nil
		}); err != nil {
			return err
		}
	}
	if err := w.Reset(c.GUID); err != nil {
		return err
	}
	for _, family := range []winipcfg.AddressFamily{sys.AF_INET, sys.AF_INET6} {
		row, err := l.IPInterface(family)
		if err != nil {
			if family == sys.AF_INET6 && isGone(err) {
				continue // IPv6 is turned off for the adapter
			}
			return err
		}
		row.NLMTU = uint32(c.MTU)
		row.UseAutomaticMetric, row.Metric = false, tapMetric
		// The session adds the routes it planned; the LAN's own offer of a default route would override Subnet mode.
		row.DisableDefaultRoutes = true
		if family == sys.AF_INET {
			row.SitePrefixLength = 0
		}
		if err := row.Set(); err != nil {
			return err
		}
	}
	return constrainDNS(l, c.NoGeneralDNS)
}

// dnsSettings2 is DNS_INTERFACE_SETTINGS_EX.
type dnsSettings2 struct {
	winipcfg.DnsInterfaceSettings
	DisableUnconstrainedQueries uint32
	SupplementalSearchList      *uint16
}

// constrainDNS sets whether Windows keeps general queries from the adapter's DNS servers. Without it Windows asks every adapter's servers for every name.
func constrainDNS(l winipcfg.LUID, on bool) error {
	guid, err := l.GUID()
	if err != nil {
		return err
	}
	s := dnsSettings2{DnsInterfaceSettings: winipcfg.DnsInterfaceSettings{
		Version: winipcfg.DnsInterfaceSettingsVersion2, Flags: winipcfg.DnsInterfaceSettingsFlagDisableUnconstrainedQueries,
	}}
	if on {
		s.DisableUnconstrainedQueries = 1
	}
	if err := winipcfg.SetInterfaceDnsSettings(*guid, &s.DnsInterfaceSettings); err != nil {
		return fmt.Errorf("limit the adapter's DNS servers: %w", err)
	}
	return nil
}

// dnsRule is our rule in the Name Resolution Policy Table.
const dnsRule = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6C616E72-6F61-4D53-8A10-000000000001}`

func (winSystem) RouteDNS(domains []string, servers []netip.Addr) error {
	k, err := createVolatileKey(registry.LOCAL_MACHINE, dnsRule)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	var names, to []string
	for _, d := range domains {
		if names = append(names, d); d != "." {
			names = append(names, "."+d) // the names under it
		}
	}
	for _, s := range servers {
		to = append(to, s.String())
	}
	const genericServers = 8
	if err := errors.Join(
		k.SetDWordValue("Version", 2), k.SetStringValue("Comment", "LANRoam"), k.SetStringValue("IPSECCARestriction", ""),
		k.SetStringsValue("Name", names), k.SetStringValue("GenericDNSServers", strings.Join(to, ";")), k.SetDWordValue("ConfigOptions", genericServers),
	); err != nil {
		return err
	}
	_, _, _ = dnsFlush.Call()
	return nil
}

var regCreateKeyEx = sys.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// createVolatileKey makes a key Windows forgets when it shuts down, in place of any there. Rewriting a rule's values instead
// sometimes left Windows using the old ones for good.
func createVolatileKey(root registry.Key, path string) (registry.Key, error) {
	if err := registry.DeleteKey(root, path); err != nil && !isGone(err) {
		return 0, err
	}
	p, err := sys.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	const volatile = 1 // REG_OPTION_VOLATILE
	var k registry.Key
	if r, _, _ := regCreateKeyEx.Call(uintptr(root), uintptr(unsafe.Pointer(p)), 0, 0, volatile, registry.SET_VALUE, 0, uintptr(unsafe.Pointer(&k)), 0); r != 0 {
		return 0, sys.Errno(r)
	}
	return k, nil
}

func (winSystem) UnrouteDNS() error {
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, dnsRule); err != nil && !isGone(err) {
		return err
	}
	_, _, _ = dnsFlush.Call()
	return nil
}

func (w winSystem) Reset(guid string) error {
	a, err := w.Adapter()
	if errors.Is(err, ErrNoAdapter) || (err == nil && !strings.EqualFold(a.GUID, guid)) {
		return nil
	}
	if err != nil {
		return err
	}
	l, err := luidOf(guid)
	if err != nil {
		if isGone(err) {
			return nil
		}
		return err
	}
	rows, err := winipcfg.GetIPForwardTable2(sys.AF_UNSPEC)
	if err != nil {
		return err
	}
	for i := range rows {
		if rows[i].InterfaceLUID != l || !isOurs(&rows[i]) {
			continue
		}
		if err := rows[i].Delete(); err != nil && !isGone(err) {
			return fmt.Errorf("remove route %s: %w", rows[i].DestinationPrefix.Prefix(), err)
		}
	}
	addrs, err := winipcfg.GetUnicastIPAddressTable(sys.AF_UNSPEC)
	if err != nil {
		return err
	}
	for i := range addrs {
		ip := addrs[i].Address.Addr()
		if addrs[i].InterfaceLUID != l || (ip.Is6() && ip.IsLinkLocalUnicast()) {
			continue
		}
		if err := addrs[i].Delete(); err != nil && !isGone(err) {
			return fmt.Errorf("remove address %s: %w", ip, err)
		}
	}
	return nil
}

// isOurs is false for the routes Windows derives from an address, which go when the address does.
func isOurs(r *winipcfg.MibIPforwardRow2) bool {
	return !r.Loopback && r.Protocol != winipcfg.RouteProtocolLocal
}

func (winSystem) Routes() ([]Route, error) {
	rows, err := winipcfg.GetIPForwardTable2(sys.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	metrics := map[winipcfg.LUID]map[bool]int{}
	ifaces, err := winipcfg.GetIPInterfaceTable(sys.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	for _, i := range ifaces {
		if metrics[i.InterfaceLUID] == nil {
			metrics[i.InterfaceLUID] = map[bool]int{}
		}
		metrics[i.InterfaceLUID][i.Family == sys.AF_INET] = int(i.Metric)
	}
	guids := map[winipcfg.LUID]string{}
	var out []Route
	for i := range rows {
		r := &rows[i]
		dest := r.DestinationPrefix.Prefix()
		if r.Loopback || dest.Addr().IsMulticast() || (dest.IsSingleIP() && r.Protocol == winipcfg.RouteProtocolLocal) {
			continue
		}
		if _, ok := guids[r.InterfaceLUID]; !ok {
			g, err := r.InterfaceLUID.GUID()
			if err != nil {
				continue
			}
			guids[r.InterfaceLUID] = g.String()
		}
		gw := r.NextHop.Addr().WithZone("")
		if gw.IsUnspecified() {
			gw = netip.Addr{}
		}
		out = append(out, Route{
			Dest: dest, Iface: guids[r.InterfaceLUID], Gateway: gw,
			Metric: int(r.Metric), IfaceMetric: metrics[r.InterfaceLUID][dest.Addr().Is4()],
		})
	}
	return out, nil
}

func forwardRow(r Route) (*winipcfg.MibIPforwardRow2, error) {
	l, err := luidOf(r.Iface)
	if err != nil {
		return nil, err
	}
	var row winipcfg.MibIPforwardRow2
	row.Init()
	row.InterfaceLUID, row.Metric = l, uint32(r.Metric)
	if err := row.DestinationPrefix.SetPrefix(r.Dest); err != nil {
		return nil, err
	}
	gw := r.Gateway
	if !gw.IsValid() {
		gw = netip.IPv4Unspecified()
		if r.Dest.Addr().Is6() {
			gw = netip.IPv6Unspecified()
		}
	}
	return &row, row.NextHop.SetAddr(gw)
}

func (winSystem) AddRoute(r Route) error {
	row, err := forwardRow(r)
	if err != nil {
		return err
	}
	if err := row.Create(); err != nil && !errors.Is(err, sys.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	return nil
}

func (winSystem) DeleteRoute(r Route) (existed bool, err error) {
	row, err := forwardRow(r)
	if err == nil {
		err = row.Delete()
	}
	if isGone(err) {
		return false, nil
	}
	return err == nil, err
}

func (winSystem) Addresses(guid string) ([]Address, error) {
	l, err := luidOf(guid)
	if err != nil {
		if isGone(err) {
			return nil, nil
		}
		return nil, err
	}
	rows, err := winipcfg.GetUnicastIPAddressTable(sys.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	var out []Address
	for i := range rows {
		if r := &rows[i]; r.InterfaceLUID == l {
			out = append(out, Address{
				Prefix:    netip.PrefixFrom(r.Address.Addr().WithZone(""), int(r.OnLinkPrefixLength)),
				Preferred: r.DadState == winipcfg.DadStatePreferred, Temporary: r.SuffixOrigin == winipcfg.SuffixOriginRandom,
			})
		}
	}
	return out, nil
}

func (winSystem) Interfaces() ([]Interface, error) {
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return nil, err
	}
	var out []Interface
	for i := range rows {
		r := &rows[i]
		if r.InterfaceAndOperStatusFlags&winipcfg.IAOSFFilterInterface != 0 {
			continue // a driver layered on an interface that is listed itself
		}
		out = append(out, Interface{
			GUID: r.InterfaceGUID.String(), Type: uint32(r.Type), MAC: string(r.PhysicalAddress()),
			Hardware: r.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0,
		})
	}
	slices.SortFunc(out, func(a, b Interface) int { return strings.Compare(a.GUID, b.GUID) })
	return out, nil
}

func (winSystem) Index(guid string) (uint32, error) {
	l, err := luidOf(guid)
	if err != nil {
		return 0, err
	}
	row, err := l.Interface()
	if err != nil {
		return 0, err
	}
	return row.InterfaceIndex, nil
}

// Lease reads what the DHCP client stored, once its address is in use. The API that lists gateways leaves the router
// out, because the adapter ignores default routes.
func (w winSystem) Lease(guid string) (plan.Lease, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`+guid, registry.QUERY_VALUE)
	if err != nil {
		return plan.Lease{}, false
	}
	defer func() { _ = k.Close() }()
	text := func(name string) string { v, _, _ := k.GetStringValue(name); return v }
	first := func(name string) string {
		if v, _, _ := k.GetStringsValue(name); len(v) > 0 {
			return v[0]
		}
		return ""
	}
	l, ok := parseLease(text("DhcpIPAddress"), text("DhcpSubnetMask"), first("DhcpDefaultGateway"), text("DhcpNameServer"), text("DhcpDomain"))
	if !ok {
		return l, false
	}
	addrs, err := w.Addresses(guid)
	if err != nil {
		return l, false
	}
	for _, a := range addrs {
		if a.Prefix.Addr() == l.Address {
			return l, a.Preferred
		}
	}
	return l, false
}

const (
	eventResume      = 18 // PBT_APMRESUMEAUTOMATIC
	deviceNotifyCall = 2  // DEVICE_NOTIFY_CALLBACK
)

var (
	powrprof         = sys.NewLazySystemDLL("powrprof.dll")
	registerSuspend  = powrprof.NewProc("PowerRegisterSuspendResumeNotification")
	unregisterResume = powrprof.NewProc("PowerUnregisterSuspendResumeNotification")
)

var (
	resumed        listeners
	resumeCallback = sync.OnceValue(func() uintptr {
		return sys.NewCallback(func(id uintptr, event uint32, _ uintptr) uintptr {
			if event == eventResume {
				resumed.call(id)
			}
			return 0
		})
	})
)

// onResume calls fn after the PC wakes.
func onResume(fn func()) (stop func(), err error) {
	id, remove := resumed.add(fn)
	params := &struct{ callback, context uintptr }{resumeCallback(), id}
	var h uintptr
	if r, _, _ := registerSuspend.Call(deviceNotifyCall, uintptr(unsafe.Pointer(params)), uintptr(unsafe.Pointer(&h))); r != 0 {
		remove()
		return nil, sys.Errno(r)
	}
	return func() {
		_, _, _ = unregisterResume.Call(h)
		remove()
	}, nil
}
