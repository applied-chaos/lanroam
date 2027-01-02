package windows

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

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
