package windows

import (
	"errors"
	"net/netip"

	sys "golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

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
