package windows

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"unsafe"

	sys "golang.org/x/sys/windows"
)

const (
	fwpByteBlob = 12
	fwpAddr4    = 0x100 // FWP_V4_ADDR_MASK

	protocolICMPv6 = 58
)

var (
	fieldApp       = sys.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	fieldProtocol  = sys.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	fieldLocalPort = sys.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}

	appIDOf = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	fwpFree = fwpuclnt.NewProc("FwpmFreeMemory0")
)

// fwpAddr4Mask holds both in host byte order.
type fwpAddr4Mask struct{ addr, mask uint32 }

// thisProgram is lanroamd as the filters know it.
func thisProgram() (id *fwpBlob, free func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	name, err := sys.UTF16PtrFromString(exe)
	if err != nil {
		return nil, nil, err
	}
	if err := fwpCall(appIDOf, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&id))); err != nil {
		return nil, nil, err
	}
	return id, func() { _, _, _ = fwpFree.Call(uintptr(unsafe.Pointer(&id))) }, nil
}

func (p Pass) conditions(app *fwpBlob, pin *runtime.Pinner) ([]fwpCondition, error) {
	var cs []fwpCondition
	is := func(field sys.GUID, kind uint32, v uintptr) {
		cs = append(cs, fwpCondition{field: field, match: fwpEqual, value: fwpValue{kind, v}})
	}
	if p.Loopback {
		cs = append(cs, fwpCondition{field: fieldFlags, match: fwpFlagsAllSet, value: fwpValue{fwpUint32, fwpIsLoopback}})
	}
	if p.Adapter != "" {
		ours, err := through(p.Adapter, pin)
		if err != nil {
			return nil, err
		}
		cs = append(cs, ours)
	}
	if p.Daemon {
		is(fieldApp, fwpByteBlob, uintptr(unsafe.Pointer(app)))
	}
	if p.ICMPv6Type != 0 {
		is(fieldProtocol, fwpUint8, protocolICMPv6)
		is(fieldLocalPort, fwpUint16, uintptr(p.ICMPv6Type)) // where the platform keeps the message type
	} else if p.Protocol != AnyProtocol {
		is(fieldProtocol, fwpUint8, uintptr(p.Protocol))
	}
	if p.Remote.Is4() {
		a := p.Remote.As4()
		m := &fwpAddr4Mask{binary.BigEndian.Uint32(a[:]), 0xffffffff}
		pin.Pin(m)
		is(fieldRemote, fwpAddr4, uintptr(unsafe.Pointer(m)))
	} else if p.Remote.Is6() {
		cs = append(cs, toward(netip.PrefixFrom(p.Remote, 128), pin))
	}
	if p.RemotePort != 0 {
		is(fieldPort, fwpUint16, uintptr(p.RemotePort))
	}
	if p.LocalPort != 0 {
		is(fieldLocalPort, fwpUint16, uintptr(p.LocalPort))
	}
	return cs, nil
}

type layerBlock struct {
	layer     sys.GUID
	family    Family
	except    []Pass
	onlyIPv6  []netip.Prefix
	onlyPorts []uint16
}

func (winSystem) BlockAll(except []Pass) (func(), error) {
	return blockLayers("Traffic is blocked until reconnected", []layerBlock{
		{layer: layerConnect4, family: V4, except: except}, {layer: layerConnect6, family: V6, except: except},
	})
}

// BlockLocalLAN needs the accept layers too: Windows does not check answers to a connection it accepted at the connect ones.
func (winSystem) BlockLocalLAN(b LANBlock) (func(), error) {
	return blockLayers("The local LAN is blocked by your organisation", []layerBlock{
		{layer: layerConnect4, family: V4, except: b.AllowOut}, {layer: layerConnect6, family: V6, except: b.AllowOut, onlyIPv6: b.OnlyIPv6},
		{layer: layerAccept4, family: V4, except: b.AllowIn}, {layer: layerAccept6, family: V6, except: b.AllowIn, onlyIPv6: b.OnlyIPv6},
	})
}

func blockLayers(name string, layers []layerBlock) (func(), error) {
	app, free, err := thisProgram()
	if err != nil {
		return nil, fmt.Errorf("identify lanroamd to the firewall: %w", err)
	}
	defer free()
	var pin runtime.Pinner
	defer pin.Unpin()
	var releases []func()
	release := func() {
		for _, r := range releases {
			r()
		}
	}
	for _, l := range layers {
		var rules []filterRule
		for _, p := range l.except {
			if p.Family != AnyFamily && p.Family != l.family {
				continue
			}
			cs, err := p.conditions(app, &pin)
			if err != nil {
				release()
				return nil, err
			}
			rules = append(rules, filterRule{fwpPermit, cs})
		}
		blocked := filterRule{action: fwpBlock}
		for _, p := range l.onlyIPv6 {
			blocked.conditions = append(blocked.conditions, toward(p, &pin))
		}
		for _, p := range l.onlyPorts {
			blocked.conditions = append(blocked.conditions, fwpCondition{field: fieldPort, match: fwpEqual, value: fwpValue{fwpUint16, uintptr(p)}})
		}
		r, err := addFilters(name, []sys.GUID{l.layer}, append(rules, blocked), &pin)
		if err != nil {
			release()
			return nil, err
		}
		releases = append(releases, r)
	}
	return release, nil
}

func (winSystem) Nameservers(guid string) []netip.Addr {
	l, err := luidOf(guid)
	if err != nil {
		return nil
	}
	as, _ := l.DNS()
	return as
}
