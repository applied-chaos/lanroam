package windows

import (
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"unsafe"

	sys "golang.org/x/sys/windows"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// The Windows Filtering Platform types and values below are from fwpmtypes.h, fwptypes.h and fwpmu.h, for 64-bit Windows.

type fwpDisplay struct{ name, description *uint16 }

type fwpValue struct {
	kind  uint32
	value uintptr
}

type fwpCondition struct {
	field sys.GUID
	match uint32
	value fwpValue
}

type fwpBlob struct {
	size uint32
	data *byte
}

type fwpSession struct {
	key       sys.GUID
	display   fwpDisplay
	flags     uint32
	txnWait   uint32
	processID uint32
	sid       *sys.SID
	username  *uint16
	kernel    int32
}

type fwpSublayer struct {
	key          sys.GUID
	display      fwpDisplay
	flags        uint32
	provider     *sys.GUID
	providerData fwpBlob
	weight       uint16
}

type fwpFilter struct {
	key             sys.GUID
	display         fwpDisplay
	flags           uint32
	provider        *sys.GUID
	providerData    fwpBlob
	layer, sublayer sys.GUID
	weight          fwpValue
	conditionCount  uint32
	conditions      *fwpCondition
	action          uint32
	actionFilter    sys.GUID
	context         [2]uint64
	reserved        *sys.GUID
	id              uint64
	effectiveWeight fwpValue
}

const (
	fwpUint8       = 1
	fwpUint16      = 2
	fwpUint32      = 3
	fwpUint64      = 4
	fwpAddr6       = 0x101 // FWP_V6_ADDR_MASK
	fwpEqual       = 0
	fwpFlagsAllSet = 6
	fwpBlock       = 0x1001
	fwpPermit      = 0x1002
	fwpDynamic     = 1 // Windows removes the session's objects when the process ends
	fwpIsLoopback  = 1
	rpcAuthnWinNT  = 10
	maxWeight      = 15
)

var (
	layerConnect4 = sys.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnect6 = sys.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	layerAccept4  = sys.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	layerAccept6  = sys.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}
	fieldPort     = sys.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	fieldIface    = sys.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	fieldRemote   = sys.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	fieldFlags    = sys.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}

	fwpuclnt    = sys.NewLazySystemDLL("fwpuclnt.dll")
	engineOpen  = fwpuclnt.NewProc("FwpmEngineOpen0")
	engineClose = fwpuclnt.NewProc("FwpmEngineClose0")
	sublayerAdd = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	filterAdd   = fwpuclnt.NewProc("FwpmFilterAdd0")
	dnsFlush    = sys.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")
)

// fwpCall keeps the memory behind args alive and in place for the call.
//
//go:uintptrescapes
func fwpCall(p *sys.LazyProc, args ...uintptr) error {
	if r, _, _ := p.Call(args...); r != 0 {
		return fmt.Errorf("%s: %w", p.Name, sys.Errno(r))
	}
	return nil
}

type fwpAddr6Mask struct {
	addr [16]byte
	bits uint8
}

type filterRule struct {
	action     uint32
	conditions []fwpCondition // of one field, any may match; of different fields, all must; none matches everything
}

// addFilters installs rules on each layer until release or the process ends. The first maxWeight are tried in order, and
// the last decides only when no other matches. pin holds what the conditions point at.
func addFilters(name string, layers []sys.GUID, rules []filterRule, pin *runtime.Pinner) (release func(), err error) {
	n, err := sys.UTF16PtrFromString("LANRoam: " + name)
	if err != nil {
		return nil, err
	}
	display := fwpDisplay{name: n}
	var engine uintptr
	if err := fwpCall(engineOpen, 0, rpcAuthnWinNT, 0, uintptr(unsafe.Pointer(&fwpSession{display: display, flags: fwpDynamic, txnWait: sys.INFINITE})), uintptr(unsafe.Pointer(&engine))); err != nil {
		return nil, err
	}
	release = func() { _, _, _ = engineClose.Call(engine) }
	defer func() {
		if err != nil {
			release()
		}
	}()
	sub, err := sys.GenerateGUID()
	if err != nil {
		return nil, err
	}
	if err := fwpCall(sublayerAdd, engine, uintptr(unsafe.Pointer(&fwpSublayer{key: sub, display: display, weight: 0xffff})), 0); err != nil {
		return nil, err
	}
	for _, layer := range layers {
		for i, r := range rules {
			var conditions *fwpCondition
			if len(r.conditions) > 0 {
				conditions = &r.conditions[0]
				pin.Pin(conditions)
			}
			weight := max(maxWeight-i, 1)
			if i == len(rules)-1 {
				weight = 0
			}
			var id uint64
			if err := fwpCall(filterAdd, engine, uintptr(unsafe.Pointer(&fwpFilter{
				display: display, layer: layer, sublayer: sub, weight: fwpValue{fwpUint8, uintptr(weight)},
				conditionCount: uint32(len(r.conditions)), conditions: conditions, action: r.action,
			})), 0, uintptr(unsafe.Pointer(&id))); err != nil {
				return nil, err
			}
		}
	}
	return release, nil
}

// through matches traffic leaving by the adapter. The condition holds an address as a number, so it must be pinned.
func through(guid string, pin *runtime.Pinner) (fwpCondition, error) {
	l, err := luidOf(guid)
	if err != nil {
		return fwpCondition{}, err
	}
	luid := uint64(l)
	pin.Pin(&luid)
	return fwpCondition{field: fieldIface, match: fwpEqual, value: fwpValue{fwpUint64, uintptr(unsafe.Pointer(&luid))}}, nil
}

func toward(p netip.Prefix, pin *runtime.Pinner) fwpCondition {
	m := &fwpAddr6Mask{p.Addr().As16(), uint8(p.Bits())}
	pin.Pin(m)
	return fwpCondition{field: fieldRemote, match: fwpEqual, value: fwpValue{fwpAddr6, uintptr(unsafe.Pointer(m))}}
}

// OnlyDNS blocks plan.NamePorts on every interface but the adapter and loopback. Windows asks for a name on all adapters at once,
// so routes alone would leak names to the physical network. Any server reached through the adapter still works.
func (winSystem) OnlyDNS(guid string) (func(), error) {
	var pin runtime.Pinner
	defer pin.Unpin()
	ours, err := through(guid, &pin)
	if err != nil {
		return nil, err
	}
	var names []fwpCondition
	for _, p := range plan.NamePorts {
		names = append(names, fwpCondition{field: fieldPort, match: fwpEqual, value: fwpValue{fwpUint16, uintptr(p)}})
	}
	loopback := fwpCondition{field: fieldFlags, match: fwpFlagsAllSet, value: fwpValue{fwpUint32, fwpIsLoopback}}
	release, err := addFilters("DNS stays on the connected network", []sys.GUID{layerConnect4, layerConnect6}, []filterRule{
		{fwpPermit, append(slices.Clone(names), ours)}, {fwpPermit, append(slices.Clone(names), loopback)}, {fwpBlock, names},
	}, &pin)
	if err != nil {
		return nil, err
	}
	// Answers from before belong to the other network.
	_, _, _ = dnsFlush.Call()
	return func() {
		release()
		_, _, _ = dnsFlush.Call()
	}, nil
}

func (winSystem) BlockIPv6(guid string, endpoint netip.Addr) (func(), error) {
	var pin runtime.Pinner
	defer pin.Unpin()
	ours, err := through(guid, &pin)
	if err != nil {
		return nil, err
	}
	rules := []filterRule{{fwpPermit, []fwpCondition{ours}}}
	if endpoint.Is6() {
		rules = append(rules, filterRule{fwpPermit, []fwpCondition{toward(netip.PrefixFrom(endpoint, 128), &pin)}})
	}
	var all []fwpCondition
	for _, p := range plan.IPv6BlockPrefixes {
		all = append(all, toward(p, &pin))
	}
	return addFilters("Block local IPv6", []sys.GUID{layerConnect6}, append(rules, filterRule{fwpBlock, all}), &pin)
}
