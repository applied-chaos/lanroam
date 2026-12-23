package windows

import (
	"fmt"
	"runtime"
	"unsafe"

	sys "golang.org/x/sys/windows"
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
	fwpUint8        = 1
	fwpUint16       = 2
	fwpUint32       = 3
	fwpUint64       = 4
	fwpEqual        = 0
	fwpFlagsAllSet  = 6
	fwpBlock        = 0x1001
	fwpPermit       = 0x1002
	fwpDynamic      = 1 // Windows removes the session's objects when the process ends
	fwpIsLoopback   = 1
	rpcAuthnWinNT   = 10
	dnsPort         = 53
	weightPermitDNS = 15
	weightBlockDNS  = 14
)

var (
	layerConnect4 = sys.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnect6 = sys.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	fieldPort     = sys.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	fieldIface    = sys.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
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

// OnlyDNS blocks port 53 on every interface but the adapter and loopback. Windows sends a query to all adapters' servers
// at once, so routes alone would leak names to the physical network. Any server reached through the adapter still works.
func (winSystem) OnlyDNS(guid string) (func(), error) {
	l, err := luidOf(guid)
	if err != nil {
		return nil, err
	}
	name, err := sys.UTF16PtrFromString("LANRoam: DNS stays on the connected network")
	if err != nil {
		return nil, err
	}
	display := fwpDisplay{name: name}
	var engine uintptr
	if err := fwpCall(engineOpen, 0, rpcAuthnWinNT, 0, uintptr(unsafe.Pointer(&fwpSession{display: display, flags: fwpDynamic, txnWait: sys.INFINITE})), uintptr(unsafe.Pointer(&engine))); err != nil {
		return nil, err
	}
	release := func() {
		_, _, _ = engineClose.Call(engine)
		_, _, _ = dnsFlush.Call()
	}
	if err := blockForeignDNS(engine, display, uint64(l)); err != nil {
		release()
		return nil, err
	}
	// Answers from before belong to the other network.
	_, _, _ = dnsFlush.Call()
	return release, nil
}

func blockForeignDNS(engine uintptr, display fwpDisplay, luid uint64) error {
	sub, err := sys.GenerateGUID()
	if err != nil {
		return err
	}
	if err := fwpCall(sublayerAdd, engine, uintptr(unsafe.Pointer(&fwpSublayer{key: sub, display: display, weight: 0xffff})), 0); err != nil {
		return err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&luid) // the condition holds its address as a number, which the collector and stack growth do not see
	port := fwpCondition{field: fieldPort, match: fwpEqual, value: fwpValue{fwpUint16, dnsPort}}
	ours := fwpCondition{field: fieldIface, match: fwpEqual, value: fwpValue{fwpUint64, uintptr(unsafe.Pointer(&luid))}}
	loopback := fwpCondition{field: fieldFlags, match: fwpFlagsAllSet, value: fwpValue{fwpUint32, fwpIsLoopback}}
	for _, layer := range []sys.GUID{layerConnect4, layerConnect6} {
		for _, f := range []struct {
			action     uint32
			weight     uintptr
			conditions []fwpCondition
		}{
			{fwpPermit, weightPermitDNS, []fwpCondition{port, ours}},
			{fwpPermit, weightPermitDNS, []fwpCondition{port, loopback}},
			{fwpBlock, weightBlockDNS, []fwpCondition{port}},
		} {
			var id uint64
			if err := fwpCall(filterAdd, engine, uintptr(unsafe.Pointer(&fwpFilter{
				display: display, layer: layer, sublayer: sub, weight: fwpValue{fwpUint8, f.weight},
				conditionCount: uint32(len(f.conditions)), conditions: &f.conditions[0], action: f.action,
			})), 0, uintptr(unsafe.Pointer(&id))); err != nil {
				return err
			}
		}
	}
	return nil
}
