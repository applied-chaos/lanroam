package windows

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	sys "golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	adapterName = "LANRoam"
	// deviceID names our adapter's device node, ROOT\LANROAM\0000. OpenVPN's are under ROOT\NET, with the same driver and hardware ID.
	deviceID   = "LANROAM"
	enumerator = `ROOT\` + deviceID
	hardwareID = `root\tap0901`
	// stagedInf records on the device which driver package we added, so removal leaves one that was there before.
	stagedInf = "LANRoamDriverPackage"
)

var netClass = sys.GUID{Data1: 0x4d36e972, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

var (
	diInstallDevice   = sys.NewLazySystemDLL("newdev.dll").NewProc("DiInstallDevice")
	setupapi          = sys.NewLazySystemDLL("setupapi.dll")
	setupCopyOEMInf   = setupapi.NewProc("SetupCopyOEMInfW")
	setupUninstallInf = setupapi.NewProc("SetupUninstallOEMInfW")
	setConnectionName = sys.NewLazySystemDLL("nci.dll").NewProc("NciSetConnectionName")
)

// adapterDevice is our adapter's device node, open for setup calls.
type adapterDevice struct {
	set  sys.DevInfo
	info *sys.DevInfoData
}

func (d *adapterDevice) close() { _ = d.set.Close() }

// findAdapter opens our adapter by its device node: users can rename adapters, and others share its driver.
func findAdapter() (*adapterDevice, error) {
	set, err := sys.SetupDiGetClassDevsEx(&netClass, enumerator, 0, sys.DIGCF_PRESENT, 0, "")
	if err != nil {
		if errors.Is(err, sys.ERROR_INVALID_DATA) || isGone(err) {
			return nil, ErrNoAdapter
		}
		return nil, fmt.Errorf("look for the network adapter: %w", err)
	}
	for i := 0; ; i++ {
		info, err := set.EnumDeviceInfo(i)
		if errors.Is(err, sys.ERROR_NO_MORE_ITEMS) {
			_ = set.Close()
			return nil, ErrNoAdapter
		}
		if err != nil {
			continue
		}
		id, err := set.DeviceInstanceID(info)
		if err == nil && strings.HasPrefix(strings.ToUpper(id), enumerator+`\`) {
			return &adapterDevice{set, info}, nil
		}
	}
}

func (d *adapterDevice) key(kind sys.DIREG, access uint32) (registry.Key, error) {
	h, err := d.set.OpenDevRegKey(d.info, sys.DICS_FLAG_GLOBAL, 0, kind, access)
	return registry.Key(h), err
}

// guid is the adapter's network interface GUID.
func (d *adapterDevice) guid() (string, error) {
	k, err := d.key(sys.DIREG_DRV, registry.QUERY_VALUE)
	if err != nil {
		return "", fmt.Errorf("the network adapter has no driver: %w", err)
	}
	defer func() { _ = k.Close() }()
	g, _, err := k.GetStringValue("NetCfgInstanceId")
	return g, err
}

func (d *adapterDevice) setDriverValues(values map[string]string) (changed bool, err error) {
	k, err := d.key(sys.DIREG_DRV, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer func() { _ = k.Close() }()
	for name, v := range values {
		if old, _, err := k.GetStringValue(name); err == nil && old == v {
			continue
		}
		if err := k.SetStringValue(name, v); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// restart makes the driver read its settings again.
func (d *adapterDevice) restart() error {
	p := sys.PropChangeParams{ClassInstallHeader: *sys.MakeClassInstallHeader(sys.DIF_PROPERTYCHANGE), StateChange: sys.DICS_PROPCHANGE, Scope: sys.DICS_FLAG_GLOBAL}
	if err := d.set.SetClassInstallParams(d.info, &p.ClassInstallHeader, uint32(unsafe.Sizeof(p))); err != nil {
		return err
	}
	return d.set.CallClassInstaller(sys.DIF_PROPERTYCHANGE, d.info)
}

func setMAC(mac string) error {
	d, err := findAdapter()
	if err != nil {
		return err
	}
	defer d.close()
	if _, err := d.setDriverValues(map[string]string{"NetworkAddress": mac}); err != nil {
		return err
	}
	return d.restart()
}

// InstallAdapter adds our adapter, staging the signed driver package whose .inf file is infPath. Repeating it is harmless.
func InstallAdapter(infPath string) error {
	d, err := findAdapter()
	if errors.Is(err, ErrNoAdapter) {
		d, err = createAdapter(infPath)
	}
	if err != nil {
		return err
	}
	defer d.close()
	// A program without administrator rights could otherwise put frames on the home LAN's adapter while we are not using it.
	changed, err := d.setDriverValues(map[string]string{"AllowNonAdmin": "0", "MediaStatus": "0"})
	if err != nil {
		return err
	}
	if changed {
		if err := d.restart(); err != nil {
			return fmt.Errorf("restart the network adapter: %w", err)
		}
	}
	guid, err := d.guid()
	if err != nil {
		return err
	}
	return rename(guid)
}

func rename(guid string) error {
	g, err := sys.GUIDFromString(guid)
	if err != nil {
		return err
	}
	name, err := sys.UTF16PtrFromString(adapterName)
	if err != nil {
		return err
	}
	// The name is only for people, and may be taken.
	_, _, _ = setConnectionName.Call(uintptr(unsafe.Pointer(&g)), uintptr(unsafe.Pointer(name)))
	return nil
}

// stageDriver adds the package to the driver store and returns its name there, or "" if it was already in it.
func stageDriver(infPath string) (string, error) {
	path, err := filepath.Abs(infPath)
	if err != nil {
		return "", err
	}
	p, err := sys.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	const sourceIsPath, noOverwrite = 1, 8 // SPOST_PATH, SP_COPY_NOOVERWRITE
	var dest [sys.MAX_PATH]uint16
	var base *uint16
	r, _, err := setupCopyOEMInf.Call(uintptr(unsafe.Pointer(p)), 0, sourceIsPath, noOverwrite,
		uintptr(unsafe.Pointer(&dest[0])), uintptr(len(dest)), 0, uintptr(unsafe.Pointer(&base)))
	if r != 0 {
		return sys.UTF16PtrToString(base), nil
	}
	if errors.Is(err, sys.ERROR_FILE_EXISTS) {
		return "", nil
	}
	return "", fmt.Errorf("add the network driver: %w", err)
}

func unstageDriver(name string) error {
	p, err := sys.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	// Without the force flag Windows refuses while any device, such as OpenVPN's adapter, uses the package.
	if r, _, err := setupUninstallInf.Call(uintptr(unsafe.Pointer(p)), 0, 0); r == 0 && !isGone(err) && !errors.Is(err, sys.ERROR_INF_IN_USE_BY_DEVICES) {
		return fmt.Errorf("remove the network driver: %w", err)
	}
	return nil
}

func createAdapter(infPath string) (_ *adapterDevice, err error) {
	staged, err := stageDriver(infPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && staged != "" {
			_ = unstageDriver(staged)
		}
	}()
	set, err := sys.SetupDiCreateDeviceInfoListEx(&netClass, 0, "")
	if err != nil {
		return nil, err
	}
	d := &adapterDevice{set: set}
	registered := false
	defer func() {
		if err != nil {
			if registered {
				_ = d.remove()
			}
			d.close()
		}
	}()
	if d.info, err = set.CreateDeviceInfo(deviceID, &netClass, adapterName, 0, sys.DICD_GENERATE_ID); err != nil {
		return nil, fmt.Errorf("create the network adapter: %w", err)
	}
	ids, err := sys.UTF16FromString(hardwareID)
	if err != nil {
		return nil, err
	}
	ids = append(ids, 0)
	if err = set.SetDeviceRegistryProperty(d.info, sys.SPDRP_HARDWAREID, unsafe.Slice((*byte)(unsafe.Pointer(&ids[0])), 2*len(ids))); err != nil {
		return nil, err
	}
	if err = set.CallClassInstaller(sys.DIF_REGISTERDEVICE, d.info); err != nil {
		return nil, fmt.Errorf("register the network adapter: %w", err)
	}
	registered = true
	if staged != "" {
		k, kerr := d.createKey()
		if kerr != nil {
			return nil, kerr
		}
		err = k.SetStringValue(stagedInf, staged)
		_ = k.Close()
		if err != nil {
			return nil, err
		}
	}
	// Installs the driver on this device alone, unlike a driver update by hardware ID, which would touch OpenVPN's adapters.
	var reboot int32
	if r, _, cerr := diInstallDevice.Call(0, uintptr(set), uintptr(unsafe.Pointer(d.info)), 0, 0, uintptr(unsafe.Pointer(&reboot))); r == 0 {
		err = fmt.Errorf("install the network driver: %w", cerr)
		return nil, err
	}
	return d, nil
}

var setupCreateDevRegKey = setupapi.NewProc("SetupDiCreateDevRegKeyW")

func (d *adapterDevice) createKey() (registry.Key, error) {
	h, _, err := setupCreateDevRegKey.Call(uintptr(d.set), uintptr(unsafe.Pointer(d.info)), uintptr(sys.DICS_FLAG_GLOBAL), 0, uintptr(sys.DIREG_DEV), 0, 0)
	if sys.Handle(h) == sys.InvalidHandle {
		return 0, err
	}
	return registry.Key(h), nil
}

func (d *adapterDevice) remove() error { return d.set.CallClassInstaller(sys.DIF_REMOVE, d.info) }

// RemoveAdapter removes our adapter and DNS rule, and the driver package if we added it and nothing else uses it.
// Repeating it is harmless.
func RemoveAdapter() error {
	if err := (winSystem{}).UnrouteDNS(); err != nil {
		return fmt.Errorf("remove the DNS rule: %w", err)
	}
	for {
		d, err := findAdapter()
		if errors.Is(err, ErrNoAdapter) {
			return nil
		}
		if err != nil {
			return err
		}
		staged := ""
		if k, err := d.key(sys.DIREG_DEV, registry.QUERY_VALUE); err == nil {
			staged, _, _ = k.GetStringValue(stagedInf)
			_ = k.Close()
		}
		err = d.remove()
		d.close()
		if err != nil {
			return fmt.Errorf("remove the network adapter: %w", err)
		}
		if staged != "" {
			if err := unstageDriver(staged); err != nil {
				return err
			}
		}
	}
}
