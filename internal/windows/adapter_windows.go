package windows

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
)

// adapterDevice is our adapter's device node, open for setup calls.
type adapterDevice struct {
	set  sys.DevInfo
	info *sys.DevInfoData
}

func (d *adapterDevice) close() { _ = d.set.Close() }

// ourDevices lists our device nodes by their ID: users can rename adapters, and others share the driver. With all, it
// includes devices that are not running, such as what an interrupted install left. The caller closes the set.
func ourDevices(all bool) (sys.DevInfo, []*adapterDevice, error) {
	flags := sys.DIGCF_PRESENT
	if all {
		flags = 0
	}
	set, err := sys.SetupDiGetClassDevsEx(&netClass, "ROOT", 0, flags, 0, "")
	if err != nil {
		return 0, nil, fmt.Errorf("look for the network adapter: %w", err)
	}
	var out []*adapterDevice
	for i := 0; ; i++ {
		info, err := set.EnumDeviceInfo(i)
		if errors.Is(err, sys.ERROR_NO_MORE_ITEMS) {
			return set, out, nil
		}
		if err != nil {
			continue
		}
		if id, err := set.DeviceInstanceID(info); err == nil && strings.HasPrefix(strings.ToUpper(id), enumerator+`\`) {
			out = append(out, &adapterDevice{set, info})
		}
	}
}

// findAdapter opens our running adapter.
func findAdapter() (*adapterDevice, error) {
	set, ds, err := ourDevices(false)
	if err != nil {
		return nil, err
	}
	if len(ds) == 0 {
		_ = set.Close()
		return nil, ErrNoAdapter
	}
	return ds[0], nil
}

// complete reports whether the device is running with its driver. One a user disabled still counts.
func (d *adapterDevice) complete() bool {
	var status, problem uint32
	if sys.CM_Get_DevNode_Status(&status, &problem, d.info.DevInst, 0) != nil {
		return false
	}
	guid, err := d.guid()
	return err == nil && guid != "" && d.driverVersion() != ""
}

// clearDevices removes our devices except, with keep, the first complete one. It then removes the driver packages they brought.
func clearDevices(keep bool) error {
	set, ds, err := ourDevices(true)
	if err != nil {
		return err
	}
	defer func() { _ = set.Close() }()
	var packages []string
	for _, d := range ds {
		if keep && d.complete() {
			keep = false
			continue
		}
		staged := d.stagedPackage()
		if err := d.remove(); err != nil {
			return fmt.Errorf("remove the network adapter: %w", err)
		}
		if staged != "" {
			packages = append(packages, staged)
		}
	}
	for _, p := range packages {
		if err := unstageDriver(p); err != nil {
			return err
		}
	}
	return nil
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

// InstallAdapter adds our adapter with the signed driver whose .inf file is infPath, or updates its driver when infPath's is
// newer. Repeating it is harmless. reboot means Windows must restart before the adapter works.
func InstallAdapter(infPath string) (reboot bool, err error) {
	if err := clearDevices(true); err != nil {
		return false, err
	}
	d, err := findAdapter()
	if errors.Is(err, ErrNoAdapter) {
		d, reboot, err = createAdapter(infPath)
	} else if err == nil {
		reboot, err = d.update(infPath)
	}
	if err != nil {
		if d != nil {
			d.close()
		}
		return reboot, err
	}
	defer d.close()
	// A program without administrator rights could otherwise put frames on the home LAN's adapter while we are not using it.
	changed, err := d.setDriverValues(map[string]string{"AllowNonAdmin": "0", "MediaStatus": "0"})
	if err != nil {
		return reboot, err
	}
	if changed {
		if err := d.restart(); err != nil {
			return reboot, fmt.Errorf("restart the network adapter: %w", err)
		}
	}
	guid, err := d.guid()
	if err != nil {
		return reboot, err
	}
	// The name is only for people, and may be taken.
	if err := rename(guid); err != nil {
		slog.Warn("cannot rename network adapter", "err", err)
	}
	return reboot, nil
}

func rename(guid string) error {
	l, err := luidOf(guid)
	if err != nil {
		return err
	}
	row, err := l.Interface()
	if err != nil || row.Alias() == adapterName {
		return err
	}
	dir, err := sys.GetSystemDirectory()
	if err != nil {
		return err
	}
	return exec.Command(filepath.Join(dir, "netsh.exe"), "interface", "set", "interface", "name="+row.Alias(), "newname="+adapterName).Run()
}

// update installs infPath's driver when it is newer than the adapter's and nothing else uses the driver.
func (d *adapterDevice) update(infPath string) (reboot bool, err error) {
	inf, err := os.ReadFile(infPath)
	if err != nil {
		return false, err
	}
	supplied, ok := infVersion(inf)
	if !ok {
		return false, fmt.Errorf("%s names no driver version", infPath)
	}
	installed, ok := parseVersion(d.driverVersion())
	if !ok {
		return false, fmt.Errorf("the network adapter's driver version is %q", d.driverVersion())
	}
	shared, err := driverIsShared()
	if err != nil || shared || slices.Compare(supplied[:], installed[:]) <= 0 {
		return false, err
	}
	staged, err := stageDriver(infPath)
	if err != nil {
		return false, err
	}
	old := d.stagedPackage()
	if reboot, err = d.installDriver(); err != nil {
		if staged != "" {
			_ = unstageDriver(staged)
		}
		return reboot, err
	}
	if staged == "" {
		return reboot, nil
	}
	if err := d.recordPackage(staged); err != nil {
		return reboot, err
	}
	if old != "" && old != staged {
		return reboot, unstageDriver(old)
	}
	return reboot, nil
}

// driverVersion is "" when Windows records none.
func (d *adapterDevice) driverVersion() string {
	k, err := d.key(sys.DIREG_DRV, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer func() { _ = k.Close() }()
	v, _, _ := k.GetStringValue("DriverVersion")
	return v
}

// driverIsShared reports whether another adapter uses the TAP driver. Every version installs the same service and
// tap0901.sys, so changing ours changes the driver under OpenVPN's adapters too.
func driverIsShared() (bool, error) {
	set, err := sys.SetupDiGetClassDevsEx(&netClass, "ROOT", 0, 0, 0, "") // absent devices count too
	if err != nil {
		return false, fmt.Errorf("look for other network adapters: %w", err)
	}
	defer func() { _ = set.Close() }()
	for i := 0; ; i++ {
		info, err := set.EnumDeviceInfo(i)
		if errors.Is(err, sys.ERROR_NO_MORE_ITEMS) {
			return false, nil
		}
		if err != nil {
			continue
		}
		service, _ := set.DeviceRegistryProperty(info, sys.SPDRP_SERVICE)
		id, err := set.DeviceInstanceID(info)
		if s, ok := service.(string); ok && strings.EqualFold(s, "tap0901") && err == nil && !strings.HasPrefix(strings.ToUpper(id), enumerator+`\`) {
			return true, nil
		}
	}
}

func (d *adapterDevice) stagedPackage() string {
	k, err := d.key(sys.DIREG_DEV, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer func() { _ = k.Close() }()
	name, _, _ := k.GetStringValue(stagedInf)
	return name
}

func (d *adapterDevice) recordPackage(name string) error {
	k, err := d.createKey()
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.SetStringValue(stagedInf, name)
}

// installDriver gives this device alone the best driver in the store, unlike an update by hardware ID.
func (d *adapterDevice) installDriver() (reboot bool, err error) {
	var need int32
	if r, _, err := diInstallDevice.Call(0, uintptr(d.set), uintptr(unsafe.Pointer(d.info)), 0, 0, uintptr(unsafe.Pointer(&need))); r == 0 {
		return need != 0, fmt.Errorf("install the network driver: %w", err)
	}
	return need != 0, nil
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

func createAdapter(infPath string) (_ *adapterDevice, reboot bool, err error) {
	shared, err := driverIsShared()
	if err != nil {
		return nil, false, err
	}
	staged := ""
	// With the driver already in use, ours joins the version that is there.
	if !shared {
		if staged, err = stageDriver(infPath); err != nil {
			return nil, false, err
		}
	}
	defer func() {
		if err != nil && staged != "" {
			_ = unstageDriver(staged)
		}
	}()
	d, err := registerDevice()
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if err != nil {
			_ = d.remove()
			d.close()
		}
	}()
	if staged != "" {
		if err = d.recordPackage(staged); err != nil {
			return nil, false, err
		}
	}
	if reboot, err = d.installDriver(); err != nil {
		return nil, reboot, err
	}
	return d, reboot, nil
}

// registerDevice adds our device node, without a driver yet.
func registerDevice() (_ *adapterDevice, err error) {
	set, err := sys.SetupDiCreateDeviceInfoListEx(&netClass, 0, "")
	if err != nil {
		return nil, err
	}
	d := &adapterDevice{set: set}
	defer func() {
		if err != nil {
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
	if err := set.SetDeviceRegistryProperty(d.info, sys.SPDRP_HARDWAREID, unsafe.Slice((*byte)(unsafe.Pointer(&ids[0])), 2*len(ids))); err != nil {
		return nil, err
	}
	if err := set.CallClassInstaller(sys.DIF_REGISTERDEVICE, d.info); err != nil {
		return nil, fmt.Errorf("register the network adapter: %w", err)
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
	return clearDevices(false)
}
