package windows

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unsafe"

	sys "golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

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
