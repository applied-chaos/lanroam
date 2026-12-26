package machineid

import "golang.org/x/sys/windows/registry"

func read() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer func() { _ = k.Close() }()
	id, _, _ := k.GetStringValue("MachineGuid")
	return id
}
