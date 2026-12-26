package machineid

import "os"

func read() string {
	b, _ := os.ReadFile("/etc/machine-id")
	return string(b)
}
