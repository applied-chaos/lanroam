package windows

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// driverVersion is a Windows driver's four-part version.
type driverVersion [4]int

// testedDriver is the tap-windows6 version LANRoam ships and is tested with. Another product's adapter can hold us to a different one.
const testedDriver = "9.27.0.0"

func describeDriver(version string) string {
	switch version {
	case testedDriver:
		return version
	case "":
		return "of unknown version"
	}
	return version + " (LANRoam is tested with " + testedDriver + ")"
}

func parseVersion(s string) (driverVersion, bool) {
	var v driverVersion
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) > len(v) {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return driverVersion{}, false
		}
		v[i] = n
	}
	return v, true
}

var driverVer = regexp.MustCompile(`(?im)^\s*DriverVer\s*=\s*[\d/]+\s*,\s*([\d.]+)`)

// infVersion reads the version from an .inf file, which may be UTF-16.
func infVersion(inf []byte) (driverVersion, bool) {
	if b, ok := bytes.CutPrefix(inf, []byte{0xff, 0xfe}); ok {
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		inf = []byte(string(utf16.Decode(u)))
	}
	m := driverVer.FindSubmatch(inf)
	if m == nil {
		return driverVersion{}, false
	}
	return parseVersion(string(m[1]))
}
