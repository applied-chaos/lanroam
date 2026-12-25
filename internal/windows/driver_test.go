package windows

import (
	"encoding/binary"
	"slices"
	"testing"
	"unicode/utf16"
)

func TestInfVersion(t *testing.T) {
	const inf = "[Version]\r\n; DriverVer = 01/01/2030,99.0\r\n   CatalogFile = tap0901.cat\r\n   DriverVer = 02/27/2024,9.27.0.0\r\n"
	wide := []byte{0xff, 0xfe}
	for _, c := range utf16.Encode([]rune(inf)) {
		wide = binary.LittleEndian.AppendUint16(wide, c)
	}
	for _, b := range [][]byte{[]byte(inf), wide} {
		if v, ok := infVersion(b); !ok || v != (driverVersion{9, 27, 0, 0}) {
			t.Errorf("version %v ok=%v", v, ok)
		}
	}
	for _, bad := range []string{"", "[Version]", "DriverVer = 02/27/2024", "DriverVer = 02/27/2024,1.2.3.4.5"} {
		if v, ok := infVersion([]byte(bad)); ok {
			t.Errorf("%q read as %v", bad, v)
		}
	}
}

func TestVersionsCompareByNumber(t *testing.T) {
	older, _ := parseVersion("9.9.2.7")
	newer, _ := parseVersion("9.27.0.0")
	if slices.Compare(newer[:], older[:]) <= 0 {
		t.Error("9.27 should be newer than 9.9")
	}
}
