package packet_test

import (
	"testing"

	"github.com/applied-chaos/lanroam/internal/packet"
)

func TestChecksum(t *testing.T) {
	for name, c := range map[string]struct {
		in   []byte
		want uint16
	}{
		"RFC 1071 example":         {[]byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}, 0x220d},
		"IPv4 header":              {[]byte{0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7}, 0xb861},
		"odd length, padded right": {[]byte{0x12}, 0xedff},
		"nothing":                  {nil, 0xffff},
	} {
		if got := packet.Checksum(c.in); got != c.want {
			t.Errorf("%s: %#04x, want %#04x", name, got, c.want)
		}
	}
}
