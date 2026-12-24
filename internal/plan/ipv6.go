package plan

import (
	"encoding/binary"
	"time"
)

// IPv6Route is a Full-mode IPv6 default as a /1, so it beats any default without replacing it.
type IPv6Route struct {
	Dest string
	// Probe is an address inside Dest for `route get` checks.
	Probe string
}

var IPv6Default = []IPv6Route{{"::/1", "2000::1"}, {"8000::/1", "8000::1"}}

// RouterAdvertLifetime is the router lifetime of an ICMPv6 Router Advertisement (RFC 4861 section 4.2) received
// with hopLimit. False when msg is not a valid RA; a hop limit below 255 means it came from off the link.
func RouterAdvertLifetime(msg []byte, hopLimit int) (time.Duration, bool) {
	if len(msg) < 16 || msg[0] != 134 || msg[1] != 0 || hopLimit != 255 {
		return 0, false
	}
	return time.Duration(binary.BigEndian.Uint16(msg[6:8])) * time.Second, true
}
