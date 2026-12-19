package vxlan

import (
	"crypto/sha256"
	"net"
)

// MAC is the bridged interface's address for a Device's MAC seed. A stable MAC keeps the home LAN's DHCP lease
// and allows a reservation. Locally administered, unicast.
func MAC(seed string) net.HardwareAddr {
	h := sha256.Sum256([]byte("lanroam:" + seed))
	h[0] = h[0]&^0x01 | 0x02
	return net.HardwareAddr(h[:6])
}
