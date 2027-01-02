//go:build linux || freebsd

package bridge

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

func TestBeaconFilterMatchesOnlyBeaconEtherType(t *testing.T) {
	vm, err := bpf.NewVM(beaconFilter())
	if err != nil {
		t.Fatal(err)
	}
	beacon := make([]byte, 20)
	beacon[12], beacon[13] = byte(beaconEtherType>>8), byte(beaconEtherType&0xff)
	if n, err := vm.Run(beacon); err != nil || n == 0 {
		t.Fatalf("beacon frame: n=%d err=%v", n, err)
	}
	ipv4 := make([]byte, 20)
	ipv4[12], ipv4[13] = 0x08, 0x00
	if n, err := vm.Run(ipv4); err != nil || n != 0 {
		t.Fatalf("ipv4 frame: n=%d err=%v", n, err)
	}
}

func TestDHCPServerFilterPassesOnlyServerTraffic(t *testing.T) {
	vm, err := bpf.NewVM(dhcpServerFilter())
	if err != nil {
		t.Fatal(err)
	}
	v4 := func(proto byte, frag uint16, options int, sport uint16) []byte {
		ihl := 20 + options
		f := make([]byte, 14+ihl+8)
		f[12], f[13] = 0x08, 0x00
		f[14], f[23] = 0x40|byte(ihl/4), proto
		binary.BigEndian.PutUint16(f[20:], frag)
		binary.BigEndian.PutUint16(f[14+ihl:], sport)
		return f
	}
	v6 := func(next byte, sport uint16) []byte {
		f := make([]byte, 14+40+8)
		f[12], f[13], f[14], f[20] = 0x86, 0xdd, 0x60, next
		binary.BigEndian.PutUint16(f[54:], sport)
		return f
	}
	const udp, tcp, dontFragment = 17, 6, 0x4000
	for name, tc := range map[string]struct {
		frame []byte
		pass  bool
	}{
		"DHCPv4 server":                    {v4(udp, 0, 0, 67), true},
		"DHCPv4 server, Don't Fragment":    {v4(udp, dontFragment, 0, 67), true},
		"DHCPv4 server behind IP options":  {v4(udp, 0, 12, 67), true},
		"first fragment of a DHCPv4 offer": {v4(udp, 0x2000, 0, 67), true},
		"DHCPv6 server":                    {v6(udp, 547), true},
		"DHCPv4 client":                    {v4(udp, 0, 0, 68), false},
		"DHCPv6 client":                    {v6(udp, 546), false},
		"DHCPv6 port over IPv4":            {v4(udp, 0, 0, 547), false},
		"DHCPv4 port over IPv6":            {v6(udp, 67), false},
		"TCP from port 67":                 {v4(tcp, 0, 0, 67), false},
		"TCP over IPv6 from port 547":      {v6(tcp, 547), false},
		"later fragment":                   {v4(udp, 185, 0, 67), false},
		"ARP":                              {append([]byte{12: 0x08, 13: 0x06}, make([]byte, 46)...), false},
		"cut short":                        {v4(udp, 0, 0, 67)[:30], false},
	} {
		n, err := vm.Run(tc.frame)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if (n > 0) != tc.pass {
			t.Errorf("%s: passed %t, want %t", name, n > 0, tc.pass)
		}
		if tc.pass && n < len(tc.frame) {
			t.Errorf("%s: cut to %d of %d bytes", name, n, len(tc.frame))
		}
	}
}
