//go:build linux || freebsd

package bridge

import (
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
