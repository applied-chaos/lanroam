//go:build linux || freebsd

package bridge

import (
	"time"

	"golang.org/x/net/bpf"
)

// beaconFilter keeps frames of the beacon EtherType.
func beaconFilter() []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: beaconEtherType, SkipFalse: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	}
}

// dhcpServerFilter passes IPv4 UDP source port 67 and IPv6 UDP source port 547 (untagged, no extension headers).
func dhcpServerFilter() []bpf.Instruction {
	const drop, accept = 14, 15
	to := func(target, from int) uint8 { return uint8(target - from - 1) }
	return []bpf.Instruction{
		0:  bpf.LoadAbsolute{Off: 12, Size: 2},
		1:  bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipFalse: to(9, 1)},
		2:  bpf.LoadAbsolute{Off: 23, Size: 1},
		3:  bpf.JumpIf{Cond: bpf.JumpEqual, Val: ipProtoUDP, SkipFalse: to(drop, 3)},
		4:  bpf.LoadAbsolute{Off: 20, Size: 2},
		5:  bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: to(drop, 5)},
		6:  bpf.LoadMemShift{Off: 14},
		7:  bpf.LoadIndirect{Off: 14, Size: 2},
		8:  bpf.JumpIf{Cond: bpf.JumpEqual, Val: 67, SkipTrue: to(accept, 8), SkipFalse: to(drop, 8)},
		9:  bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86dd, SkipFalse: to(drop, 9)},
		10: bpf.LoadAbsolute{Off: 20, Size: 1},
		11: bpf.JumpIf{Cond: bpf.JumpEqual, Val: ipProtoUDP, SkipFalse: to(drop, 11)},
		12: bpf.LoadAbsolute{Off: 54, Size: 2},
		13: bpf.JumpIf{Cond: bpf.JumpEqual, Val: 547, SkipTrue: to(accept, 13), SkipFalse: to(drop, 13)},
		14: bpf.RetConstant{Val: 0},
		15: bpf.RetConstant{Val: 262144},
	}
}

const ipProtoUDP = 17

const lanLookupInterval = time.Second
