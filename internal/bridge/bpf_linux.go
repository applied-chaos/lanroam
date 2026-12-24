package bridge

import (
	"fmt"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// openPacketTap opens an AF_PACKET raw socket with filter attached and a read timeout.
func openPacketTap(filter []bpf.Instruction, timeout time.Duration) (int, error) {
	// ETH_P_ALL taps see a frame on the port it came in by, before the bridge takes it; a socket for one EtherType
	// only gets what the bridge passes up to the host, from the bridge device.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return -1, fmt.Errorf("packet socket: %w", err)
	}
	if err := attachBPF(fd, filter); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func attachBPF(fd int, filter []bpf.Instruction) error {
	prog, err := bpf.Assemble(filter)
	if err != nil {
		return err
	}
	raw := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		raw[i] = unix.SockFilter{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(raw)), Filter: &raw[0]}); err != nil {
		return fmt.Errorf("attach packet filter: %w", err)
	}
	return nil
}

type linuxBridgeMembers struct {
	tunnels  []tunnelPort
	lan      map[int]bool
	up       []int
	received uint64
}

func hostBridgeMembers(nl *netlink.Handle, hostBridge string) (linuxBridgeMembers, error) {
	m := linuxBridgeMembers{lan: map[int]bool{}}
	hb, err := nl.LinkByName(hostBridge)
	if err != nil {
		return m, err
	}
	links, err := nl.LinkList()
	if err != nil {
		return m, err
	}
	for _, l := range links {
		a := l.Attrs()
		switch {
		case a.MasterIndex != hb.Attrs().Index:
		case l.Type() == "vxlan" && strings.HasPrefix(a.Name, ownedPortPrefix):
			m.tunnels = append(m.tunnels, tunnelPort{name: a.Name, index: a.Index, vni: l.(*netlink.Vxlan).VxlanId})
			if a.Statistics != nil {
				m.received += a.Statistics.RxPackets
			}
		case !strings.HasPrefix(a.Name, ownedPortPrefix):
			m.lan[a.Index] = true
			if a.OperState == netlink.OperUp || a.OperState == netlink.OperUnknown {
				m.up = append(m.up, a.Index)
			}
		}
	}
	return m, nil
}
