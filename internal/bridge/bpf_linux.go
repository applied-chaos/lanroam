package bridge

import (
	"fmt"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/packet"
)

func openPacketTap(filter []bpf.Instruction, timeout time.Duration) (int, error) {
	// ETH_P_ALL taps see a frame on the port it came in by, before the bridge takes it; a socket for one EtherType
	// only gets what the bridge passes up to the host, from the bridge device.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(packet.Htons(unix.ETH_P_ALL)))
	if err != nil {
		return -1, fmt.Errorf("packet socket: %w", err)
	}
	if err := packet.AttachFilter(fd, filter); err != nil {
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
		case a.Name != VXLANInterface && !strings.HasPrefix(a.Name, ownedPortPrefix):
			m.lan[a.Index] = true
			if a.OperState == netlink.OperUp || a.OperState == netlink.OperUnknown {
				m.up = append(m.up, a.Index)
			}
		}
	}
	return m, nil
}
