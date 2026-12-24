package bridge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	brStateDisabled   = 0
	brStateForwarding = 3
)

// beaconFilter keeps frames of the beacon EtherType: ldh [12]; jeq #type, accept, drop.
var beaconFilter = func() unix.SockFprog {
	f := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: beaconEtherType},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},
		{Code: unix.BPF_RET | unix.BPF_K},
	}
	return unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
}()

type packetLoopIO struct {
	fd         int
	hostBridge string
}

// Run sends beacons and guards the tunnel until ctx ends. It works in the calling process's network namespace.
func (g *LoopGuard) Run(ctx context.Context) error {
	// ETH_P_ALL taps see a frame on the port it came in by, before the bridge takes it; a socket for one EtherType
	// only gets what the bridge passes up to the host, from the bridge device.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("loop guard socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &beaconFilter); err != nil {
		return fmt.Errorf("loop guard filter: %w", err)
	}
	tv := unix.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	return g.run(ctx, &packetLoopIO{fd: fd, hostBridge: g.hostBridge})
}

func (p *packetLoopIO) send(t tunnelPort, frame []byte) error {
	to := &unix.SockaddrLinklayer{Ifindex: t.index, Protocol: htons(beaconEtherType), Halen: 6}
	copy(to.Addr[:], beaconDst)
	if err := unix.Sendto(p.fd, frame, 0, to); err != nil && !errors.Is(err, unix.ENETDOWN) {
		return err
	}
	return nil
}

func (p *packetLoopIO) recv(buf []byte) (int, int, error) {
	n, from, err := unix.Recvfrom(p.fd, buf, 0)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
		return 0, 0, errLoopRecvTimeout
	} else if err != nil {
		return 0, 0, err
	}
	ll, ok := from.(*unix.SockaddrLinklayer)
	if !ok || ll.Pkttype == unix.PACKET_OUTGOING {
		return 0, 0, errLoopRecvTimeout
	}
	return n, ll.Ifindex, nil
}

func (p *packetLoopIO) view() (loopView, error) {
	v := loopView{lan: map[int]bool{}}
	hb, err := netlink.LinkByName(p.hostBridge)
	if err != nil {
		return v, err
	}
	links, err := netlink.LinkList()
	if err != nil {
		return v, err
	}
	for _, l := range links {
		a := l.Attrs()
		switch {
		case a.MasterIndex != hb.Attrs().Index:
		case l.Type() == "vxlan" && strings.HasPrefix(a.Name, ownedPortPrefix):
			v.tunnels = append(v.tunnels, tunnelPort{name: a.Name, index: a.Index, vni: l.(*netlink.Vxlan).VxlanId})
			if a.Statistics != nil {
				v.received += a.Statistics.RxPackets
			}
		default:
			v.lan[a.Index] = true
			if a.OperState == netlink.OperUp || a.OperState == netlink.OperUnknown {
				v.up = append(v.up, a.Index)
			}
		}
	}
	return v, nil
}

func (p *packetLoopIO) setPortState(t tunnelPort, forwarding bool) error {
	return routeSockets(nil).setBridgePortState(t.index, forwarding)
}

// routeSockets keeps requests in the namespace they were opened in; nil uses the calling thread's.
type routeSockets map[int]*nl.SocketHandle

func openRouteSockets() (routeSockets, error) {
	s, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	return routeSockets{unix.NETLINK_ROUTE: {Socket: s}}, nil
}

func (r routeSockets) close() {
	for _, s := range r {
		s.Close()
	}
}

// setBridgePortState uses disabled, not blocking: with STP off the kernel puts a blocking port straight back to
// forwarding.
func (r routeSockets) setBridgePortState(index int, forwarding bool) error {
	state := byte(brStateDisabled)
	if forwarding {
		state = brStateForwarding
	}
	req := nl.NewNetlinkRequest(unix.RTM_SETLINK, unix.NLM_F_ACK)
	req.Sockets = r
	msg := nl.NewIfInfomsg(unix.AF_BRIDGE)
	msg.Index = int32(index)
	req.AddData(msg)
	pi := nl.NewRtAttr(unix.IFLA_PROTINFO|unix.NLA_F_NESTED, nil)
	pi.AddRtAttr(nl.IFLA_BRPORT_STATE, []byte{state})
	req.AddData(pi)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}
