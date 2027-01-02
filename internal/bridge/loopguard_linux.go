package bridge

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/packet"
)

const (
	brStateDisabled   = 0
	brStateForwarding = 3
)

type packetLoopIO struct {
	fd         int
	nl         *netlink.Handle
	hostBridge string
}

// Run sends beacons and guards the tunnel until ctx ends. It works in the calling process's network namespace.
func (g *LoopGuard) Run(ctx context.Context) error {
	nlh, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer nlh.Close()
	fd, err := openPacketTap(beaconFilter(), 200*time.Millisecond)
	if err != nil {
		return fmt.Errorf("loop guard: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	return g.run(ctx, &packetLoopIO{fd: fd, nl: nlh, hostBridge: g.hostBridge})
}

func (p *packetLoopIO) send(t tunnelPort, frame []byte) error {
	to := &unix.SockaddrLinklayer{Ifindex: t.index, Protocol: packet.Htons(beaconEtherType), Halen: 6}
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
	m, err := hostBridgeMembers(p.nl, p.hostBridge)
	if err != nil {
		return loopView{}, err
	}
	return loopView{tunnels: m.tunnels, lan: m.lan, up: m.up, received: m.received}, nil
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
