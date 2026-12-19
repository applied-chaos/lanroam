package bridge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	brStateDisabled   = 0
	brStateForwarding = 3
)

type tunnelPort struct {
	name  string
	index int
}

type loopView struct {
	remote  bool
	tunnels []tunnelPort
	lan     map[int]bool
}

// forwarding holds the tunnel ports set to forwarding since the last pause.
type forwarding map[int]bool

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
	frame, st, buf := beaconFrame(g.senderKey), newLoopState(), make([]byte, 256)
	var view loopView
	var next time.Time
	fwd := forwarding{}
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(next) {
			next = now.Add(BeaconInterval)
			if view, err = g.view(); err != nil {
				g.log.Warn("loop guard: reading the host bridge failed", "err", err)
			}
			if st.tick(now) {
				g.log.Info("loop cleared: resuming forwarding on the tunnel")
			}
			g.enforce(view, st.paused, fwd)
			for _, p := range view.tunnels {
				to := &unix.SockaddrLinklayer{Ifindex: p.index, Protocol: htons(beaconEtherType), Halen: 6}
				copy(to.Addr[:], beaconDst)
				if err := unix.Sendto(fd, frame, 0, to); err != nil && !errors.Is(err, unix.ENETDOWN) {
					g.log.Warn("loop guard: sending a beacon failed", "port", p.name, "err", err)
				}
			}
		}
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		} else if err != nil {
			return fmt.Errorf("loop guard: %w", err)
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || ll.Pkttype == unix.PACKET_OUTGOING || !view.remote || !view.lan[ll.Ifindex] {
			continue
		}
		id, ok := parseBeacon(buf[:n])
		if ok && st.heard(time.Now()) {
			g.log.Warn("loop detected: pausing forwarding on the tunnel until it clears", "beacon_from", id.String(), "lan_ifindex", ll.Ifindex)
			g.enforce(view, true, fwd)
		}
	}
	return nil
}

func (g *LoopGuard) view() (loopView, error) {
	v := loopView{remote: g.remote.Load(), lan: map[int]bool{}}
	hb, err := netlink.LinkByName(g.hostBridge)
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
			v.tunnels = append(v.tunnels, tunnelPort{a.Name, a.Index})
		default:
			v.lan[a.Index] = true
		}
	}
	return v, nil
}

func (g *LoopGuard) enforce(v loopView, paused bool, fwd forwarding) {
	paused = paused && v.remote
	g.set(paused)
	if paused {
		clear(fwd)
	}
	for _, t := range v.tunnels {
		switch {
		case paused:
			g.setPortState(t, brStateDisabled)
		case !fwd[t.index]:
			fwd[t.index] = true
			g.setPortState(t, brStateForwarding)
		}
	}
}

func (g *LoopGuard) setPortState(t tunnelPort, state byte) {
	if err := setPortState(t.index, state); err != nil {
		g.log.Error("loop guard: setting the tunnel port state failed", "port", t.name, "err", err)
	}
}

// setPortState uses disabled, not blocking: with STP off the kernel puts a blocking port straight back to forwarding.
func setPortState(index int, state byte) error {
	req := nl.NewNetlinkRequest(unix.RTM_SETLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_BRIDGE)
	msg.Index = int32(index)
	req.AddData(msg)
	pi := nl.NewRtAttr(unix.IFLA_PROTINFO|unix.NLA_F_NESTED, nil)
	pi.AddRtAttr(nl.IFLA_BRPORT_STATE, []byte{state})
	req.AddData(pi)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}
