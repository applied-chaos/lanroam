package bridge

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type bpfLoopIO struct {
	hostBridge string
	k          *FreeBSD
	tap        *bpfTap
	out        map[string]int
	paused     map[string]bool
}

// Run sends beacons and guards the tunnel until ctx ends.
func (g *LoopGuard) Run(ctx context.Context) error {
	tap, err := newBPFTap([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: beaconEtherType, SkipFalse: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		return fmt.Errorf("loop guard filter: %w", err)
	}
	io := &bpfLoopIO{hostBridge: g.hostBridge, k: NewFreeBSD(g.hostBridge, ExecRunner), tap: tap, out: map[string]int{}}
	defer io.close()
	return g.run(ctx, io)
}

func (b *bpfLoopIO) close() {
	b.tap.close()
	for name, fd := range b.out {
		_ = unix.Close(fd)
		delete(b.out, name)
	}
}

func (b *bpfLoopIO) view() (loopView, error) {
	m, err := hostBridgeMembers(b.k, b.hostBridge)
	if err != nil {
		return loopView{}, err
	}
	b.paused = m.paused
	v := loopView{tunnels: m.tunnels, lan: map[int]bool{}, deafWhenPaused: true}
	for _, i := range m.lan {
		v.lan[i] = true
	}
	for name, fd := range b.out {
		if !containsTunnel(m.tunnels, name) {
			_ = unix.Close(fd)
			delete(b.out, name)
		}
	}
	return v, b.tap.watch(m.lan)
}

func containsTunnel(ts []tunnelPort, name string) bool {
	for _, t := range ts {
		if t.name == name {
			return true
		}
	}
	return false
}

func (b *bpfLoopIO) send(t tunnelPort, frame []byte) error {
	fd, ok := b.out[t.name]
	if !ok {
		var err error
		if fd, err = openBPFWriter(t.name); err != nil {
			return err
		}
		b.out[t.name] = fd
	}
	if _, err := unix.Write(fd, frame); err != nil && !errors.Is(err, unix.ENETDOWN) {
		return err
	}
	return nil
}

func (b *bpfLoopIO) recv(buf []byte) (int, int, error) {
	f, ok := b.tap.next(BeaconInterval)
	if !ok {
		return 0, 0, errLoopRecvTimeout
	}
	return copy(buf, f.b), f.ifindex, nil
}

// setPortState takes the port down to pause it: if_bridge has no port state outside STP.
func (b *bpfLoopIO) setPortState(t tunnelPort, forwarding bool) error {
	switch {
	case !forwarding:
		return b.k.ifconfig(t.name, "group", loopPausedGroup, "down")
	case b.paused[t.name]:
		return b.k.ifconfig(t.name, "up", "-group", loopPausedGroup)
	}
	return b.k.ifconfig(t.name, "up")
}
