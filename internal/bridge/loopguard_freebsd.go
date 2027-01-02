package bridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sys/unix"
)

type bpfLoopIO struct {
	hostBridge string
	k          *FreeBSD
	tap        *bpfTap
	out        map[string]int
	paused     map[string]bool
	log        *slog.Logger
	failures   rateLimit
}

// Run sends beacons and guards the tunnel until ctx ends.
func (g *LoopGuard) Run(ctx context.Context) error {
	tap, err := newBPFTap(beaconFilter())
	if err != nil {
		return fmt.Errorf("loop guard filter: %w", err)
	}
	io := &bpfLoopIO{hostBridge: g.hostBridge, k: NewFreeBSD(g.hostBridge, ExecRunner), tap: tap, out: map[string]int{},
		log: g.log, failures: rateLimit{every: time.Minute}}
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
	// The view is still good without one port's tap, so this is not an error that keeps the old one.
	if err := b.tap.watch(m.lan); err != nil {
		if ok, skipped := b.failures.allow(time.Now()); ok {
			b.log.Warn("loop guard: cannot listen on every LAN port", "err", err, "also_failed", skipped)
		}
	}
	return v, nil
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
