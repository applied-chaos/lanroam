package bridge

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const (
	tunnelIndex = 5
	lanIndex    = 2
)

// listenLAN is a host bridge on a fake clock. It records when the tunnel port opened and closed.
type listenLAN struct {
	mu                 sync.Mutex
	start              time.Time
	v                  loopView
	frames             []loopFrame
	opened             []time.Duration
	closed             []time.Duration
	forward            *bool
	failView, failOpen int
}

func (l *listenLAN) view() (loopView, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failView > 0 {
		l.failView--
		return loopView{}, errors.New("netlink: try again")
	}
	v := l.v
	v.lan = map[int]bool{}
	for _, i := range l.v.up {
		v.lan[i] = true
	}
	return v, nil
}

func (l *listenLAN) send(tunnelPort, []byte) error { return nil }

func (l *listenLAN) recv(buf []byte) (int, int, error) {
	l.mu.Lock()
	if len(l.frames) > 0 {
		defer l.mu.Unlock()
		f := l.frames[0]
		l.frames = l.frames[1:]
		return copy(buf, f.b), f.ifindex, nil
	}
	l.mu.Unlock()
	time.Sleep(10 * time.Millisecond)
	return 0, 0, errLoopRecvTimeout
}

func (l *listenLAN) setPortState(_ tunnelPort, forwarding bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if forwarding && l.failOpen > 0 {
		l.failOpen--
		return errors.New("netlink: try again")
	}
	if l.forward != nil && *l.forward == forwarding {
		return nil
	}
	l.forward = &forwarding
	at := time.Since(l.start)
	if forwarding {
		l.opened = append(l.opened, at)
	} else {
		l.closed = append(l.closed, at)
	}
	return nil
}

func (l *listenLAN) history() (opened, closed []time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.opened), slices.Clone(l.closed)
}

func (l *listenLAN) with(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f()
}

func (l *listenLAN) isOpen() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.forward != nil && *l.forward
}

func (l *listenLAN) hear(ifindex int, from *LoopGuard) {
	f, _ := from.beaconFrame(testVNI, time.Now())
	l.mu.Lock()
	defer l.mu.Unlock()
	l.frames = append(l.frames, loopFrame{ifindex, f})
	if ifindex == tunnelIndex {
		l.v.received++
	}
}

// onListenLAN runs guard as role on a fake clock; the far end's beacons arrive while farEnd is true.
func onListenLAN(t *testing.T, role Role, v loopView, script func(l *listenLAN, guard *LoopGuard, farEnd func(bool))) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		home, remote, _, _ := guardPair(t)
		guard, far := remote, home
		if role == RoleBridge {
			guard, far = home, remote
		}
		if role != "" {
			guard.SetRole(role)
		}
		v.tunnels = []tunnelPort{{name: PortName(testVNI), index: tunnelIndex, vni: testVNI}}
		v.up = []int{lanIndex}
		l := &listenLAN{start: time.Now(), v: v}
		ctx, cancel := context.WithCancel(t.Context())
		var sending sync.Mutex
		on := false
		var wg sync.WaitGroup
		wg.Go(func() {
			for ctx.Err() == nil {
				sending.Lock()
				send := on
				sending.Unlock()
				if send {
					l.hear(tunnelIndex, far)
				}
				time.Sleep(BeaconInterval)
			}
		})
		wg.Go(func() {
			if err := guard.run(ctx, l); err != nil {
				t.Error(err)
			}
		})
		defer wg.Wait()
		defer cancel()
		script(l, guard, func(v bool) {
			sending.Lock()
			defer sending.Unlock()
			on = v
		})
	})
}

func between(t *testing.T, what string, got, low, high time.Duration) {
	t.Helper()
	if got < low || got > high {
		t.Fatalf("%s after %s, want %s to %s", what, got, low, high)
	}
}

func TestRemoteBridgeListensBeforeItForwards(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, g *LoopGuard, farEnd func(bool)) {
		time.Sleep(3 * time.Second)
		if l.isOpen() {
			t.Fatal("the tunnel opened before the far end was heard")
		}
		farEnd(true)
		time.Sleep(3 * time.Second)
		opened, _ := l.history()
		if len(opened) != 1 || g.Detected() {
			t.Fatalf("opened at %v, loop detected %v", opened, g.Detected())
		}
		between(t, "opened", opened[0]-3*time.Second, time.Second, 1600*time.Millisecond)
	})
}

func TestRemoteBridgeNeverForwardsIntoALoopThatIsAlreadyThere(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, g *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		for range 40 {
			time.Sleep(BeaconInterval)
			l.hear(lanIndex, g)
		}
		opened, _ := l.history()
		if len(opened) != 0 || !g.Detected() {
			t.Fatalf("opened at %v, loop detected %v", opened, g.Detected())
		}
	})
}

func TestRemoteBridgeListensAgainWhenALANPortComesUp(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, _ *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		time.Sleep(5 * time.Second)
		l.mu.Lock()
		l.v.up = append(slices.Clone(l.v.up), 7)
		l.mu.Unlock()
		time.Sleep(3 * time.Second)
		opened, closed := l.history()
		if len(opened) != 2 || len(closed) != 2 {
			t.Fatalf("opened at %v, closed at %v", opened, closed)
		}
		between(t, "closed", closed[1]-5*time.Second, 0, 300*time.Millisecond)
		between(t, "reopened", opened[1]-closed[1], time.Second, 1300*time.Millisecond)
	})
}

func TestRemoteBridgeStaysClosedUntilTheTunnelIsUp(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, g *LoopGuard, farEnd func(bool)) {
		time.Sleep(time.Minute)
		if opened, _ := l.history(); len(opened) != 0 {
			t.Fatalf("opened at %v before the tunnel was up", opened)
		}
		farEnd(true)
		for range 40 {
			time.Sleep(BeaconInterval)
			l.hear(lanIndex, g)
		}
		if opened, _ := l.history(); len(opened) != 0 || !g.Detected() {
			t.Fatalf("opened at %v, loop detected %v", opened, g.Detected())
		}
	})
}

func TestRemoteBridgeClosesWhileTheTunnelIsDown(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, _ *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		time.Sleep(4 * time.Second)
		farEnd(false)
		time.Sleep(5 * time.Second)
		if !l.isOpen() {
			t.Fatal("closed after 5s of silence: a Bridge that restarts would cut the remote LAN off")
		}
		time.Sleep(15 * time.Second)
		if l.isOpen() {
			t.Fatal("open although the tunnel has been down for 20s")
		}
		back := time.Since(l.start)
		farEnd(true)
		time.Sleep(3 * time.Second)
		opened, _ := l.history()
		if len(opened) != 2 {
			t.Fatalf("opened at %v", opened)
		}
		between(t, "reopened", opened[1]-back, time.Second, 1600*time.Millisecond)
	})
}

func TestRemoteBridgeStaysClosedWhenTheTunnelDropsDuringALoop(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, g *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		for range 12 {
			time.Sleep(BeaconInterval)
			l.hear(lanIndex, g)
		}
		farEnd(false)
		time.Sleep(20 * time.Second)
		if opened, _ := l.history(); len(opened) != 0 || g.Detected() {
			t.Fatalf("opened at %v, loop detected %v", opened, g.Detected())
		}
	})
}

func TestRemoteBridgeForwardsAnywayWhenTheFarEndSendsNoBeacons(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, _ *LoopGuard, farEnd func(bool)) {
		time.Sleep(5 * time.Second)
		l.with(func() { l.v.received += 3 })
		time.Sleep(15 * time.Second)
		opened, _ := l.history()
		if len(opened) != 1 {
			t.Fatalf("opened at %v", opened)
		}
		between(t, "opened", opened[0]-5*time.Second, 10*time.Second, 10600*time.Millisecond)
		farEnd(true)
		time.Sleep(3 * time.Second)
		if opened, closed := l.history(); len(opened) != 2 || len(closed) != 2 {
			t.Fatalf("no check once the far end sends beacons: opened at %v, closed at %v", opened, closed)
		}
	})
}

func TestARecreatedTunnelPortWaitsForTheFarEndAgain(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, _ *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		time.Sleep(4 * time.Second)
		farEnd(false)
		l.with(func() {
			l.v.tunnels = []tunnelPort{{name: PortName(testVNI), index: tunnelIndex + 1, vni: testVNI}}
			l.forward = nil
		})
		time.Sleep(5 * time.Second)
		if l.isOpen() {
			t.Fatal("the new port opened before the far end was heard on it")
		}
	})
}

func TestLoopGuardLeavesPortsAloneUntilItKnowsItsRole(t *testing.T) {
	onListenLAN(t, "", loopView{}, func(l *listenLAN, g *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		time.Sleep(5 * time.Second)
		if opened, closed := l.history(); len(opened)+len(closed) != 0 {
			t.Fatalf("opened at %v, closed at %v before the role was known", opened, closed)
		}
		g.SetRole(RoleBridge)
		time.Sleep(time.Second)
		if !l.isOpen() {
			t.Fatal("a Bridge's port stayed closed")
		}
	})
}

func TestOneFailedReadOrOpenDoesNotCutTheTunnel(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, _ *LoopGuard, farEnd func(bool)) {
		l.with(func() { l.failOpen = 1 })
		farEnd(true)
		time.Sleep(4 * time.Second)
		if !l.isOpen() {
			t.Fatal("a failed open was not tried again")
		}
		l.with(func() { l.failView = 1 })
		time.Sleep(3 * time.Second)
		if _, closed := l.history(); len(closed) != 1 {
			t.Fatalf("closed at %v after one failed read", closed)
		}
	})
}

func TestBridgeAndPortsThatCannotListenForwardAtOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		role Role
		v    loopView
	}{
		"Bridge":                        {RoleBridge, loopView{}},
		"paused port stops beacons too": {RoleRemoteBridge, loopView{deafWhenPaused: true}},
	} {
		t.Run(name, func(t *testing.T) {
			onListenLAN(t, tc.role, tc.v, func(l *listenLAN, _ *LoopGuard, _ func(bool)) {
				time.Sleep(time.Second)
				opened, closed := l.history()
				if !l.isOpen() || len(closed) != 0 {
					t.Fatalf("opened at %v, closed at %v", opened, closed)
				}
			})
		})
	}
}

func TestLoopGuardKeepsGuardingThroughAFailedRead(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, guard *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		time.Sleep(4 * time.Second)
		if !l.isOpen() {
			t.Fatal("never opened, so this proves nothing")
		}
		l.with(func() { l.failView = 1 << 30 })
		time.Sleep(2 * BeaconInterval)
		l.hear(lanIndex, guard)
		time.Sleep(BeaconInterval)
		if l.isOpen() || !guard.Detected() {
			t.Fatal("a loop was missed while the host bridge could not be read")
		}
	})
}

func TestIdleLoopGuardTicksAllocateNothing(t *testing.T) {
	g, _, _, _ := guardPair(t)
	now := time.Now()
	loops := map[int]*loopState{}
	if n := testing.AllocsPerRun(100, func() { g.tickTunnelLoops(loops, now) }); n != 0 {
		t.Errorf("tunnel loops: %v allocations a tick", n)
	}
	var check loopCheck
	v := loopView{remote: true, tunnels: []tunnelPort{{index: tunnelIndex, vni: testVNI}}, up: []int{lanIndex}}
	check.tick(v, now)
	check.tick(v, now)
	if n := testing.AllocsPerRun(100, func() { check.tick(v, now) }); n != 0 {
		t.Errorf("loop check: %v allocations a tick", n)
	}
}
