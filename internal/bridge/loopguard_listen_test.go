package bridge

import (
	"context"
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
	mu      sync.Mutex
	start   time.Time
	v       loopView
	frames  []loopFrame
	opened  []time.Duration
	closed  []time.Duration
	forward *bool
}

func (l *listenLAN) view() (loopView, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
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
		guard.SetRole(role)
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

func TestRemoteBridgeListensAgainWhenTheTunnelComesBack(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, _ *LoopGuard, farEnd func(bool)) {
		farEnd(true)
		time.Sleep(4 * time.Second)
		farEnd(false)
		time.Sleep(6 * time.Second)
		farEnd(true)
		time.Sleep(3 * time.Second)
		opened, closed := l.history()
		if len(opened) != 2 || len(closed) != 2 {
			t.Fatalf("opened at %v, closed at %v", opened, closed)
		}
		between(t, "closed", closed[1]-10*time.Second, 0, 300*time.Millisecond)
	})
}

func TestRemoteBridgeForwardsAnywayWhenTheFarEndSendsNoBeacons(t *testing.T) {
	onListenLAN(t, RoleRemoteBridge, loopView{}, func(l *listenLAN, _ *LoopGuard, _ func(bool)) {
		time.Sleep(15 * time.Second)
		opened, _ := l.history()
		if len(opened) != 1 {
			t.Fatalf("opened at %v", opened)
		}
		between(t, "opened", opened[0], 10*time.Second, 10500*time.Millisecond)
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
