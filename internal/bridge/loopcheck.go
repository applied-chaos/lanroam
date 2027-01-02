package bridge

import (
	"math/rand/v2"
	"time"
)

type loopState struct {
	hold    time.Duration
	jitter  func() time.Duration
	paused  bool
	release time.Time
}

func newLoopState() loopState {
	return loopState{hold: loopHold, jitter: func() time.Duration { return rand.N(loopHold) }}
}

func (s *loopState) heard(now time.Time) (started bool) {
	s.release = now.Add(s.hold + s.jitter())
	started = !s.paused
	s.paused = true
	return started
}

func (s *loopState) tick(now time.Time) (ended bool) {
	ended = s.paused && !now.Before(s.release)
	if ended {
		s.paused = false
	}
	return ended
}

type checkPhase int

const (
	awaitingFarEnd checkPhase = iota // closed: until the far end is heard, silence proves nothing
	listening                        // closed: a loop would bring this node's own beacon back
	checked                          // open
)

// loopCheck keeps a Remote bridge's tunnel closed until a loop would have shown itself. Beacons cross a closed port,
// so a loop that is already there is found before any frame goes round.
type loopCheck struct {
	phase    checkPhase
	until    time.Time    // end of listening, or of waiting for beacons on a tunnel that carries traffic
	farEnd   time.Time    // last beacon from the far end; zero if it never sent one
	ports    map[int]bool // tunnel ports and LAN ports with a link
	spare    map[int]bool // the last but one ports, kept for its memory
	received uint64
}

func (c *loopCheck) restart() { c.phase, c.until = awaitingFarEnd, time.Time{} }

func (c *loopCheck) tick(v loopView, now time.Time) {
	ports := c.spare
	if ports == nil {
		ports = map[int]bool{}
	}
	clear(ports)
	for _, t := range v.tunnels {
		ports[t.index] = true
	}
	for _, i := range v.up {
		ports[i] = true
	}
	carries := c.ports != nil && v.received > c.received
	for i := range ports {
		if !c.ports[i] {
			c.restart()
		}
	}
	c.ports, c.spare, c.received = ports, c.ports, v.received

	switch c.phase {
	case awaitingFarEnd:
		if c.until.IsZero() && carries {
			c.until = now.Add(noBeaconsAfter)
		}
		if !c.until.IsZero() && !now.Before(c.until) {
			c.phase, c.farEnd = checked, time.Time{} // a far end without a loop guard
		}
	case listening:
		if now.Before(c.until) {
			return
		}
		if c.phase = checked; now.Sub(c.farEnd) > listenFor {
			c.restart()
		}
	case checked:
		if !c.farEnd.IsZero() && now.Sub(c.farEnd) >= tunnelDownAfter {
			c.restart()
		}
	}
}

func (c *loopCheck) heardFarEnd(now time.Time) {
	if c.phase == awaitingFarEnd || c.phase == checked && c.farEnd.IsZero() {
		c.phase, c.until = listening, now.Add(listenFor)
	}
	c.farEnd = now
}

// loopEnded: beacons also stop when the tunnel drops, which does not mean that the loop has gone.
func (c *loopCheck) loopEnded(now time.Time) {
	if now.Sub(c.farEnd) >= loopHold {
		c.restart()
	}
}
