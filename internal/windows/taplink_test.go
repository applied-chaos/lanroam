package windows

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

var errPaused, errBroken = errors.New("paused"), errors.New("broken")

// linkDriver plays the driver: it refuses reads while paused or broken.
type linkDriver struct {
	media   []bool
	started []int
	refuse  error
	resumes time.Time // when refuse ends, if ever
	noMedia error
}

func (d *linkDriver) link(reads ...int) *tapLink[int] {
	return &tapLink[int]{
		setMedia: func(up bool) error { d.media = append(d.media, up); return d.noMedia },
		start: func(r int) error {
			if d.refuse != nil && (d.resumes.IsZero() || time.Now().Before(d.resumes)) {
				return d.refuse
			}
			d.started = append(d.started, r)
			return nil
		},
		paused: func(err error) bool { return errors.Is(err, errPaused) },
		parked: reads,
	}
}

func TestTheLinkComesUpOnceAPauseEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &linkDriver{refuse: errPaused, resumes: time.Now().Add(time.Second)}
		l := d.link(1, 2, 3)
		if err := l.set(true); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(d.started, []int{1, 2, 3}) || !slices.Equal(d.media, []bool{true}) || !l.up {
			t.Fatalf("started %v, media %v, up %v", d.started, d.media, l.up)
		}
	})
}

func TestALinkThatCannotComeUpIsTakenDown(t *testing.T) {
	for name, tc := range map[string]struct {
		refuse error
		within time.Duration
	}{"paused for good": {errPaused, resumeWithin + time.Second}, "broken": {errBroken, time.Millisecond}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &linkDriver{refuse: tc.refuse}
				l := d.link(1, 2)
				start := time.Now()
				if err := l.set(true); !errors.Is(err, tc.refuse) {
					t.Fatalf("got %v", err)
				}
				if took := time.Since(start); took > tc.within {
					t.Errorf("gave up after %s", took)
				}
				if l.up || !slices.Equal(d.media, []bool{true, false}) || len(l.parked) != 2 {
					t.Fatalf("up %v, media %v, parked %v", l.up, d.media, l.parked)
				}
				d.refuse = nil
				if err := l.set(true); err != nil || !slices.Equal(d.started, []int{1, 2}) {
					t.Fatalf("a later try: %v, started %v", err, d.started)
				}
			})
		})
	}
}

func TestALinkCanBeTakenDownWhileItWaitsForAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &linkDriver{refuse: errPaused}
		l := d.link(1)
		up := make(chan error, 1)
		go func() { up <- l.set(true) }()
		time.Sleep(100 * time.Millisecond)
		start := time.Now()
		if err := l.set(false); err != nil || time.Since(start) != 0 {
			t.Fatalf("%v after %s: the wait holds the lock", err, time.Since(start))
		}
		if err := <-up; err == nil || l.up || len(l.parked) != 1 {
			t.Fatalf("got %v, up %v, parked %v", err, l.up, l.parked)
		}
	})
}

func TestReadsParkWhileTheLinkIsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &linkDriver{noMedia: errBroken}
		l := d.link()
		if err := l.set(true); !errors.Is(err, errBroken) || l.up {
			t.Fatalf("got %v, up %v", err, l.up)
		}
		if err := l.read(7); err != nil || !slices.Equal(l.parked, []int{7}) {
			t.Fatalf("got %v, parked %v", err, l.parked)
		}
		d.noMedia = nil
		if err := l.set(true); err != nil {
			t.Fatal(err)
		}
		d.refuse, d.resumes = errPaused, time.Now().Add(time.Minute)
		if err := l.read(8); err != nil || !slices.Equal(d.started, []int{7, 8}) {
			t.Fatalf("got %v, started %v", err, d.started)
		}
	})
}
