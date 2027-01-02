package windows

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	// resumeWithin is how long bringing the link up waits for Windows to resume the adapter.
	resumeWithin = 5 * time.Second
	pausePoll    = 20 * time.Millisecond
)

var errLinkTakenDown = errors.New("the network adapter's link was taken down again")

// tapLink is the adapter's virtual cable, and the reads of type R that wait for it. The driver refuses reads while the link
// is down, and while Windows has the adapter paused.
type tapLink[R any] struct {
	setMedia func(up bool) error
	start    func(R) error
	paused   func(error) bool // whether start failed only because of a pause

	mu     sync.Mutex // also allows one setMedia at a time
	up     bool
	parked []R
}

// set plugs or unplugs the cable. When plugging it in fails, it is left unplugged and can be tried again.
func (l *tapLink[R]) set(up bool) error {
	l.mu.Lock()
	err := l.plug(up)
	l.mu.Unlock()
	if err != nil || !up {
		return err
	}
	for end := time.Now().Add(resumeWithin); ; time.Sleep(pausePoll) {
		if err = l.unpark(); err == nil {
			return nil
		}
		if !l.paused(err) || !time.Now().Before(end) {
			break
		}
	}
	if errors.Is(err, errLinkTakenDown) {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(fmt.Errorf("read the network adapter: %w", err), l.plug(false))
}

func (l *tapLink[R]) plug(up bool) error {
	l.up = false // parks reads the driver hands back meanwhile
	if err := l.setMedia(up); err != nil {
		return fmt.Errorf("set the network adapter's link: %w", err)
	}
	l.up = up
	return nil
}

func (l *tapLink[R]) unpark() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.up {
		return errLinkTakenDown
	}
	for len(l.parked) > 0 {
		if err := l.start(l.parked[0]); err != nil {
			return err
		}
		l.parked = l.parked[1:]
	}
	return nil
}

// read starts r, or parks it while the link is down. It waits out a pause however long it is.
func (l *tapLink[R]) read(r R) error {
	for first := true; ; first = false {
		l.mu.Lock()
		if !l.up {
			l.parked = append(l.parked, r)
			l.mu.Unlock()
			return nil
		}
		err := l.start(r)
		l.mu.Unlock()
		if err == nil || !l.paused(err) {
			return err
		}
		if first {
			slog.Info("network adapter is paused; waiting for it")
		}
		time.Sleep(pausePoll)
	}
}
