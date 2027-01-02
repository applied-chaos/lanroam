package windows

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestWaitingForTheMACEndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if err := waitForMAC(t.Context(), func() bool { return time.Since(start) >= time.Second }); err != nil || time.Since(start) != time.Second {
			t.Fatalf("got %v after %s", err, time.Since(start))
		}
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		start = time.Now()
		if err := waitForMAC(ctx, func() bool { return false }); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 250*time.Millisecond {
			t.Fatalf("got %v after %s", err, time.Since(start))
		}
		start = time.Now()
		if err := waitForMAC(t.Context(), func() bool { return false }); err == nil || time.Since(start) != macWait {
			t.Fatalf("got %v after %s", err, time.Since(start))
		}
	})
}

func TestListenersHearEventsUntilTheyStop(t *testing.T) {
	var ls listeners
	var heard [2]int
	a, stopA := ls.add(func() { heard[0]++ })
	b, stopB := ls.add(func() { heard[1]++ })
	ls.call(a)
	ls.call(b)
	stopA()
	stopA()
	ls.call(a) // Windows may still be delivering one
	ls.call(b)
	stopB()
	ls.call(99)
	if heard != [2]int{1, 2} || len(ls.fns) != 0 {
		t.Fatalf("heard %v, %d left", heard, len(ls.fns))
	}
}
