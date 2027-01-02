package bridge

import (
	"errors"
	"io"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type fakeBPF struct {
	err    error
	frames chan []byte
	closed atomic.Bool
}

func (f *fakeBPF) Write(b []byte) (int, error) { return len(b), f.err }

func (f *fakeBPF) Close() error { f.closed.Store(true); return nil }

func (f *fakeBPF) read(emit func([]byte)) error {
	select {
	case b := <-f.frames:
		if b == nil {
			return syscall.ENXIO
		}
		emit(b)
	case <-time.After(200 * time.Millisecond):
	}
	return nil
}

func TestBPFWritersFollowTheirInterface(t *testing.T) {
	var opened []*fakeBPF
	w := bpfWriters{open: func(string) (io.WriteCloser, error) {
		opened = append(opened, &fakeBPF{})
		return opened[len(opened)-1], nil
	}, openByPort: map[string]bpfWriter{}}
	port := tunnelPort{name: "lrb1001", index: 5, vni: 1001}
	send := func(wantOpened int) {
		t.Helper()
		if err := w.send(port, []byte("x")); err != nil {
			t.Fatal(err)
		}
		if len(opened) != wantOpened {
			t.Fatalf("opened %d, want %d", len(opened), wantOpened)
		}
	}
	send(1)
	send(1)

	port.index = 6
	send(2)
	if !opened[0].closed.Load() {
		t.Error("a port recreated under the same name kept its old descriptor")
	}

	opened[1].err = syscall.ENETDOWN // paused by the loop guard
	send(2)

	opened[1].err = syscall.ENXIO // recreated with the same index
	if err := w.send(port, []byte("x")); !errors.Is(err, syscall.ENXIO) {
		t.Fatalf("err %v", err)
	}
	if !opened[1].closed.Load() {
		t.Error("the broken descriptor was left open")
	}
	send(3)

	w.closeAllExcept([]tunnelPort{port})
	send(3)
	w.closeAllExcept([]tunnelPort{{name: port.name, index: 7}})
	if !opened[2].closed.Load() || len(w.openByPort) != 0 {
		t.Error("a port that changed index was kept")
	}
}

func TestBPFTapFollowsItsInterfaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var opened []*fakeBPF
		tap := newBPFTap(func(string) (bpfReader, error) {
			opened = append(opened, &fakeBPF{frames: make(chan []byte, 1)})
			return opened[len(opened)-1], nil
		})
		watch := func(index, wantOpened int) *fakeBPF {
			t.Helper()
			if err := tap.watch(map[string]int{"igb0": index}); err != nil {
				t.Fatal(err)
			}
			if len(opened) != wantOpened {
				t.Fatalf("opened %d, want %d", len(opened), wantOpened)
			}
			return opened[wantOpened-1]
		}
		hears := func(f *fakeBPF, index int) {
			t.Helper()
			f.frames <- []byte("beacon")
			if got, ok := tap.next(time.Second); !ok || got.ifindex != index || string(got.b) != "beacon" {
				t.Fatalf("heard %+v, %v", got, ok)
			}
		}
		hears(watch(1, 1), 1)
		watch(1, 1)

		hears(watch(2, 2), 2)
		time.Sleep(time.Second)
		if !opened[0].closed.Load() {
			t.Error("the old interface's reader was left open")
		}

		opened[1].frames <- nil
		synctest.Wait()
		if !opened[1].closed.Load() {
			t.Error("the broken reader was left open")
		}
		hears(watch(2, 3), 2)

		tap.close()
		time.Sleep(time.Second)
		if !opened[2].closed.Load() {
			t.Error("a reader outlived the tap")
		}
	})
}
