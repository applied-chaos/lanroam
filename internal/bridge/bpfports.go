package bridge

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// bpfReader reads one interface. read waits a short time for frames and returns nil if none came.
type bpfReader interface {
	io.Closer
	read(emit func(frame []byte)) error
}

type tapFrame struct {
	ifindex int
	b       []byte
}

type tapReader struct {
	index int
	stop  atomic.Bool
}

// bpfTap reads every watched interface into one queue.
type bpfTap struct {
	open    func(ifname string) (bpfReader, error)
	frames  chan tapFrame
	mu      sync.Mutex
	reading map[string]*tapReader
}

func newBPFTap(open func(ifname string) (bpfReader, error)) *bpfTap {
	return &bpfTap{open: open, frames: make(chan tapFrame, 64), reading: map[string]*tapReader{}}
}

// watch reads exactly the interfaces in ifs, by name and index, and reopens any whose reader failed.
func (t *bpfTap) watch(ifs map[string]int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for name, r := range t.reading {
		if index, ok := ifs[name]; !ok || index != r.index {
			r.stop.Store(true)
			delete(t.reading, name)
		}
	}
	var errs []error
	for name, index := range ifs {
		if t.reading[name] != nil {
			continue
		}
		src, err := t.open(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r := &tapReader{index: index}
		t.reading[name] = r
		go t.read(name, src, r)
	}
	return errors.Join(errs...)
}

func (t *bpfTap) read(name string, src bpfReader, r *tapReader) {
	defer func() {
		_ = src.Close()
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.reading[name] == r {
			delete(t.reading, name)
		}
	}()
	emit := func(frame []byte) {
		select {
		case t.frames <- tapFrame{r.index, bytes.Clone(frame)}:
		default: // the reader is behind; a beacon or an offer comes again
		}
	}
	for !r.stop.Load() {
		if err := src.read(emit); err != nil {
			return
		}
	}
}

func (t *bpfTap) next(timeout time.Duration) (tapFrame, bool) {
	select {
	case f := <-t.frames:
		return f, true
	case <-time.After(timeout):
		return tapFrame{}, false
	}
}

func (t *bpfTap) close() {
	_ = t.watch(nil)
}

type bpfWriter struct {
	io.WriteCloser
	index int
}

// bpfWriters keeps one open descriptor per tunnel port.
type bpfWriters struct {
	open func(ifname string) (io.WriteCloser, error)
	out  map[string]bpfWriter
}

func (w *bpfWriters) send(t tunnelPort, frame []byte) error {
	d, ok := w.out[t.name]
	if ok && d.index != t.index {
		w.evict(t.name)
		ok = false
	}
	if !ok {
		c, err := w.open(t.name)
		if err != nil {
			return err
		}
		d = bpfWriter{c, t.index}
		w.out[t.name] = d
	}
	// A port that is down is one the loop guard paused; its descriptor is still good.
	if _, err := d.Write(frame); err != nil && !errors.Is(err, syscall.ENETDOWN) {
		w.evict(t.name)
		return err
	}
	return nil
}

func (w *bpfWriters) evict(name string) {
	_ = w.out[name].Close()
	delete(w.out, name)
}

// keep closes the descriptors of every port not in ports.
func (w *bpfWriters) keep(ports []tunnelPort) {
	current := map[string]int{}
	for _, p := range ports {
		current[p.name] = p.index
	}
	for name, d := range w.out {
		if index, ok := current[name]; !ok || index != d.index {
			w.evict(name)
		}
	}
}
