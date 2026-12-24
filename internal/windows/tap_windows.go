package windows

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
	"unsafe"

	sys "golang.org/x/sys/windows"
)

const (
	// tapSetMediaStatus is TAP_WIN_IOCTL_SET_MEDIA_STATUS: CTL_CODE(FILE_DEVICE_UNKNOWN, 6, METHOD_BUFFERED, FILE_ANY_ACCESS).
	tapSetMediaStatus = 0x22<<16 | 6<<2
	// tapInFlight is how many reads, and how many writes, the driver holds at once.
	tapInFlight = 32
)

// tapRequest is one overlapped operation. The kernel writes to it until it completes, so tapDevice keeps every one reachable.
type tapRequest struct {
	o    sys.Overlapped // first: a completion hands back its address
	buf  [frameRoom]byte
	n    uint32
	err  error
	done chan<- *tapRequest // takes the finished request without blocking
}

// tapDevice is an open tap-windows6 adapter. It has its own completion port because Windows cancels portless I/O when the
// issuing thread exits, and because os.File runs one operation at a time, so a write would wait for the next frame read.
type tapDevice struct {
	h, port sys.Handle
	ready   chan *tapRequest // finished reads, in order
	idle    chan *tapRequest // writes free to use
	ctl     chan *tapRequest // the finished control request
	all     []*tapRequest
	control *tapRequest

	mu      sync.Mutex // guards closed, and starting I/O against closing
	closed  bool
	closing chan struct{}
	pending sync.WaitGroup
	loop    sync.WaitGroup

	link   sync.Mutex // guards the fields below, and allows one control request at a time
	up     bool
	parked []*tapRequest // reads waiting for the link; the driver refuses them while it is down
}

func openTAP(guid string) (*tapDevice, error) {
	path, err := sys.UTF16PtrFromString(`\\.\Global\` + guid + `.tap`)
	if err != nil {
		return nil, err
	}
	h, err := sys.CreateFile(path, sys.GENERIC_READ|sys.GENERIC_WRITE, 0, nil, sys.OPEN_EXISTING, sys.FILE_ATTRIBUTE_SYSTEM|sys.FILE_FLAG_OVERLAPPED, 0)
	switch {
	case errors.Is(err, sys.ERROR_GEN_FAILURE), errors.Is(err, sys.ERROR_SHARING_VIOLATION):
		return nil, ErrAdapterBusy
	case errors.Is(err, sys.ERROR_FILE_NOT_FOUND), errors.Is(err, sys.ERROR_PATH_NOT_FOUND):
		return nil, ErrNoAdapter
	case err != nil:
		return nil, fmt.Errorf("open the network adapter: %w", err)
	}
	port, err := sys.CreateIoCompletionPort(h, 0, 0, 1)
	if err != nil {
		_ = sys.CloseHandle(h)
		return nil, fmt.Errorf("open the network adapter: %w", err)
	}
	t := &tapDevice{
		h: h, port: port, closing: make(chan struct{}),
		ready: make(chan *tapRequest, tapInFlight), idle: make(chan *tapRequest, tapInFlight), ctl: make(chan *tapRequest, 1),
	}
	t.control = &tapRequest{done: t.ctl}
	t.loop.Go(t.complete)
	for range tapInFlight {
		r, w := &tapRequest{done: t.ready}, &tapRequest{done: t.idle}
		t.all = append(t.all, r, w)
		t.idle <- w
		t.parked = append(t.parked, r)
	}
	return t, nil
}

// complete hands each finished request to its owner, until Close posts an empty completion.
func (t *tapDevice) complete() {
	for {
		var n uint32
		var key uintptr
		var o *sys.Overlapped
		err := sys.GetQueuedCompletionStatus(t.port, &n, &key, &o, sys.INFINITE)
		if o == nil {
			return
		}
		r := (*tapRequest)(unsafe.Pointer(o))
		r.n, r.err = n, err
		r.done <- r
		t.pending.Done()
	}
}

// begin starts r. Its completion arrives on the port even when the call finishes at once.
func (t *tapDevice) begin(r *tapRequest, start func() error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return os.ErrClosed
	}
	r.o = sys.Overlapped{}
	t.pending.Add(1)
	if err := start(); err != nil && !errors.Is(err, sys.ERROR_IO_PENDING) {
		t.pending.Done()
		return err
	}
	return nil
}

func (t *tapDevice) startRead(r *tapRequest) error {
	return t.begin(r, func() error { return sys.ReadFile(t.h, r.buf[:], nil, &r.o) })
}

// read starts r, or parks it while the link is down. With the link up, the driver still refuses reads while Windows has
// the adapter paused, and takes them again afterwards.
func (t *tapDevice) read(r *tapRequest) error {
	for first := true; ; first = false {
		t.link.Lock()
		if !t.up {
			t.parked = append(t.parked, r)
			t.link.Unlock()
			return nil
		}
		err := t.startRead(r)
		t.link.Unlock()
		if !errors.Is(err, sys.ERROR_OPERATION_ABORTED) {
			return err
		}
		if first {
			slog.Info("network adapter is paused; waiting for it")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (t *tapDevice) Read(b []byte) (int, error) {
	for {
		var r *tapRequest
		select {
		case r = <-t.ready:
		case <-t.closing:
			return 0, os.ErrClosed
		}
		n, err := copy(b, r.buf[:r.n]), r.err
		if err != nil && !errors.Is(err, sys.ERROR_OPERATION_ABORTED) {
			return 0, err
		}
		if rerr := t.read(r); rerr != nil {
			return 0, rerr
		}
		if err == nil {
			return n, nil
		}
	}
}

// Write hands the frame to the driver without waiting for it. A failed write is dropped, as a real network would.
func (t *tapDevice) Write(b []byte) (int, error) {
	var w *tapRequest
	select {
	case w = <-t.idle:
	case <-t.closing:
		return 0, os.ErrClosed
	}
	n := copy(w.buf[:], b)
	if err := t.begin(w, func() error { return sys.WriteFile(t.h, w.buf[:n], nil, &w.o) }); err != nil {
		t.idle <- w
		return 0, err
	}
	return n, nil
}

func (t *tapDevice) SetLink(up bool) error {
	t.link.Lock()
	defer t.link.Unlock()
	t.up = false // parks reads the driver hands back meanwhile
	c := t.control
	clear(c.buf[:4])
	if up {
		c.buf[0] = 1
	}
	err := t.begin(c, func() error {
		return sys.DeviceIoControl(t.h, tapSetMediaStatus, &c.buf[0], 4, &c.buf[0], 4, nil, &c.o)
	})
	if err == nil {
		err = (<-t.ctl).err
	}
	if err != nil {
		return fmt.Errorf("set the network adapter's link: %w", err)
	}
	t.up = up
	for up && len(t.parked) > 0 {
		if err := t.startRead(t.parked[0]); err != nil {
			return fmt.Errorf("read the network adapter: %w", err)
		}
		t.parked = t.parked[1:]
	}
	return nil
}

// Close waits for the driver to let go of every request before their memory can be reused.
func (t *tapDevice) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	close(t.closing)
	t.mu.Unlock()
	_ = sys.CancelIoEx(t.h, nil)
	t.pending.Wait()
	_ = sys.PostQueuedCompletionStatus(t.port, 0, 0, nil)
	t.loop.Wait()
	return errors.Join(sys.CloseHandle(t.h), sys.CloseHandle(t.port))
}
