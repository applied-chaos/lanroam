package bridge

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// bpfDirectionIn is BPF_D_IN from net/bpf.h: only frames that came in on the interface, never ones sent from here.
const bpfDirectionIn = 0

func ioctl(fd int, req uint, arg unsafe.Pointer) error {
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// openBPF binds a BPF device to one interface; with a filter it reads arriving frames, without one it only writes.
func openBPF(ifname string, filter []unix.BpfInsn) (fd, bufLen int, err error) {
	fd, err = unix.Open("/dev/bpf", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, 0, fmt.Errorf("open /dev/bpf: %w", err)
	}
	fail := func(what string, err error) (int, int, error) {
		_ = unix.Close(fd)
		return -1, 0, fmt.Errorf("bpf on %s: %s: %w", ifname, what, err)
	}
	var ifr [32]byte
	copy(ifr[:unix.IFNAMSIZ-1], ifname)
	if err := ioctl(fd, unix.BIOCSETIF, unsafe.Pointer(&ifr)); err != nil {
		return fail("BIOCSETIF", err)
	}
	one := uint32(1)
	// the frame's own source address goes out as written, not the interface's
	if err := ioctl(fd, unix.BIOCSHDRCMPLT, unsafe.Pointer(&one)); err != nil {
		return fail("BIOCSHDRCMPLT", err)
	}
	if filter == nil {
		return fd, 0, nil
	}
	if err := ioctl(fd, unix.BIOCIMMEDIATE, unsafe.Pointer(&one)); err != nil {
		return fail("BIOCIMMEDIATE", err)
	}
	dir := uint32(bpfDirectionIn)
	if err := ioctl(fd, unix.BIOCSDIRECTION, unsafe.Pointer(&dir)); err != nil {
		return fail("BIOCSDIRECTION", err)
	}
	prog := unix.BpfProgram{Len: uint32(len(filter)), Insns: &filter[0]}
	if err := ioctl(fd, unix.BIOCSETF, unsafe.Pointer(&prog)); err != nil {
		return fail("BIOCSETF", err)
	}
	tv := unix.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := ioctl(fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
		return fail("BIOCSRTIMEOUT", err)
	}
	var n uint32
	if err := ioctl(fd, unix.BIOCGBLEN, unsafe.Pointer(&n)); err != nil {
		return fail("BIOCGBLEN", err)
	}
	return fd, int(n), nil
}

func assembleBPF(filter []bpf.Instruction) ([]unix.BpfInsn, error) {
	raw, err := bpf.Assemble(filter)
	if err != nil {
		return nil, err
	}
	out := make([]unix.BpfInsn, len(raw))
	for i, in := range raw {
		out[i] = unix.BpfInsn{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return out, nil
}

type tapFrame struct {
	ifindex int
	b       []byte
}

// bpfTap reads the frames arriving on a changing set of interfaces, through one BPF device each.
type bpfTap struct {
	prog   []unix.BpfInsn
	frames chan tapFrame
	mu     sync.Mutex
	open   map[string]*atomic.Bool
}

func newBPFTap(filter []bpf.Instruction) (*bpfTap, error) {
	prog, err := assembleBPF(filter)
	if err != nil {
		return nil, err
	}
	return &bpfTap{prog: prog, frames: make(chan tapFrame, 64), open: map[string]*atomic.Bool{}}, nil
}

// watch reads exactly the given interfaces, by name to index.
func (t *bpfTap) watch(ifs map[string]int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for name, stop := range t.open {
		if _, ok := ifs[name]; !ok {
			stop.Store(true)
			delete(t.open, name)
		}
	}
	var errs []error
	for name, index := range ifs {
		if t.open[name] != nil {
			continue
		}
		fd, n, err := openBPF(name, t.prog)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		stop := &atomic.Bool{}
		t.open[name] = stop
		go t.read(fd, n, index, stop)
	}
	return errors.Join(errs...)
}

func (t *bpfTap) read(fd, bufLen, ifindex int, stop *atomic.Bool) {
	defer func() { _ = unix.Close(fd) }()
	buf := make([]byte, bufLen)
	hdrLen := int(unsafe.Sizeof(unix.BpfHdr{}))
	for !stop.Load() {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		} else if err != nil {
			return
		}
		for p := buf[:n]; len(p) >= hdrLen; {
			h := (*unix.BpfHdr)(unsafe.Pointer(&p[0]))
			end := int(h.Hdrlen) + int(h.Caplen)
			if end > len(p) {
				break
			}
			select {
			case t.frames <- tapFrame{ifindex, bytes.Clone(p[h.Hdrlen:end])}:
			default: // the reader is behind; a beacon or an offer comes again
			}
			// BPF_WORDALIGN: records are aligned to sizeof(long)
			next := (end + 7) &^ 7
			if next >= len(p) {
				break
			}
			p = p[next:]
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

// hostBridgeMembers splits the host bridge's members into Remote bridge tunnel ports and LAN-side ports.
func hostBridgeMembers(k *FreeBSD, hostBridge string) ([]tunnelPort, map[string]int, error) {
	ifs, err := k.ifconfigAll()
	if err != nil {
		return nil, nil, err
	}
	hb := ifs[hostBridge]
	if hb == nil {
		return nil, nil, fmt.Errorf("host bridge %q does not exist", hostBridge)
	}
	var tunnels []tunnelPort
	lan := map[string]int{}
	for _, m := range hb.members {
		i, err := net.InterfaceByName(m)
		if err != nil {
			continue
		}
		if info := ifs[m]; strings.HasPrefix(m, ownedPortPrefix) && info.vxlan != nil {
			tunnels = append(tunnels, tunnelPort{m, i.Index, info.vxlan.vni})
		} else {
			lan[m] = i.Index
		}
	}
	return tunnels, lan, nil
}
