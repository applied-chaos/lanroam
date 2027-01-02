package bridge

import (
	"errors"
	"fmt"
	"io"
	"net"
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

func openBPFWriter(ifname string) (int, error) {
	fd, err := unix.Open("/dev/bpf", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open /dev/bpf: %w", err)
	}
	var ifr [32]byte
	copy(ifr[:unix.IFNAMSIZ-1], ifname)
	if err := ioctl(fd, unix.BIOCSETIF, unsafe.Pointer(&ifr)); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("bpf on %s: BIOCSETIF: %w", ifname, err)
	}
	one := uint32(1)
	// the frame's own source address goes out as written, not the interface's
	if err := ioctl(fd, unix.BIOCSHDRCMPLT, unsafe.Pointer(&one)); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("bpf on %s: BIOCSHDRCMPLT: %w", ifname, err)
	}
	return fd, nil
}

func openBPFReader(ifname string, filter []unix.BpfInsn) (fd, bufLen int, err error) {
	if fd, err = openBPFWriter(ifname); err != nil {
		return -1, 0, err
	}
	fail := func(what string, err error) (int, int, error) {
		_ = unix.Close(fd)
		return -1, 0, fmt.Errorf("bpf on %s: %s: %w", ifname, what, err)
	}
	one := uint32(1)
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

type bpfFD int

func (fd bpfFD) Write(b []byte) (int, error) { return unix.Write(int(fd), b) }

func (fd bpfFD) Close() error { return unix.Close(int(fd)) }

func openBPFPort(ifname string) (io.WriteCloser, error) {
	fd, err := openBPFWriter(ifname)
	if err != nil {
		return nil, err
	}
	return bpfFD(fd), nil
}

type bpfFrames struct {
	bpfFD
	buf []byte
}

func openBPFTap(filter []bpf.Instruction) (*bpfTap, error) {
	prog, err := assembleBPF(filter)
	if err != nil {
		return nil, err
	}
	return newBPFTap(func(ifname string) (bpfReader, error) {
		fd, n, err := openBPFReader(ifname, prog)
		if err != nil {
			return nil, err
		}
		return &bpfFrames{bpfFD(fd), make([]byte, n)}, nil
	}), nil
}

func (r *bpfFrames) read(emit func([]byte)) error {
	n, err := unix.Read(int(r.bpfFD), r.buf)
	if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
		return nil
	} else if err != nil {
		return err
	}
	hdrLen := int(unsafe.Sizeof(unix.BpfHdr{}))
	for p := r.buf[:n]; len(p) >= hdrLen; {
		h := (*unix.BpfHdr)(unsafe.Pointer(&p[0]))
		end := int(h.Hdrlen) + int(h.Caplen)
		if end > len(p) {
			break
		}
		emit(p[h.Hdrlen:end])
		// BPF_WORDALIGN: records are aligned to sizeof(long)
		next := (end + 7) &^ 7
		if next >= len(p) {
			break
		}
		p = p[next:]
	}
	return nil
}

func hostBridgeMembers(k *FreeBSD, hostBridge string) (bridgeMembers, error) {
	ifs, err := k.ifconfigAll()
	if err != nil {
		return bridgeMembers{}, err
	}
	return membersOf(ifs, hostBridge, func(name string) (int, bool) {
		i, err := net.InterfaceByName(name)
		if err != nil {
			return 0, false
		}
		return i.Index, true
	})
}
