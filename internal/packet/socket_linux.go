package packet

import (
	"fmt"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Htons puts v in network byte order.
func Htons(v uint16) uint16 { return v<<8 | v>>8 }

// AttachFilter makes socket fd receive only what filter passes.
func AttachFilter(fd int, filter []bpf.Instruction) error {
	prog, err := bpf.Assemble(filter)
	if err != nil {
		return err
	}
	raw := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		raw[i] = unix.SockFilter{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(raw)), Filter: &raw[0]}); err != nil {
		return fmt.Errorf("attach packet filter: %w", err)
	}
	return nil
}
