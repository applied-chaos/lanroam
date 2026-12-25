//go:build darwin && cgo

package macos

/*
#cgo darwin LDFLAGS: ${SRCDIR}/../../wg/target/release/libboringtun.a
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <net/bpf.h>
#include <netinet/udp.h>
#include "wireguard_ffi.h"

// Batch datagram I/O; XNU exports these but the SDK keeps them in a private header.
struct msghdr_x {
	void *msg_name;
	socklen_t msg_namelen;
	struct iovec *msg_iov;
	int msg_iovlen;
	void *msg_control;
	socklen_t msg_controllen;
	int msg_flags;
	size_t msg_datalen;
};
ssize_t recvmsg_x(int s, const struct msghdr_x *msgp, unsigned int cnt, int flags);
ssize_t sendmsg_x(int s, const struct msghdr_x *msgp, unsigned int cnt, int flags);

static int ioctl_ptr(int fd, unsigned long req, void *arg) { return ioctl(fd, req, arg); }
*/
import "C"

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"unsafe"
)

const (
	bpfCapLenOff = int(unsafe.Offsetof(C.struct_bpf_hdr{}.bh_caplen))
	bpfHdrLenOff = int(unsafe.Offsetof(C.struct_bpf_hdr{}.bh_hdrlen))
	// The kernel writes an 18-byte header, shorter than sizeof(struct bpf_hdr), which pads to 20.
	bpfHdrMin     = bpfHdrLenOff + 2
	udpNoChecksum = int(C.UDP_NOCKSUM)

	opDone      = C.WIREGUARD_DONE
	opNetwork   = C.WRITE_TO_NETWORK
	opError     = C.WIREGUARD_ERROR
	opTunnelV4  = C.WRITE_TO_TUNNEL_IPV4
	opTunnelV6  = C.WRITE_TO_TUNNEL_IPV6
	errExpired  = 15
	maxWGPacket = int(C.MAX_WIREGUARD_PACKET_SIZE)
)

// wgTunnel is one boringtun peer session; boringtun locks internally, so calls may come from any goroutine.
type wgTunnel struct{ t *C.struct_wireguard_tunnel }

type wgResult struct{ op, size int }

func newWGTunnel(privateKey, peerPublicKey, presharedKey string, keepalive uint16) (*wgTunnel, error) {
	sk, pk, psk := C.CString(privateKey), C.CString(peerPublicKey), C.CString(presharedKey)
	defer C.free(unsafe.Pointer(sk))
	defer C.free(unsafe.Pointer(pk))
	defer C.free(unsafe.Pointer(psk))
	var idx [4]byte
	_, _ = rand.Read(idx[1:])
	t := C.new_tunnel(sk, pk, psk, C.uint16_t(keepalive), C.uint32_t(binary.BigEndian.Uint32(idx[:])))
	if t == nil {
		return nil, errors.New("invalid WireGuard key")
	}
	return &wgTunnel{t}, nil
}

func (w *wgTunnel) free() { C.tunnel_free(w.t) }

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

func res(r C.struct_wireguard_result) wgResult { return wgResult{int(r.op), int(r.size)} }

func (w *wgTunnel) encrypt(src, dst []byte) wgResult {
	return res(C.wireguard_write(w.t, ptr(src), C.uint32_t(len(src)), ptr(dst), C.uint32_t(len(dst))))
}

// decrypt: after opNetwork, call again with an empty datagram until opDone to flush queued packets.
func (w *wgTunnel) decrypt(src, dst []byte) wgResult {
	return res(C.wireguard_read(w.t, ptr(src), C.uint32_t(len(src)), ptr(dst), C.uint32_t(len(dst))))
}

func (w *wgTunnel) tick(dst []byte) wgResult {
	return res(C.wireguard_tick(w.t, ptr(dst), C.uint32_t(len(dst))))
}

func (w *wgTunnel) forceHandshake(dst []byte) wgResult {
	return res(C.wireguard_force_handshake(w.t, ptr(dst), C.uint32_t(len(dst))))
}

// secondsSinceHandshake is -1 before the first handshake completes.
func (w *wgTunnel) secondsSinceHandshake() int64 {
	return int64(C.wireguard_stats(w.t).time_since_last_handshake)
}

// batch holds fixed slots for moving many datagrams per syscall on a connected UDP socket.
// Everything lives in C memory so the iovec and msghdr_x pointers obey cgo's rules.
type batch struct {
	n, size int
	storage unsafe.Pointer
	iov     []C.struct_iovec
	hdr     []C.struct_msghdr_x
	lengths []int
}

func newBatch(n, size int) *batch {
	b := &batch{n: n, size: size, lengths: make([]int, n)}
	b.storage = C.malloc(C.size_t(n * size))
	b.iov = unsafe.Slice((*C.struct_iovec)(C.calloc(C.size_t(n), C.size_t(unsafe.Sizeof(C.struct_iovec{})))), n)
	b.hdr = unsafe.Slice((*C.struct_msghdr_x)(C.calloc(C.size_t(n), C.size_t(unsafe.Sizeof(C.struct_msghdr_x{})))), n)
	for i := range n {
		b.iov[i].iov_base = unsafe.Add(b.storage, i*size)
		b.hdr[i].msg_iov = &b.iov[i]
		b.hdr[i].msg_iovlen = 1
	}
	return b
}

func (b *batch) free() {
	C.free(b.storage)
	C.free(unsafe.Pointer(&b.iov[0]))
	C.free(unsafe.Pointer(&b.hdr[0]))
}

func (b *batch) slot(i int) []byte {
	return unsafe.Slice((*byte)(unsafe.Add(b.storage, i*b.size)), b.size)
}

// receive blocks (until the socket's receive timeout) for at least one datagram and returns how many arrived.
func (b *batch) receive(fd int) (int, error) {
	for i := range b.n {
		b.iov[i].iov_len = C.size_t(b.size)
		b.hdr[i].msg_datalen = 0
	}
	n, err := C.recvmsg_x(C.int(fd), &b.hdr[0], C.uint(b.n), 0)
	for i := range max(int(n), 0) {
		b.lengths[i] = int(b.hdr[i].msg_datalen)
	}
	if n < 0 {
		return -1, err
	}
	return int(n), nil
}

// send transmits slots 0..n using lengths and returns how many went.
func (b *batch) send(fd, n int) (int, error) {
	if n == 0 {
		return 0, nil
	}
	for i := range n {
		b.iov[i].iov_len = C.size_t(b.lengths[i])
	}
	sent, err := C.sendmsg_x(C.int(fd), &b.hdr[0], C.uint(n), 0)
	if sent < 0 {
		return -1, err
	}
	return int(sent), nil
}

func ioctl(fd int, req uint, arg unsafe.Pointer) error {
	if _, err := C.ioctl_ptr(C.int(fd), C.ulong(req), arg); err != nil {
		return err
	}
	return nil
}
