package windows_test

import (
	"bytes"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/conn"
)

// wire is one end of an in-memory link between two WireGuard devices. Unlike a UDP socket, whose buffer the kernel caps,
// it makes a fast sender wait instead of losing what a slow reader has no room for.
type wire struct {
	in, out chan []byte
	closed  chan struct{}
}

const wireBatch = 32

func newWires() (a, b *wire) {
	ab, ba := make(chan []byte, wireBatch), make(chan []byte, wireBatch)
	return &wire{in: ba, out: ab}, &wire{in: ab, out: ba}
}

func (w *wire) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	closed := make(chan struct{})
	w.closed = closed
	return []conn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n := 0
		take := func(p []byte) {
			sizes[n], eps[n] = copy(bufs[n], p), wireEnd{}
			n++
		}
		select {
		case p := <-w.in:
			take(p)
		case <-closed:
			return 0, net.ErrClosed
		}
		for n < len(bufs) {
			select {
			case p := <-w.in:
				take(p)
			default:
				return n, nil
			}
		}
		return n, nil
	}}, 1, nil
}

func (w *wire) Close() error {
	if w.closed != nil {
		close(w.closed)
		w.closed = nil
	}
	return nil
}

func (w *wire) Send(bufs [][]byte, _ conn.Endpoint) error {
	closed := w.closed
	for _, b := range bufs {
		select {
		case w.out <- bytes.Clone(b):
		case <-closed:
			return net.ErrClosed
		}
	}
	return nil
}

func (w *wire) SetMark(uint32) error                        { return nil }
func (w *wire) ParseEndpoint(string) (conn.Endpoint, error) { return wireEnd{}, nil }
func (w *wire) BatchSize() int                              { return wireBatch }

// wireEnd is the only place a wire leads to.
type wireEnd struct{}

func (wireEnd) ClearSrc()           {}
func (wireEnd) SrcToString() string { return "" }
func (wireEnd) DstToString() string { return "wire" }
func (wireEnd) DstToBytes() []byte  { return []byte{1} }
func (wireEnd) DstIP() netip.Addr   { return netip.AddrFrom4([4]byte{127, 0, 0, 1}) }
func (wireEnd) SrcIP() netip.Addr   { return netip.Addr{} }
