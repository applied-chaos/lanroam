package bridge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// DHCPWatcher records the DHCP servers on the host bridge's LAN ports. Frames that came in over a Remote
// bridge's tunnel port are not the LAN's and are ignored.
type DHCPWatcher struct {
	fd         int
	nl         *netlink.Handle
	hostBridge string
	ledger     *DHCPLedger
	closeOnce  sync.Once
	lan        map[int]bool
	lanAt      time.Time
}

// NewDHCPWatcher opens its sockets in the calling thread's network namespace.
func NewDHCPWatcher(hostBridge string, ledger *DHCPLedger) (*DHCPWatcher, error) {
	nl, err := netlink.NewHandle()
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		nl.Close()
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	w := &DHCPWatcher{fd: fd, nl: nl, hostBridge: hostBridge, ledger: ledger}
	if err := w.configure(); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func (w *DHCPWatcher) configure() error {
	prog, err := bpf.Assemble(dhcpServerFilter())
	if err != nil {
		return err
	}
	raw := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		raw[i] = unix.SockFilter{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	if err := unix.SetsockoptSockFprog(w.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(raw)), Filter: &raw[0]}); err != nil {
		return fmt.Errorf("attach packet filter: %w", err)
	}
	return unix.SetsockoptTimeval(w.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
}

func (w *DHCPWatcher) Close() {
	w.closeOnce.Do(func() {
		_ = unix.Close(w.fd)
		w.nl.Close()
	})
}

// Run reads until ctx ends, then closes the watcher.
func (w *DHCPWatcher) Run(ctx context.Context) {
	defer w.Close()
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(w.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || ll.Pkttype == unix.PACKET_OUTGOING || !w.onLAN(ll.Ifindex, time.Now()) {
			continue
		}
		if s, ok := ParseDHCPServer(buf[:n], time.Now()); ok {
			w.ledger.Observe(s)
		}
	}
}

func (w *DHCPWatcher) onLAN(ifindex int, now time.Time) bool {
	if now.Sub(w.lanAt) >= lanLookupInterval {
		w.lan, w.lanAt = w.lanPorts(), now
	}
	return w.lan[ifindex]
}

func (w *DHCPWatcher) lanPorts() map[int]bool {
	lan := map[int]bool{}
	hb, err := w.nl.LinkByName(w.hostBridge)
	if err != nil {
		return lan
	}
	links, err := w.nl.LinkList()
	if err != nil {
		return lan
	}
	for _, l := range links {
		if a := l.Attrs(); a.MasterIndex == hb.Attrs().Index && !strings.HasPrefix(a.Name, ownedPortPrefix) {
			lan[a.Index] = true
		}
	}
	return lan
}
