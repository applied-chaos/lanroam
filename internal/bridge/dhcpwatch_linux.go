package bridge

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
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
	nl, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	fd, err := openPacketTap(dhcpServerFilter(), time.Second)
	if err != nil {
		nl.Close()
		return nil, err
	}
	return &DHCPWatcher{fd: fd, nl: nl, hostBridge: hostBridge, ledger: ledger}, nil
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
	m, err := hostBridgeMembers(w.nl, w.hostBridge)
	if err != nil {
		return map[int]bool{}
	}
	return m.lan
}
