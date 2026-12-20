package bridge

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/syncproto"
)

// MaxDHCPLedger caps the servers remembered, as any LAN host can spoof offers from many addresses.
const MaxDHCPLedger = 4 * syncproto.MaxDHCPServers

// DHCPServerMemory is how long a DHCP server stays reported after its last offer.
const DHCPServerMemory = 24 * time.Hour

const (
	dhcpBootReply      = 2
	dhcpOptMessageType = 53
	dhcpOffer, dhcpAck = 2, 5
	dhcp6Advertise     = 2
	dhcp6Reply         = 7
)

// ParseDHCPServer reads an Ethernet frame and returns the DHCP server that sent it, if it is an offer or
// acknowledgement (DHCPv4) or an advertise or reply (DHCPv6) from UDP source port 67 or 547.
func ParseDHCPServer(frame []byte, at time.Time) (syncproto.DHCPServer, bool) {
	if len(frame) < 14 {
		return syncproto.DHCPServer{}, false
	}
	mac := net.HardwareAddr(slices.Clone(frame[6:12]))
	var ip netip.Addr
	var payload []byte
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case 0x0800:
		ip, payload = dhcp4Payload(frame[14:])
		if payload == nil || !dhcp4Reply(payload) {
			return syncproto.DHCPServer{}, false
		}
	case 0x86dd:
		ip, payload = dhcp6Payload(frame[14:])
		if len(payload) < 1 || (payload[0] != dhcp6Advertise && payload[0] != dhcp6Reply) {
			return syncproto.DHCPServer{}, false
		}
	default:
		return syncproto.DHCPServer{}, false
	}
	return syncproto.DHCPServer{IP: ip.String(), MAC: mac.String(), LastOffer: at.UTC()}, true
}

func udpPayload(udp []byte, sport, dport uint16) []byte {
	if len(udp) < 8 || binary.BigEndian.Uint16(udp[0:2]) != sport || binary.BigEndian.Uint16(udp[2:4]) != dport {
		return nil
	}
	return udp[8:]
}

func dhcp4Payload(p []byte) (netip.Addr, []byte) {
	if len(p) < 20 || p[0]>>4 != 4 || p[9] != 17 || binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
		return netip.Addr{}, nil
	}
	ihl := int(p[0]&0xf) * 4
	if ihl < 20 || len(p) < ihl {
		return netip.Addr{}, nil
	}
	return netip.AddrFrom4([4]byte(p[12:16])), udpPayload(p[ihl:], 67, 68)
}

func dhcp6Payload(p []byte) (netip.Addr, []byte) {
	if len(p) < 40 || p[0]>>4 != 6 || p[6] != 17 {
		return netip.Addr{}, nil
	}
	return netip.AddrFrom16([16]byte(p[8:24])), udpPayload(p[40:], 547, 546)
}

func dhcp4Reply(b []byte) bool {
	if len(b) < 241 || b[0] != dhcpBootReply || binary.BigEndian.Uint32(b[236:240]) != 0x63825363 {
		return false
	}
	for opts := b[240:]; len(opts) >= 1 && opts[0] != 255; {
		if opts[0] == 0 {
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || len(opts) < 2+int(opts[1]) {
			return false
		}
		if opts[0] == dhcpOptMessageType && opts[1] == 1 {
			return opts[2] == dhcpOffer || opts[2] == dhcpAck
		}
		opts = opts[2+int(opts[1]):]
	}
	return false
}

// DHCPLedger remembers the DHCP servers seen on a LAN.
type DHCPLedger struct {
	mu   sync.Mutex
	seen map[string]syncproto.DHCPServer
}

func (l *DHCPLedger) Observe(s syncproto.DHCPServer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]syncproto.DHCPServer{}
	}
	if _, ok := l.seen[s.IP]; !ok && len(l.seen) >= MaxDHCPLedger {
		oldest := s
		for _, o := range l.seen {
			if o.LastOffer.Before(oldest.LastOffer) {
				oldest = o
			}
		}
		if oldest.IP == s.IP {
			return
		}
		delete(l.seen, oldest.IP)
	}
	l.seen[s.IP] = s
}

// Servers returns the servers with an offer in the last DHCPServerMemory, newest first, at most syncproto.MaxDHCPServers.
func (l *DHCPLedger) Servers(now time.Time) []syncproto.DHCPServer {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []syncproto.DHCPServer
	for ip, s := range l.seen {
		if now.Sub(s.LastOffer) >= DHCPServerMemory {
			delete(l.seen, ip)
			continue
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b syncproto.DHCPServer) int {
		if c := b.LastOffer.Compare(a.LastOffer); c != 0 {
			return c
		}
		return strings.Compare(a.IP, b.IP)
	})
	return out[:min(len(out), syncproto.MaxDHCPServers)]
}
