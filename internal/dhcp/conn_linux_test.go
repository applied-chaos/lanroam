package dhcp

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/packet"
)

const payload = "a DHCP reply"

func udpPacketTo(port uint16, mangle func(p []byte)) []byte {
	p := make([]byte, 28, 28+len(payload))
	p = append(p, payload...)
	p[0], p[8], p[9] = 0x45, 64, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[20:], 67)
	binary.BigEndian.PutUint16(p[22:], port)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	if mangle != nil {
		mangle(p)
	}
	return p
}

func withOptions(p []byte) []byte {
	p = slices.Insert(slices.Clone(p), 20, 1, 1, 1, 1)
	p[0] = 0x46
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	return p
}

// pair is a UDPConn that receives what is written to the returned socket, with no packet filter in between.
func pair(t *testing.T) (*UDPConn, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := &UDPConn{fd: fds[0]}
	t.Cleanup(func() { _ = c.Close(); _ = unix.Close(fds[1]) })
	return c, fds[1]
}

func TestReadFromEndsAtItsDeadlineUnderOtherTraffic(t *testing.T) {
	c, peer := pair(t)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for other := udpPacketTo(443, nil); ; {
			select {
			case <-stop:
				return
			default:
				_ = unix.Sendto(peer, other, unix.MSG_DONTWAIT, nil)
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	result := make(chan error, 1)
	go func() {
		_, err := c.ReadFrom(make([]byte, 1500), time.Now().Add(50*time.Millisecond))
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still reading long after the deadline")
	}
}

func TestReadFromSkipsMalformedPackets(t *testing.T) {
	put := binary.BigEndian.PutUint16
	for name, p := range map[string][]byte{
		"empty":                                 {},
		"cut short":                             udpPacketTo(68, nil)[:27],
		"IPv6 version":                          udpPacketTo(68, func(p []byte) { p[0] = 0x65 }),
		"TCP":                                   udpPacketTo(68, func(p []byte) { p[9] = unix.IPPROTO_TCP }),
		"another port":                          udpPacketTo(67, nil),
		"header length below 20":                udpPacketTo(68, func(p []byte) { p[0] = 0x44; put(p[18:], 68); put(p[20:], 12) }),
		"header length of 0":                    udpPacketTo(68, func(p []byte) { p[0] = 0x40; put(p[2:], 68); put(p[4:], 12) }),
		"header past the end":                   udpPacketTo(68, func(p []byte) { p[0] = 0x4f }),
		"first fragment":                        udpPacketTo(68, func(p []byte) { put(p[6:], 0x2000) }),
		"later fragment":                        udpPacketTo(68, func(p []byte) { put(p[6:], 1) }),
		"IP length past the end":                udpPacketTo(68, func(p []byte) { put(p[2:], uint16(len(p)+1)) }),
		"IP length without room for the header": udpPacketTo(68, func(p []byte) { put(p[2:], 27) }),
		"UDP length below its header":           udpPacketTo(68, func(p []byte) { put(p[24:], 7) }),
		"UDP length past the IP packet":         udpPacketTo(68, func(p []byte) { put(p[24:], uint16(8+len(payload)+1)) }),
	} {
		c, peer := pair(t)
		for _, b := range [][]byte{p, udpPacketTo(68, nil)} {
			if err := unix.Sendto(peer, b, 0, nil); err != nil {
				t.Fatal(err)
			}
		}
		buf := make([]byte, 1500)
		if n, err := c.ReadFrom(buf, time.Now().Add(5*time.Second)); err != nil || string(buf[:n]) != payload {
			t.Errorf("%s: read %q, %v", name, buf[:n], err)
			continue
		}
		if n, err := c.ReadFrom(buf, time.Now()); err == nil {
			t.Errorf("%s: taken as %q", name, buf[:n])
		}
	}
}

func TestReadFromTakesThePayloadAlone(t *testing.T) {
	for name, p := range map[string][]byte{
		"Don't Fragment":      udpPacketTo(68, func(p []byte) { p[6] = 0x40 }),
		"IP options":          withOptions(udpPacketTo(68, nil)),
		"link-layer padding":  append(udpPacketTo(68, nil), 0, 0, 0, 0),
		"padding inside IPv4": append(udpPacketTo(68, func(p []byte) { binary.BigEndian.PutUint16(p[2:], uint16(len(p)+4)) }), 0, 0, 0, 0),
	} {
		c, peer := pair(t)
		if err := unix.Sendto(peer, p, 0, nil); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		if n, err := c.ReadFrom(buf, time.Now().Add(5*time.Second)); err != nil || string(buf[:n]) != payload {
			t.Errorf("%s: read %q, %v", name, buf[:n], err)
		}
	}
}

func TestClientFilterPassesOnlyWholeDatagramsToTheClientPort(t *testing.T) {
	vm, err := bpf.NewVM(clientFilter())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		packet []byte
		pass   bool
	}{
		"to port 68":                 {udpPacketTo(68, nil), true},
		"to port 68, Don't Fragment": {udpPacketTo(68, func(p []byte) { p[6] = 0x40 }), true},
		"to port 68, IP options":     {withOptions(udpPacketTo(68, nil)), true},
		"to port 67":                 {udpPacketTo(67, nil), false},
		"TCP":                        {udpPacketTo(68, func(p []byte) { p[9] = unix.IPPROTO_TCP }), false},
		"first fragment":             {udpPacketTo(68, func(p []byte) { p[6] = 0x20 }), false},
		"later fragment":             {udpPacketTo(68, func(p []byte) { p[7] = 1 }), false},
		"cut short":                  {udpPacketTo(68, nil)[:20], false},
	} {
		n, err := vm.Run(c.packet)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if (n > 0) != c.pass || (c.pass && n < len(c.packet)) {
			t.Errorf("%s: passed %d of %d bytes, want it passed: %v", name, n, len(c.packet), c.pass)
		}
	}
}

func TestNetlinkListenTakesOnlyDHCPRepliesFromTheKernel(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = orig.Close() }()
	ns, err := netns.New()
	if err != nil {
		if os.Getenv("LANROAM_NETLINK_TESTS") == "" {
			t.Skipf("needs CAP_SYS_ADMIN (set LANROAM_NETLINK_TESTS=1 to require): %v", err)
		}
		t.Fatal(err)
	}
	defer func() { _ = netns.Set(orig); _ = ns.Close() }()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "client"}, PeerName: "home"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"client", "home"} {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	c, err := Listen("client")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	home, err := Listen("home")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = home.Close() }()

	to := &unix.SockaddrLinklayer{Protocol: packet.Htons(unix.ETH_P_IP), Ifindex: home.ifindex, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	for range 100 {
		if err := unix.Sendto(home.fd, udpPacketTo(443, nil), 0, to); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Sendto(home.fd, udpPacketTo(68, nil), 0, to); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	if n, err := c.ReadFrom(buf, time.Now().Add(5*time.Second)); err != nil || string(buf[:n]) != payload {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
	stats, err := unix.GetsockoptTpacketStats(c.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Packets != 1 {
		t.Errorf("the kernel passed on %d packets, want only the DHCP reply", stats.Packets)
	}
}
