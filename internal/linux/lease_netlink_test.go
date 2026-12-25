//go:build linux

package linux

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func TestNetlinkOversizedLeaseLeavesNoAddress(t *testing.T) {
	r := newHomeLAN(t, plan.Subnet)
	lease := dhcp.Lease{Address: netip.MustParseAddr("10.1.2.3"), Subnet: netip.MustParsePrefix("10.0.0.0/8"), Router: netip.MustParseAddr("10.0.0.1")}
	if err := r.s.applyLease(context.Background(), r.vx, lease); err == nil || !strings.Contains(err.Error(), "10.0.0.0/8") {
		t.Errorf("err %v", err)
	}
	if as, _ := r.h.AddrList(r.vx, netlink.FAMILY_V4); len(as) != 0 {
		t.Errorf("addresses %v", as)
	}
}

type ackServer struct {
	mask [4]byte
	req  []byte
}

func (a *ackServer) Send(p []byte) error { a.req = p; return nil }

func (a *ackServer) ReadFrom(p []byte, _ time.Time) (int, error) {
	r := make([]byte, 240)
	r[0] = 2
	copy(r[4:8], a.req[4:8])
	copy(r[16:20], a.req[12:16])
	copy(r[236:], []byte{99, 130, 83, 99})
	r = append(r, 53, 1, 5, 1, 4, a.mask[0], a.mask[1], a.mask[2], a.mask[3], 3, 4, 10, 1, 2, 1, 51, 4, 0, 0, 14, 16, 255)
	return copy(p, r), nil
}

func TestRenewalRefusesAnOversizedLease(t *testing.T) {
	held := dhcp.Lease{Address: netip.MustParseAddr("10.1.2.3")}
	for _, c := range []struct {
		mask    [4]byte
		refusal string
	}{{[4]byte{255, 255, 255, 0}, ""}, {[4]byte{255, 0, 0, 0}, "10.0.0.0/8"}} {
		s := &session{dhcp: &dhcp.Client{Conn: &ackServer{mask: c.mask}, MAC: make(net.HardwareAddr, 6)}}
		_, err := s.renew(context.Background(), held)
		if (err == nil) != (c.refusal == "") || (err != nil && !strings.Contains(err.Error(), c.refusal)) {
			t.Errorf("mask %v: %v", c.mask, err)
		}
	}
}

func TestNetlinkLeaseOutsideTheReportedSubnetsLeavesNoAddress(t *testing.T) {
	r := newHomeLAN(t, plan.Subnet)
	r.s.spec.LANs = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	lease := dhcp.Lease{Address: netip.MustParseAddr("10.1.2.3"), Subnet: netip.MustParsePrefix("10.1.2.0/24"), Router: netip.MustParseAddr("10.1.2.1")}
	var outside *plan.OutsideLANsError
	if err := r.s.applyLease(context.Background(), r.vx, lease); !errors.As(err, &outside) {
		t.Errorf("err %v", err)
	}
	if as, _ := r.h.AddrList(r.vx, netlink.FAMILY_V4); len(as) != 0 {
		t.Errorf("addresses %v", as)
	}
}

// A renumbered home LAN must not wait for the old lease to expire.
func TestRenewalOutsideTheReportedSubnetsLosesTheSessionAtOnce(t *testing.T) {
	s := &session{
		dhcp:  &dhcp.Client{Conn: &ackServer{mask: [4]byte{255, 255, 255, 0}}, MAC: make(net.HardwareAddr, 6)},
		spec:  daemon.Spec{LANs: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}},
		lease: dhcp.Lease{Address: netip.MustParseAddr("10.1.2.3"), Renew: time.Millisecond}, expires: time.Now().Add(time.Hour),
	}
	s.startRenewing()
	defer s.cancel()
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("still renewing")
	}
	if !strings.Contains(s.lost, "10.1.2.0/24") {
		t.Errorf("lost %q", s.lost)
	}
}
