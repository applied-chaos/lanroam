//go:build linux

package linux

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const leaseTimeout = 3 * time.Second

// withdrawn reports a DHCP route that the interface's current lease no longer offers. The network may have changed its
// routes since r was removed. Without a lease to read, r counts as current.
func withdrawn(ctx context.Context, r routeOp) bool {
	if r.protocol != unix.RTPROT_DHCP {
		return false
	}
	lease := currentLease(ctx, r.dev)
	return lease != "" && !offers(lease, r.dst)
}

// offers also finds a server the lease names, as systemd-networkd adds a route to each.
func offers(lease string, dst netip.Prefix) bool {
	words := strings.FieldsFunc(lease, func(c rune) bool { return strings.ContainsRune(" \t\n,='\"", c) })
	return slices.Contains(words, dst.String()) || dst.IsSingleIP() && slices.Contains(words, dst.Addr().String())
}

// currentLease is the lease of dev as text, from whichever DHCP client runs it.
func currentLease(ctx context.Context, dev string) string {
	if i, err := net.InterfaceByName(dev); err == nil {
		if b, err := os.ReadFile(filepath.Join("/run/systemd/netif/leases", strconv.Itoa(i.Index))); err == nil {
			return string(b)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, leaseTimeout)
	defer cancel()
	for _, c := range [][]string{{"nmcli", "-g", "DHCP4", "device", "show", dev}, {"dhcpcd", "-4", "-U", dev}} {
		if out, err := exec.CommandContext(ctx, c[0], c[1:]...).Output(); err == nil && strings.Contains(string(out), "ip_address") {
			return string(out)
		}
	}
	return ""
}
