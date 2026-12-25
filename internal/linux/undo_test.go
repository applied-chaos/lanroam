//go:build linux

package linux_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/linux"
)

// inNetns moves the test thread into a throwaway network namespace, where Undo's netlink handle will look.
func inNetns(t *testing.T) *netlink.Handle {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		if os.Getenv("LANROAM_NETLINK_TESTS") == "" {
			t.Skipf("needs CAP_SYS_ADMIN (set LANROAM_NETLINK_TESTS=1 to require): %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netns.Set(orig); _ = ns.Close(); _ = orig.Close(); runtime.UnlockOSThread() })
	h, err := netlink.NewHandle()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h
}

func TestNetlinkUndoRemovesOurLinkRepeatedlyAndLeavesForeignOnes(t *testing.T) {
	h := inNetns(t)
	b := &linux.Backend{}
	ours := journal.Op{Kind: "link", Args: map[string]string{"name": "lanroam0", "type": "wireguard"}}
	if err := h.LinkAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: "lanroam0"}, LinkType: "wireguard"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := b.Undo(context.Background(), ours); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.LinkByName("lanroam0"); err == nil {
		t.Fatal("link still there")
	}

	if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "lanroam0"}}); err != nil {
		t.Fatal(err)
	}
	if err := b.Undo(context.Background(), ours); err == nil {
		t.Fatal("deleted a device that is not a WireGuard link")
	}
	if _, err := h.LinkByName("lanroam0"); err != nil {
		t.Fatal("foreign device was removed")
	}
}

func TestNetlinkUndoRestoresShadowedRouteAndDropsPin(t *testing.T) {
	h := inNetns(t)
	b := &linux.Backend{}
	if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "d0"}}); err != nil {
		t.Fatal(err)
	}
	l, _ := h.LinkByName("d0")
	_ = h.LinkSetUp(l)
	restore := journal.Op{Kind: "shadow", Args: map[string]string{"dst": "10.9.0.0/24", "dev": "d0", "metric": "7", "scope": "253", "proto": "3"}}
	for range 2 {
		if err := b.Undo(context.Background(), restore); err != nil {
			t.Fatal(err)
		}
	}
	rs, _ := h.RouteList(l, netlink.FAMILY_V4)
	if len(rs) != 1 || rs[0].Dst.String() != "10.9.0.0/24" || rs[0].Priority != 7 {
		t.Fatalf("routes %+v", rs)
	}
	pin := journal.Op{Kind: "route", Args: map[string]string{"dst": "10.9.0.0/24", "dev": "d0", "scope": "253", "metric": "7"}}
	for range 2 {
		if err := b.Undo(context.Background(), pin); err != nil {
			t.Fatal(err)
		}
	}
	if rs, _ := h.RouteList(l, netlink.FAMILY_V4); len(rs) != 0 {
		t.Fatalf("pin not removed: %+v", rs)
	}
}

const ours = "# Managed by lanroam while connected; restored on down.\nnameserver 192.168.160.1\n"

func TestUndoLeavesAResolvConfThatOtherSoftwareWroteSince(t *testing.T) {
	dir := t.TempDir()
	path, backup := filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "backup")
	for _, existed := range []string{"true", "false"} {
		_ = os.WriteFile(path, []byte("nameserver 8.8.8.8\n"), 0o644)
		_ = os.WriteFile(backup, []byte("nameserver 9.9.9.9\n"), 0o600)
		op := journal.Op{Kind: "resolvconf", Args: map[string]string{"path": path, "backup": backup, "existed": existed}}
		if err := (&linux.Backend{}).Undo(context.Background(), op); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != "nameserver 8.8.8.8\n" {
			t.Fatalf("existed %s: a newer resolv.conf became %q", existed, got)
		}
	}
}

func TestUndoRestoresResolvConfOnceAndIgnoresAMissingBackup(t *testing.T) {
	dir := t.TempDir()
	path, backup := filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "backup")
	_ = os.WriteFile(path, []byte(ours), 0o644)
	_ = os.WriteFile(backup, []byte("nameserver 9.9.9.9\n"), 0o600)
	op := journal.Op{Kind: "resolvconf", Args: map[string]string{"path": path, "backup": backup}}
	b := &linux.Backend{}
	for range 2 {
		if err := b.Undo(context.Background(), op); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := os.ReadFile(path); string(got) != "nameserver 9.9.9.9\n" {
		t.Fatalf("resolv.conf %q", got)
	}
}

func TestUndoRejectsUnknownKinds(t *testing.T) {
	if err := (&linux.Backend{}).Undo(context.Background(), journal.Op{Kind: "mystery"}); err == nil {
		t.Fatal("silently dropped an unknown op")
	}
}

func TestUndoRemovesAResolvConfThatDidNotExist(t *testing.T) {
	dir := t.TempDir()
	path, backup := filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "backup")
	_ = os.WriteFile(path, []byte(ours), 0o644)
	op := journal.Op{Kind: "resolvconf", Args: map[string]string{"path": path, "backup": backup, "existed": "false"}}
	b := &linux.Backend{}
	for range 2 {
		if err := b.Undo(context.Background(), op); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("resolv.conf should be gone: %v", err)
	}
}

func TestUndoRejectsMalformedRouteOps(t *testing.T) {
	b := &linux.Backend{}
	for _, args := range []map[string]string{
		{"dst": "nonsense", "dev": "d0"},
		{"dst": "10.9.0.0/24"},
		{"dst": "10.9.0.0/24", "dev": "d0", "metric": "x"},
		{"dst": "10.9.0.0/24", "dev": "d0", "gw": "nope"},
	} {
		if err := b.Undo(context.Background(), journal.Op{Kind: "route", Args: args}); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	for _, args := range []map[string]string{{}, {"dst": "nonsense"}, {"dst": "10.0.0.0/8"}} {
		if err := b.Undo(context.Background(), journal.Op{Kind: "block6", Args: args}); err == nil {
			t.Errorf("accepted malformed block6 %v", args)
		}
	}
}

func TestNetlinkUndoRemovesBlock6RouteIdempotently(t *testing.T) {
	h := inNetns(t)
	lo, err := h.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	_, dst, _ := net.ParseCIDR("2000::/3")
	if err := h.RouteReplace(&netlink.Route{Family: netlink.FAMILY_V6, Dst: dst, Type: unix.RTN_UNREACHABLE}); err != nil {
		t.Fatal(err)
	}
	b := &linux.Backend{}
	op := journal.Op{Kind: "block6", Args: map[string]string{"dst": "2000::/3"}}
	for range 2 {
		if err := b.Undo(context.Background(), op); err != nil {
			t.Fatal(err)
		}
	}
	rs, _ := h.RouteList(nil, netlink.FAMILY_V6)
	for _, r := range rs {
		if r.Type == unix.RTN_UNREACHABLE && r.Dst != nil && r.Dst.String() == "2000::/3" {
			t.Fatalf("block6 route survived undo: %+v", r)
		}
	}
}
