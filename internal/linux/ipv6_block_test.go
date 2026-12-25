package linux

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

type fakeIPv6Table struct {
	j              *journal.Journal
	lanRouter      netip.Addr
	pinnedEndpoint netip.Addr
	defaults       map[netip.Prefix]netip.Addr
	blocks         map[netip.Prefix]bool
	opsLog         []string
	failBlock      bool
	failRouter     bool
	filtered       bool
}

func newFakeIPv6Table(t *testing.T) *fakeIPv6Table {
	t.Helper()
	j, err := journal.Open(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return &fakeIPv6Table{
		j:        j,
		defaults: map[netip.Prefix]netip.Addr{},
		blocks:   map[netip.Prefix]bool{},
	}
}

func (f *fakeIPv6Table) LANRouter() netip.Addr { return f.lanRouter }

func (f *fakeIPv6Table) ReplaceDefault(dst netip.Prefix, router netip.Addr) (uint64, error) {
	if f.failRouter {
		return 0, errFake
	}
	id, err := f.j.Record(journal.Op{Kind: "route", Network: "n1", Args: map[string]string{"dst": dst.String(), "gw": router.String()}})
	if err != nil {
		return 0, err
	}
	f.defaults[dst] = router
	f.opsLog = append(f.opsLog, "default+ "+dst.String()+" "+router.String())
	return id, nil
}

func (f *fakeIPv6Table) DeleteDefault(dst netip.Prefix, router netip.Addr, id uint64) error {
	delete(f.defaults, dst)
	f.opsLog = append(f.opsLog, "default- "+dst.String()+" "+router.String())
	if id != 0 {
		return f.j.Complete(id)
	}
	return nil
}

func (f *fakeIPv6Table) AddBlock(dst netip.Prefix) (uint64, error) {
	id, err := f.j.Record(journal.Op{Kind: kindBlock6, Network: "n1", Args: map[string]string{"dst": dst.String()}})
	if err != nil {
		return 0, err
	}
	if f.failBlock {
		return 0, errFake
	}
	f.blocks[dst] = true
	f.opsLog = append(f.opsLog, "block+ "+dst.String())
	return id, nil
}

func (f *fakeIPv6Table) RemoveBlock(dst netip.Prefix, id uint64) error {
	delete(f.blocks, dst)
	f.opsLog = append(f.opsLog, "block- "+dst.String())
	if id != 0 {
		return f.j.Complete(id)
	}
	return nil
}

func (f *fakeIPv6Table) KeepFilter(id filterJournalID) (filterJournalID, error) {
	if id == filterNotRecorded {
		recorded, err := f.j.Record(journal.Op{Kind: "filter6", Network: "n1"})
		if err != nil {
			return filterNotRecorded, err
		}
		id = filterJournalID(recorded)
	}
	f.filtered = true
	return id, nil
}

func (f *fakeIPv6Table) RemoveFilter(id filterJournalID) error {
	f.filtered = false
	return f.j.Complete(uint64(id))
}

func (f *fakeIPv6Table) lookup(addr netip.Addr) string {
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return "exempt"
	}
	if f.pinnedEndpoint.IsValid() && addr == f.pinnedEndpoint {
		return "pin"
	}
	for p := range f.blocks {
		if p.Contains(addr) {
			return "unreachable"
		}
	}
	for p, gw := range f.defaults {
		if p.Contains(addr) {
			return "lan:" + gw.String()
		}
	}
	return "physical"
}

var errFake = &fakeErr{}

type fakeErr struct{}

func (*fakeErr) Error() string { return "fake netlink error" }

func TestFullIPv6BlockVsAllowAndSubnet(t *testing.T) {
	t.Run("full block without home IPv6 blocks global NAT64 and ULA but exempts endpoint and link-local", func(t *testing.T) {
		f := newFakeIPv6Table(t)
		f.pinnedEndpoint = netip.MustParseAddr("2001:db8:113::1")
		c := newFullIPv6(plan.Full, plan.BlockIPv6)
		if err := c.sync(f); err != nil {
			t.Fatal(err)
		}

		if len(f.blocks) != len(plan.IPv6BlockPrefixes) || !f.filtered {
			t.Fatalf("blocks=%v filtered=%v", f.blocks, f.filtered)
		}
		if got := f.lookup(netip.MustParseAddr("2606:4700:4700::1111")); got != "unreachable" {
			t.Errorf("global IPv6: %s", got)
		}
		if got := f.lookup(netip.MustParseAddr("64:ff9b::192.0.2.1")); got != "unreachable" {
			t.Errorf("NAT64 IPv6: %s", got)
		}
		if got := f.lookup(netip.MustParseAddr("fd12::1")); got != "unreachable" {
			t.Errorf("ULA IPv6: %s", got)
		}
		if got := f.lookup(f.pinnedEndpoint); got != "pin" {
			t.Errorf("IPv6 tunnel endpoint not exempt: %s", got)
		}
		for _, exempt := range []string{"fe80::1", "ff02::1", "::1"} {
			if got := f.lookup(netip.MustParseAddr(exempt)); got != "exempt" {
				t.Errorf("%s not exempt: %s", exempt, got)
			}
		}

		if err := f.j.Replay(func(op journal.Op) error {
			if op.Kind != kindBlock6 {
				return nil
			}
			p, err := decodeBlock6(op.Args)
			if err != nil {
				return err
			}
			delete(f.blocks, p)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if len(f.blocks) != 0 || len(f.j.Pending()) != 0 {
			t.Fatalf("crash replay left blocks=%v pending=%v", f.blocks, f.j.Pending())
		}
	})

	t.Run("full allow and subnet mode install no blocks", func(t *testing.T) {
		for name, tc := range map[string]struct {
			mode   plan.Mode
			policy plan.LocalIPv6
		}{
			"full allow":   {plan.Full, plan.AllowIPv6},
			"subnet block": {plan.Subnet, plan.BlockIPv6},
		} {
			t.Run(name, func(t *testing.T) {
				f := newFakeIPv6Table(t)
				c := newFullIPv6(tc.mode, tc.policy)
				if err := c.sync(f); err != nil {
					t.Fatal(err)
				}
				if len(f.blocks) != 0 || f.filtered || len(f.j.Pending()) != 0 {
					t.Fatalf("unexpected blocks=%v filtered=%v pending=%v", f.blocks, f.filtered, f.j.Pending())
				}
			})
		}
	})
}

func TestFullIPv6TransitionsWhenHomeIPv6AppearsAndDisappears(t *testing.T) {
	f := newFakeIPv6Table(t)
	c := newFullIPv6(plan.Full, plan.BlockIPv6)

	if err := c.sync(f); err != nil {
		t.Fatal(err)
	}
	if len(f.blocks) != len(plan.IPv6BlockPrefixes) {
		t.Fatalf("initial blocks=%v", f.blocks)
	}

	f.opsLog = nil
	f.lanRouter = netip.MustParseAddr("fe80::1")
	if err := c.sync(f); err != nil {
		t.Fatal(err)
	}
	if len(f.blocks) != 0 || len(f.defaults) != 2 || c.router != f.lanRouter || !f.filtered {
		t.Fatalf("after appear: blocks=%v defaults=%v router=%v filtered=%v", f.blocks, f.defaults, c.router, f.filtered)
	}
	if di, bi := slices.Index(f.opsLog, "default+ ::/1 fe80::1"), slices.Index(f.opsLog, "block- 2000::/3"); di < 0 || bi < 0 || di > bi {
		t.Fatalf("home defaults must install before block removal: %v", f.opsLog)
	}
	for _, op := range f.j.Pending() {
		if op.Kind == kindBlock6 {
			t.Fatalf("stale block6 op left in journal: %+v", op)
		}
	}

	f.opsLog = nil
	f.lanRouter = netip.Addr{}
	if err := c.sync(f); err != nil {
		t.Fatal(err)
	}
	if len(f.blocks) != len(plan.IPv6BlockPrefixes) || len(f.defaults) != 0 || c.router.IsValid() {
		t.Fatalf("after disappear: blocks=%v defaults=%v router=%v", f.blocks, f.defaults, c.router)
	}
	if bi, di := slices.Index(f.opsLog, "block+ 2000::/3"), slices.Index(f.opsLog, "default- ::/1 fe80::1"); bi < 0 || di < 0 || bi > di {
		t.Fatalf("block must install before removing home defaults: %v", f.opsLog)
	}
}

func TestFullIPv6AllowRemovesStaleHomeDefaultsWithoutBlocking(t *testing.T) {
	f := newFakeIPv6Table(t)
	f.lanRouter = netip.MustParseAddr("fe80::1")
	c := newFullIPv6(plan.Full, plan.AllowIPv6)
	if err := c.sync(f); err != nil {
		t.Fatal(err)
	}
	if len(f.defaults) != 2 || len(f.blocks) != 0 || !f.filtered {
		t.Fatalf("defaults=%v blocks=%v filtered=%v", f.defaults, f.blocks, f.filtered)
	}
	f.lanRouter = netip.Addr{}
	if err := c.sync(f); err != nil {
		t.Fatal(err)
	}
	if len(f.defaults) != 0 || len(f.blocks) != 0 || c.router.IsValid() || f.filtered || len(f.j.Pending()) != 0 {
		t.Fatalf("after disappear in allow mode: defaults=%v blocks=%v router=%v filtered=%v pending=%v", f.defaults, f.blocks, c.router, f.filtered, f.j.Pending())
	}
}

func TestDecodeBlock6RejectsMalformedArgs(t *testing.T) {
	for _, args := range []map[string]string{nil, {"dst": ""}, {"dst": "not-a-prefix"}, {"dst": "10.0.0.0/8"}} {
		if _, err := decodeBlock6(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if p, err := decodeBlock6(map[string]string{"dst": "2000::/3"}); err != nil || p != netip.MustParsePrefix("2000::/3") {
		t.Fatalf("got %v %v", p, err)
	}
}
