package plan_test

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// fakeIPv6Table plays an operating system over a real journal. failing holds the changes it refuses, and what it logs.
type fakeIPv6Table struct {
	t        *testing.T
	j        *journal.Journal
	defaults map[netip.Prefix]netip.Addr
	blocks   map[netip.Prefix]bool
	filtered bool
	log      []string
	failing  map[string]bool
}

func newFakeIPv6Table(t *testing.T) *fakeIPv6Table {
	t.Helper()
	j, err := journal.Open(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return &fakeIPv6Table{t: t, j: j, defaults: map[netip.Prefix]netip.Addr{}, blocks: map[netip.Prefix]bool{}, failing: map[string]bool{}}
}

var errRefused = errors.New("refused")

func (f *fakeIPv6Table) do(change string) error {
	if f.failing[change] {
		return errRefused
	}
	f.log = append(f.log, change)
	return nil
}

func (f *fakeIPv6Table) record(kind, detail string) uint64 {
	f.t.Helper()
	id, err := f.j.Record(journal.Op{Kind: kind, Network: "n1", Args: map[string]string{"detail": detail}})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fakeIPv6Table) ReplaceDefault(dst netip.Prefix, old, router netip.Addr) (uint64, error) {
	if old != f.defaults[dst] {
		f.t.Errorf("replacing %s via %v, which goes via %v", dst, old, f.defaults[dst])
	}
	id := f.record("route", dst.String()+" "+router.String())
	if err := f.do("default+ " + dst.String() + " " + router.String()); err != nil {
		return id, err
	}
	f.defaults[dst] = router
	return id, nil
}

func (f *fakeIPv6Table) DeleteDefault(dst netip.Prefix, router netip.Addr) error {
	if f.defaults[dst] != router {
		f.t.Errorf("deleting %s via %s, which goes via %s", dst, router, f.defaults[dst])
	}
	if err := f.do("default- " + dst.String()); err != nil {
		return err
	}
	delete(f.defaults, dst)
	return nil
}

func (f *fakeIPv6Table) AddBlock(dst netip.Prefix) (uint64, error) {
	id := f.record("block", dst.String())
	if err := f.do("block+ " + dst.String()); err != nil {
		return id, err
	}
	f.blocks[dst] = true
	return id, nil
}

func (f *fakeIPv6Table) RemoveBlock(dst netip.Prefix) error {
	if err := f.do("block- " + dst.String()); err != nil {
		return err
	}
	delete(f.blocks, dst)
	return nil
}

func (f *fakeIPv6Table) KeepFilter(id uint64) (uint64, error) {
	if id == 0 {
		id = f.record("filter", "")
	}
	if err := f.do("filter+"); err != nil {
		return id, err
	}
	f.filtered = true
	return id, nil
}

func (f *fakeIPv6Table) RemoveFilter() error {
	if err := f.do("filter-"); err != nil {
		return err
	}
	f.filtered = false
	return nil
}

func (f *fakeIPv6Table) Complete(id uint64) error {
	if f.failing["complete"] {
		return errRefused
	}
	return f.j.Complete(id)
}

// follow calls Follow and checks that the journal holds one entry for each change in place, and no other.
func (f *fakeIPv6Table) follow(c *plan.FullIPv6, router netip.Addr) (filter, rest error) {
	f.t.Helper()
	filter, rest = c.Follow(f, router)
	f.checkJournal()
	return filter, rest
}

func (f *fakeIPv6Table) checkJournal() {
	f.t.Helper()
	var got, want []string
	for _, op := range f.j.Pending() {
		got = append(got, op.Kind+" "+op.Args["detail"])
	}
	for dst, router := range f.defaults {
		want = append(want, "route "+dst.String()+" "+router.String())
	}
	for dst := range f.blocks {
		want = append(want, "block "+dst.String())
	}
	if f.filtered {
		want = append(want, "filter ")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		f.t.Fatalf("the journal holds %q, but %q is in place", got, want)
	}
}

func (f *fakeIPv6Table) is(want string) {
	f.t.Helper()
	var got []string
	for dst, router := range f.defaults {
		got = append(got, dst.String()+">"+router.String())
	}
	slices.Sort(got)
	if len(f.blocks) == len(plan.IPv6BlockPrefixes) {
		got = append(got, "blocked")
	} else if len(f.blocks) > 0 {
		got = append(got, fmt.Sprintf("%d blocks", len(f.blocks)))
	}
	if f.filtered {
		got = append(got, "filtered")
	}
	if s := strings.Join(got, " "); s != want {
		f.t.Fatalf("IPv6 is %q, want %q", s, want)
	}
}

func (f *fakeIPv6Table) before(first, second string) {
	f.t.Helper()
	if i, j := slices.Index(f.log, first), slices.Index(f.log, second); i < 0 || j < 0 || i > j {
		f.t.Fatalf("%q must come before %q: %v", first, second, f.log)
	}
}

var (
	routerA, routerB, noRouter = netip.MustParseAddr("fe80::a"), netip.MustParseAddr("fe80::b"), netip.Addr{}
)

func mustFollow(t *testing.T, f *fakeIPv6Table, c *plan.FullIPv6, router netip.Addr) {
	t.Helper()
	if filter, rest := f.follow(c, router); filter != nil || rest != nil {
		t.Fatalf("filter %v, rest %v", filter, rest)
	}
}

func TestFullIPv6FollowsTheHomeRouter(t *testing.T) {
	for local, without := range map[plan.LocalIPv6]string{plan.BlockIPv6: "blocked filtered", "": "blocked filtered", plan.AllowIPv6: ""} {
		t.Run("local "+string(local), func(t *testing.T) {
			f, c := newFakeIPv6Table(t), &plan.FullIPv6{Local: local}
			mustFollow(t, f, c, noRouter)
			f.is(without)
			f.log = nil
			mustFollow(t, f, c, routerA)
			f.is("8000::/1>fe80::a ::/1>fe80::a filtered")
			f.before("filter+", "default+ ::/1 fe80::a")
			if local != plan.AllowIPv6 {
				f.before("default+ 8000::/1 fe80::a", "block- 2000::/3")
			}
			mustFollow(t, f, c, routerB)
			f.is("8000::/1>fe80::b ::/1>fe80::b filtered")
			if c.Router() != routerB {
				t.Fatalf("router %v", c.Router())
			}
			f.log = nil
			mustFollow(t, f, c, noRouter)
			f.is(without)
			if local == plan.AllowIPv6 {
				f.before("default- 8000::/1", "filter-")
			} else {
				f.before("block+ 2000::/3", "default- ::/1")
			}
			if c.Router().IsValid() {
				t.Fatalf("router %v", c.Router())
			}
		})
	}
}

func TestFullIPv6RecoversFromAHalfDoneChangeOfRouter(t *testing.T) {
	half := "8000::/1>fe80::a ::/1>fe80::b filtered"
	for next, want := range map[netip.Addr]string{
		routerB:  "8000::/1>fe80::b ::/1>fe80::b filtered",
		routerA:  "8000::/1>fe80::a ::/1>fe80::a filtered",
		noRouter: "blocked filtered",
	} {
		t.Run("then "+next.String(), func(t *testing.T) {
			f, c := newFakeIPv6Table(t), &plan.FullIPv6{Local: plan.BlockIPv6}
			mustFollow(t, f, c, routerA)
			f.failing["default+ 8000::/1 fe80::b"] = true
			for range 3 {
				if filter, rest := f.follow(c, routerB); filter != nil || !errors.Is(rest, errRefused) {
					t.Fatalf("filter %v, rest %v", filter, rest)
				}
				f.is(half)
			}
			clear(f.failing)
			mustFollow(t, f, c, next)
			f.is(want)
		})
	}
}

func TestFullIPv6StaysBlockedUntilEveryRouteHomeIsIn(t *testing.T) {
	f, c := newFakeIPv6Table(t), &plan.FullIPv6{}
	mustFollow(t, f, c, noRouter)
	f.failing["default+ 8000::/1 fe80::a"] = true
	if _, rest := f.follow(c, routerA); rest == nil || c.Router().IsValid() {
		t.Fatalf("rest %v, router %v", rest, c.Router())
	}
	f.is("::/1>fe80::a blocked filtered")
	mustFollow(t, f, c, noRouter) // the router left before the other route went in
	f.is("blocked filtered")
}

func TestFullIPv6RetriesWhatTheSystemRefused(t *testing.T) {
	f, c := newFakeIPv6Table(t), &plan.FullIPv6{}
	f.failing["block+ 64:ff9b::/96"] = true
	for range 3 {
		if filter, rest := f.follow(c, noRouter); filter != nil || rest == nil {
			t.Fatalf("filter %v, rest %v", filter, rest)
		}
		f.is("2 blocks filtered")
	}
	clear(f.failing)
	mustFollow(t, f, c, noRouter)
	f.is("blocked filtered")

	f.failing["block- fc00::/7"] = true
	if _, rest := f.follow(c, routerA); rest == nil {
		t.Fatal("a block that stays is not reported")
	}
	f.is("8000::/1>fe80::a ::/1>fe80::a 1 blocks filtered")
	clear(f.failing)
	mustFollow(t, f, c, routerA)

	f.failing["default- ::/1"] = true
	if _, rest := f.follow(c, noRouter); rest == nil || c.Router() != routerA {
		t.Fatalf("rest %v, router %v", rest, c.Router())
	}
	f.is("::/1>fe80::a blocked filtered")
	clear(f.failing)
	mustFollow(t, f, c, noRouter)
	f.is("blocked filtered")
}

func TestFullIPv6CompletesJournalEntriesLaterWhenTheJournalFails(t *testing.T) {
	f, c := newFakeIPv6Table(t), &plan.FullIPv6{}
	mustFollow(t, f, c, routerA)
	f.failing["complete"] = true
	if _, rest := c.Follow(f, routerB); !errors.Is(rest, errRefused) {
		t.Fatalf("rest %v", rest)
	}
	f.is("8000::/1>fe80::b ::/1>fe80::b filtered")
	clear(f.failing)
	mustFollow(t, f, c, routerB)
}

func TestFullIPv6FailsOnlyWithoutAFilterItNeeds(t *testing.T) {
	for name, tc := range map[string]struct {
		local  plan.LocalIPv6
		router netip.Addr
		needed bool
	}{
		"block":                {plan.BlockIPv6, noRouter, true},
		"block with home IPv6": {plan.BlockIPv6, routerA, true},
		"allow with home IPv6": {plan.AllowIPv6, routerA, true},
		"allow":                {plan.AllowIPv6, noRouter, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIPv6Table(t)
			f.failing["filter+"] = true
			if filter, _ := (&plan.FullIPv6{Local: tc.local}).Follow(f, tc.router); (filter != nil) != tc.needed {
				t.Fatalf("got %v, want an error %v", filter, tc.needed)
			}
		})
	}
	f, c := newFakeIPv6Table(t), &plan.FullIPv6{Local: plan.AllowIPv6}
	mustFollow(t, f, c, routerA)
	f.failing["filter-"] = true
	if filter, rest := f.follow(c, noRouter); filter != nil || rest == nil || !f.filtered {
		t.Fatalf("a filter that stays too long: filter %v, rest %v", filter, rest)
	}
	clear(f.failing)
	mustFollow(t, f, c, noRouter)
	f.is("")
}

func TestFullIPv6HoldsWhileTheRouterIsUnknown(t *testing.T) {
	hold := func(f *fakeIPv6Table, c *plan.FullIPv6) {
		t.Helper()
		if filter, rest := c.Hold(f); filter != nil || rest != nil {
			t.Fatalf("filter %v, rest %v", filter, rest)
		}
		f.checkJournal()
	}
	for local, before := range map[plan.LocalIPv6]string{plan.BlockIPv6: "blocked filtered", plan.AllowIPv6: "filtered"} {
		f, c := newFakeIPv6Table(t), &plan.FullIPv6{Local: local}
		hold(f, c)
		f.is(before)
		mustFollow(t, f, c, routerA)
		hold(f, c)
		f.is("8000::/1>fe80::a ::/1>fe80::a filtered")
		if f.filtered = false; c.Router() != routerA {
			t.Fatalf("router %v", c.Router())
		}
		hold(f, c) // repairs a filter that went missing
		f.is("8000::/1>fe80::a ::/1>fe80::a filtered")
	}
	f, c := newFakeIPv6Table(t), &plan.FullIPv6{Local: plan.AllowIPv6}
	mustFollow(t, f, c, noRouter)
	hold(f, c)
	f.is("") // the user's choice, and the home LAN was last seen without IPv6
}
