package journal

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func open(t *testing.T, path string) *Journal {
	t.Helper()
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

// reopen is a daemon restart: the old process's file handle is gone.
func reopen(t *testing.T, j *Journal) *Journal {
	t.Helper()
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	return open(t, j.path)
}

func kinds(ops []Op) []string {
	var k []string
	for _, o := range ops {
		k = append(k, o.Kind)
	}
	return k
}

func TestPendingSurvivesReopenAndCompletedAreDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	j := open(t, path)
	a, _ := j.Record(Op{Kind: "route", Network: "n1"})
	_, _ = j.Record(Op{Kind: "dns", Network: "n1"})
	if err := j.Complete(a); err != nil {
		t.Fatal(err)
	}

	got := reopen(t, j).Pending()
	if !reflect.DeepEqual(kinds(got), []string{"dns"}) {
		t.Fatalf("pending = %v", kinds(got))
	}
}

func TestTornTrailingLineIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	j := open(t, path)
	_, _ = j.Record(Op{Kind: "route"})
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"op":{"kind":"dn`)
	_ = f.Close()

	j2 := reopen(t, j)
	if n := len(j2.Pending()); n != 1 {
		t.Fatalf("pending = %d", n)
	}
	if _, err := j2.Record(Op{Kind: "dns"}); err != nil {
		t.Fatal(err)
	}
	if n := len(reopen(t, j2).Pending()); n != 2 {
		t.Fatalf("after record, pending = %d", n)
	}
}

func TestReplayUndoesNewestFirstPastFailuresAndRetriesThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	j := open(t, path)
	_, _ = j.Record(Op{Kind: "iface"})
	_, _ = j.Record(Op{Kind: "route"})
	_, _ = j.Record(Op{Kind: "dns"})

	var order []string
	fail := true
	err := j.Replay(func(o Op) error {
		if o.Kind == "route" && fail {
			return os.ErrPermission
		}
		order = append(order, o.Kind)
		return nil
	})
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "route") {
		t.Fatalf("the error does not name what failed: %v", err)
	}
	if !reflect.DeepEqual(order, []string{"dns", "iface"}) {
		t.Fatalf("order = %v", order)
	}

	fail = false
	order = nil
	j = reopen(t, j)
	if err := j.Replay(func(o Op) error { order = append(order, o.Kind); return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"route"}) {
		t.Fatalf("order = %v", order)
	}
	if len(j.Pending()) != 0 {
		t.Fatal("pending after replay")
	}
}

func TestReplayUndoesWhatBlocksTrafficFirst(t *testing.T) {
	j := open(t, filepath.Join(t.TempDir(), "journal"))
	_, _ = j.Record(Op{Kind: "iface"})
	_, _ = j.Record(Op{Kind: "filter", Blocks: true})
	_, _ = j.Record(Op{Kind: "dns"})
	var order []string
	if err := j.Replay(func(o Op) error { order = append(order, o.Kind); return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"filter", "dns", "iface"}) {
		t.Fatalf("order = %v", order)
	}
}

func TestPendingForNetwork(t *testing.T) {
	j := open(t, filepath.Join(t.TempDir(), "journal"))
	_, _ = j.Record(Op{Kind: "a", Network: "n1"})
	_, _ = j.Record(Op{Kind: "b", Network: "n2"})
	if got := kinds(j.PendingFor("n2")); !reflect.DeepEqual(got, []string{"b"}) {
		t.Fatal(got)
	}
}

func TestCorruptLineBeforeValidOpsFailsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	good := `{"op":{"id":1,"kind":"route"}}` + "\n"
	if err := os.WriteFile(path, []byte(good+"garbage\n"+`{"op":{"id":2,"kind":"dns"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("want error: skipping the bad line would lose the dns op")
	}
}

func TestRenameMovesPendingOpsToTheNewNetworkDurably(t *testing.T) {
	j := open(t, filepath.Join(t.TempDir(), "j"))
	_, _ = j.Record(Op{Kind: "a", Network: "n1"})
	_, _ = j.Record(Op{Kind: "b", Network: "n2"})
	for range 2 {
		if err := j.Rename("n1", "net_x"); err != nil {
			t.Fatal(err)
		}
	}
	j2 := reopen(t, j)
	if got := j2.PendingFor("net_x"); len(got) != 1 || got[0].Kind != "a" {
		t.Fatalf("%+v", j2.Pending())
	}
	if len(j2.PendingFor("n1")) != 0 || len(j2.PendingFor("n2")) != 1 {
		t.Fatalf("%+v", j2.Pending())
	}
	if _, err := j2.Record(Op{Kind: "c"}); err != nil {
		t.Fatal(err)
	}
}

// blockReplace makes replacing path fail until the returned func is called.
func blockReplace(t *testing.T, path string) func() {
	t.Helper()
	if runtime.GOOS == "windows" {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return func() { _ = f.Close() }
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	return func() { _ = os.Chmod(dir, 0o700) }
}

func TestFailedRewriteKeepsTheJournalUsable(t *testing.T) {
	j := open(t, filepath.Join(t.TempDir(), "journal"))
	_, _ = j.Record(Op{Kind: "a", Network: "n1"})

	release := blockReplace(t, j.path)
	err := j.Rename("n1", "net_x")
	if err == nil {
		release()
		t.Fatal("want error")
	}
	_, err = j.Record(Op{Kind: "b", Network: "n1"})
	release()
	if err != nil {
		t.Fatalf("record after a failed rewrite: %v", err)
	}

	if got := kinds(reopen(t, j).PendingFor("n1")); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("pending = %v", got)
	}
}

func TestRecordAfterCloseFailsAndCloseIsIdempotent(t *testing.T) {
	j := open(t, filepath.Join(t.TempDir(), "journal"))
	for range 2 {
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := j.Record(Op{Kind: "a"}); !errors.Is(err, errNotOpen) {
		t.Fatalf("err = %v: the op was not saved", err)
	}
}

func TestRecordFailsWhenTheJournalCannotBeReopened(t *testing.T) {
	j := open(t, filepath.Join(t.TempDir(), "journal"))
	_, _ = j.Record(Op{Kind: "a", Network: "n1"})
	j.path = filepath.Join(t.TempDir(), "gone", "journal")
	if err := j.Rename("n1", "net_x"); err == nil {
		t.Fatal("want error")
	}
	if _, err := j.Record(Op{Kind: "b"}); !errors.Is(err, errNotOpen) {
		t.Fatalf("err = %v: the op was not saved", err)
	}
	if got := kinds(j.Pending()); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("pending = %v", got)
	}
}

func TestRenameAfterCloseFailsAndLeavesTheFileClosed(t *testing.T) {
	j := open(t, filepath.Join(t.TempDir(), "journal"))
	_, _ = j.Record(Op{Kind: "a", Network: "n1"})
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Rename("n1", "net_x"); !errors.Is(err, errNotOpen) {
		t.Fatalf("err = %v", err)
	}
	if _, err := j.Record(Op{Kind: "b"}); !errors.Is(err, errNotOpen) {
		t.Fatalf("the rename opened the journal again: %v", err)
	}
	if got := kinds(reopen(t, j).PendingFor("n1")); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("pending = %v", got)
	}
}
