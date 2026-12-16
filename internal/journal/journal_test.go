package journal

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func open(t *testing.T, path string) *Journal {
	t.Helper()
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return j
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

	got := open(t, path).Pending()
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

	j2 := open(t, path)
	if n := len(j2.Pending()); n != 1 {
		t.Fatalf("pending = %d", n)
	}
	if _, err := j2.Record(Op{Kind: "dns"}); err != nil {
		t.Fatal(err)
	}
	if n := len(open(t, path).Pending()); n != 2 {
		t.Fatalf("after record, pending = %d", n)
	}
}

func TestReplayUndoesNewestFirstAndRetriesFailures(t *testing.T) {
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
	if !reflect.DeepEqual(order, []string{"dns"}) {
		t.Fatalf("order = %v", order)
	}

	fail = false
	order = nil
	j = open(t, path)
	if err := j.Replay(func(o Op) error { order = append(order, o.Kind); return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"route", "iface"}) {
		t.Fatalf("order = %v", order)
	}
	if len(j.Pending()) != 0 {
		t.Fatal("pending after replay")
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
	p := filepath.Join(t.TempDir(), "j")
	j, _ := Open(p)
	_, _ = j.Record(Op{Kind: "a", Network: "n1"})
	_, _ = j.Record(Op{Kind: "b", Network: "n2"})
	for range 2 {
		if err := j.Rename("n1", "net_x"); err != nil {
			t.Fatal(err)
		}
	}
	j2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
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
