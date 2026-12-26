package machineid

import (
	"runtime"
	"testing"
)

func TestDerive(t *testing.T) {
	id := derive("0123456789abcdef0123456789abcdef\n")
	if len(id) != 32 || id == "0123456789abcdef0123456789abcdef" {
		t.Fatalf("id %q", id)
	}
	if got := derive("{01234567-89AB-CDEF-0123-456789ABCDEF}"); got != id {
		t.Errorf("the same ID written another way gives %q, want %q", got, id)
	}
	if derive("1123456789abcdef0123456789abcdef") == id {
		t.Error("two machines share an ID")
	}
	for _, bad := range []string{"", "uninitialized", "0123", "00000000-0000-0000-0000-000000000000", "ffffffffffffffffffffffffffffffff"} {
		if got := derive(bad); got != "" {
			t.Errorf("derive(%q) = %q, want none", bad, got)
		}
	}
}

func TestGetIsStable(t *testing.T) {
	id := Get()
	if id == "" && (runtime.GOOS == "darwin" || runtime.GOOS == "windows") {
		t.Fatal("no ID on a system that always has one")
	}
	if Get() != id {
		t.Fatal("the ID changed")
	}
}
