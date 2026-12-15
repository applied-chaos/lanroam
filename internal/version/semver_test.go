package version_test

import (
	"testing"

	"github.com/applied-chaos/lanroam/internal/version"
)

func TestBare(t *testing.T) {
	for in, want := range map[string]string{"1.2.3": "1.2.3", "v1.2.3": "1.2.3", "1.2.3-rc1": "1.2.3-rc1", "dev": "0.0.0-dev", "": "0.0.0-dev"} {
		if got := version.Bare(in); got != want {
			t.Errorf("Bare(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.2.3", "1.2.3", 0}, {"1.2.3", "1.10.0", -1}, {"2.0.0", "1.99.99", 1}, {"v1.2.3", "1.2.3", 0}, {"1.2.3-rc1", "1.2.3", 0}, {"dev", "0.0.1", -1}} {
		if got := version.Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}
