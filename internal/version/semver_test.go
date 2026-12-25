package version_test

import (
	"testing"

	"github.com/applied-chaos/lanroam/internal/version"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.2.3", "1.2.3", 0}, {"1.2.3", "1.10.0", -1}, {"2.0.0", "1.99.99", 1}, {"v1.2.3", "1.2.3", 0}, {"1.2.3-rc1", "1.2.3", -1}, {"1.2.3", "1.2.3-rc.1", 1}, {"1.2.3-rc.2", "1.2.3-rc.10", -1}, {"1.2.3-rc.1", "1.2.3-rc.1", 0}, {"1.2.3-1", "1.2.3-rc", -1}, {"1.2.3-rc", "1.2.3-rc.1", -1}, {"dev", "0.0.1", -1}} {
		if got := version.Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}
