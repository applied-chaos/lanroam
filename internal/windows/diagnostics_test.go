package windows

import (
	"errors"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

type adapterOnly struct {
	System
	a   Adapter
	err error
}

func (s adapterOnly) Adapter() (Adapter, error) { return s.a, s.err }

func TestNetworkDriverSaysWhetherTheVersionIsTested(t *testing.T) {
	var _ daemon.DriverReporter = (*Backend)(nil)
	for _, tc := range []struct {
		sys    adapterOnly
		tested bool
	}{
		{adapterOnly{a: Adapter{Driver: testedDriver}}, true},
		{adapterOnly{a: Adapter{Driver: "9.26.0.0"}}, false},
		{adapterOnly{a: Adapter{}}, false},
		{adapterOnly{err: ErrNoAdapter}, false},
	} {
		v, tested, err := (&Backend{System: tc.sys}).NetworkDriver()
		if v != tc.sys.a.Driver || tested != tc.tested || !errors.Is(err, tc.sys.err) {
			t.Errorf("%+v: %q %v %v", tc.sys.a, v, tested, err)
		}
	}
}
