//go:build linux

package linux

import (
	"net/netip"
	"testing"
)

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
