package vxlan_test

import (
	"testing"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

func TestMACIsStableLocallyAdministeredUnicast(t *testing.T) {
	m := vxlan.MAC("dev-1")
	if m.String() != "ae:aa:d9:2b:f7:0f" {
		t.Fatalf("MAC changed: %s", m)
	}
	if vxlan.MAC("dev-1").String() != m.String() || vxlan.MAC("dev-2").String() == m.String() {
		t.Fatal("not deterministic per seed")
	}
	for _, seed := range []string{"", "dev-2", "a", "b", "c"} {
		if b := vxlan.MAC(seed)[0]; b&0x02 == 0 || b&0x01 != 0 {
			t.Errorf("%q: first octet %02x not locally administered unicast", seed, b)
		}
	}
}
