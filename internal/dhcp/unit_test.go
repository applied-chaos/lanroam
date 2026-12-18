package dhcp

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// Listen opens an AF_PACKET socket; systemd fails it with EAFNOSUPPORT unless the unit allows the family.
func TestSystemdUnitAllowsPacketSockets(t *testing.T) {
	b, err := os.ReadFile("../../packaging/linux/lanroamd.service")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "RestrictAddressFamilies="); ok && !slices.Contains(strings.Fields(v), "AF_PACKET") {
			t.Fatalf("RestrictAddressFamilies=%s lacks AF_PACKET", strings.TrimSpace(v))
		}
	}
}
