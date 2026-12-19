package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

func TestTableLeadsWithTheHomeLANAddressAndShowsConnectProgress(t *testing.T) {
	at, _ := time.Parse(time.RFC3339, "2026-01-02T03:04:05Z")
	var b bytes.Buffer
	ns := []ipc.NetworkInfo{
		{Network: "Home", Address: "100.96.0.2", Connected: true, LANIPv4: "192.168.1.57", Mode: "full"},
		{Network: "Work", Address: "100.96.1.2", ConnectPhase: "waiting for the WireGuard handshake", Mode: "full"},
		{Network: "Lab", Address: "100.96.2.2", Reconnecting: true, Mode: "full", LastError: "no DHCP lease", NextAttempt: "2026-01-02T03:04:05Z"},
	}
	if err := table(&b, ns); err != nil {
		t.Fatal(err)
	}
	for _, d := range ns {
		details(&b, d)
	}
	out := b.String()
	for _, want := range []string{"LAN ADDRESS", "192.168.1.57", "connecting: waiting for the WireGuard handshake", "reconnecting", "Error        no DHCP lease", "Retry at     " + at.Local().Format(time.TimeOnly)} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "100.96") {
		t.Errorf("WireGuard address shown:\n%s", out)
	}
}
