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

func TestTableGroupsNetworksByAccountName(t *testing.T) {
	var b bytes.Buffer
	ns := []ipc.NetworkInfo{
		{Network: "Lab", Account: "Sam Roe", Mode: "full"},
		{Network: "Home", Account: "Pat Lee", Mode: "full"},
		{Network: "Work", Account: "Sam Roe", Mode: "full"},
		{Network: "Attic", Account: "Pat Lee", Mode: "full"},
	}
	if err := table(&b, ns); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Count(out, "Pat Lee") != 1 || strings.Count(out, "Sam Roe") != 1 {
		t.Fatalf("Account names not shown once each:\n%s", out)
	}
	lines := strings.Split(out, "\n")
	for i, want := range []string{"Attic", "Home", "Lab", "Work"} {
		if !strings.Contains(lines[i+1], want) {
			t.Errorf("row %d lacks %q in:\n%s", i+1, want, out)
		}
	}
	if !strings.HasPrefix(lines[1], "Pat Lee") || !strings.HasPrefix(lines[3], "Sam Roe") || !strings.HasPrefix(lines[0], "ACCOUNT") {
		t.Errorf("grouping wrong:\n%s", out)
	}
}

func TestTableHasNoAccountColumnForOneAccount(t *testing.T) {
	var b bytes.Buffer
	ns := []ipc.NetworkInfo{{Network: "Home", Account: "Pat Lee", Mode: "full"}, {Network: "Work", Account: "Pat Lee", Mode: "full"}}
	if err := table(&b, ns); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "ACCOUNT") || strings.Contains(b.String(), "Pat Lee") {
		t.Fatalf("one Account shown:\n%s", b.String())
	}
}

func TestTableKeepsAccountsApartThatShareAName(t *testing.T) {
	var b bytes.Buffer
	ns := []ipc.NetworkInfo{
		{Network: "Home", Account: "Pat", AccountID: "acc_bbbbbbbb", Mode: "full"},
		{Network: "Den", Account: "Pat", AccountID: "acc_aaaaaaaa", Mode: "full"},
		{Network: "Lab", Account: "Pat", AccountID: "acc_bbbbbbbb", Mode: "full"},
	}
	if err := table(&b, ns); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(b.String(), "\n")
	if strings.Count(b.String(), "Pat") != 2 || !strings.Contains(lines[1], "Den") || !strings.Contains(lines[2], "Home") || !strings.Contains(lines[3], "Lab") || strings.Contains(lines[3], "Pat") {
		t.Fatalf("groups merged or misordered:\n%s", b.String())
	}
}

func TestTableDistinguishesSuspendedAndSignedOut(t *testing.T) {
	var b bytes.Buffer
	ns := []ipc.NetworkInfo{
		{Network: "Home", Suspended: true, Mode: "full"},
		{Network: "Work", Revoked: true, Mode: "full"},
	}
	if err := table(&b, ns); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[1], "Home") || !strings.Contains(lines[1], "suspended") || strings.Contains(lines[1], "signed out") {
		t.Errorf("Home row: %q", lines[1])
	}
	if !strings.Contains(lines[2], "Work") || !strings.Contains(lines[2], "signed out") || strings.Contains(lines[2], "suspended") {
		t.Errorf("Work row: %q", lines[2])
	}
}
