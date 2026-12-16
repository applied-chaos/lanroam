package syncproto_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/applied-chaos/lanroam/internal/syncproto"
)

// The fixture is shared with Admin, whose copy also checks it against the spec types.
func TestStatusFixtureDecodesIntoWireType(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	var wire syncproto.Status
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.ListenPort != 51820 || len(wire.Peers) != 2 || wire.Peers[0].RxBytes != 2048 || wire.Peers[0].LastHandshake == nil || wire.Peers[1].LastHandshake != nil {
		t.Fatalf("wire: %+v", wire)
	}
	if len(wire.KEMPublicKey) < 1000 {
		t.Fatalf("kem_public_key not decoded: %q", wire.KEMPublicKey)
	}
	if wire.Peers[0].Endpoint != "198.51.100.7" || wire.Peers[1].Endpoint != "" {
		t.Fatalf("endpoint: %+v", wire.Peers)
	}
	if w := wire.Peers[0].Probe; w == nil || w.RttAvg != 12.25 || w.Sent != 5 || w.Lost != 1 || wire.Peers[1].Probe != nil {
		t.Fatalf("wire probe: %+v", wire.Peers)
	}
	again, _ := json.Marshal(wire)
	var back syncproto.Status
	if err := json.Unmarshal(again, &back); err != nil || back.Peers[0].TxBytes != 10 {
		t.Fatalf("round trip: %v %+v", err, back)
	}
}
