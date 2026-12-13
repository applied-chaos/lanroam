package syncproto_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/applied-chaos/lanroam/internal/api"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

// The status fixture is shared with the Client's tests; both Go types must read it identically.
func TestStatusFixtureDecodesIntoWireAndSpecTypes(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	var wire syncproto.Status
	var spec api.BridgeStatus
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	if wire.ListenPort != 51820 || len(wire.Peers) != 2 || wire.Peers[0].RxBytes != 2048 || wire.Peers[0].LastHandshake == nil || wire.Peers[1].LastHandshake != nil {
		t.Fatalf("wire: %+v", wire)
	}
	if spec.ListenPort != wire.ListenPort || len(spec.Peers) != 2 || spec.Peers[0].RxBytes != 2048 || spec.Peers[1].LastHandshake != nil {
		t.Fatalf("spec: %+v", spec)
	}
	if wire.Peers[0].Endpoint != "198.51.100.7" || wire.Peers[1].Endpoint != "" || spec.Peers[0].Endpoint == nil || *spec.Peers[0].Endpoint != "198.51.100.7" || spec.Peers[1].Endpoint != nil {
		t.Fatalf("endpoint: %+v %+v", wire.Peers, spec.Peers)
	}
	again, _ := json.Marshal(wire)
	var back api.BridgeStatus
	if err := json.Unmarshal(again, &back); err != nil || back.Peers[0].TxBytes != 10 {
		t.Fatalf("round trip: %v %+v", err, back)
	}
}
