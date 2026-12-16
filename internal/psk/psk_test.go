package psk_test

import (
	"testing"

	"github.com/applied-chaos/lanroam/internal/psk"
)

func TestBothSidesDeriveTheSameKey(t *testing.T) {
	priv, pub, err := psk.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := psk.PublicKey(priv); got != pub {
		t.Fatal("public key does not follow from the private key")
	}
	dev, br := [32]byte{1}, [32]byte{2}
	ct, want, err := psk.Encapsulate(pub, psk.Peers{Device: dev, Bridge: br})
	if err != nil {
		t.Fatal(err)
	}
	if !psk.ValidCiphertext(ct) {
		t.Fatal("ciphertext has the wrong size")
	}
	got, err := psk.Decapsulate(priv, ct, psk.Peers{Device: dev, Bridge: br})
	if err != nil || got != want {
		t.Fatalf("decapsulated %v, %v; want %v", got, err, want)
	}
	if other, _ := psk.Decapsulate(priv, ct, psk.Peers{Device: br, Bridge: dev}); other == want {
		t.Fatal("the key must be bound to which peer is which")
	}
	ct2, again, _ := psk.Encapsulate(pub, psk.Peers{Device: dev, Bridge: br})
	if ct2 == ct || again == want {
		t.Fatal("each encapsulation must be fresh")
	}
	if rt, err := psk.ParseKey(want.String()); err != nil || rt != want {
		t.Fatalf("round trip: %v", err)
	}
}

func TestBadInputs(t *testing.T) {
	priv, _, _ := psk.Generate()
	if _, _, err := psk.Encapsulate("AAAA", psk.Peers{Device: [32]byte{}, Bridge: [32]byte{}}); err == nil {
		t.Fatal("short public key accepted")
	}
	if _, err := psk.Decapsulate(priv, "AAAA", psk.Peers{Device: [32]byte{}, Bridge: [32]byte{}}); err == nil {
		t.Fatal("short ciphertext accepted")
	}
	if _, err := psk.Decapsulate("AAAA", "AAAA", psk.Peers{Device: [32]byte{}, Bridge: [32]byte{}}); err == nil {
		t.Fatal("short private key accepted")
	}
	// a ciphertext for another key decapsulates to an unrelated key
	_, other, _ := psk.Generate()
	ct, want, _ := psk.Encapsulate(other, psk.Peers{Device: [32]byte{}, Bridge: [32]byte{}})
	if got, err := psk.Decapsulate(priv, ct, psk.Peers{Device: [32]byte{}, Bridge: [32]byte{}}); err != nil || got == want {
		t.Fatalf("wrong key: same=%v err=%v", got == want, err)
	}
}
