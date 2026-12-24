package ipc

import (
	"testing"

	"github.com/Microsoft/go-winio"

	"github.com/applied-chaos/lanroam/internal/private"
)

func TestDialRefusesTheDefaultPipeServedByAnOrdinaryUser(t *testing.T) {
	self, err := private.Current()
	if err != nil {
		t.Fatal(err)
	}
	if self.Trusted {
		t.Skip("needs an unelevated process")
	}
	path := `\\.\pipe\lanroam-dial-test`
	ln, err := winio.ListenPipe(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	c, err := winio.DialPipeContext(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := checkServer(c, DefaultSocket); err == nil {
		t.Fatal("an ordinary user's pipe passed for the service")
	}
	if err := checkServer(c, path); err != nil {
		t.Fatalf("development pipe: %v", err)
	}
}
