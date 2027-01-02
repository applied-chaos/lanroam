package macos

import (
	"errors"
	"fmt"
	"testing"
)

func TestOnlyAnUnpinnedBridgeIsForgiven(t *testing.T) {
	s := &session{b: &Backend{}}
	unpinned := fmt.Errorf("route ::/1: %w", unpinnedError{errors.New("no router")})
	other := errors.New("the journal is full")
	if err := s.unlessUnpinned(unpinned); err != nil {
		t.Errorf("unpinned: %v", err)
	}
	if err := s.unlessUnpinned(errors.Join(errors.Join(unpinned, other), nil)); !errors.Is(err, other) {
		t.Errorf("a journal failure beside it was hidden: %v", err)
	}
}
