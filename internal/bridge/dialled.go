package bridge

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
)

const dialledFile = "bridge-endpoint"

// loadDialled returns the Bridge endpoint last applied. A missing or damaged record is unknown, so it is applied again.
func loadDialled(dir string) (netip.AddrPort, error) {
	if dir == "" {
		return netip.AddrPort{}, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, dialledFile))
	if errors.Is(err, os.ErrNotExist) {
		return netip.AddrPort{}, nil
	}
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("reading the last Bridge endpoint: %w", err)
	}
	ep, err := netip.ParseAddrPort(strings.TrimSpace(string(data)))
	if err != nil {
		return netip.AddrPort{}, nil //nolint:nilerr // a damaged record counts as none
	}
	return ep, nil
}

func saveDialled(dir string, ep netip.AddrPort) error {
	if dir == "" {
		return nil
	}
	if err := atomicfile.Write(filepath.Join(dir, dialledFile), []byte(ep.String()+"\n"), 0o600); err != nil {
		return fmt.Errorf("saving the Bridge endpoint: %w", err)
	}
	return nil
}
