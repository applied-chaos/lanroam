package bridge

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/psk"
)

// LoadOrCreateKey returns the Bridge's WireGuard key, creating it on first run.
// It is only ever stored in dir.
func LoadOrCreateKey(dir string) (wgtypes.Key, error) {
	s, err := loadOrCreateSecret(dir, "wg.key", func() (string, error) {
		k, err := wgtypes.GeneratePrivateKey()
		return k.String(), err
	})
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(s)
}

// LoadOrCreateKEMKey returns the Bridge's base64 ML-KEM-768 private key, creating it on first run.
// It is only ever stored in dir; the public half goes to Admin in the status.
func LoadOrCreateKEMKey(dir string) (string, error) {
	return loadOrCreateSecret(dir, "kem.key", func() (string, error) {
		priv, _, err := psk.Generate()
		return priv, err
	})
}

// LoadKey returns the Bridge's WireGuard key, and an error if there is none yet.
func LoadKey(dir string) (wgtypes.Key, error) {
	s, err := loadSecret(dir, "wg.key")
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(s)
}

// LoadKEMKey returns the Bridge's base64 ML-KEM-768 private key, and an error if there is none yet.
func LoadKEMKey(dir string) (string, error) { return loadSecret(dir, "kem.key") }

func loadSecret(dir, name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	return string(bytes.TrimSpace(b)), err
}

// secretTries covers another run making the file between this run's read and its link.
const secretTries = 3

func loadOrCreateSecret(dir, name string, generate func() (string, error)) (string, error) {
	var err error
	for range secretTries {
		var s string
		if s, err = loadSecret(dir, name); !errors.Is(err, os.ErrNotExist) {
			return s, err
		}
		if s, err = createSecret(dir, name, generate); !errors.Is(err, os.ErrExist) {
			return s, err
		}
	}
	return "", fmt.Errorf("%s can be neither read nor created: %w", filepath.Join(dir, name), err)
}

// createSecret links a finished file into place, so no run reads half a key or overwrites one another run just made.
func createSecret(dir, name string, generate func() (string, error)) (string, error) {
	secret, err := generate()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, "."+name+".tmp-"+rand.Text())
	f, err := private.Create(tmp)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(secret + "\n")
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Link(tmp, filepath.Join(dir, name))
	}
	// Remove also syncs the folder, which puts the link on disk.
	if err = errors.Join(err, atomicfile.Remove(tmp)); err != nil {
		return "", err
	}
	return secret, nil
}
