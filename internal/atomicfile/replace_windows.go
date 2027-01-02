package atomicfile

import (
	"crypto/rand"
	"os"
	"path/filepath"

	"github.com/applied-chaos/lanroam/internal/private"
)

// createTemp makes the file private at once when perm keeps others out; Windows has no mode to tighten later.
func createTemp(dir, prefix string, perm os.FileMode) (*os.File, error) {
	if perm&0o077 != 0 {
		return os.CreateTemp(dir, prefix+"*")
	}
	return private.Create(filepath.Join(dir, prefix+rand.Text()))
}
