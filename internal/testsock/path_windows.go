package testsock

import (
	"crypto/rand"
	"testing"
)

// Path returns an address daemon.Listen can use.
func Path(testing.TB) string { return `\\.\pipe\lanroam-test-` + rand.Text() }
