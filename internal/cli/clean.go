package cli

import (
	"strings"

	"github.com/applied-chaos/lanroam/internal/safetext"
)

// clean strips unsafe runes; every server-supplied string is printed through it.
func clean[S ~string](s S) string {
	return strings.Map(func(r rune) rune {
		if safetext.Unsafe(r) {
			return -1
		}
		return r
	}, string(s))
}
