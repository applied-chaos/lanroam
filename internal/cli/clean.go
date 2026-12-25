package cli

import (
	"strings"
	"unicode"
)

// unsafe reports a rune that can break a line or rewrite what a terminal shows.
func unsafe(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Bidi_Control)
}

// clean strips unsafe runes; every server-supplied string is printed through it.
func clean[S ~string](s S) string {
	return strings.Map(func(r rune) rune {
		if unsafe(r) {
			return -1
		}
		return r
	}, string(s))
}
