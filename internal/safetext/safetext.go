// Package safetext keeps text from a server from rewriting what a terminal shows.
package safetext

import (
	"bytes"
	"fmt"
	"io"
	"unicode"
)

// Unsafe reports a rune that can break a line or rewrite what a terminal shows.
func Unsafe(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Bidi_Control)
}

// EscapeJSON writes the unsafe runes the encoder leaves raw as \u escapes, which keeps the values intact.
func EscapeJSON(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		if r != '\n' && Unsafe(r) {
			fmt.Fprintf(&out, "\\u%04x", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.Bytes()
}

// JSONWriter escapes JSON on its way to w. Each Write must hold whole runes, as slog's records do.
func JSONWriter(w io.Writer) io.Writer { return jsonWriter{w} }

type jsonWriter struct{ w io.Writer }

func (j jsonWriter) Write(p []byte) (int, error) {
	if _, err := j.w.Write(EscapeJSON(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}
