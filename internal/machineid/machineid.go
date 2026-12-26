// Package machineid gives an ID for this machine that survives reinstalling the Client.
package machineid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Get returns the ID, or "" when the operating system has none to offer.
func Get() string { return derive(read()) }

// derive hides the operating system's own ID, which other software can read and which identifies the machine to it.
func derive(raw string) string {
	raw = strings.ToLower(strings.ReplaceAll(strings.Trim(strings.TrimSpace(raw), "{}"), "-", ""))
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 16 || strings.Count(raw, raw[:1]) == len(raw) {
		return ""
	}
	m := hmac.New(sha256.New, b)
	m.Write([]byte("lanroam machine id"))
	return hex.EncodeToString(m.Sum(nil)[:16])
}
