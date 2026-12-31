package signin_test

import (
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/signin"
)

func TestSafeURL(t *testing.T) {
	const admin, path = "https://admin.example.com", "/auth/sso/start/acc_1?device=dev_1"
	for raw, ok := range map[string]bool{
		admin + path:                            true,
		"https://ADMIN.example.com:443" + path:  true,
		"http://admin.example.com" + path:       false,
		"https://evil.example.com" + path:       false,
		"https://admin.example.com.evil.com/":   false,
		"https://admin.example.com@evil.com/":   false,
		"https://user@admin.example.com/":       false,
		"https://admin.example.com:8443/":       false,
		"https://evil.com\\@admin.example.com/": false,
		"//admin.example.com/":                  false,
		"file:///etc/passwd":                    false,
		"javascript:alert(1)":                   false,
		"https:admin.example.com":               false,
		"https://admin.example.com/a b\n":       false,
		admin + "/a?b=%E2%80%AE":                true,
		admin + "/a?b=\u009b":                   false,
		admin + "/a?b=\u202e":                   false,
		admin + "/a?b=\u200b":                   false,
		admin + "/\u202e":                       false,
		admin + "/#\u202e":                      false,
		"-a calculator":                         false,
		"":                                      false,
	} {
		if got := signin.SafeURL(admin, raw); (got != "") != ok {
			t.Errorf("SafeURL(%q) = %q, want ok %v", raw, got, ok)
		}
	}
}

func TestSafeURLRefusesAPercentEncodedNonASCIIHost(t *testing.T) {
	// The Kelvin sign folds to k, so it would otherwise pass as the same host.
	if got := signin.SafeURL("https://kit.example.com", "https://%E2%84%AAit.example.com/"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestSoonIsFromADayBeforeUntilBlocked(t *testing.T) {
	due := time.Date(2030, 1, 5, 12, 0, 0, 0, time.UTC)
	d := signin.Deadline{DueAt: due}
	for at, want := range map[time.Duration]bool{-25 * time.Hour: false, -24 * time.Hour: true, -time.Minute: true, time.Hour: true} {
		if got := d.Soon(due.Add(at)); got != want {
			t.Errorf("at %v: %v", at, got)
		}
	}
	d.Blocked = true
	if d.Soon(due) {
		t.Error("blocked is not soon")
	}
}
