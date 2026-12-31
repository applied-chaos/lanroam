// Package signin holds the repeat single sign-on an organisation asks of a Device's user.
package signin

import (
	"net/url"
	"strings"
	"time"
)

// Warning is how long before DueAt the user is warned.
const Warning = 24 * time.Hour

// Deadline is when the user must next sign in. Admin omits it when none applies.
type Deadline struct {
	DueAt time.Time `json:"due_at"`
	// Blocked means the deadline has passed and the Bridge no longer accepts the Device. Only Admin decides this.
	Blocked   bool   `json:"blocked"`
	EveryDays int    `json:"every_days,omitempty"`
	URL       string `json:"url"`
	// DueSoon is set by lanroamd from a day before DueAt until Blocked. Admin does not send it.
	DueSoon bool `json:"due_soon,omitempty"`
}

// Soon reports whether to warn. A passed DueAt without Blocked still warns, as the local clock may be wrong.
func (d Deadline) Soon(now time.Time) bool {
	return !d.Blocked && !now.Before(d.DueAt.Add(-Warning))
}

// SafeURL returns raw, rebuilt, when it is an https URL on the host of adminURL, and "" otherwise. It is opened in a
// browser, so nothing else from a Profile may pass.
func SafeURL(adminURL, raw string) string {
	a, aerr := url.Parse(adminURL)
	u, err := url.Parse(raw)
	// Printable ASCII only: the URL is printed as it is. u.Host is percent-decoded, so it is checked too.
	if aerr != nil || err != nil || len(raw) > 2048 || strings.ContainsAny(raw, "\\\"") || !printableASCII(raw) || !printableASCII(u.Host) {
		return ""
	}
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Host == "" || !strings.EqualFold(hostPort(u), hostPort(a)) {
		return ""
	}
	return u.String()
}

func printableASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

func hostPort(u *url.URL) string {
	if u.Scheme == "https" {
		return strings.TrimSuffix(u.Host, ":443")
	}
	return u.Host
}
