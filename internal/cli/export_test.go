package cli

import "time"

// SetDeclineTimeout changes the limit and returns what puts it back.
func SetDeclineTimeout(d time.Duration) func() {
	old := declineTimeout
	declineTimeout = d
	return func() { declineTimeout = old }
}
