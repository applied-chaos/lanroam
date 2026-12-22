package daemon

import (
	"testing"
	"time"
)

func TestRetryTimeCountsSleep(t *testing.T) {
	t.Parallel()
	at := retryTime(time.Minute, 0)
	if d := time.Until(at); d < 45*time.Second || d > 75*time.Second {
		t.Fatalf("retry in %s", d)
	}
	if at != at.Round(0) {
		t.Fatal("has a monotonic reading, which stops while the machine sleeps")
	}
}
