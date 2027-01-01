package safetext_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/safetext"
)

func TestJSONLogsCarryNoUnsafeRunesAndKeepTheirValues(t *testing.T) {
	const hostile = "a\u009b\u007f\u0085\u061c\u200f\u202e\u2066\u2028b"
	var out bytes.Buffer
	slog.New(slog.NewJSONHandler(safetext.JSONWriter(&out), nil)).Error(hostile, "message", hostile)
	line := strings.TrimSuffix(out.String(), "\n")
	if i := strings.IndexFunc(line, safetext.Unsafe); i >= 0 {
		t.Errorf("unsafe rune in %q", line)
	}
	var rec struct{ Msg, Message string }
	if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Msg != hostile || rec.Message != hostile {
		t.Errorf("values changed: %v %q", err, line)
	}
}
