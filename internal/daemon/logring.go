package daemon

import (
	"strings"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

// LogRing keeps the last lines written through the standard logger so the app can show them.
type LogRing struct {
	mu    sync.Mutex
	max   int
	lines []ipc.LogLine
}

func NewLogRing(max int) *LogRing { return &LogRing{max: max} }

// Write takes log.LstdFlags lines ("2006/01/02 15:04:05 msg").
func (r *LogRing) Write(p []byte) (int, error) {
	for _, s := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		at := time.Now().Format(time.TimeOnly)
		if len(s) > 20 && s[4] == '/' && s[19] == ' ' {
			at, s = s[11:19], s[20:]
		}
		level := "info"
		if strings.Contains(s, "failed") || strings.Contains(s, "error") {
			level = "error"
		}
		r.mu.Lock()
		r.lines = append(r.lines, ipc.LogLine{Time: at, Level: level, Msg: s})
		if len(r.lines) > r.max {
			r.lines = r.lines[len(r.lines)-r.max:]
		}
		r.mu.Unlock()
	}
	return len(p), nil
}

func (r *LogRing) Lines() []ipc.LogLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ipc.LogLine{}, r.lines...)
}
