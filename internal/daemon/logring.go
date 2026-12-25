package daemon

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

type logRingBuf struct {
	mu    sync.Mutex
	max   int
	lines []ipc.LogLine
}

type attrScope struct {
	prefix string
	attrs  []slog.Attr
}

// LogRing is a slog.Handler that keeps the last log records in memory so the app can show them.
type LogRing struct {
	buf    *logRingBuf
	prefix string
	scopes []attrScope
}

func NewLogRing(max int) *LogRing {
	return &LogRing{buf: &logRingBuf{max: max}}
}

func (r *LogRing) Enabled(context.Context, slog.Level) bool { return true }

func (r *LogRing) Handle(_ context.Context, rec slog.Record) error {
	if r.buf.max <= 0 {
		return nil
	}
	t := rec.Time
	if t.IsZero() {
		t = time.Now()
	}
	var attrs map[string]string
	for _, sc := range r.scopes {
		for _, a := range sc.attrs {
			addAttr(&attrs, sc.prefix, a)
		}
	}
	rec.Attrs(func(a slog.Attr) bool {
		addAttr(&attrs, r.prefix, a)
		return true
	})
	line := ipc.LogLine{
		Time:  t.Format(time.TimeOnly),
		Level: levelName(rec.Level),
		Msg:   rec.Message,
		Attrs: attrs,
	}
	r.buf.mu.Lock()
	if len(r.buf.lines) == r.buf.max {
		copy(r.buf.lines, r.buf.lines[1:])
		r.buf.lines[r.buf.max-1] = line
	} else {
		r.buf.lines = append(r.buf.lines, line)
	}
	r.buf.mu.Unlock()
	return nil
}

func (r *LogRing) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return r
	}
	scopes := make([]attrScope, len(r.scopes)+1)
	copy(scopes, r.scopes)
	scopes[len(r.scopes)] = attrScope{prefix: r.prefix, attrs: slices.Clone(attrs)}
	return &LogRing{buf: r.buf, prefix: r.prefix, scopes: scopes}
}

func (r *LogRing) WithGroup(name string) slog.Handler {
	if name == "" {
		return r
	}
	return &LogRing{buf: r.buf, prefix: r.prefix + name + ".", scopes: r.scopes}
}

func (r *LogRing) Lines() []ipc.LogLine {
	r.buf.mu.Lock()
	defer r.buf.mu.Unlock()
	out := make([]ipc.LogLine, len(r.buf.lines))
	for i, l := range r.buf.lines {
		if l.Attrs != nil {
			l.Attrs = maps.Clone(l.Attrs)
		}
		out[i] = l
	}
	return out
}

func levelName(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "debug"
	case l < slog.LevelWarn:
		return "info"
	case l < slog.LevelError:
		return "warn"
	default:
		return "error"
	}
}

func addAttr(dst *map[string]string, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, ga := range a.Value.Group() {
			addAttr(dst, p, ga)
		}
		return
	}
	if *dst == nil {
		*dst = make(map[string]string)
	}
	val := a.Value.String()
	if a.Value.Kind() == slog.KindTime {
		val = a.Value.Time().Format(time.RFC3339)
	}
	(*dst)[prefix+a.Key] = val
}
