//go:build !windows

package main

import (
	"bytes"
	"io"
	"os"
	"sync"
)

const (
	// launchdLogPath is StandardErrorPath in the LaunchDaemon.
	launchdLogPath = "/var/log/lanroamd.log"
	maxLog         = 5 << 20
)

func stderr() io.Writer { return boundedLog(os.Stderr, launchdLogPath, maxLog) }

// boundedLog limits f when it is the file at path. launchd opens that file once and never rotates it, and a rename would
// leave f writing to the renamed file, so the newest half is kept in place.
func boundedLog(f *os.File, path string, max int64) io.Writer {
	a, err := f.Stat()
	if err != nil {
		return f
	}
	if b, err := os.Stat(path); err != nil || !os.SameFile(a, b) {
		return f
	}
	return &cappedFile{f: f, path: path, max: max}
}

type cappedFile struct {
	mu   sync.Mutex
	f    *os.File
	path string
	max  int64
}

func (c *cappedFile) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Asked each time, as a panic in an earlier run or another writer adds to it too.
	if fi, err := c.f.Stat(); err == nil && fi.Size() > 0 && fi.Size()+int64(len(b)) > c.max {
		c.cut(fi.Size())
	}
	return c.f.Write(b)
}

// cut keeps the last whole lines. If they cannot be read, they go: a full disk is worse than a short log.
func (c *cappedFile) cut(size int64) {
	tail := c.tail(size)
	if c.f.Truncate(0) != nil {
		return
	}
	_, _ = c.f.Seek(0, io.SeekStart)
	_, _ = c.f.Write(tail)
}

func (c *cappedFile) tail(size int64) []byte {
	r, err := os.Open(c.path) // f is open for writing only
	if err != nil {
		return nil
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.NewSectionReader(r, max(0, size-c.max/2), c.max/2))
	if err != nil {
		return nil
	}
	_, lines, _ := bytes.Cut(b, []byte("\n"))
	return lines
}
