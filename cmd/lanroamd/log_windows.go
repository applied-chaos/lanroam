package main

import (
	"errors"
	"io"
	"os"
	"sync"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/private"
)

const maxLog = 5 << 20

func stderr() io.Writer { return os.Stderr }

// logFile keeps the current log and one older one, each up to max bytes.
type logFile struct {
	mu   sync.Mutex
	path string
	max  int64
	size int64
	f    *os.File
}

func openLog(path string, max int64) (*logFile, error) {
	l := &logFile{path: path, max: max}
	return l, l.open()
}

func (l *logFile) open() error {
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		f, err = private.Create(l.path)
	}
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

func (l *logFile) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, os.ErrClosed
	}
	if l.size > 0 && l.size+int64(len(b)) > l.max {
		_ = l.f.Close()
		l.f = nil
		// If the old log cannot be moved, keep appending: losing the limit beats losing the log.
		if err := atomicfile.Remove(l.path + ".old"); err == nil || errors.Is(err, os.ErrNotExist) {
			_ = os.Rename(l.path, l.path+".old")
		}
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	return n, err
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
