//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

// watchFiles signals after any of paths is written or replaced, until ctx ends. It watches their directories, as most
// programs replace a file instead of writing to it.
func watchFiles(ctx context.Context, paths ...string) (<-chan struct{}, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify: %w", err)
	}
	f := os.NewFile(uintptr(fd), "inotify")
	watched := map[int32][]string{}
	for _, p := range paths {
		wd, err := unix.InotifyAddWatch(fd, filepath.Dir(p), unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO|unix.IN_CREATE|unix.IN_DELETE)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("watch %s: %w", filepath.Dir(p), err)
		}
		watched[int32(wd)] = append(watched[int32(wd)], filepath.Base(p))
	}
	context.AfterFunc(ctx, func() { _ = f.Close() })
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		buf := make([]byte, 16*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if mentions(buf[:n], watched) {
				select {
				case out <- struct{}{}:
				default: // a signal is already waiting
				}
			}
		}
	}()
	return out, nil
}

func mentions(events []byte, watched map[int32][]string) bool {
	for len(events) >= unix.SizeofInotifyEvent {
		wd := int32(binary.NativeEndian.Uint32(events))
		nameLen := binary.NativeEndian.Uint32(events[12:])
		if uint64(nameLen) > uint64(len(events)-unix.SizeofInotifyEvent) {
			return false
		}
		end := unix.SizeofInotifyEvent + int(nameLen)
		name, _, _ := bytes.Cut(events[unix.SizeofInotifyEvent:end], []byte{0})
		if slices.Contains(watched[wd], string(name)) {
			return true
		}
		events = events[end:]
	}
	return false
}
