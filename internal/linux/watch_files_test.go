//go:build linux

package linux

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func inotifyEvent(wd int32, nameLen uint32, name string) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(wd))
	b = append(b, make([]byte, 8)...) // mask and cookie
	b = binary.NativeEndian.AppendUint32(b, nameLen)
	return append(b, name...)
}

func TestMentionsReadsOnlyWholeEvents(t *testing.T) {
	watched := map[int32][]string{1: {"resolv.conf"}}
	ours := inotifyEvent(1, 16, "resolv.conf\x00\x00\x00\x00\x00")
	for name, tc := range map[string]struct {
		events []byte
		want   bool
	}{
		"ours":                 {ours, true},
		"ours after another":   {append(inotifyEvent(1, 4, "abc\x00"), ours...), true},
		"another directory":    {inotifyEvent(2, 16, "resolv.conf\x00\x00\x00\x00\x00"), false},
		"no name":              {inotifyEvent(1, 0, ""), false},
		"name past the end":    {inotifyEvent(1, 64, "resolv.conf\x00"), false},
		"name length too big":  {inotifyEvent(1, 0xffffffff, "resolv.conf\x00"), false},
		"header cut short":     {ours[:10], false},
		"cut short after ours": {append(ours, ours[:20]...), true},
		"nothing":              {nil, false},
	} {
		if got := mentions(tc.events, watched); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestWatchFilesDoesNotWaitForAListener(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	changed, err := watchFiles(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for end := time.Now().Add(5 * time.Second); len(changed) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no signal kept for a late listener")
		}
	}
	cancel()
	for range 2 { // the one kept signal, then the end
		select {
		case _, ok := <-changed:
			if !ok {
				return
			}
		case <-time.After(5 * time.Second):
			t.Fatal("still watching after its context ended")
		}
	}
	if _, ok := <-changed; ok {
		t.Fatal("signals piled up")
	}
}
