package bridge

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentFirstRunsAgreeOnOneSecret(t *testing.T) {
	for range 50 {
		dir := filepath.Join(t.TempDir(), "data")
		var made atomic.Int32
		got := make([]string, 8)
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				s, err := loadOrCreateSecret(dir, "k", func() (string, error) { return fmt.Sprintf("secret-%d", made.Add(1)), nil })
				if err != nil {
					t.Error(err)
				}
				got[i] = s
			})
		}
		wg.Wait()
		for _, s := range got {
			if s == "" || s != got[0] {
				t.Fatalf("runs disagree: %q", got)
			}
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 1 {
			t.Fatalf("left behind: %v, %v", left, err)
		}
	}
}

func TestASecretThatCanNeitherBeReadNorMadeIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "k")); err != nil {
		t.Skip(err)
	}
	tries := 0
	_, err := loadOrCreateSecret(dir, "k", func() (string, error) {
		if tries++; tries > 100 {
			t.Fatal("retrying for ever")
		}
		return "secret", nil
	})
	if err == nil {
		t.Fatal("no error")
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("left behind: %v", left)
	}
}
