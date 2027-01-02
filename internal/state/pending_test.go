package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func pendingFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dir, "pending"))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestHasPending(t *testing.T) {
	now := time.Now()
	valid := func(created time.Time) func(*testing.T, *Store) {
		return func(t *testing.T, s *Store) {
			if err := s.SavePending(Pending{Key: "k1", PublicKey: "pub", Created: created}); err != nil {
				t.Fatal(err)
			}
		}
	}
	file := func(name, body string, modified time.Time) func(*testing.T, *Store) {
		return func(t *testing.T, s *Store) {
			p := filepath.Join(s.dir, "pending", name)
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, modified, modified); err != nil {
				t.Fatal(err)
			}
		}
	}
	old := now.Add(-PendingTTL - time.Minute)
	for name, tc := range map[string]struct {
		put        func(*testing.T, *Store)
		want, kept bool
	}{
		"in flight":                       {valid(now), true, true},
		"nearly expired":                  {valid(now.Add(-PendingTTL + time.Minute)), true, true},
		"expired":                         {valid(old), false, false},
		"from before the clock went back": {valid(now.Add(PendingTTL + time.Minute)), false, false},
		"being written":                   {file(".k1.json.tmp-1", `{"key"`, now), false, true},
		"left half written":               {file(".k1.json.tmp-1", `{"key"`, old), false, false},
		"unreadable":                      {file("k1.json", `{"key"`, now), false, true},
		"unreadable and old":              {file("k1.json", `{"key"`, old), false, false},
		"not named by its key":            {file("k2.json", `{"key":"k1"}`, now), false, true},
		"something else":                  {file("README", `hello`, now), false, true},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			tc.put(t, s)
			got, err := s.HasPending()
			if err != nil || got != tc.want {
				t.Errorf("got %v %v, want %v", got, err, tc.want)
			}
			if left := pendingFiles(t, s.dir); (len(left) == 1) != tc.kept {
				t.Errorf("files left: %v", left)
			}
		})
	}
}

func TestOpenRemovesExpiredEnrolments(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for key, age := range map[string]time.Duration{"old": PendingTTL + time.Minute, "new": time.Minute} {
		if err := s.SavePending(Pending{Key: key, Created: time.Now().Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if left := pendingFiles(t, dir); len(left) != 1 || left[0] != "new.json" {
		t.Fatalf("files left: %v", left)
	}
}
