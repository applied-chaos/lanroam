package private

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// loosen lets everyone in, as a folder made under ProgramData partly does. Temp folders are private already.
func loosen(t *testing.T, path string) {
	t.Helper()
	self, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	// An elevated process may create folders owned by its user, which it would then not trust.
	for _, args := range [][]string{{"/setowner", "*" + self.Owner()}, {"/grant", "*S-1-1-0:(OI)(CI)F"}} {
		if out, err := exec.Command("icacls", append([]string{path}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
}

func TestServiceDoesNotAdoptAFolderAnOrdinaryUserMade(t *testing.T) {
	self, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if self.Trusted {
		t.Skip("needs an unelevated process")
	}
	dir := t.TempDir()
	sd, err := self.descriptor(true, self.allowed())
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := adopt(dir, Self{SID: systemSID, Trusted: true}, sd); ok || err != nil {
		t.Fatalf("adopted=%v err=%v", ok, err)
	}
	if ok, err := adopt(dir, self, sd); !ok || err != nil {
		t.Fatalf("own folder: adopted=%v err=%v", ok, err)
	}
}

func TestDirMovesAJunctionAsideWithoutTouchingItsTarget(t *testing.T) {
	root := t.TempDir()
	target, link := filepath.Join(root, "target"), filepath.Join(root, "state")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	loosen(t, target)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := Dir(link); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(link)
	if err != nil || !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		t.Fatalf("still a link: %v %v", fi, err)
	}
	if err := Check(link); err != nil {
		t.Fatal(err)
	}
	if err := Check(target); err == nil {
		t.Fatal("the junction's target was changed")
	}
	if aside, _ := filepath.Glob(link + ".untrusted-*"); len(aside) != 1 {
		t.Fatalf("moved aside: %v", aside)
	}
}
