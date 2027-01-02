package private

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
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

// The built-in Administrator account owns what it creates, and its unelevated programs could then change it.
func TestElevatedProcessDoesNotAdoptItsOwnUsersFolder(t *testing.T) {
	self, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if !self.Trusted || self.SID == systemSID {
		t.Skip("needs an elevated user")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls", dir, "/setowner", "*"+self.SID).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := Dir(dir); err != nil {
		t.Fatal(err)
	}
	if err := Check(dir); err != nil {
		t.Fatal(err)
	}
	if aside, _ := filepath.Glob(dir + ".untrusted-*"); len(aside) != 1 {
		t.Fatalf("moved aside: %v", aside)
	}
}

func TestNewObjectsNameTheirOwner(t *testing.T) {
	for _, tc := range []struct {
		self Self
		want string
	}{
		{Self{SID: systemSID, Trusted: true}, systemSID},
		{Self{SID: "S-1-5-21-1-1-1-500", Trusted: true}, adminsSID},
		{Self{SID: "S-1-5-21-1-1-1-1001"}, "S-1-5-21-1-1-1-1001"},
	} {
		sd, err := tc.self.descriptor(true, tc.self.allowed())
		if err != nil {
			t.Fatal(err)
		}
		if o, _, err := sd.Owner(); err != nil || o.String() != tc.want {
			t.Errorf("%+v: owner %v %v, want %s", tc.self, o, err, tc.want)
		}
	}
}

func TestCheckRefusesAnEntryOfAnotherKind(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := WriteFile(p, nil); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(XA;;FA;;;SY;(Member_of {SID(BA)}))")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckOwn(p); err == nil || !strings.Contains(err.Error(), "unknown kind") {
		t.Fatalf("err = %v", err)
	}
}
