package update_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/update"
)

func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

type release struct {
	tag    string
	assets map[string][]byte
	sums   string   // override; empty means computed
	feed   []string // tags in releases.atom, newest first
}

func (r release) serve(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/releases/tag/"+r.tag, http.StatusFound)
	})
	mux.HandleFunc("/releases.atom", func(w http.ResponseWriter, _ *http.Request) {
		for _, tag := range r.feed {
			_, _ = w.Write([]byte(`<entry><link rel="alternate" type="text/html" href="https://github.com/o/r/releases/tag/` + tag + `"/></entry>`))
		}
	})
	sums := r.sums
	if sums == "" {
		for n, b := range r.assets {
			h := sha256.Sum256(b)
			sums += hex.EncodeToString(h[:]) + "  " + n + "\n"
		}
	}
	mux.HandleFunc("/releases/download/"+r.tag+"/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(sums)) })
	for n, b := range r.assets {
		mux.HandleFunc("/releases/download/"+r.tag+"/"+n, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b) })
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

type fixture struct {
	dir  string
	opts update.Options
	out  *bytes.Buffer
	ran  *[]string
}

func setup(t *testing.T, current string, r release, goos, exeDir string) fixture {
	t.Helper()
	dir := t.TempDir()
	if exeDir != "" {
		dir = exeDir
	}
	for _, n := range []string{"lanroam", "lanroamd"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("old-"+n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var ran []string
	return fixture{dir: dir, out: &bytes.Buffer{}, ran: &ran, opts: update.Options{
		BaseURL: r.serve(t), Current: current, GOOS: goos, GOARCH: "amd64",
		Exe: filepath.Join(dir, "lanroam"), PackageDir: "/nonexistent-pkgdir/",
		Exec: func(name string, args ...string) error {
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil
		},
	}}
}

func (f fixture) read(t *testing.T, n string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, n))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func tgz(t *testing.T, goos string) map[string][]byte {
	name := "lanroam_1.3.0_" + goos + "_amd64"
	return map[string][]byte{name + ".tar.gz": tarball(t, map[string]string{name + "/lanroam": "new-lanroam", name + "/lanroamd": "new-lanroamd", name + "/LICENSE": "x"})}
}

func TestUpToDate(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.2.3", assets: tgz(t, "linux")}, "linux", "")
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out.String(), "up to date") || f.read(t, "lanroam") != "old-lanroam" || len(*f.ran) != 0 {
		t.Fatalf("out=%q ran=%v", f.out, *f.ran)
	}
}

func TestTarballUpdateReplacesBinariesAndRestartsDaemon(t *testing.T) {
	for goos, restart := range map[string]string{"linux": "systemctl restart lanroamd", "darwin": "launchctl kickstart -k system/com.lanroam.lanroamd"} {
		f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, goos)}, goos, "")
		if err := update.Run(context.Background(), f.opts, f.out); err != nil {
			t.Fatal(goos, err)
		}
		if f.read(t, "lanroam") != "new-lanroam" || f.read(t, "lanroamd") != "new-lanroamd" {
			t.Errorf("%s: binaries not replaced", goos)
		}
		if len(*f.ran) != 1 || (*f.ran)[0] != restart {
			t.Errorf("%s: ran %v want %q", goos, *f.ran, restart)
		}
		if !strings.Contains(f.out.String(), "1.3.0") {
			t.Errorf("%s: out %q", goos, f.out)
		}
	}
}

func TestDaemonIsReplacedInItsOwnDirectory(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "darwin")}, "darwin", "")
	daemonDir := t.TempDir()
	if err := os.Rename(filepath.Join(f.dir, "lanroamd"), filepath.Join(daemonDir, "lanroamd")); err != nil {
		t.Fatal(err)
	}
	f.opts.DaemonDir = daemonDir
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(daemonDir, "lanroamd")); string(b) != "new-lanroamd" {
		t.Errorf("daemon not replaced: %q", b)
	}
	if f.read(t, "lanroam") != "new-lanroam" {
		t.Error("CLI not replaced")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "lanroamd")); err == nil {
		t.Error("daemon re-created beside the CLI")
	}
}

func TestChecksumMismatchChangesNothing(t *testing.T) {
	r := release{tag: "v1.3.0", assets: tgz(t, "linux"), sums: strings.Repeat("0", 64) + "  lanroam_1.3.0_linux_amd64.tar.gz\n"}
	f := setup(t, "1.2.3", r, "linux", "")
	err := update.Run(context.Background(), f.opts, f.out)
	if err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("err=%v", err)
	}
	if f.read(t, "lanroam") != "old-lanroam" || len(*f.ran) != 0 {
		t.Fatal("changed despite bad checksum")
	}
}

func TestPackageInstallUsesPackageManager(t *testing.T) {
	for _, c := range []struct{ asset, want string }{{"lanroam_1.3.0_amd64.deb", "dpkg -i "}, {"lanroam-1.3.0-1.x86_64.rpm", "rpm -U "}} {
		f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: map[string][]byte{c.asset: []byte("pkg")}}, "linux", "")
		f.opts.PackageDir = f.dir
		f.opts.Has = func(n string) bool { return strings.HasPrefix(c.want, n) }
		if err := update.Run(context.Background(), f.opts, f.out); err != nil {
			t.Fatal(err)
		}
		if len(*f.ran) != 1 || !strings.HasPrefix((*f.ran)[0], c.want) || !strings.HasSuffix((*f.ran)[0], c.asset) {
			t.Errorf("%s: ran %v", c.asset, *f.ran)
		}
		if f.read(t, "lanroam") != "old-lanroam" {
			t.Errorf("%s: binary touched outside package manager", c.asset)
		}
	}
}

func TestUnwritableDirSuggestsSudo(t *testing.T) {
	d := t.TempDir()
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", d)
	if err := os.Chmod(d, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d, 0o755) })
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	err := update.Run(context.Background(), f.opts, f.out)
	if err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("err=%v", err)
	}
}

func TestPrereleaseIsOfferedTheRelease(t *testing.T) {
	f := setup(t, "1.3.0-rc.1", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "lanroam") != "new-lanroam" {
		t.Fatal("rc was not updated to the release")
	}
}

func TestBadTagRejected(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0..%2F..", assets: tgz(t, "linux")}, "linux", "")
	if err := update.Run(context.Background(), f.opts, f.out); err == nil {
		t.Fatal("accepted a malformed tag")
	}
	if len(*f.ran) != 0 {
		t.Fatalf("ran %v", *f.ran)
	}
}

func TestEmptyPackageDirNeverMeansPackaged(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	f.opts.PackageDir = ""
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "lanroam") != "new-lanroam" {
		t.Fatal("empty PackageDir routed to the package manager")
	}
}

func TestPackageDirMustBeExactParent(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	f.opts.PackageDir = filepath.Dir(f.dir)
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "lanroam") != "new-lanroam" {
		t.Fatal("a parent directory counted as the package directory")
	}
}

func TestOversizedSumsRejected(t *testing.T) {
	r := release{tag: "v1.3.0", assets: tgz(t, "linux"), sums: strings.Repeat("a", 2<<20)}
	f := setup(t, "1.2.3", r, "linux", "")
	if err := update.Run(context.Background(), f.opts, f.out); err == nil || f.read(t, "lanroam") != "old-lanroam" {
		t.Fatalf("err=%v", err)
	}
}

func rcAssets(t *testing.T) map[string][]byte {
	name := "lanroam_1.4.0-rc.2_linux_amd64"
	return map[string][]byte{name + ".tar.gz": tarball(t, map[string]string{name + "/lanroam": "rc-lanroam", name + "/lanroamd": "rc-lanroamd"})}
}

func TestStableUpdateIgnoresNewerRC(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux"), feed: []string{"v1.4.0-rc.2", "v1.3.0"}}, "linux", "")
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "lanroam") != "new-lanroam" {
		t.Fatal("stable update did not install the latest stable")
	}
}

func TestPrereleaseOptInInstallsNewestRC(t *testing.T) {
	f := setup(t, "1.3.0", release{tag: "v1.4.0-rc.2", assets: rcAssets(t), feed: []string{"v1.4.0-rc.1", "v1.4.0-rc.2", "v1.3.0"}}, "linux", "")
	f.opts.Prerelease = true
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "lanroam") != "rc-lanroam" || !strings.Contains(f.out.String(), "1.4.0-rc.2") {
		t.Fatalf("out=%q", f.out)
	}
}

func TestPrereleaseOptInKeepsNewerStable(t *testing.T) {
	f := setup(t, "1.3.0-rc.1", release{tag: "v1.3.0", assets: tgz(t, "linux"), feed: []string{"v1.3.0", "v1.3.0-rc.1"}}, "linux", "")
	f.opts.Prerelease = true
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "lanroam") != "new-lanroam" {
		t.Fatal("opt-in did not pick the stable that supersedes the rc")
	}
}
