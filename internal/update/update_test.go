package update_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/update"
)

type testSigner struct {
	keyID [8]byte
	priv  ed25519.PrivateKey
	pub   string
}

func newTestSigner(t *testing.T) testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 0, 42)
	raw = append(raw, 'E', 'd')
	raw = append(raw, id[:]...)
	raw = append(raw, pub...)
	return testSigner{keyID: id, priv: priv, pub: base64.StdEncoding.EncodeToString(raw)}
}

func (s testSigner) sign(msg []byte) string {
	sig := ed25519.Sign(s.priv, msg)
	sigBin := make([]byte, 0, 74)
	sigBin = append(sigBin, 'E', 'd')
	sigBin = append(sigBin, s.keyID[:]...)
	sigBin = append(sigBin, sig...)

	comment := "file:SHA256SUMS"
	globalMsg := append(append([]byte(nil), sig...), comment...)
	globalSig := ed25519.Sign(s.priv, globalMsg)

	return strings.Join([]string{
		"untrusted comment: signature from minisign secret key",
		base64.StdEncoding.EncodeToString(sigBin),
		"trusted comment: " + comment,
		base64.StdEncoding.EncodeToString(globalSig),
	}, "\n") + "\n"
}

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
	tag      string
	assets   map[string][]byte
	sums     string   // override; empty means computed
	sig      *string  // override; nil means signed with the fixture key
	unsigned bool     // omit SHA256SUMS.minisig completely
	feed     []string // tags in releases.atom, newest first
}

func ptr(s string) *string { return &s }

func (r release) serve(t *testing.T, signer testSigner) (string, *bool) {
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
	if !r.unsigned {
		sig := signer.sign([]byte(sums))
		if r.sig != nil {
			sig = *r.sig
		}
		mux.HandleFunc("/releases/download/"+r.tag+"/SHA256SUMS.minisig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(sig)) })
	}
	fetched := false
	for n, b := range r.assets {
		mux.HandleFunc("/releases/download/"+r.tag+"/"+n, func(w http.ResponseWriter, _ *http.Request) {
			fetched = true
			_, _ = w.Write(b)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, &fetched
}

type fixture struct {
	dir          string
	opts         update.Options
	out          *bytes.Buffer
	ran          *[]string
	assetFetched *bool
	signer       testSigner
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
	signer := newTestSigner(t)
	url, fetched := r.serve(t, signer)
	var ran []string
	return fixture{dir: dir, out: &bytes.Buffer{}, ran: &ran, assetFetched: fetched, signer: signer, opts: update.Options{
		BaseURL: url, PublicKey: signer.pub, Current: current, GOOS: goos, GOARCH: "amd64",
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

func TestUnwritableDirSuggestsElevating(t *testing.T) {
	d := t.TempDir()
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", d)
	want := makeUnwritable(t, d)
	err := update.Run(context.Background(), f.opts, f.out)
	if err == nil || !strings.Contains(err.Error(), want) {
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

func TestUnsignedReleaseRefused(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux"), unsigned: true}, "linux", "")
	err := update.Run(context.Background(), f.opts, f.out)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("err=%v", err)
	}
	if *f.assetFetched || f.read(t, "lanroam") != "old-lanroam" || len(*f.ran) != 0 {
		t.Fatalf("fetched=%v lanroam=%q ran=%v", *f.assetFetched, f.read(t, "lanroam"), *f.ran)
	}
}

func TestTamperedSumsRefused(t *testing.T) {
	signer := newTestSigner(t)
	assets := tgz(t, "linux")
	// Sign a different SHA256SUMS, then serve regenerated checksums for the tampered asset.
	oldSig := signer.sign([]byte(strings.Repeat("1", 64) + "  lanroam_1.3.0_linux_amd64.tar.gz\n"))
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: assets, sig: ptr(oldSig)}, "linux", "")
	f.opts.PublicKey = signer.pub
	err := update.Run(context.Background(), f.opts, f.out)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("err=%v", err)
	}
	if *f.assetFetched || f.read(t, "lanroam") != "old-lanroam" || len(*f.ran) != 0 {
		t.Fatalf("fetched=%v lanroam=%q ran=%v", *f.assetFetched, f.read(t, "lanroam"), *f.ran)
	}
}

func TestWrongKeyAndDefaultPinnedKeyEnforced(t *testing.T) {
	for name, pub := range map[string]string{
		"other key":   newTestSigner(t).pub,
		"default key": "",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
			f.opts.PublicKey = pub
			err := update.Run(context.Background(), f.opts, f.out)
			if err == nil || !strings.Contains(err.Error(), "key ID mismatch") {
				t.Fatalf("err=%v", err)
			}
			if *f.assetFetched || f.read(t, "lanroam") != "old-lanroam" || len(*f.ran) != 0 {
				t.Fatal("changed despite wrong signing key")
			}
		})
	}
}

func TestTamperedTrustedCommentRefused(t *testing.T) {
	signer := newTestSigner(t)
	assets := tgz(t, "linux")
	var sums string
	for n, b := range assets {
		h := sha256.Sum256(b)
		sums += hex.EncodeToString(h[:]) + "  " + n + "\n"
	}
	tampered := strings.Replace(signer.sign([]byte(sums)), "trusted comment: file:SHA256SUMS", "trusted comment: file:evil", 1)
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: assets, sums: sums, sig: ptr(tampered)}, "linux", "")
	f.opts.PublicKey = signer.pub
	err := update.Run(context.Background(), f.opts, f.out)
	if err == nil || !strings.Contains(err.Error(), "trusted comment") {
		t.Fatalf("err=%v", err)
	}
	if *f.assetFetched || f.read(t, "lanroam") != "old-lanroam" {
		t.Fatal("changed despite tampered trusted comment")
	}
}

func TestCorruptSignaturesRefused(t *testing.T) {
	badAlg := make([]byte, 74)
	badAlg[0], badAlg[1] = 'X', 'X'
	cases := map[string]string{
		"empty":           "",
		"truncated":       "untrusted comment: x\nAAAA\n",
		"extra line":      "untrusted comment: x\nAAAA\ntrusted comment: y\nAAAA\nextra\n",
		"bad prefix":      "wrong: x\nAAAA\ntrusted comment: y\nAAAA\n",
		"bad sig base64":  "untrusted comment: x\n!!!\ntrusted comment: y\nAAAA\n",
		"bad alg":         "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(badAlg) + "\ntrusted comment: y\n" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + "\n",
		"bad comment hdr": "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(make([]byte, 74)) + "\nwrong: y\nAAAA\n",
		"oversized":       strings.Repeat("a", 128<<10),
	}
	for name, sig := range cases {
		t.Run(name, func(t *testing.T) {
			f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux"), sig: ptr(sig)}, "linux", "")
			if err := update.Run(context.Background(), f.opts, f.out); err == nil {
				t.Fatal("accepted corrupt signature")
			}
			if *f.assetFetched || f.read(t, "lanroam") != "old-lanroam" || len(*f.ran) != 0 {
				t.Fatal("changed despite corrupt signature")
			}
		})
	}
}

func TestRealMinisignVectorsAccepted(t *testing.T) {
	// Independent test vectors produced by the minisign CLI (prehashed ED, multi-block ED and legacy Ed).
	const (
		pub      = "RWRczUpBGpTi4UD3rIV+h7LI09OsY7HkXwOU7jx+M01Urj+DL+1kvQBv"
		sums     = "e0ce1a7f3f76d7bfda0ffdae6e0226aa63b3009c4c4a770c321876aecad0a6c1  lanroam_1.3.0_amd64.deb\n"
		multiPub = "RWSjncfQq7EWl6M5Hr7I4Lf5ydFkT5p8lb63zbOmJbVlUv6v27big3zq"
		multiSum = "e0ce1a7f3f76d7bfda0ffdae6e0226aa63b3009c4c4a770c321876aecad0a6c1  lanroam_1.3.0_amd64.deb\n" +
			"1c5726bf96b1968f905d481c1cc671b833e73a6ba1d9b4044049829d2a8655a0  lanroam_1.3.0_arm64.deb\n" +
			"a8ef53a8d3fe018d6f7b255e9baeed0cd148fa796581a3f0a0ea19f5057b0dcd  lanroam_1.3.0_darwin_arm64.tar.gz\n"
	)
	vectors := map[string]struct{ pub, sums, sig string }{
		"prehashed": {
			pub:  pub,
			sums: sums,
			sig: "untrusted comment: signature from minisign secret key\n" +
				"RURczUpBGpTi4YCygG405KWvtRNnP3UgnsUIphpbM6dWmps8teZBzVj2MOZGJkxdDOzAT7culecGVjII+nhUdOlxDIMXFXqwNgM=\n" +
				"trusted comment: file:SHA256SUMS\n" +
				"WnYjfhK0sXLFFWepGsrgKajMh71eSnR/Wh1xcQe+O0/hj+mtpa1XNxV8KgEu9bzTFY1zzJEp2mxT0lfBEow8DA==\n",
		},
		"prehashed_multiblock": {
			pub:  multiPub,
			sums: multiSum,
			sig: "untrusted comment: signature from minisign secret key\n" +
				"RUSjncfQq7EWl9q4UNFlWoyL16FN4zU2HETagIKar0xgvHPMy5aJkR1gttZo/qL7ntgBMI1D1Ng2dmEwWhvlgrY31KJDQe8dLw4=\n" +
				"trusted comment: file:SHA256SUMS\n" +
				"dEn3wXkL4SLMxwe7ZF4TT7cC09n+PzYKgcFleGkCQDxIPzqHhFGieR2141KBAtI6EbM8NE6dBrZAeWI6sEalAQ==\n",
		},
		"legacy": {
			pub:  pub,
			sums: sums,
			sig: "untrusted comment: signature from minisign secret key\n" +
				"RWRczUpBGpTi4T/C5lJFQBtZi1qVkIh42A/mRvt3+MqWY6ID/p3nncdHa3kVsp+lRmvnWB9JnMEQbQpCFR+ORaFsJR/BV9y35w4=\n" +
				"trusted comment: file:SHA256SUMS\n" +
				"s6VdjSY3qD0FyQmilYpgho9h8LjZG3TjPzJWOJcRMP/LlQRX+W8R1xJRkzipWROGjSRrQ161EsF6MRIpA5LABQ==\n",
		},
	}
	for name, v := range vectors {
		t.Run(name, func(t *testing.T) {
			r := release{tag: "v1.3.0", assets: map[string][]byte{"lanroam_1.3.0_amd64.deb": []byte("pkg")}, sums: v.sums, sig: ptr(v.sig)}
			f := setup(t, "1.2.3", r, "linux", "")
			f.opts.PublicKey = v.pub
			f.opts.PackageDir = f.dir
			f.opts.Has = func(n string) bool { return n == "dpkg" }
			if err := update.Run(context.Background(), f.opts, f.out); err != nil {
				t.Fatal(err)
			}
			if len(*f.ran) != 1 || !strings.HasPrefix((*f.ran)[0], "dpkg -i ") {
				t.Fatalf("ran=%v", *f.ran)
			}
		})
	}
}
