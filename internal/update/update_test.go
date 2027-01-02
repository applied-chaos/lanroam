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
	"errors"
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
	tag           string
	assets        map[string][]byte
	sums          string // override; empty means computed
	sigOverride   *string
	omitSignature bool
	feed          []string // tags in releases.atom, newest first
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
		sums = "# version " + strings.TrimPrefix(r.tag, "v") + "\n"
		for n, b := range r.assets {
			h := sha256.Sum256(b)
			sums += hex.EncodeToString(h[:]) + "  " + n + "\n"
		}
	}
	mux.HandleFunc("/releases/download/"+r.tag+"/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(sums)) })
	if !r.omitSignature {
		sig := signer.sign([]byte(sums))
		if r.sigOverride != nil {
			sig = *r.sigOverride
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
	r := release{tag: "v1.3.0", assets: tgz(t, "linux"), sums: "# version 1.3.0\n" + strings.Repeat("0", 64) + "  lanroam_1.3.0_linux_amd64.tar.gz\n"}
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

func TestBadTagRejected(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0..%2F..", assets: tgz(t, "linux")}, "linux", "")
	if err := update.Run(context.Background(), f.opts, f.out); err == nil {
		t.Fatal("accepted a malformed tag")
	}
	if len(*f.ran) != 0 {
		t.Fatalf("ran %v", *f.ran)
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
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux"), omitSignature: true}, "linux", "")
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
	oldSig := signer.sign([]byte(strings.Repeat("1", 64) + "  lanroam_1.3.0_linux_amd64.tar.gz\n"))
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: assets, sigOverride: ptr(oldSig)}, "linux", "")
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
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: assets, sums: sums, sigOverride: ptr(tampered)}, "linux", "")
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
	}
	for name, sig := range cases {
		t.Run(name, func(t *testing.T) {
			f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux"), sigOverride: ptr(sig)}, "linux", "")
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
		pub      = "RWQQM4fKxUyAZA81nZCg7OKYGavh65oSjMtze7IxfErtfQ6oYIQL1r1o"
		sums     = "# version 1.3.0\ne0ce1a7f3f76d7bfda0ffdae6e0226aa63b3009c4c4a770c321876aecad0a6c1  lanroam_1.3.0_amd64.deb\n"
		multiPub = "RWRMEwkYnCLeYSPyNMlt9oIPkA5K5MoBcoHmc/GX2BvyujVbu7ROp/0t"
		multiSum = "# version 1.3.0\ne0ce1a7f3f76d7bfda0ffdae6e0226aa63b3009c4c4a770c321876aecad0a6c1  lanroam_1.3.0_amd64.deb\n" +
			"1c5726bf96b1968f905d481c1cc671b833e73a6ba1d9b4044049829d2a8655a0  lanroam_1.3.0_arm64.deb\n" +
			"a8ef53a8d3fe018d6f7b255e9baeed0cd148fa796581a3f0a0ea19f5057b0dcd  lanroam_1.3.0_darwin_arm64.tar.gz\n"
	)
	vectors := map[string]struct{ pub, sums, sig string }{
		"prehashed": {
			pub:  pub,
			sums: sums,
			sig: "untrusted comment: signature from minisign secret key\n" +
				"RUQQM4fKxUyAZGNnf/dez5pNlAo1820I+VwVTOMwXCSkDjJMUZH1+EhP3j692/njLLnYRkKVJXNemT+axCcXHkklTZU5koGeigk=\n" +
				"trusted comment: file:SHA256SUMS\n" +
				"91bGSk7mAJpPCUcBXwwsHqS9ciro0NMheNecD4Rk+RBHOfYEttI9gOu43knNjKzqhTU6cBQgnQDJ4Y07gQ5RDQ==\n",
		},
		"prehashed_multiblock": {
			pub:  multiPub,
			sums: multiSum,
			sig: "untrusted comment: signature from minisign secret key\n" +
				"RURMEwkYnCLeYdXVtNkdmCVRMyzwrSZeRDiK0Vb0yR85QwjfCQWqVI4a3nm8twSU2rZoIz8mclh2uKCDxT24dDZJvxYyoJDPXwo=\n" +
				"trusted comment: file:SHA256SUMS\n" +
				"uqWSsIVMn9N8px2x9U6dsBSm119d0hKHhGLnG7PQOElYQWWwTqL0R1hkt7N35IuXni6335O1VDXEvOLdfRxeDw==\n",
		},
		"legacy": {
			pub:  pub,
			sums: sums,
			sig: "untrusted comment: signature from minisign secret key\n" +
				"RWQQM4fKxUyAZF2g/1tlkFXnGG3WdBvNrKZJFkptP/lsEjPnlFAPDteuTbYECK7UdGrxkF17odxmapXC3rhDyH3uhEDsHgmSVww=\n" +
				"trusted comment: file:SHA256SUMS\n" +
				"Cx1/+0z0M3Agq4N4SPpyKLLK1GBC9b9Ku7LiYtwDr1tgOJuzEDvYj554GNgDhq3TQogp8Q6h8rBX8cWqPYGfAw==\n",
		},
	}
	for name, v := range vectors {
		t.Run(name, func(t *testing.T) {
			r := release{tag: "v1.3.0", assets: map[string][]byte{"lanroam_1.3.0_amd64.deb": []byte("pkg")}, sums: v.sums, sigOverride: ptr(v.sig)}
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

const debSum = "e0ce1a7f3f76d7bfda0ffdae6e0226aa63b3009c4c4a770c321876aecad0a6c1  lanroam_1.3.0_amd64.deb\n"

func debSetup(t *testing.T, current, sums string) fixture {
	t.Helper()
	f := setup(t, current, release{tag: "v1.3.0", assets: map[string][]byte{"lanroam_1.3.0_amd64.deb": []byte("pkg")}, sums: sums}, "linux", "")
	f.opts.PackageDir = f.dir
	f.opts.Has = func(n string) bool { return n == "dpkg" }
	return f
}

func TestReleaseSignedAsAnotherVersionRefused(t *testing.T) {
	for name, sums := range map[string]string{
		"older":               "# version 1.2.9\n" + debSum,
		"release candidate":   "# version 1.3.0-rc.1\n" + debSum,
		"newer":               "# version 1.3.1\n" + debSum,
		"no version":          debSum,
		"version after files": debSum + "# version 1.3.0\n",
	} {
		for _, asked := range []string{"", "1.3.0"} {
			t.Run(name+" asked "+asked, func(t *testing.T) {
				f := debSetup(t, "1.2.3", sums)
				f.opts.Version = asked
				err := update.Run(context.Background(), f.opts, f.out)
				if err == nil || !strings.Contains(err.Error(), "version") || !strings.Contains(err.Error(), "nothing installed") {
					t.Fatalf("err=%v", err)
				}
				if *f.assetFetched || len(*f.ran) != 0 {
					t.Fatalf("downloaded or ran %v", *f.ran)
				}
			})
		}
	}
}

func TestDowngradeNeedsTheVersionNamed(t *testing.T) {
	f := debSetup(t, "1.4.0", "")
	if err := update.Run(context.Background(), f.opts, f.out); err != nil || len(*f.ran) != 0 {
		t.Fatalf("err=%v ran=%v", err, *f.ran)
	}
	f.opts.Version = "v1.3.0"
	if err := update.Run(context.Background(), f.opts, f.out); err != nil || len(*f.ran) != 1 || !strings.HasPrefix((*f.ran)[0], "dpkg -i ") {
		t.Fatalf("err=%v ran=%v", err, *f.ran)
	}
}

func TestRpmDowngradeAllowsTheOlderPackage(t *testing.T) {
	f := setup(t, "1.4.0", release{tag: "v1.3.0", assets: map[string][]byte{"lanroam-1.3.0-1.x86_64.rpm": []byte("pkg")}}, "linux", "")
	f.opts.PackageDir, f.opts.Version = f.dir, "1.3.0"
	f.opts.Has = func(n string) bool { return n == "rpm" }
	if err := update.Run(context.Background(), f.opts, f.out); err != nil || len(*f.ran) != 1 || !strings.HasPrefix((*f.ran)[0], "rpm -U --oldpackage ") {
		t.Fatalf("err=%v ran=%v", err, *f.ran)
	}
}

func TestBadAskedVersionRejected(t *testing.T) {
	for _, v := range []string{"latest", "../1.3.0", "1.3"} {
		f := debSetup(t, "1.2.3", "")
		f.opts.Version = v
		if err := update.Run(context.Background(), f.opts, f.out); err == nil || !strings.Contains(err.Error(), v) {
			t.Fatalf("%s: err=%v", v, err)
		}
	}
}

func TestPackageUpdateNeedsAToolAndAnArchitectureItCanUse(t *testing.T) {
	for name, tc := range map[string]struct{ tool, arch, want string }{
		"no package tool":        {"", "amd64", "neither dpkg nor rpm"},
		"unsupported by our rpm": {"rpm", "riscv64", "riscv64"},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
			f.opts.PackageDir, f.opts.GOARCH = f.dir, tc.arch
			f.opts.Has = func(n string) bool { return n == tc.tool }
			err := update.Run(context.Background(), f.opts, f.out)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v", err)
			}
			if *f.assetFetched || len(*f.ran) != 0 || f.read(t, "lanroam") != "old-lanroam" {
				t.Fatalf("fetched=%v ran=%v", *f.assetFetched, *f.ran)
			}
		})
	}
}

// link makes a command that is a link to the installed one, and returns its path.
func link(t *testing.T, f fixture) string {
	t.Helper()
	l := filepath.Join(t.TempDir(), "lanroam")
	if err := os.Symlink(filepath.Join(f.dir, "lanroam"), l); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	return l
}

func TestALinkedCommandUpdatesTheInstallItPointsTo(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	f.opts.Exe = link(t, f)
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "lanroam") != "new-lanroam" || f.read(t, "lanroamd") != "new-lanroamd" {
		t.Error("the installed binaries were not replaced")
	}
	if fi, err := os.Lstat(f.opts.Exe); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v %v", fi, err)
	}
}

func TestALinkedCommandFromAPackageUsesThePackageManager(t *testing.T) {
	f := debSetup(t, "1.2.3", "")
	f.opts.Exe = link(t, f)
	if err := update.Run(context.Background(), f.opts, f.out); err != nil || len(*f.ran) != 1 {
		t.Fatalf("err=%v ran=%v", err, *f.ran)
	}
}

func TestAMissingExecutableIsAnError(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	f.opts.Exe = filepath.Join(f.dir, "gone")
	if err := update.Run(context.Background(), f.opts, f.out); !errors.Is(err, os.ErrNotExist) || *f.assetFetched {
		t.Fatalf("err=%v fetched=%v", err, *f.assetFetched)
	}
}

func TestUpdateAfterAnInterruptedOneLeavesOnlyTheNewBinaries(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	if err := os.WriteFile(filepath.Join(f.dir, "lanroamd.old"), []byte("older"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(f.dir)
	if len(ents) != 2 || f.read(t, "lanroam") != "new-lanroam" || f.read(t, "lanroamd") != "new-lanroamd" {
		t.Fatalf("left %v", ents)
	}
}

func TestUpdateRepairsABinaryThatOnlyHasItsBackup(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	daemon := filepath.Join(f.dir, "lanroamd")
	if err := os.Rename(daemon, daemon+".old"); err != nil {
		t.Fatal(err)
	}
	if err := update.Run(context.Background(), f.opts, f.out); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(f.dir); len(ents) != 2 || f.read(t, "lanroamd") != "new-lanroamd" {
		t.Fatalf("left %v", ents)
	}
}

func TestAFailedSecondSwapRestoresTheFirst(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	f.opts.DaemonDir = t.TempDir()
	if err := os.Rename(filepath.Join(f.dir, "lanroamd"), filepath.Join(f.opts.DaemonDir, "lanroamd")); err != nil {
		t.Fatal(err)
	}
	// A folder in the way of the backup makes the second swap fail.
	if err := os.MkdirAll(filepath.Join(f.dir, "lanroam.old", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := update.Run(context.Background(), f.opts, f.out); err == nil {
		t.Fatal("want error")
	}
	if b, _ := os.ReadFile(filepath.Join(f.opts.DaemonDir, "lanroamd")); string(b) != "old-lanroamd" || f.read(t, "lanroam") != "old-lanroam" {
		t.Fatalf("lanroamd %q", b)
	}
	if ents, _ := os.ReadDir(f.opts.DaemonDir); len(ents) != 1 || len(*f.ran) != 0 {
		t.Fatalf("left %v, ran %v", ents, *f.ran)
	}
}

func TestAnUpdateWhoseRestartFailedIsFinishedByTheNextRun(t *testing.T) {
	f := setup(t, "1.2.3", release{tag: "v1.3.0", assets: tgz(t, "linux")}, "linux", "")
	run := f.opts.Exec
	f.opts.Exec = func(string, ...string) error { return errors.New("systemd is not answering") }
	if err := update.Run(context.Background(), f.opts, f.out); err == nil {
		t.Fatal("want the failed restart reported")
	}
	f.opts.Exec, f.opts.Current = run, "1.3.0"
	for range 2 {
		if err := update.Run(context.Background(), f.opts, f.out); err != nil {
			t.Fatal(err)
		}
	}
	if len(*f.ran) != 1 || (*f.ran)[0] != "systemctl restart lanroamd" {
		t.Errorf("ran %v, want one restart", *f.ran)
	}
	if ents, _ := os.ReadDir(f.dir); len(ents) != 2 {
		t.Errorf("left %v", ents)
	}
}
