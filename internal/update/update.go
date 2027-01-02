// Package update replaces an installed Client with the latest GitHub release.
package update

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/durable"
	"github.com/applied-chaos/lanroam/internal/version"
)

// DefaultBaseURL is the public repository the Client updates from.
const DefaultBaseURL = "https://github.com/applied-chaos/lanroam"

const (
	maxAsset = 256 << 20
	maxSums  = 1 << 20
	maxSig   = 64 << 10
	maxFile  = 128 << 20 // per binary in the tarball
)

var (
	tagRe  = regexp.MustCompile(`^v\d+\.\d+\.\d+(-rc\.\d+)?$`)
	client = &http.Client{Timeout: 5 * time.Minute}
)

// Options are the machine and release facts Run needs; tests replace Exec, Has, BaseURL and PublicKey.
type Options struct {
	BaseURL    string
	PublicKey  string // minisign public key (base64); empty uses DefaultPublicKey
	Current    string
	GOOS       string
	GOARCH     string
	Exe        string // path of the running lanroam
	DaemonDir  string // where lanroamd lives when it is not beside Exe
	PackageDir string // an Exe under here came from a deb or rpm
	Prerelease bool   // also consider -rc releases
	Version    string // install exactly this release, even an older one
	Exec       func(name string, args ...string) error
	Has        func(name string) bool // is a command on PATH
}

// Run installs the latest stable release (or newest rc with Prerelease) if it is newer than Current, or exactly Version.
func Run(ctx context.Context, o Options, out io.Writer) error {
	tag, err := o.target(ctx)
	if err != nil {
		return err
	}
	order := version.Compare(o.Current, tag)
	if order == 0 || order > 0 && o.Version == "" {
		if o.resolveLinks() == nil && o.unfinished() {
			if err := o.restart(); err != nil {
				return err
			}
		}
		fmt.Fprintf(out, "lanroam %s is up to date\n", version.Bare(o.Current))
		return nil
	}
	if err := o.resolveLinks(); err != nil {
		return err
	}
	asset, install, err := o.pick(version.Bare(tag), order > 0)
	if err != nil {
		return err
	}
	dl := o.BaseURL + "/releases/download/" + tag + "/"
	sums, err := fetch(ctx, dl+"SHA256SUMS", maxSums)
	if err != nil {
		return err
	}
	sig, err := fetch(ctx, dl+"SHA256SUMS.minisig", maxSig)
	if err != nil {
		return fmt.Errorf("release signature: %w; nothing installed", err)
	}
	if err := verifyMinisign(cmp.Or(o.PublicKey, DefaultPublicKey), sums, sig); err != nil {
		return err
	}
	if err := verifyVersion(sums, version.Bare(tag)); err != nil {
		return err
	}
	body, err := fetch(ctx, dl+asset, maxAsset)
	if err != nil {
		return err
	}
	if err := verify(sums, asset, body); err != nil {
		return err
	}
	if err := install(asset, body); err != nil {
		return err
	}
	fmt.Fprintf(out, "Updated lanroam %s to %s\n", version.Bare(o.Current), version.Bare(tag))
	return nil
}

func (o Options) target(ctx context.Context) (string, error) {
	switch {
	case o.Version != "":
		tag := "v" + strings.TrimPrefix(o.Version, "v")
		if !tagRe.MatchString(tag) {
			return "", fmt.Errorf("%q is not a release version", o.Version)
		}
		return tag, nil
	case o.Prerelease:
		return newestTag(ctx, o.BaseURL)
	default:
		return latestTag(ctx, o.BaseURL)
	}
}

// resolveLinks finds the installed command behind a link to it, so that what is replaced is the install, not the link.
func (o *Options) resolveLinks() error {
	exe, err := filepath.EvalSymlinks(o.Exe)
	if err != nil {
		return fmt.Errorf("find the installed lanroam: %w", err)
	}
	o.Exe = exe
	if dir, err := filepath.EvalSymlinks(o.PackageDir); err == nil && o.PackageDir != "" {
		o.PackageDir = dir
	}
	return nil
}

func (o Options) pick(ver string, downgrade bool) (string, func(asset string, body []byte) error, error) {
	if o.GOOS == "linux" && o.PackageDir != "" && filepath.Dir(o.Exe) == filepath.Clean(o.PackageDir) {
		asset, tool, flags := "lanroam_"+ver+"_"+o.GOARCH+".deb", "dpkg", []string{"-i"}
		if !o.Has("dpkg") {
			if !o.Has("rpm") {
				return "", nil, errors.New("lanroam was installed from a package, but there is neither dpkg nor rpm here to update it")
			}
			if rpmArch[o.GOARCH] == "" {
				return "", nil, fmt.Errorf("there is no rpm package for %s", o.GOARCH)
			}
			asset, tool, flags = "lanroam-"+ver+"-1."+rpmArch[o.GOARCH]+".rpm", "rpm", []string{"-U"}
			if downgrade {
				flags = append(flags, "--oldpackage")
			}
		}
		return asset, func(asset string, body []byte) error {
			dir, err := os.MkdirTemp("", "lanroam-update-")
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(dir) }()
			f := filepath.Join(dir, asset)
			if err := os.WriteFile(f, body, 0o600); err != nil {
				return err
			}
			return o.Exec(tool, append(flags, f)...)
		}, nil
	}
	return "lanroam_" + ver + "_" + o.GOOS + "_" + o.GOARCH + ".tar.gz", func(_ string, body []byte) error {
		dir := filepath.Dir(o.Exe)
		if err := replaceBinaries(map[string]string{"lanroam": dir, "lanroamd": cmp.Or(o.DaemonDir, dir)}, body); err != nil {
			return err
		}
		return o.restart()
	}, nil
}

// daemonBackup stays until lanroamd has restarted, so the next run can tell that it has not.
func (o Options) daemonBackup() string {
	return filepath.Join(cmp.Or(o.DaemonDir, filepath.Dir(o.Exe)), "lanroamd.old")
}

func (o Options) unfinished() bool {
	_, err := os.Lstat(o.daemonBackup())
	return err == nil
}

func (o Options) restart() error {
	name, args := "systemctl", []string{"restart", "lanroamd"}
	if o.GOOS == "darwin" {
		name, args = "launchctl", []string{"kickstart", "-k", "system/com.lanroam.lanroamd"}
	}
	if err := o.Exec(name, args...); err != nil {
		return err
	}
	_ = os.Remove(o.daemonBackup())
	return nil
}

var rpmArch = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}

func latestTag(ctx context.Context, base string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	c := &http.Client{Timeout: client.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode/100 != 3 || !strings.Contains(loc, "/releases/tag/") {
		return "", fmt.Errorf("cannot find the latest release (HTTP %d)", resp.StatusCode)
	}
	tag := loc[strings.LastIndex(loc, "/")+1:]
	if !tagRe.MatchString(tag) {
		return "", fmt.Errorf("unexpected release tag %q", tag)
	}
	return tag, nil
}

var feedTagRe = regexp.MustCompile(`/releases/tag/(v\d+\.\d+\.\d+(?:-rc\.\d+)?)"`)

// newestTag is the highest stable or rc tag in the releases feed, which lists pre-releases too.
func newestTag(ctx context.Context, base string) (string, error) {
	b, err := fetch(ctx, base+"/releases.atom", maxSums)
	if err != nil {
		return "", err
	}
	best := ""
	for _, m := range feedTagRe.FindAllStringSubmatch(string(b), -1) {
		if best == "" || version.Compare(m[1], best) > 0 {
			best = m[1]
		}
	}
	if best == "" {
		return "", errors.New("cannot find any release")
	}
	return best, nil
}

func fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("download %s: larger than %d bytes", url, limit)
	}
	return b, err
}

// verifyVersion checks the version that the first line of SHA256SUMS names, so an older signed release cannot stand in for want.
func verifyVersion(sums []byte, want string) error {
	line, _, _ := strings.Cut(string(sums), "\n")
	got, ok := strings.CutPrefix(line, "# version ")
	if !ok {
		return errors.New("the signed SHA256SUMS names no release version; nothing installed")
	}
	if got != want {
		return fmt.Errorf("asked for version %s but the release is signed as version %q; nothing installed", want, got)
	}
	return nil
}

func verify(sums []byte, name string, body []byte) error {
	h := sha256.Sum256(body)
	got := hex.EncodeToString(h[:])
	for _, l := range strings.Split(string(sums), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			if f[0] == got {
				return nil
			}
			return fmt.Errorf("checksum mismatch for %s; nothing installed", name)
		}
	}
	return fmt.Errorf("checksum mismatch for %s: not listed in SHA256SUMS; nothing installed", name)
}

// replaceBinaries stages lanroam and lanroamd next to their targets (dirs by name), then renames both into place. It leaves
// the daemon's backup for restart to remove.
func replaceBinaries(dirs map[string]string, tgz []byte) error {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	staged := map[string]string{}
	cleanup := func() {
		for _, p := range staged {
			_ = os.Remove(p)
		}
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			cleanup()
			return err
		}
		n := path.Base(h.Name)
		if h.Typeflag != tar.TypeReg || (n != "lanroam" && n != "lanroamd") {
			continue
		}
		f, err := os.CreateTemp(dirs[n], "."+n+".new-*")
		if err != nil {
			cleanup()
			return needRoot(err)
		}
		staged[n] = f.Name()
		n2, cerr := io.Copy(f, io.LimitReader(tr, maxFile+1))
		if cerr == nil && n2 > maxFile {
			cerr = fmt.Errorf("%s in the release archive is too large", n)
		}
		if err := errors.Join(cerr, f.Chmod(0o755), f.Sync(), f.Close()); err != nil {
			cleanup()
			return err
		}
	}
	if len(staged) != 2 {
		cleanup()
		return errors.New("release archive lacks lanroam or lanroamd")
	}
	// Keep the pair matched: back up each original, and restore the first if the second swap fails.
	var swapped []string
	rollback := func() {
		for _, n := range swapped {
			_ = durable.Rename(filepath.Join(dirs[n], n+".old"), filepath.Join(dirs[n], n))
		}
	}
	for _, n := range []string{"lanroamd", "lanroam"} {
		dst := filepath.Join(dirs[n], n)
		if err := backUp(dst); err != nil {
			rollback()
			cleanup()
			return needRoot(err)
		}
		swapped = append(swapped, n)
		if err := durable.Rename(staged[n], dst); err != nil {
			rollback()
			cleanup()
			return needRoot(err)
		}
	}
	_ = os.Remove(filepath.Join(dirs["lanroam"], "lanroam.old"))
	return nil
}

// backUp keeps path as path.old. A link leaves path in place, so a crash never leaves no binary at all; a filesystem
// without links gets a rename.
func backUp(path string) error {
	old := path + ".old"
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if _, oldErr := os.Lstat(old); oldErr == nil {
			return nil // an interrupted update left only the backup
		}
		return err
	}
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if os.Link(path, old) == nil {
		return nil
	}
	return os.Rename(path, old)
}

func needRoot(err error) error {
	if errors.Is(err, os.ErrPermission) {
		if runtime.GOOS == "windows" {
			return fmt.Errorf("%w; run as administrator", err)
		}
		return fmt.Errorf("%w; run with sudo", err)
	}
	return err
}
