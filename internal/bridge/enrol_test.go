package bridge

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/private"
)

type fakeAdmin struct {
	enrols   int
	lastBody map[string]any
	status   int    // enrol status; 0 = 201
	reply    string // enrol answer; empty gives a credential
}

func (f *fakeAdmin) server(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/bridge/enrol", func(w http.ResponseWriter, r *http.Request) {
		f.enrols++
		_ = json.NewDecoder(r.Body).Decode(&f.lastBody)
		if f.status != 0 {
			w.WriteHeader(f.status)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(cmp.Or(f.reply, `{"credential":"lrb_secret","network_id":"00000000-0000-0000-0000-000000000001"}`)))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func newKey(t *testing.T) wgtypes.Key {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestEnrolSwapsTokenForCredentialAndStoresIt(t *testing.T) {
	f := &fakeAdmin{}
	s := f.server(t)
	dir := t.TempDir()
	key := newKey(t)

	cred, err := EnsureCredential(t.Context(), s.Client(), s.URL, dir, "jointok", key.PublicKey(), 51820)
	if err != nil || cred != "lrb_secret" {
		t.Fatalf("cred %q err %v", cred, err)
	}
	if f.lastBody["join_token"] != "jointok" || f.lastBody["public_key"] != key.PublicKey().String() || f.lastBody["listen_port"] != float64(51820) {
		t.Fatalf("enrol body %v", f.lastBody)
	}
	if _, leaked := f.lastBody["private_key"]; leaked {
		t.Fatal("private key sent")
	}
	if err := private.Check(filepath.Join(dir, "credential")); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureCredentialReusesStoredCredentialWithoutToken(t *testing.T) {
	f := &fakeAdmin{}
	s := f.server(t)
	dir := t.TempDir()
	key := newKey(t).PublicKey()
	if _, err := EnsureCredential(t.Context(), s.Client(), s.URL, dir, "jointok", key, 51820); err != nil {
		t.Fatal(err)
	}
	cred, err := EnsureCredential(t.Context(), s.Client(), s.URL, dir, "", key, 51820)
	if err != nil || cred != "lrb_secret" || f.enrols != 1 {
		t.Fatalf("restart: %q %v enrols=%d", cred, err, f.enrols)
	}
}

func TestEnsureCredentialNeedsATokenOnFirstStart(t *testing.T) {
	f := &fakeAdmin{}
	s := f.server(t)
	_, err := EnsureCredential(t.Context(), s.Client(), s.URL, t.TempDir(), "", newKey(t).PublicKey(), 51820)
	if err == nil || f.enrols != 0 {
		t.Fatalf("err %v enrols %d", err, f.enrols)
	}
}

func TestEnrolMapsRefusals(t *testing.T) {
	for status, want := range map[int]error{http.StatusUnauthorized: ErrTokenRejected, http.StatusConflict: ErrBridgeExists} {
		f := &fakeAdmin{status: status}
		s := f.server(t)
		dir := t.TempDir()
		_, err := EnsureCredential(t.Context(), s.Client(), s.URL, dir, "tok", newKey(t).PublicKey(), 1)
		if !errors.Is(err, want) {
			t.Errorf("status %d: %v, want %v", status, err, want)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "credential")); statErr == nil {
			t.Errorf("status %d: credential stored", status)
		}
	}
}

func TestEnsureCredentialRefusesAnEmptyStoredOne(t *testing.T) {
	f := &fakeAdmin{}
	s := f.server(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "credential"), []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cred, err := EnsureCredential(t.Context(), s.Client(), s.URL, dir, "jointok", newKey(t).PublicKey(), 1)
	if err == nil || !strings.Contains(err.Error(), filepath.Join(dir, "credential")) || f.enrols != 0 {
		t.Fatalf("cred %q, err %v, enrols %d: want an error naming the file, and the join token unspent", cred, err, f.enrols)
	}
}

func TestEnrolRefusesUnusableAnswers(t *testing.T) {
	for name, reply := range map[string]string{
		"blank credential": `{"credential":" "}`,
		"endless answer":   strings.Repeat(" ", 1<<20) + `{"credential":"lrb_secret"}`,
	} {
		f := &fakeAdmin{reply: reply}
		s := f.server(t)
		dir := t.TempDir()
		if cred, err := EnsureCredential(t.Context(), s.Client(), s.URL, dir, "tok", newKey(t).PublicKey(), 1); err == nil {
			t.Errorf("%s: accepted as %q", name, cred)
		}
		if _, err := os.Stat(filepath.Join(dir, "credential")); err == nil {
			t.Errorf("%s: credential stored", name)
		}
	}
}

func TestEnrolMakesTheDataFolderBeforeItSpendsTheToken(t *testing.T) {
	f := &fakeAdmin{}
	s := f.server(t)
	dir := filepath.Join(t.TempDir(), "var", "data")
	if cred, err := EnsureCredential(t.Context(), s.Client(), s.URL, dir, "tok", newKey(t).PublicKey(), 1); err != nil || cred != "lrb_secret" {
		t.Fatalf("cred %q, err %v", cred, err)
	}
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureCredential(t.Context(), s.Client(), s.URL, filepath.Join(blocked, "data"), "tok", newKey(t).PublicKey(), 1); err == nil || f.enrols != 1 {
		t.Fatalf("err %v, enrols %d: want the token unspent", err, f.enrols)
	}
}
