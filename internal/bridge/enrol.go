package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	ErrTokenRejected = errors.New("join token is unknown, used or expired")
	ErrBridgeExists  = errors.New("this Network already has a Bridge")
	ErrRevoked       = errors.New("the Bridge credential was revoked")
)

const credentialFile = "credential"

// EnsureCredential returns the stored Bridge credential, or swaps joinToken for
// one and stores it (0600). Only the public key is sent to Admin.
func EnsureCredential(ctx context.Context, hc *http.Client, adminURL, dataDir, joinToken string, pub wgtypes.Key, port int) (string, error) {
	path := filepath.Join(dataDir, credentialFile)
	if b, err := os.ReadFile(path); err == nil {
		return strings.TrimSpace(string(b)), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if joinToken == "" {
		return "", errors.New("not enrolled: set LANROAM_JOIN_TOKEN (generate one in Admin)")
	}
	cred, err := enrol(ctx, hc, adminURL, joinToken, pub, port)
	if err != nil {
		return "", err
	}
	if err := atomicfile.Write(path, []byte(cred+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("store credential: %w", err)
	}
	return cred, nil
}

func enrol(ctx context.Context, hc *http.Client, adminURL, joinToken string, pub wgtypes.Key, port int) (string, error) {
	body, _ := json.Marshal(map[string]any{"join_token": joinToken, "public_key": pub.String(), "listen_port": port})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL(adminURL, "/bridge/enrol"), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusCreated:
		var out struct {
			Credential string `json:"credential"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Credential == "" {
			return "", fmt.Errorf("enrol: bad response: %v", err)
		}
		return out.Credential, nil
	case http.StatusUnauthorized:
		return "", ErrTokenRejected
	case http.StatusConflict:
		return "", ErrBridgeExists
	default:
		return "", fmt.Errorf("enrol: unexpected status %d", resp.StatusCode)
	}
}

// CheckIn tells Admin the Bridge is alive. ErrRevoked means the credential no longer works.
func CheckIn(ctx context.Context, hc *http.Client, adminURL, credential string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL(adminURL, "/bridge/me"), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+credential)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case revoked(resp, body):
		return ErrRevoked
	default:
		return fmt.Errorf("check-in: unexpected status %d", resp.StatusCode)
	}
}

// revoked reports whether resp is Admin's own "unauthorized" answer to the credential, not a proxy's 401 page or an
// answer to a redirect to another host, where Go drops the credential.
func revoked(resp *http.Response, body []byte) bool {
	if resp.StatusCode != http.StatusUnauthorized || resp.Request == nil || resp.Request.Header.Get("Authorization") == "" {
		return false
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return false
	}
	var e struct{ Code, Message string }
	return json.Unmarshal(body, &e) == nil && e.Code == "unauthorized" && e.Message != ""
}

func apiURL(adminURL, path string) string { return strings.TrimRight(adminURL, "/") + "/api/v1" + path }
