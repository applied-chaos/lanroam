// Package ipc defines the daemon socket API and a client for it.
package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultSocket is where lanroamd listens.
const DefaultSocket = "/var/run/lanroam.sock"

type LoginRequest struct {
	Name string `json:"name"`
	OS   string `json:"os"`
}

type LoginStart struct {
	LoginID                 string `json:"login_id"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
}

// Connection states, as in NetworkInfo.State.
const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateUnderlayDown = "underlay_down"
	StateReconnecting = "reconnecting"
	StateRevoked      = "revoked"
)

type NetworkInfo struct {
	NetworkID string `json:"network_id"`
	Network   string `json:"network"`
	DeviceID  string `json:"device_id"`
	Address   string `json:"address"`
	// Connected is true while the tunnel is up, including when the underlay is down.
	Connected bool   `json:"connected"`
	Revoked   bool   `json:"revoked,omitempty"`
	State     string `json:"state"`
	// Mode is "full" or "subnet"; Routes are the extra CIDRs Subnet mode sends through the Network.
	Mode    string   `json:"mode"`
	Routes  []string `json:"routes,omitempty"`
	Lease   string   `json:"lease,omitempty"`
	IPv6    string   `json:"ipv6,omitempty"`
	RxBytes uint64   `json:"rx_bytes,omitempty"`
	TxBytes uint64   `json:"tx_bytes,omitempty"`
	// Error is the last connection failure; RetryAt is when the daemon tries again.
	Error   string     `json:"error,omitempty"`
	RetryAt *time.Time `json:"retry_at,omitempty"`

	UpdateRequired           bool   `json:"update_required,omitempty"`
	UpdateAvailable          bool   `json:"update_available,omitempty"`
	MinClientVersion         string `json:"min_client_version,omitempty"`
	RecommendedClientVersion string `json:"recommended_client_version,omitempty"`
}

type ModeRequest struct {
	Mode   string   `json:"mode"`
	Routes []string `json:"routes,omitempty"`
}

type Status struct {
	Version  string        `json:"version"`
	Networks []NetworkInfo `json:"networks"`
}

type errorBody struct {
	Error string `json:"error"`
}

// Client calls the daemon over its Unix socket.
type Client struct {
	http *http.Client
}

// Dial returns a Client for the socket at path.
func Dial(path string) *Client {
	return &Client{http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}}
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://lanroamd"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach lanroamd: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		var e errorBody
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s", e.Error)
		}
		return fmt.Errorf("lanroamd: %s", resp.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (c *Client) LoginStart(ctx context.Context, r LoginRequest) (LoginStart, error) {
	var out LoginStart
	return out, c.call(ctx, "POST", "/v1/login", r, &out)
}

// LoginWait blocks until the code is approved and the Device is enrolled.
func (c *Client) LoginWait(ctx context.Context, loginID string) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "POST", "/v1/login/"+url.PathEscape(loginID)+"/wait", nil, &out)
}

func (c *Client) Networks(ctx context.Context) ([]NetworkInfo, error) {
	var out []NetworkInfo
	return out, c.call(ctx, "GET", "/v1/networks", nil, &out)
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var out Status
	return out, c.call(ctx, "GET", "/v1/status", nil, &out)
}

// Logout tears down, revokes and forgets the Device for a Network (name or ID).
func (c *Client) Logout(ctx context.Context, network string) error {
	return c.call(ctx, "DELETE", "/v1/networks/"+url.PathEscape(network), nil, nil)
}

// Refresh rotates the refresh token and re-fetches the Profile.
func (c *Client) Refresh(ctx context.Context, network string) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "POST", "/v1/networks/"+url.PathEscape(network)+"/refresh", nil, &out)
}

// Diag returns the redacted support bundle as JSON.
func (c *Client) Diag(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.call(ctx, "GET", "/v1/diag", nil, &out)
}

// Up connects a Network (name or ID), disconnecting any other.
func (c *Client) Up(ctx context.Context, network string) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "POST", "/v1/networks/"+url.PathEscape(network)+"/up", nil, &out)
}

// Down disconnects whatever is connected and restores routes and DNS.
func (c *Client) Down(ctx context.Context) error {
	return c.call(ctx, "POST", "/v1/down", nil, nil)
}

// SetMode saves how much traffic a Network carries, reconnecting it if it is up.
func (c *Client) SetMode(ctx context.Context, network, mode string, routes []string) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "POST", "/v1/networks/"+url.PathEscape(network)+"/mode", ModeRequest{Mode: mode, Routes: routes}, &out)
}
