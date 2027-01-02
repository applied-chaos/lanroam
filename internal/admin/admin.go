// Package admin is the Client's view of the Admin API (device code sign-in, Device and Profile).
package admin

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/signin"
	"github.com/applied-chaos/lanroam/internal/version"
)

// Client talks to one Admin instance.
type Client struct {
	base    string
	http    *http.Client
	version string
}

// keepRedirect returns a redirect as the answer: following it would hand tokens to wherever it points.
func keepRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// WithVersion sends this Client's version (bare semver) as X-Client-Version on every call.
func (c *Client) WithVersion(v string) *Client {
	c.version = v
	return c
}

// New returns a Client for the Admin API at base (the host URL, without /api/v1).
func New(base string, h *http.Client) *Client {
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	own := *h
	own.CheckRedirect = keepRedirect
	return &Client{base: strings.TrimSuffix(base, "/") + "/api/v1", http: &own}
}

// CloseIdle drops pooled connections, whose source address may no longer exist.
func (c *Client) CloseIdle() { c.http.CloseIdleConnections() }

// Error is a non-2xx API answer. Code is the OAuth `error` or API error code.
type Error struct {
	Status      int
	Code        string
	Description string
	// Reason is why Admin refused a refresh token that is still good.
	Reason string
	// Set with code client_update_required (HTTP 426).
	MinClientVersion, RecommendedClientVersion string
	// RetryAfter is the delay a 429 asked for; zero when absent.
	RetryAfter time.Duration
}

// IsUpdateRequired reports Admin refusing this Client's version, with the versions it named.
func IsUpdateRequired(err error) (*Error, bool) {
	var e *Error
	return e, errors.As(err, &e) && e.Code == "client_update_required"
}

func (e *Error) Error() string {
	return fmt.Sprintf("admin: %d %s %s", e.Status, e.Code, e.Description)
}

// IsCode reports whether err is an *Error with the given code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// IsUnauthorized reports a 401 from Admin.
func IsUnauthorized(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusUnauthorized
}

// IsDisabled reports Admin refusing a call because the Device is disabled.
func IsDisabled(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Reason == "device_disabled" || e.Code == "device_disabled")
}

// IsRefusal reports Admin itself turning a request down. A proxy's error page and a rate limit are not refusals.
func IsRefusal(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Code != "" && e.Status/100 == 4 && e.Status != http.StatusTooManyRequests
}

// IsSuspended reports Admin refusing a call because the Device, Network, Membership or Account is Suspended. The status
// alone does not say so: captive portals and proxies answer 403 too.
func IsSuspended(err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code {
	case "account_suspended", "device_suspended", "network_suspended", "membership_suspended", "suspended":
		return true
	case "access_denied":
		return strings.Contains(strings.ToLower(e.Description), "suspend")
	}
	return e.Reason == "suspended"
}

type DeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type Token struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Nonce        string `json:"nonce,omitempty"`
	// ApproverEmail names who approved an interactive sign-in; an older Admin omits it.
	ApproverEmail string `json:"approver_email,omitempty"`
}

// NetworkRef names the Network a Device belongs to.
type NetworkRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// DeviceRef names the Device a Profile is for.
type DeviceRef struct {
	ID string `json:"id"`
}

// UserRef names the signed-in User a Profile is for.
type UserRef struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// Profile is the connection profile.
type Profile struct {
	Network         NetworkRef `json:"network"`
	AccountID       string     `json:"account_id"`
	AccountName     string     `json:"account_name"`
	Endpoint        string     `json:"endpoint"`
	BridgePublicKey string     `json:"bridge_public_key"`
	// BridgeKEMPublicKey is absent until the Bridge has reported one; PSK is the ciphertext Admin holds for this Device.
	BridgeKEMPublicKey string `json:"bridge_kem_public_key"`
	PSK                string `json:"psk"`
	DeviceAddress      string `json:"device_address"`
	BridgeAddress      string `json:"bridge_address"`
	MTU                int    `json:"mtu"`
	Keepalive          int    `json:"keepalive"`

	// RouteMode, Routes and LocalIPv6 are empty from Admins that predate them.
	RouteMode plan.Mode      `json:"route_mode"`
	Routes    []netip.Prefix `json:"routes"`
	LocalIPv6 plan.LocalIPv6 `json:"local_ipv6,omitempty"`
	// BlockReconnecting absent means off.
	BlockReconnecting bool `json:"block_reconnecting,omitempty"`
	// LocalLANAccess absent means allowed.
	LocalLANAccess *bool `json:"local_lan_access,omitempty"`
	// ManagedSettings is absent from Admins that predate it: nothing is managed.
	ManagedSettings []plan.ManagedSetting `json:"managed_settings"`

	// LANIPv4Prefixes are the home LAN's subnets: absent or empty when they are not known.
	LANIPv4Prefixes []netip.Prefix `json:"lan_ipv4_prefixes"`

	MinClientVersion         string `json:"min_client_version"`
	RecommendedClientVersion string `json:"recommended_client_version"`
	// UpdateRequired is the Account's minimum, apart from Admin's global one above.
	UpdateRequired *version.Requirement `json:"update_required"`
	// SignIn is absent when no repeat single sign-on applies, and from Admins that predate it.
	SignIn *signin.Deadline `json:"sign_in"`

	// Device is absent from Admins that predate it.
	Device *DeviceRef `json:"device,omitempty"`
	// User is absent from Admins that predate it.
	User *UserRef `json:"user,omitempty"`
}

type Device struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address"`
	Owner     string `json:"owner"`
}

func (c *Client) do(ctx context.Context, method, path string, bearer string, form url.Values, body any, out any) error {
	var rd io.Reader
	ctype := ""
	switch {
	case form != nil:
		rd, ctype = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	case body != nil:
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd, ctype = bytes.NewReader(b), "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Accept", "application/json")
	if c.version != "" {
		req.Header.Set("X-Client-Version", c.version)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return answerError(resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return err
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.Unmarshal(raw, out)
}

const maxAnswer = 1 << 20

func answerError(resp *http.Response) error {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return err
	}
	e := &Error{Status: resp.StatusCode}
	if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
		e.RetryAfter = time.Duration(n) * time.Second
	}
	if resp.StatusCode/100 == 3 {
		e.Description = "unexpected redirect; check the Admin server address"
		return e
	}
	var p struct {
		Error       string `json:"error"`
		Code        string `json:"code"`
		Description string `json:"error_description"`
		Message     string `json:"message"`
		Reason      string `json:"reason"`
		Min         string `json:"min_client_version"`
		Recommended string `json:"recommended_client_version"`
	}
	_ = json.Unmarshal(raw, &p)
	e.Code, e.Reason = cmp.Or(p.Error, p.Code), p.Reason
	e.Description = cmp.Or(p.Description, p.Message)
	e.MinClientVersion, e.RecommendedClientVersion = p.Min, p.Recommended
	return e
}

// withMachineID adds machine_id unless empty, which the contract rejects.
func withMachineID(v url.Values, id string) url.Values {
	if id != "" {
		v.Set("machine_id", id)
	}
	return v
}

// RequestDeviceCode starts a device code sign-in (RFC 8628).
func (c *Client) RequestDeviceCode(ctx context.Context, name, os, appVersion, machineID string) (DeviceAuthorization, error) {
	var out DeviceAuthorization
	err := c.do(ctx, "POST", "/oauth/device_authorization", "", withMachineID(url.Values{"name": {name}, "os": {os}, "app_version": {appVersion}}, machineID), nil, &out)
	return out, err
}

const enrolmentGrant = "urn:lanroam:params:oauth:grant-type:enrolment_token"

// ExchangeEnrolmentToken redeems an Enrolment token for a session, registering publicKey for the Device.
// Errors carry invalid_grant (expired, used or revoked token) or invalid_request.
func (c *Client) ExchangeEnrolmentToken(ctx context.Context, token, publicKey, kemPublicKey, name, os, appVersion, machineID string) (Token, error) {
	var out Token
	err := c.do(ctx, "POST", "/oauth/token", "", withMachineID(url.Values{"grant_type": {enrolmentGrant}, "enrolment_token": {token}, "public_key": {publicKey},
		"kem_public_key": {kemPublicKey}, "name": {name}, "os": {os}, "app_version": {appVersion}}, machineID), nil, &out)
	return out, err
}

// ExchangeAuthorizationCode redeems a browser sign-in code (PKCE). Errors carry invalid_grant (expired, reused or wrong verifier).
func (c *Client) ExchangeAuthorizationCode(ctx context.Context, code, verifier, redirectURI string) (Token, error) {
	var out Token
	err := c.do(ctx, "POST", "/oauth/token", "", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}}, nil, &out)
	return out, err
}

// AuthorizeURL is the browser sign-in page for the given query.
func (c *Client) AuthorizeURL(q url.Values) string {
	return strings.TrimSuffix(c.base, "/api/v1") + "/oauth/authorize?" + q.Encode()
}

// ExchangeDeviceCode polls once. Errors carry authorization_pending, slow_down, access_denied or expired_token.
func (c *Client) ExchangeDeviceCode(ctx context.Context, deviceCode string) (Token, error) {
	var out Token
	err := c.do(ctx, "POST", "/oauth/token", "", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {deviceCode}}, nil, &out)
	return out, err
}

// Refresh rotates a refresh token and reports the machine ID. The old token is dead after a successful call.
func (c *Client) Refresh(ctx context.Context, refreshToken, machineID string) (Token, error) {
	var out Token
	err := c.do(ctx, "POST", "/oauth/token", "", withMachineID(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}, machineID), nil, &out)
	return out, err
}

// RegisterDevice registers the Client's public keys, creating the Device (idempotent for the same keys).
func (c *Client) RegisterDevice(ctx context.Context, access, publicKey, kemPublicKey string) (Device, error) {
	var out Device
	err := c.do(ctx, "PUT", "/client/device", access, nil, map[string]string{"public_key": publicKey, "kem_public_key": kemPublicKey}, &out)
	return out, err
}

// SubmitPSK sends the ciphertext encapsulated to bridgeKEMKey. Errors carry stale_bridge_key (the Bridge key changed),
// no_kem_key and not_registered (register the Device with its ML-KEM key first), and bridge_not_ready.
func (c *Client) SubmitPSK(ctx context.Context, access, bridgeKEMKey, ciphertext string) error {
	return c.do(ctx, "PUT", "/client/psk", access, nil, map[string]string{"bridge_kem_public_key": bridgeKEMKey, "ciphertext": ciphertext}, nil)
}

// LANReport is what the Client tells Admin about its addresses. Empty Network fields clear what Admin holds.
type LANReport struct {
	LANIP       string `json:"lan_ip"`
	NetworkIPv4 string `json:"network_ipv4,omitempty"`
	NetworkIPv6 string `json:"network_ipv6,omitempty"`
	MAC         string `json:"mac,omitempty"` // the bridged MAC, so the owner can reserve its lease
}

// ReportLANIP replaces the addresses Admin holds for this Device.
func (c *Client) ReportLANIP(ctx context.Context, access string, r LANReport) error {
	return c.do(ctx, "PUT", "/client/lan-ip", access, nil, r, nil)
}

// Profile fetches the connection profile.
func (c *Client) Profile(ctx context.Context, access string) (Profile, error) {
	var out Profile
	err := c.do(ctx, "GET", "/client/profile", access, nil, nil, &out)
	return out, err
}

// RecommendedVersion is the Client version Admin recommends, empty when it names none. It needs no sign-in.
func (c *Client) RecommendedVersion(ctx context.Context) (string, error) {
	var out struct {
		Recommended string `json:"recommended_client_version"`
	}
	err := c.do(ctx, "GET", "/version", "", nil, nil, &out)
	return out.Recommended, err
}

// Routing is a Device's Route mode, extra routes, local IPv6 policy and blocking while reconnecting.
type Routing struct {
	RouteMode plan.Mode      `json:"route_mode"`
	Routes    []netip.Prefix `json:"routes"`
	LocalIPv6 plan.LocalIPv6 `json:"local_ipv6,omitempty"`
	// BlockReconnecting is nil to leave it as it is, and in a reply from an Admin that predates it.
	BlockReconnecting *bool `json:"block_reconnecting,omitempty"`
}

// SetRouteMode replaces this Device's Route mode and routes (idempotent) and returns what Admin stored.
func (c *Client) SetRouteMode(ctx context.Context, access string, r Routing) (Routing, error) {
	if r.Routes == nil {
		r.Routes = []netip.Prefix{}
	}
	var out Routing
	err := c.do(ctx, "PUT", "/client/route-mode", access, nil, r, &out)
	return out, err
}

// RevokeDevice deletes the calling Device. Not in the pinned contract yet.
func (c *Client) RevokeDevice(ctx context.Context, access string) error {
	return c.do(ctx, "DELETE", "/client/device", access, nil, nil, nil)
}
