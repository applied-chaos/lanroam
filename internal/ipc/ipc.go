// Package ipc defines the daemon socket API and a client for it.
package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/signin"
	"github.com/applied-chaos/lanroam/internal/version"
)

type LoginRequest struct {
	Name string `json:"name"`
	OS   string `json:"os"`
}

// TokenLogin enrols with an Enrolment token; no browser or approval step.
type TokenLogin struct {
	Token string `json:"token"`
	Name  string `json:"name"`
	OS    string `json:"os"`
}

// AuthorizeRequest asks for the browser sign-in URL. The app owns the PKCE verifier, state and nonce.
type AuthorizeRequest struct {
	Name          string `json:"name"`
	OS            string `json:"os"`
	RedirectURI   string `json:"redirect_uri"`
	CodeChallenge string `json:"code_challenge"`
	State         string `json:"state"`
	Nonce         string `json:"nonce"`
}

type AuthorizeResponse struct {
	URL string `json:"url"`
}

// CodeLogin hands the daemon the authorization code and PKCE verifier from the browser sign-in.
type CodeLogin struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
	Nonce        string `json:"nonce"`
}

// CancelLogin names the browser sign-in to drop by the nonce it was authorised with.
type CancelLogin struct {
	Nonce string `json:"nonce"`
}

// SignInPreview is the Network, and the Account that owns it, a sign-in joined the Device to. Nothing is stored until the user confirms it.
type SignInPreview struct {
	ConfirmID string `json:"confirm_id"`
	NetworkID string `json:"network_id"`
	Network   string `json:"network"`
	Account   string `json:"account"`
	AccountID string `json:"account_id"`
	// ApproverEmail is who approved the sign-in; empty when Admin did not say.
	ApproverEmail string `json:"approver_email,omitempty"`
}

// SignInDecision confirms or declines a SignInPreview.
type SignInDecision struct {
	ConfirmID string `json:"confirm_id"`
}

type LoginStart struct {
	LoginID                 string `json:"login_id"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
}

// ActiveRoute is a route the connected session installed: Via is a gateway address or an interface name.
// Pending means it waits for the home LAN's IPv6 router and has no Via yet.
type ActiveRoute struct {
	Dest    string `json:"dest"`
	Via     string `json:"via"`
	Pending bool   `json:"pending,omitempty"`
}

type NetworkInfo struct {
	NetworkID string `json:"network_id"`
	Network   string `json:"network"`
	// AccountID and Account (its name) identify the Account that owns the Network; empty until Admin has sent them.
	AccountID string `json:"account_id,omitempty"`
	Account   string `json:"account,omitempty"`
	DeviceID  string `json:"device_id"`
	Address   string `json:"address"`
	Connected bool   `json:"connected"`
	// Degraded means changes from an earlier connection are still waiting to be undone.
	Degraded bool `json:"degraded,omitempty"`
	// Reconnecting means the Network should be connected but is not: the daemon is restoring it after a restart,
	// rebuilding a lost session, or waiting for the Bridge to answer again.
	Reconnecting bool           `json:"reconnecting,omitempty"`
	Mode         plan.Mode      `json:"mode"`
	Routes       []netip.Prefix `json:"routes,omitempty"`
	LocalIPv6    plan.LocalIPv6 `json:"local_ipv6,omitempty"`
	// BlockReconnecting means a lost Full mode connection blocks traffic until it is back.
	BlockReconnecting bool `json:"block_reconnecting"`
	// LocalLANBlocked means Full mode cannot reach the visited network's own addresses while connected.
	LocalLANBlocked bool `json:"local_lan_blocked,omitempty"`
	// ManagedSettings are fixed by the organisation and cannot be changed; ignore names you do not know.
	ManagedSettings []plan.ManagedSetting `json:"managed_settings,omitempty"`
	Revoked         bool                  `json:"revoked,omitempty"`
	Suspended       bool                  `json:"suspended,omitempty"`
	Disabled        bool                  `json:"disabled,omitempty"`
	// LANIPv4 and LANIPv6 are the Device's addresses on the Network's LAN, and ActiveRoutes what the session installed. Connected only.
	LANIPv4 string `json:"lan_ipv4,omitempty"`
	LANIPv6 string `json:"lan_ipv6,omitempty"`
	// TrafficBlocked means a Full mode connection was lost, and nothing leaves the computer until it is back or disconnected.
	TrafficBlocked bool `json:"traffic_blocked,omitempty"`
	// LocalDNS means the LAN gave no DNS server in Full mode, so lookups still use the local network's. Connected only.
	LocalDNS bool `json:"local_dns,omitempty"`
	// DNSContested means another program keeps changing the DNS settings in Full mode, so names may not resolve. Connected only.
	DNSContested bool `json:"dns_contested,omitempty"`
	// RefusedDomain is the home LAN's domain when Subnet mode does not look its names up at home, because it is a public
	// suffix such as com. Connected only.
	RefusedDomain string `json:"refused_domain,omitempty"`
	// MACAddress is the Device's MAC on the Network's LAN, stable across connects. Connected only.
	MACAddress   string        `json:"mac_address,omitempty"`
	ActiveRoutes []ActiveRoute `json:"active_routes,omitempty"`
	// LatencyMS is the latest round-trip time to the Bridge in milliseconds. Connected only.
	LatencyMS *int `json:"latency_ms,omitempty"`
	// ConnectPhase is the step a connect or reconnect is on; Connected is false while it is set.
	ConnectPhase string `json:"connect_phase,omitempty"`
	// LastError is why the last connect attempt failed, or that an update is required; NextAttempt (RFC 3339) is when the daemon tries again.
	LastError   string `json:"last_error,omitempty"`
	NextAttempt string `json:"next_attempt,omitempty"`
	// UpdateRequired is set while the Network's Account needs a newer build than this one. Once Blocked the Network
	// is not connected.
	UpdateRequired *version.Requirement `json:"update_required,omitempty"`
	// SignIn is set while the Account asks the user to sign in again from time to time. Once Blocked the Network is
	// not connected. URL is empty if it is not safe to open.
	SignIn *signin.Deadline `json:"sign_in,omitempty"`
	// ConnectsAgain means lanroamd still holds a Network it dropped for an update or a sign-in, and connects it by itself
	// afterwards. It is false once the user disconnects.
	ConnectsAgain bool `json:"connects_again,omitempty"`
}

var plainName = regexp.MustCompile(`^[\p{L}\p{N}_][\p{L}\p{M}\p{N} _.'-]*$`)

// Command is the CLI command that does verb to a Network, for a user to paste into a shell. The name comes from the
// server, so one that a shell could act on is replaced by the ID.
func Command(verb, network, id string) string {
	switch {
	case !plainName.MatchString(network):
		network = id
	case strings.ContainsAny(network, " '"):
		network = `"` + network + `"`
	}
	return "lanroam " + verb + " " + network
}

// ModeRequest sets a Network's routing mode, extra routes (Subnet mode only), local IPv6 policy and blocking while reconnecting.
// Routes stay strings on the wire so the daemon can name the field when one does not parse.
type ModeRequest struct {
	Mode      plan.Mode      `json:"mode,omitempty"`
	Routes    []string       `json:"routes,omitempty"`
	LocalIPv6 plan.LocalIPv6 `json:"local_ipv6,omitempty"`
	// BlockReconnecting is nil to leave it as it is.
	BlockReconnecting *bool `json:"block_reconnecting,omitempty"`
}

type Status struct {
	Version  string        `json:"version"`
	Networks []NetworkInfo `json:"networks"`
	// Versions Admin asked for, as last seen. Empty when Admin sent none.
	MinVersion         string `json:"min_version,omitempty"`
	RecommendedVersion string `json:"recommended_version,omitempty"`
	UpdateRequired     bool   `json:"update_required"`
	UpdateAvailable    bool   `json:"update_available"`
	// Server is the Admin URL the daemon talks to.
	Server string `json:"server"`
	// UserName and UserEmail identify the signed-in User, when known.
	UserName  string `json:"user_name,omitempty"`
	UserEmail string `json:"user_email,omitempty"`
}

// ServerRequest is the body of PUT /v1/server.
type ServerRequest struct {
	URL string `json:"url"`
}

type errorBody struct {
	Error string `json:"error"`
}

// Client calls the daemon over its Unix socket, or its named pipe on Windows.
type Client struct {
	http *http.Client
}

// Dial returns a Client for the socket at path.
func Dial(path string) *Client {
	return &Client{http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialConn(ctx, path)
		},
	}}}
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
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
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read lanroamd reply: %w", err)
	}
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

// LoginAuthorize returns the browser URL for a PKCE sign-in.
func (c *Client) LoginAuthorize(ctx context.Context, r AuthorizeRequest) (AuthorizeResponse, error) {
	var out AuthorizeResponse
	return out, c.call(ctx, "POST", "/v1/login/authorize", r, &out)
}

// LoginCancel ends a browser sign-in that will not deliver a code.
func (c *Client) LoginCancel(ctx context.Context, nonce string) error {
	return c.call(ctx, "POST", "/v1/login/cancel", CancelLogin{Nonce: nonce}, nil)
}

// LoginCode redeems the authorization code and registers the Device. It is stored only after LoginConfirm.
func (c *Client) LoginCode(ctx context.Context, r CodeLogin) (SignInPreview, error) {
	var out SignInPreview
	return out, c.call(ctx, "POST", "/v1/login/code", r, &out)
}

// LoginConfirm stores the Device of a previewed sign-in.
func (c *Client) LoginConfirm(ctx context.Context, confirmID string) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "POST", "/v1/login/confirm", SignInDecision{ConfirmID: confirmID}, &out)
}

// LoginDecline discards a previewed sign-in and removes its Device from Admin.
func (c *Client) LoginDecline(ctx context.Context, confirmID string) error {
	return c.call(ctx, "POST", "/v1/login/decline", SignInDecision{ConfirmID: confirmID}, nil)
}

// LoginWait blocks until the code is approved and the Device is registered. It is stored only after LoginConfirm.
func (c *Client) LoginWait(ctx context.Context, loginID string) (SignInPreview, error) {
	var out SignInPreview
	// Not ".../wait", which stored without asking: a version mismatch must fail instead.
	return out, c.call(ctx, "POST", "/v1/login/"+url.PathEscape(loginID)+"/approval", nil, &out)
}

// LoginToken redeems an Enrolment token and returns the enrolled Device.
func (c *Client) LoginToken(ctx context.Context, r TokenLogin) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "POST", "/v1/login/token", r, &out)
}

func (c *Client) Networks(ctx context.Context) ([]NetworkInfo, error) {
	var out []NetworkInfo
	return out, c.call(ctx, "GET", "/v1/networks", nil, &out)
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var out Status
	return out, c.call(ctx, "GET", "/v1/status", nil, &out)
}

// CheckUpdate asks Admin which version it recommends now, signed in or not, and returns the Status with it.
func (c *Client) CheckUpdate(ctx context.Context) (Status, error) {
	var out Status
	return out, c.call(ctx, "POST", "/v1/update-check", nil, &out)
}

// SetServer saves the Admin URL; "" goes back to the default. Refused while a Network is enrolled.
func (c *Client) SetServer(ctx context.Context, url string) error {
	return c.call(ctx, "PUT", "/v1/server", ServerRequest{URL: url}, nil)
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

// Up connects a Network (name or ID; empty picks the only one).
func (c *Client) Up(ctx context.Context, network string) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "POST", "/v1/up", map[string]string{"network": network}, &out)
}

// Down disconnects whichever Network is connected.
func (c *Client) Down(ctx context.Context) error {
	return c.call(ctx, "POST", "/v1/down", nil, nil)
}

// SetMode stores the routing mode (full or subnet) for a Network and applies it if connected.
func (c *Client) SetMode(ctx context.Context, network string, mode plan.Mode, routes ...netip.Prefix) (NetworkInfo, error) {
	return c.SetRouting(ctx, network, ModeRequest{Mode: mode, Routes: prefixStrings(routes)})
}

// SetLocalIPv6 stores the local IPv6 policy (block or allow) for a Network and applies it if connected.
func (c *Client) SetLocalIPv6(ctx context.Context, network string, localIPv6 plan.LocalIPv6) (NetworkInfo, error) {
	return c.SetRouting(ctx, network, ModeRequest{LocalIPv6: localIPv6})
}

// SetBlockReconnecting stores whether a Network blocks traffic while reconnecting, and applies it at once.
func (c *Client) SetBlockReconnecting(ctx context.Context, network string, on bool) (NetworkInfo, error) {
	return c.SetRouting(ctx, network, ModeRequest{BlockReconnecting: &on})
}

// SetRouting updates a Network's routing mode, routes, local IPv6 policy and/or blocking while reconnecting, and applies it if connected.
func (c *Client) SetRouting(ctx context.Context, network string, req ModeRequest) (NetworkInfo, error) {
	var out NetworkInfo
	return out, c.call(ctx, "PUT", "/v1/networks/"+url.PathEscape(network)+"/mode", req, &out)
}

// LogLine is one recent lanroamd log line.
type LogLine struct {
	Time  string            `json:"time"`
	Level string            `json:"level"`
	Msg   string            `json:"msg"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// Logs returns the daemon's recent log lines.
func (c *Client) Logs(ctx context.Context) ([]LogLine, error) {
	var out []LogLine
	return out, c.call(ctx, "GET", "/v1/logs", nil, &out)
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

const HowToUpdate = `Run "sudo lanroam update", or on Windows open the app's settings and choose Install update (choose Check now first if it is not shown).`
