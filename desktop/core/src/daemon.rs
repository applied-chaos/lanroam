//! The lanroamd socket API: types, the `Daemon` trait the app depends on, and the real client over the Unix socket or named pipe.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use crate::transport;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonError {
    NotInstalled,
    NotRunning,
    Denied(String),
    Api { status: u16, message: String },
    Io(String),
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DaemonError::NotInstalled => write!(f, "The LANRoam service is not installed."),
            DaemonError::NotRunning => write!(f, "The LANRoam service is not running."),
            DaemonError::Denied(m) | DaemonError::Api { message: m, .. } | DaemonError::Io(m) => write!(f, "{m}"),
        }
    }
}

/// A route lanroamd installed: `via` is a gateway address or an interface name. A `pending` route waits for the
/// home LAN's IPv6 router and has no `via`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct ActiveRoute {
    pub dest: String,
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub pending: bool,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    #[default]
    Full,
    Subnet,
}

fn deserialize_route_mode<'de, D>(de: D) -> Result<RouteMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(de)?;
    match s.as_str() {
        "" | "full" => Ok(RouteMode::Full),
        "subnet" => Ok(RouteMode::Subnet),
        other => Err(serde::de::Error::unknown_variant(other, &["full", "subnet"])),
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LocalIPv6 {
    #[default]
    Block,
    Allow,
}

fn deserialize_local_ipv6<'de, D>(de: D) -> Result<LocalIPv6, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(de)?;
    match s.as_str() {
        "" | "block" => Ok(LocalIPv6::Block),
        "allow" => Ok(LocalIPv6::Allow),
        other => Err(serde::de::Error::unknown_variant(other, &["block", "allow"])),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutingUpdate {
    pub mode: RouteMode,
    pub routes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_ipv6: Option<LocalIPv6>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_reconnecting: Option<bool>,
}

/// The repeat single sign-on a company asks for. `blocked` means the Network is dropped until the user signs in.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct SignIn {
    #[serde(default)]
    pub due_at: String,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub due_soon: bool,
    #[serde(default)]
    pub every_days: u32,
    /// Empty when lanroamd found it unsafe to open.
    #[serde(default)]
    pub url: String,
}

/// A newer build the Network's Account asks for. Once `blocked` the Network is dropped until the app is updated.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct Requirement {
    #[serde(default)]
    pub minimum_version: String,
    #[serde(default)]
    pub deadline: String,
    #[serde(default)]
    pub blocked: bool,
}

/// A setting the organisation fixes.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Managed {
    RouteMode,
    LocalIpv6,
    BlockReconnecting,
    LocalLanAccess,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct NetworkInfo {
    pub network_id: String,
    pub network: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub degraded: bool,
    #[serde(default, deserialize_with = "deserialize_route_mode")]
    pub mode: RouteMode,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_local_ipv6")]
    pub local_ipv6: LocalIPv6,
    #[serde(default)]
    pub block_reconnecting: bool,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub disabled: bool,
    /// The Device's addresses on the Network's LAN, and the routes the session installed. Empty unless connected.
    #[serde(default)]
    pub lan_ipv4: String,
    #[serde(default)]
    pub lan_ipv6: String,
    #[serde(default)]
    pub local_dns: bool,
    #[serde(default)]
    pub dns_contested: bool,
    #[serde(default)]
    pub traffic_blocked: bool,
    #[serde(default)]
    pub refused_domain: String,
    #[serde(default)]
    pub mac_address: String,
    #[serde(default)]
    pub active_routes: Vec<ActiveRoute>,
    #[serde(default)]
    pub reconnecting: bool,
    /// The step a connect is on, why the last attempt failed, and when the next one is due (RFC 3339).
    #[serde(default)]
    pub connect_phase: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub next_attempt: String,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub sign_in: Option<SignIn>,
    #[serde(default)]
    pub update_required: Option<Requirement>,
    /// A dropped Network that lanroamd connects again by itself.
    #[serde(default)]
    pub connects_again: bool,
    #[serde(default)]
    pub managed_settings: Vec<Managed>,
    #[serde(default)]
    pub local_lan_blocked: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct Status {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub networks: Vec<NetworkInfo>,
    #[serde(default)]
    pub min_version: String,
    #[serde(default)]
    pub recommended_version: String,
    #[serde(default)]
    pub update_required: bool,
    #[serde(default)]
    pub update_available: bool,
    /// The Admin URL lanroamd talks to.
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_email: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct LogLine {
    pub time: String,
    pub level: String,
    pub msg: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AuthorizeRequest {
    pub name: String,
    pub os: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CodeLogin {
    pub code: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub nonce: String,
}

/// The Network a browser sign-in joined this machine to. Nothing is stored until it is confirmed.
#[derive(Debug, Clone, Deserialize, PartialEq, Default)]
pub struct SignInPreview {
    pub confirm_id: String,
    pub network: String,
    pub account: String,
    /// Empty when the server did not say.
    #[serde(default)]
    pub approver_email: String,
}

pub trait Daemon: Send + Sync {
    fn status(&self) -> Result<Status, DaemonError>;
    /// Status after asking Admin which version it recommends now.
    fn check_update(&self) -> Result<Status, DaemonError>;
    fn up(&self, network: &str) -> Result<NetworkInfo, DaemonError>;
    fn down(&self) -> Result<(), DaemonError>;
    fn logout(&self, network: &str) -> Result<(), DaemonError>;
    /// `routes` only apply in Subnet mode.
    fn set_mode(&self, network: &str, update: &RoutingUpdate) -> Result<NetworkInfo, DaemonError>;
    /// The redacted support bundle, as JSON text.
    fn diag(&self) -> Result<String, DaemonError>;
    fn logs(&self) -> Result<Vec<LogLine>, DaemonError>;
    /// The browser URL for a PKCE sign-in.
    fn authorize(&self, req: &AuthorizeRequest) -> Result<String, DaemonError>;
    /// Redeems the browser code and registers the Device without storing it.
    fn login_code(&self, req: &CodeLogin) -> Result<SignInPreview, DaemonError>;
    /// Stores the Device of a previewed sign-in.
    fn login_confirm(&self, confirm_id: &str) -> Result<NetworkInfo, DaemonError>;
    /// Discards a previewed sign-in and removes its Device from Admin.
    fn login_decline(&self, confirm_id: &str) -> Result<(), DaemonError>;
    /// Ends a browser sign-in that will not finish.
    fn login_cancel(&self, nonce: &str) -> Result<(), DaemonError>;
    /// Saves the Admin URL; "" goes back to the default.
    fn set_server(&self, url: &str) -> Result<(), DaemonError>;
}

/// Talks HTTP/1.1 to lanroamd over its Unix socket, or its named pipe on Windows.
pub struct SocketDaemon {
    pub socket: PathBuf,
    /// Service files whose presence means the daemon is installed even when its socket is gone.
    pub installed_markers: Vec<PathBuf>,
}

impl SocketDaemon {
    pub fn system() -> SocketDaemon {
        let socket = std::env::var("LANROAM_SOCKET").unwrap_or_else(|_| transport::DEFAULT_SOCKET.into());
        SocketDaemon {
            socket: socket.into(),
            installed_markers: [
                "/Library/LaunchDaemons/com.lanroam.lanroamd.plist",
                "/usr/lib/systemd/system/lanroamd.service",
                "/lib/systemd/system/lanroamd.service",
                "/etc/systemd/system/lanroamd.service",
            ]
            .map(PathBuf::from)
            .to_vec(),
        }
    }

    fn call(&self, method: &str, path: &str, body: Option<String>) -> Result<String, DaemonError> {
        let mut s = transport::connect(&self.socket, Duration::from_secs(60)).map_err(|e| self.connect_error(e))?;
        let body = body.unwrap_or_default();
        let ctype = if body.is_empty() {
            ""
        } else {
            "Content-Type: application/json\r\n"
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: lanroamd\r\n{ctype}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).map_err(|e| DaemonError::Io(e.to_string()))?;
        let (status, body) = parse_response(&read_reply(&mut s)?)?;
        if (200..300).contains(&status) {
            return Ok(body);
        }
        let message = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or_else(|| format!("The LANRoam service returned HTTP {status}."));
        Err(if status == 403 {
            DaemonError::Denied(message)
        } else {
            DaemonError::Api { status, message }
        })
    }

    fn connect_error(&self, e: std::io::Error) -> DaemonError {
        match e.kind() {
            std::io::ErrorKind::PermissionDenied => DaemonError::Denied("Permission denied. Join the lanroam group.".into()),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                if transport::exists(&self.socket) || transport::service_installed() || self.installed_markers.iter().any(|p| p.exists()) {
                    DaemonError::NotRunning
                } else {
                    DaemonError::NotInstalled
                }
            }
            _ => DaemonError::Io(e.to_string()),
        }
    }

    fn json<T: serde::de::DeserializeOwned>(&self, method: &str, path: &str, body: Option<String>) -> Result<T, DaemonError> {
        serde_json::from_str(&self.call(method, path, body)?)
            .map_err(|e| DaemonError::Io(format!("The LANRoam service returned an unreadable reply: {e}.")))
    }
}

/// Far above the largest real reply, the last 500 log lines.
const MAX_REPLY: u64 = 16 << 20;

fn read_reply(s: &mut impl Read) -> Result<Vec<u8>, DaemonError> {
    let mut raw = Vec::new();
    s.take(MAX_REPLY + 1)
        .read_to_end(&mut raw)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if raw.len() as u64 > MAX_REPLY {
        return Err(DaemonError::Io("The LANRoam service sent too large a reply.".into()));
    }
    Ok(raw)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn parse_response(raw: &[u8]) -> Result<(u16, String), DaemonError> {
    let bad = || DaemonError::Io("The LANRoam service returned an unreadable reply.".into());
    let split = find(raw, b"\r\n\r\n").ok_or_else(bad)?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    let mut body = &raw[split + 4..];
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let mut out = Vec::new();
    if chunked {
        loop {
            let eol = find(body, b"\r\n").ok_or_else(bad)?;
            let size = usize::from_str_radix(String::from_utf8_lossy(&body[..eol]).trim(), 16).map_err(|_| bad())?;
            body = &body[eol + 2..];
            if size == 0 {
                break;
            }
            let end = size.checked_add(2).filter(|&end| end <= body.len()).ok_or_else(bad)?;
            out.extend_from_slice(&body[..size]);
            body = &body[end..];
        }
    } else {
        out.extend_from_slice(body);
    }
    Ok((status, String::from_utf8_lossy(&out).into_owned()))
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl Daemon for SocketDaemon {
    fn status(&self) -> Result<Status, DaemonError> {
        self.json("GET", "/v1/status", None)
    }
    fn check_update(&self) -> Result<Status, DaemonError> {
        self.json("POST", "/v1/update-check", None)
    }
    fn up(&self, network: &str) -> Result<NetworkInfo, DaemonError> {
        self.json("POST", "/v1/up", Some(serde_json::json!({ "network": network }).to_string()))
    }
    fn down(&self) -> Result<(), DaemonError> {
        self.call("POST", "/v1/down", None).map(|_| ())
    }
    fn logout(&self, network: &str) -> Result<(), DaemonError> {
        self.call("DELETE", &format!("/v1/networks/{}", enc(network)), None).map(|_| ())
    }
    fn set_mode(&self, network: &str, update: &RoutingUpdate) -> Result<NetworkInfo, DaemonError> {
        self.json(
            "PUT",
            &format!("/v1/networks/{}/mode", enc(network)),
            Some(serde_json::to_string(update).unwrap()),
        )
    }
    fn diag(&self) -> Result<String, DaemonError> {
        self.call("GET", "/v1/diag", None)
    }
    fn logs(&self) -> Result<Vec<LogLine>, DaemonError> {
        self.json("GET", "/v1/logs", None)
    }
    fn authorize(&self, req: &AuthorizeRequest) -> Result<String, DaemonError> {
        #[derive(Deserialize)]
        struct R {
            url: String,
        }
        Ok(self
            .json::<R>("POST", "/v1/login/authorize", Some(serde_json::to_string(req).unwrap()))?
            .url)
    }
    fn login_code(&self, req: &CodeLogin) -> Result<SignInPreview, DaemonError> {
        self.json("POST", "/v1/login/code", Some(serde_json::to_string(req).unwrap()))
    }
    fn login_confirm(&self, confirm_id: &str) -> Result<NetworkInfo, DaemonError> {
        self.json(
            "POST",
            "/v1/login/confirm",
            Some(serde_json::json!({ "confirm_id": confirm_id }).to_string()),
        )
    }
    fn login_decline(&self, confirm_id: &str) -> Result<(), DaemonError> {
        self.call(
            "POST",
            "/v1/login/decline",
            Some(serde_json::json!({ "confirm_id": confirm_id }).to_string()),
        )
        .map(|_| ())
    }
    fn login_cancel(&self, nonce: &str) -> Result<(), DaemonError> {
        self.call("POST", "/v1/login/cancel", Some(serde_json::json!({ "nonce": nonce }).to_string()))
            .map(|_| ())
    }
    fn set_server(&self, url: &str) -> Result<(), DaemonError> {
        self.call("PUT", "/v1/server", Some(serde_json::json!({ "url": url }).to_string()))
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serves one canned raw HTTP response and returns the request it received.
    fn serve(reply: &'static str) -> (SocketDaemon, std::thread::JoinHandle<String>, tempdir::Dir) {
        let dir = tempdir::Dir::new();
        let (l, sock) = transport::Listener::bind(&dir.0);
        let h = std::thread::spawn(move || {
            let mut c = l.accept();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = c.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let want: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if body.len() >= want {
                        break;
                    }
                }
            }
            c.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&got).into_owned()
        });
        (
            SocketDaemon {
                socket: sock,
                installed_markers: vec![],
            },
            h,
            dir,
        )
    }

    mod tempdir {
        pub struct Dir(pub std::path::PathBuf);
        impl Dir {
            pub fn new() -> Dir {
                let p = std::env::temp_dir().join(format!("lr{}", super::super::super::pkce::random_token(6).replace(['-', '_'], "x")));
                std::fs::create_dir_all(&p).unwrap();
                Dir(p)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn status_parses_a_plain_reply() {
        let (d, h, _t) = serve("HTTP/1.1 200 OK\r\nContent-Length: 114\r\n\r\n{\"version\":\"1.2.3\",\"networks\":[{\"network_id\":\"n1\",\"network\":\"Home LAN\",\"address\":\"100.96.0.2\",\"connected\":true}],\"update_required\":false}");
        let s = d.status().unwrap();
        assert_eq!(s.version, "1.2.3");
        assert_eq!(s.networks[0].network, "Home LAN");
        assert!(s.networks[0].connected);
        assert!(h.join().unwrap().starts_with("GET /v1/status HTTP/1.1"));
    }

    #[test]
    fn status_carries_the_session_addresses_and_routes() {
        let body = r#"{"networks":[{"network_id":"n1","network":"Home","connected":true,"lan_ipv4":"192.168.161.50","lan_ipv6":"2001:db8:1::57","active_routes":[{"dest":"0.0.0.0/1","via":"192.168.160.1"},{"dest":"2001:db8:5::/48","pending":true}]}]}"#;
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (d, _h, _t) = serve(Box::leak(reply.into_boxed_str()));
        let st = d.status().unwrap();
        let n = &st.networks[0];
        assert_eq!((n.lan_ipv4.as_str(), n.lan_ipv6.as_str()), ("192.168.161.50", "2001:db8:1::57"));
        assert_eq!(
            n.active_routes,
            [
                ActiveRoute {
                    dest: "0.0.0.0/1".into(),
                    via: "192.168.160.1".into(),
                    pending: false
                },
                ActiveRoute {
                    dest: "2001:db8:5::/48".into(),
                    via: "".into(),
                    pending: true
                }
            ]
        );
    }

    #[test]
    fn status_parses_user_identity_state_flags_mac_and_live_latency() {
        let body = r#"{"version":"1.2.3","user_name":"Jess Smith","user_email":"jess@example.net","networks":[{"network_id":"n1","network":"Home LAN","address":"172.16.208.2","connected":true,"lan_ipv4":"192.168.1.84","mac_address":"02:4c:52:a1:b2:c3","latency_ms":0},{"network_id":"n2","network":"Studio","address":"172.16.208.3","suspended":true,"degraded":true}]}"#;
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (d, _h, _t) = serve(Box::leak(reply.into_boxed_str()));
        let st = d.status().unwrap();
        assert_eq!((st.user_name.as_str(), st.user_email.as_str()), ("Jess Smith", "jess@example.net"));
        let home = &st.networks[0];
        assert_eq!(home.address, "172.16.208.2");
        assert_eq!(home.mac_address, "02:4c:52:a1:b2:c3");
        assert_eq!(home.latency_ms, Some(0));
        assert!(!home.suspended && !home.degraded);
        let studio = &st.networks[1];
        assert!(studio.suspended);
        assert!(studio.degraded);
        assert_eq!(studio.latency_ms, None);
    }

    #[test]
    fn chunked_replies_are_reassembled() {
        let (d, _h, _t) = serve(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"versio\r\n11\r\nn\":\"9\",\"networks\"\r\n4\r\n:[]}\r\n0\r\n\r\n",
        );
        assert_eq!(d.status().unwrap().version, "9");
    }

    #[test]
    fn a_chunk_longer_than_the_reply_is_unreadable() {
        for size in ["ffffffffffffffff", "fffffffffffffffe", "9", "10000000000000000"] {
            let raw = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\n{{}}\r\n0\r\n\r\n");
            assert!(matches!(parse_response(raw.as_bytes()), Err(DaemonError::Io(_))), "{size}");
        }
    }

    #[test]
    fn a_reply_is_read_only_up_to_the_limit() {
        assert_eq!(
            read_reply(&mut std::io::repeat(b'x').take(MAX_REPLY)).unwrap().len() as u64,
            MAX_REPLY
        );
        let mut endless = std::io::repeat(b'x').take(MAX_REPLY * 2);
        assert_eq!(
            read_reply(&mut endless).map(|r| r.len()).unwrap_err().to_string(),
            "The LANRoam service sent too large a reply."
        );
        assert!(endless.limit() >= MAX_REPLY - 1, "read past the limit");
    }

    #[test]
    fn errors_carry_the_daemon_message_and_403_is_denied() {
        let (d, _h, _t) = serve("HTTP/1.1 400 Bad Request\r\nContent-Length: 30\r\n\r\n{\"error\":\"sign-in code gone\"}\n");
        assert_eq!(
            d.up("n").unwrap_err(),
            DaemonError::Api {
                status: 400,
                message: "sign-in code gone".into()
            }
        );
        let (d, _h, _t) = serve("HTTP/1.1 403 Forbidden\r\nContent-Length: 21\r\n\r\n{\"error\":\"no group\"}\n");
        assert_eq!(d.status().unwrap_err(), DaemonError::Denied("no group".into()));
    }

    #[test]
    fn login_code_posts_json_to_the_daemon() {
        let (d, h, _t) =
            serve("HTTP/1.1 200 OK\r\nContent-Length: 78\r\n\r\n{\"confirm_id\":\"x\",\"network_id\":\"n1\",\"network\":\"Home\",\"account\":\"Pat Lee\"}\n    ");
        let n = d
            .login_code(&CodeLogin {
                code: "c".into(),
                code_verifier: "v".into(),
                redirect_uri: "http://127.0.0.1:1/callback".into(),
                nonce: "n".into(),
            })
            .unwrap();
        assert_eq!(n.network, "Home");
        assert_eq!(n.account, "Pat Lee");
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /v1/login/code HTTP/1.1"));
        assert!(req.contains("\"code_verifier\":\"v\"") && req.contains("\"nonce\":\"n\""));
    }

    #[test]
    fn a_preview_carries_the_approver_and_tolerates_its_absence() {
        let p: SignInPreview =
            serde_json::from_str(r#"{"confirm_id":"x","network":"Home","account":"Pat","approver_email":"pat@example.com"}"#).unwrap();
        assert_eq!(p.approver_email, "pat@example.com");
    }

    #[test]
    fn missing_socket_is_not_installed_until_a_service_file_exists() {
        let t = tempdir::Dir::new();
        let marker = t.0.join("lanroamd.service");
        let d = SocketDaemon {
            socket: t.0.join("none"),
            installed_markers: vec![marker.clone()],
        };
        assert_eq!(d.status().unwrap_err(), DaemonError::NotInstalled);
        std::fs::write(&marker, "").unwrap();
        assert_eq!(d.status().unwrap_err(), DaemonError::NotRunning);
    }

    #[test]
    fn non_missing_connect_errors_stay_io_errors() {
        let t = tempdir::Dir::new();
        let marker = t.0.join("lanroamd.service");
        std::fs::write(&marker, "").unwrap();
        let d = SocketDaemon {
            socket: t.0.join("none"),
            installed_markers: vec![marker],
        };
        assert_eq!(
            d.connect_error(std::io::Error::other(r"\\.\pipe\lanroam is not served by the LANRoam service")),
            DaemonError::Io(r"\\.\pipe\lanroam is not served by the LANRoam service".into())
        );
        assert_eq!(
            d.connect_error(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe broken")),
            DaemonError::Io("pipe broken".into())
        );
        assert_eq!(
            d.connect_error(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out")),
            DaemonError::Io("timed out".into())
        );
        assert_eq!(
            d.connect_error(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused")),
            DaemonError::NotRunning
        );
        assert_eq!(
            d.connect_error(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied")),
            DaemonError::Denied("Permission denied. Join the lanroam group.".into())
        );
    }

    #[test]
    fn daemon_error_messages_are_full_sentences() {
        let (d, _h, _t) = serve("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(d.status().unwrap_err().to_string(), "The LANRoam service returned HTTP 502.");
        let (d, _h, _t) = serve("not-http");
        assert_eq!(
            d.status().unwrap_err().to_string(),
            "The LANRoam service returned an unreadable reply."
        );
    }

    #[test]
    fn route_mode_parses_known_values_and_defaults_empty_on_network_info() {
        assert_eq!(serde_json::from_str::<RouteMode>("\"full\"").unwrap(), RouteMode::Full);
        assert_eq!(serde_json::from_str::<RouteMode>("\"subnet\"").unwrap(), RouteMode::Subnet);
        assert!(serde_json::from_str::<RouteMode>("\"bogus\"").is_err());
        let empty: NetworkInfo = serde_json::from_str(r#"{"network_id":"n1","network":"Home","mode":""}"#).unwrap();
        assert_eq!(empty.mode, RouteMode::Full);
        let omitted: NetworkInfo = serde_json::from_str(r#"{"network_id":"n1","network":"Home"}"#).unwrap();
        assert_eq!(omitted.mode, RouteMode::Full);
    }

    #[test]
    fn local_ipv6_parses_known_values_and_defaults_empty_on_network_info() {
        assert_eq!(serde_json::from_str::<LocalIPv6>("\"block\"").unwrap(), LocalIPv6::Block);
        assert_eq!(serde_json::from_str::<LocalIPv6>("\"allow\"").unwrap(), LocalIPv6::Allow);
        assert!(serde_json::from_str::<LocalIPv6>("\"bogus\"").is_err());
        let empty: NetworkInfo = serde_json::from_str(r#"{"network_id":"n1","network":"Home","local_ipv6":""}"#).unwrap();
        assert_eq!(empty.local_ipv6, LocalIPv6::Block);
        let omitted: NetworkInfo = serde_json::from_str(r#"{"network_id":"n1","network":"Home"}"#).unwrap();
        assert_eq!(omitted.local_ipv6, LocalIPv6::Block);
    }

    #[test]
    fn logout_escapes_the_network_ref() {
        let (d, h, _t) = serve("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}\n");
        d.logout("Home LAN/x").unwrap();
        assert!(h.join().unwrap().starts_with("DELETE /v1/networks/Home%20LAN%2Fx HTTP/1.1"));
    }

    #[test]
    fn set_mode_puts_mode_and_routes() {
        let body = "{\"network_id\":\"n\",\"network\":\"Home\",\"mode\":\"subnet\",\"routes\":[\"10.0.0.0/8\"],\"local_ipv6\":\"block\"}";
        let (d, h, _t) = serve(Box::leak(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_boxed_str(),
        ));
        let n = d
            .set_mode(
                "Home",
                &RoutingUpdate {
                    mode: RouteMode::Subnet,
                    routes: vec!["10.0.0.0/8".into()],
                    local_ipv6: None,
                    block_reconnecting: None,
                },
            )
            .unwrap();
        assert_eq!(n.mode, RouteMode::Subnet);
        assert_eq!(n.routes, ["10.0.0.0/8"]);
        assert_eq!(n.local_ipv6, LocalIPv6::Block);
        let req = h.join().unwrap();
        assert!(req.starts_with("PUT /v1/networks/Home/mode HTTP/1.1"));
        assert!(req.contains("\"mode\":\"subnet\"") && req.contains("\"routes\":[\"10.0.0.0/8\"]"));
        assert!(!req.contains("local_ipv6") && !req.contains("block_reconnecting"));

        let body = "{\"network_id\":\"n\",\"network\":\"Home\",\"mode\":\"full\",\"routes\":[],\"local_ipv6\":\"allow\"}";
        let (d, h, _t) = serve(Box::leak(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_boxed_str(),
        ));
        let n = d
            .set_mode(
                "Home",
                &RoutingUpdate {
                    mode: RouteMode::Full,
                    routes: vec![],
                    local_ipv6: Some(LocalIPv6::Allow),
                    block_reconnecting: Some(true),
                },
            )
            .unwrap();
        assert_eq!(n.mode, RouteMode::Full);
        assert_eq!(n.local_ipv6, LocalIPv6::Allow);
        let req = h.join().unwrap();
        assert!(req.contains("\"local_ipv6\":\"allow\"") && req.contains("\"block_reconnecting\":true"));
    }

    #[test]
    fn logs_and_diag_are_read_from_the_daemon() {
        let body = "[{\"time\":\"09:12:01\",\"level\":\"info\",\"msg\":\"up\"},{\"time\":\"09:12:02\",\"level\":\"warn\",\"msg\":\"session lost\",\"attrs\":{\"network\":\"Home\",\"reason\":\"lease changed\"}}]";
        let (d, h, _t) = serve(Box::leak(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_boxed_str(),
        ));
        let got = d.logs().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].msg, "up");
        assert!(got[0].attrs.is_empty());
        assert_eq!(got[1].level, "warn");
        assert_eq!(got[1].attrs.get("network").map(String::as_str), Some("Home"));
        assert_eq!(got[1].attrs.get("reason").map(String::as_str), Some("lease changed"));
        assert!(!serde_json::to_string(&got[0]).unwrap().contains("attrs"));
        assert!(serde_json::to_string(&got[1]).unwrap().contains("\"attrs\""));
        assert!(h.join().unwrap().starts_with("GET /v1/logs HTTP/1.1"));
        let (d, _h, _t) = serve("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"os\":\"x\"}\n");
        assert_eq!(d.diag().unwrap().trim(), "{\"os\":\"x\"}");
    }
}
