//! What the windows and the tray show, derived from the daemon's answer and the sign-in state.
use crate::daemon::{ActiveRoute, DaemonError, LocalIPv6, Managed, NetworkInfo, Requirement, RouteMode, SignIn, Status};
use crate::install::InstallView;
use crate::org::{self, Ask, Held, What};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DaemonState {
    Ok,
    NotInstalled,
    NotRunning,
    Denied,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Update {
    None,
    Available,
    Required,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetState {
    Connecting,
    Connected,
    Offline,
    Disabled,
    Suspended,
    Revoked,
}

impl NetState {
    pub fn can_connect(self) -> bool {
        matches!(self, NetState::Offline | NetState::Connecting | NetState::Connected)
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    Networks,
    Settings,
    Diagnostics,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NetworkView {
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub account: String,
    pub state: NetState,
    pub degraded: bool,
    pub mode: RouteMode,
    pub routes: Vec<String>,
    pub local_ipv6: LocalIPv6,
    pub block_reconnecting: bool,
    pub address: String,
    pub lan_ipv4: String,
    pub lan_ipv6: String,
    pub local_dns: bool,
    pub dns_contested: bool,
    pub traffic_blocked: bool,
    pub refused_domain: String,
    pub mac_address: String,
    pub active_routes: Vec<ActiveRoute>,
    pub connect_phase: String,
    pub last_error: String,
    pub next_attempt: String,
    pub latency_ms: Option<u32>,
    pub sign_in: Option<SignIn>,
    pub update_required: Option<Requirement>,
    pub connects_again: bool,
    pub managed: Vec<Managed>,
    pub local_lan_blocked: bool,
    /// Why Connect is not offered: the Account dropped its Networks until the user acts.
    pub held: Option<Held>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SignInView {
    Idle,
    Waiting {
        expires_in: u64,
    },
    /// The browser sign-in joined this Network; the person must confirm before the Device is stored.
    Confirm {
        network: String,
        account: String,
        approver_email: String,
    },
    Failed {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ViewState {
    pub daemon: DaemonState,
    pub daemon_message: String,
    pub version: String,
    pub min_version: String,
    /// Filled in by the shell, which knows the socket path.
    pub socket: String,
    /// Lets the window word its help for this system.
    pub os: &'static str,
    pub signed_in: bool,
    pub user_name: String,
    pub user_email: String,
    pub networks: Vec<NetworkView>,
    pub update: Update,
    /// What Accounts ask of this computer, the dropped ones first.
    pub asks: Vec<Ask>,
    pub signin: SignInView,
    /// Filled in by the shell, which runs the install.
    pub install: InstallView,
    /// The Admin server in use. Filled in by the shell.
    pub admin_url: String,
    /// The version of this app, whose bundled service the running one should match.
    pub app_version: String,
    pub service_outdated: bool,
}

fn net_view(n: &NetworkInfo) -> NetworkView {
    NetworkView {
        id: n.network_id.clone(),
        name: org::clean(&n.network),
        account_id: n.account_id.clone(),
        account: org::clean(&n.account),
        state: if n.revoked {
            NetState::Revoked
        } else if n.disabled {
            NetState::Disabled
        } else if n.suspended {
            NetState::Suspended
        } else if !n.connect_phase.is_empty() || n.reconnecting {
            NetState::Connecting
        } else if n.connected {
            NetState::Connected
        } else {
            NetState::Offline
        },
        degraded: n.degraded,
        mode: n.mode,
        routes: n.routes.clone(),
        local_ipv6: n.local_ipv6,
        block_reconnecting: n.block_reconnecting,
        address: n.address.clone(),
        lan_ipv4: n.lan_ipv4.clone(),
        lan_ipv6: n.lan_ipv6.clone(),
        local_dns: n.local_dns,
        dns_contested: n.dns_contested,
        traffic_blocked: n.traffic_blocked,
        refused_domain: n.refused_domain.clone(),
        mac_address: n.mac_address.clone(),
        active_routes: n.active_routes.clone(),
        connect_phase: n.connect_phase.clone(),
        last_error: n.last_error.clone(),
        next_attempt: n.next_attempt.clone(),
        latency_ms: n.latency_ms,
        sign_in: n.sign_in.clone(),
        update_required: n.update_required.clone(),
        connects_again: n.connects_again,
        managed: n.managed_settings.clone(),
        local_lan_blocked: n.local_lan_blocked,
        held: None,
    }
}

/// The part of the mark that is lit in one frame of the connecting animation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    Roof,
    Walls,
    Net,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIcon {
    Connected,
    Connecting(Frame),
    Disconnected,
}

impl TrayIcon {
    /// The icon to draw after `self`, given what the state now calls for.
    pub fn then(self, target: TrayIcon) -> TrayIcon {
        match (self, target) {
            (TrayIcon::Connecting(f), TrayIcon::Connecting(_)) => TrayIcon::Connecting(match f {
                Frame::Roof => Frame::Walls,
                Frame::Walls => Frame::Net,
                Frame::Net => Frame::Roof,
            }),
            _ => target,
        }
    }

    /// Time to the next daemon poll, which is also the frame length while connecting.
    pub fn poll_interval(self) -> Duration {
        match self {
            TrayIcon::Connecting(_) => Duration::from_millis(500),
            TrayIcon::Connected | TrayIcon::Disconnected => Duration::from_secs(2),
        }
    }
}

/// Connecting wins over connected: switching Networks must show that something is happening.
pub fn tray_icon(v: &ViewState) -> TrayIcon {
    if v.connecting().is_some() {
        TrayIcon::Connecting(Frame::Roof)
    } else if v.connected().is_some() {
        TrayIcon::Connected
    } else {
        TrayIcon::Disconnected
    }
}

/// Networks whose connect call has not returned yet, so they show as connecting before the daemon says so.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PendingConnects(Vec<String>);

impl PendingConnects {
    pub fn begin(&mut self, network: &str) {
        self.0.push(network.into());
    }

    pub fn end(&mut self, network: &str) {
        if let Some(i) = self.0.iter().rposition(|n| n == network) {
            self.0.remove(i);
        }
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

impl ViewState {
    /// `session_signed_in` keeps the empty Networks page reachable right after a sign-in that left no Device.
    pub fn from_status(st: Result<Status, DaemonError>, signin: SignInView, session_signed_in: bool) -> ViewState {
        let base = |daemon, msg: String| ViewState {
            daemon,
            daemon_message: msg,
            version: String::new(),
            min_version: String::new(),
            socket: String::new(),
            os: std::env::consts::OS,
            signed_in: false,
            user_name: String::new(),
            user_email: String::new(),
            networks: vec![],
            update: Update::None,
            asks: vec![],
            signin: signin.clone(),
            install: InstallView::Idle,
            admin_url: String::new(),
            app_version: String::new(),
            service_outdated: false,
        };
        match st {
            Ok(s) => {
                let mut networks: Vec<_> = s.networks.iter().map(net_view).collect();
                networks.sort_by(|a, b| (&a.account, &a.account_id).cmp(&(&b.account, &b.account_id)));
                let asks = org::asks(&networks, chrono::Local::now());
                for n in &mut networks {
                    let held = asks.iter().find(|a| a.dropped && a.covers(n)).map(|a| match a.what {
                        What::Update { .. } => Held::Update,
                        What::SignIn { .. } => Held::SignIn,
                    });
                    n.held = held.filter(|_| matches!(n.state, NetState::Offline | NetState::Connecting));
                }
                ViewState {
                    asks,
                    version: s.version,
                    min_version: s.min_version,
                    signed_in: !networks.is_empty() || session_signed_in,
                    user_name: s.user_name,
                    user_email: s.user_email,
                    update: if s.update_required {
                        Update::Required
                    } else if s.update_available {
                        Update::Available
                    } else {
                        Update::None
                    },
                    networks,
                    admin_url: s.server,
                    ..base(DaemonState::Ok, String::new())
                }
            }
            Err(DaemonError::NotInstalled) => base(DaemonState::NotInstalled, String::new()),
            Err(DaemonError::NotRunning) => base(DaemonState::NotRunning, String::new()),
            Err(DaemonError::Denied(m)) => base(DaemonState::Denied, m),
            Err(e) => base(DaemonState::Error, e.to_string()),
        }
    }

    pub fn with_app_version(mut self, app: &str) -> ViewState {
        self.service_outdated = self.daemon == DaemonState::Ok && crate::version::older(&self.version, app);
        self.app_version = app.into();
        self
    }

    /// Shows the latest pending connect.
    pub fn with_pending(mut self, pending: &PendingConnects) -> ViewState {
        let latest = pending.0.last();
        if let Some(n) = self.networks.iter_mut().find(|n| Some(&n.id) == latest) {
            if matches!(n.state, NetState::Offline | NetState::Connecting) {
                n.state = NetState::Connecting;
                if n.connect_phase.is_empty() {
                    n.connect_phase = "starting".into();
                }
            }
        }
        self
    }

    pub fn connecting(&self) -> Option<&NetworkView> {
        self.networks.iter().find(|n| n.state == NetState::Connecting)
    }

    pub fn connected(&self) -> Option<&NetworkView> {
        self.networks.iter().find(|n| n.state == NetState::Connected)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum MenuItem {
    /// Greyed text.
    Head(String),
    Text(String),
    Action {
        id: String,
        text: String,
        enabled: bool,
        checked: Option<bool>,
    },
    Separator,
}

impl MenuItem {
    /// Whether a native item showing `self` can show `next` by changing its text and state.
    fn can_become(&self, next: &MenuItem) -> bool {
        use MenuItem::*;
        match (self, next) {
            (Separator, Separator) | (Head(_) | Text(_), Head(_) | Text(_)) => true,
            (Action { id: a, checked: x, .. }, Action { id: b, checked: y, .. }) => a == b && x.is_some() == y.is_some(),
            _ => false,
        }
    }
}

/// How many items at the start and at the end of a shown menu stay when it changes to `next`. Those between are replaced.
/// Swapping the whole menu would close it under the user's pointer.
pub fn kept_items(shown: &[MenuItem], next: &[MenuItem]) -> (usize, usize) {
    let same = |(a, b): &(&MenuItem, &MenuItem)| a.can_become(b);
    let start = shown.iter().zip(next).take_while(same).count();
    let end = shown[start..].iter().rev().zip(next[start..].iter().rev()).take_while(same).count();
    (start, end)
}

fn action(id: &str, text: &str) -> MenuItem {
    MenuItem::Action {
        id: id.into(),
        text: text.into(),
        enabled: true,
        checked: None,
    }
}

pub const MENU_OPEN: &str = "open";
pub const MENU_QUIT: &str = "quit";
pub const MENU_SIGN_IN: &str = "signin";
pub const MENU_JOIN: &str = "join";
pub const MENU_DISCONNECT: &str = "disconnect";
pub const MENU_SETTINGS: &str = "settings";
pub const MENU_ABOUT: &str = "about";
pub const MENU_UPDATE: &str = "update";
pub const MENU_DISCONNECT_UPDATE: &str = "disconnect-update";
/// Followed by the Network whose sign-in page to open.
pub const MENU_SIGN_IN_AGAIN: &str = "signin-again:";
pub const MENU_DISCONNECT_SIGN_IN: &str = "disconnect-signin:";
pub const MENU_NETWORK_PREFIX: &str = "network:";

fn push_asks(m: &mut Vec<MenuItem>, s: &ViewState, blocked: bool) {
    use MenuItem::*;
    let mut update_shown = false;
    for a in &s.asks {
        if matches!(a.what, What::Update { .. }) && std::mem::replace(&mut update_shown, true) {
            continue;
        }
        if !m.is_empty() {
            m.push(Separator);
        }
        match &a.what {
            What::Update { minimum, .. } => {
                if a.dropped {
                    m.push(Text("Update required to connect".into()));
                    m.push(Head(format!("Installed {}, minimum {minimum}", s.version.trim_start_matches('v'))));
                } else {
                    m.push(Text(format!("Update by {}", a.when)));
                }
                m.push(if blocked {
                    action(MENU_DISCONNECT_UPDATE, "Disconnect and update…")
                } else {
                    action(MENU_UPDATE, "Update LANRoam…")
                });
            }
            What::SignIn { network_id, .. } => {
                if a.dropped {
                    m.push(Text("Sign in to connect".into()));
                    m.push(Head(format!("Your sign-in ran out {}", a.when)));
                } else {
                    m.push(Text(format!("Sign in by {}", a.when)));
                }
                if !network_id.is_empty() {
                    let (prefix, verb) = if blocked {
                        (MENU_DISCONNECT_SIGN_IN, "Disconnect and sign in to")
                    } else {
                        (MENU_SIGN_IN_AGAIN, "Sign in to")
                    };
                    m.push(action(&format!("{prefix}{network_id}"), &format!("{verb} {}…", a.account)));
                }
            }
        }
    }
}

/// The menu until lanroamd first answers: what works without it, which also ends every other menu.
pub fn starting_tray_menu() -> Vec<MenuItem> {
    vec![
        action(MENU_OPEN, "Open LANRoam"),
        action(MENU_SETTINGS, "Settings…"),
        MenuItem::Separator,
        action(MENU_QUIT, "Quit LANRoam"),
    ]
}

/// The tray or menu-bar menu. State is in the text, not the icon.
pub fn tray_menu(s: &ViewState) -> Vec<MenuItem> {
    use MenuItem::*;
    let tail = || [vec![Separator], starting_tray_menu()].concat();
    let mut m = vec![];
    match s.daemon {
        DaemonState::NotInstalled => return [vec![Head("LANRoam: Service not installed".into())], tail()].concat(),
        DaemonState::NotRunning => return [vec![Head("LANRoam: Service not running".into())], tail()].concat(),
        DaemonState::Denied => return [vec![Head("LANRoam: No permission".into())], tail()].concat(),
        DaemonState::Error => return [vec![Head("LANRoam: Service error".into())], tail()].concat(),
        DaemonState::Ok => {}
    }
    if !s.signed_in {
        return [vec![Head("LANRoam: Signed out".into()), action(MENU_SIGN_IN, "Sign in…")], tail()].concat();
    }
    let required = s.update == Update::Required;
    let blocked = s.networks.iter().any(|n| n.traffic_blocked);
    if blocked {
        m.push(Head("LANRoam: Traffic is blocked".into()));
    }
    if required {
        m.push(Text("Update required to connect".into()));
        m.push(Head(format!("Installed {}, minimum {}", s.version, s.min_version)));
        m.push(action(MENU_UPDATE, "Update LANRoam…"));
        if blocked || s.connected().is_some() {
            m.push(action(MENU_DISCONNECT, "Disconnect"));
        }
    } else if let Some(n) = s.connecting() {
        if !blocked {
            m.push(Head("LANRoam: Connecting".into()));
        }
        let step = if n.connect_phase.is_empty() {
            "reconnecting"
        } else {
            n.connect_phase.as_str()
        };
        m.push(Text(format!("{} · {step}", n.name)));
        m.push(action(MENU_DISCONNECT, "Disconnect"));
    } else if let Some(n) = s.connected() {
        m.push(Head("LANRoam: Connected".into()));
        m.push(Text(match n.latency_ms {
            Some(ms) => format!("{} · {ms} ms", n.name),
            None => n.name.clone(),
        }));
        m.push(action(MENU_DISCONNECT, "Disconnect"));
    } else if blocked {
        m.push(action(MENU_DISCONNECT, "Disconnect"));
    } else if !s.asks.iter().any(|a| a.dropped) {
        m.push(Head("LANRoam: Disconnected".into()));
    }
    if !required {
        push_asks(&mut m, s, blocked);
    }
    m.push(Separator);
    let by_account = s.networks.windows(2).any(|w| w[0].account_id != w[1].account_id);
    if !by_account {
        m.push(Head("Networks".into()));
    }
    for (i, n) in s.networks.iter().enumerate() {
        if by_account && (i == 0 || s.networks[i - 1].account_id != n.account_id) {
            m.push(Head(n.account.clone()));
        }
        m.push(Action {
            id: format!("{MENU_NETWORK_PREFIX}{}", n.id),
            text: n.name.clone(),
            enabled: !required && n.held.is_none() && n.state.can_connect(),
            checked: Some(n.state == NetState::Connected),
        });
    }
    m.push(Separator);
    m.push(action(MENU_JOIN, "Join another network…"));
    m.extend(tail());
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use MenuItem::*;

    fn st(networks: Vec<NetworkInfo>, required: bool) -> Result<Status, DaemonError> {
        Ok(Status {
            version: "1.0.2".into(),
            min_version: "1.1.0".into(),
            networks,
            update_required: required,
            ..Default::default()
        })
    }
    fn net(id: &str, name: &str, connected: bool) -> NetworkInfo {
        NetworkInfo {
            network_id: id.into(),
            network: name.into(),
            connected,
            ..Default::default()
        }
    }
    fn in_account(mut n: NetworkInfo, id: &str, name: &str) -> NetworkInfo {
        n.account_id = id.into();
        n.account = name.into();
        n
    }
    fn texts(m: &[MenuItem]) -> Vec<String> {
        m.iter()
            .map(|i| match i {
                Head(t) | Text(t) => t.clone(),
                Action { text, checked, .. } => format!("{}{text}", if *checked == Some(true) { "✓ " } else { "" }),
                Separator => "-".into(),
            })
            .collect()
    }
    fn view(s: Result<Status, DaemonError>) -> ViewState {
        ViewState::from_status(s, SignInView::Idle, false)
    }

    #[test]
    fn networks_group_by_account_id_in_name_order_and_the_tray_heads_each_group() {
        let v = view(st(
            vec![
                in_account(net("r", "Render farm", false), "acc_b", "Studio Collective"),
                in_account(net("h", "Home LAN", true), "acc_a", "Smith household"),
                in_account(net("o", "Office", false), "acc_b", "Studio Collective"),
                in_account(net("s", "Studio", false), "acc_a", "Smith household"),
            ],
            false,
        ));
        let names: Vec<_> = v.networks.iter().map(|n| (n.account.as_str(), n.name.as_str())).collect();
        assert_eq!(
            names,
            [
                ("Smith household", "Home LAN"),
                ("Smith household", "Studio"),
                ("Studio Collective", "Render farm"),
                ("Studio Collective", "Office")
            ]
        );
        assert_eq!(v.networks[0].account_id, "acc_a");
        assert_eq!(
            texts(&tray_menu(&v))[4..10],
            [
                "Smith household",
                "✓ Home LAN",
                "Studio",
                "Studio Collective",
                "Render farm",
                "Office"
            ]
        );
    }

    #[test]
    fn the_two_account_tray_menus_match_the_mockup() {
        let nets = |home_up: bool| {
            vec![
                in_account(net("h", "Home LAN", home_up), "acc_a", "Smith household"),
                in_account(net("s", "Studio", false), "acc_a", "Smith household"),
                in_account(net("r", "Render farm", false), "acc_b", "Studio Collective"),
                in_account(net("o", "Office", false), "acc_b", "Studio Collective"),
            ]
        };
        let body = [
            "Smith household",
            "Home LAN",
            "Studio",
            "Studio Collective",
            "Render farm",
            "Office",
            "-",
            "Join another network…",
        ];
        assert_eq!(
            texts(&tray_menu(&view(st(nets(false), false))))[..10],
            [
                "LANRoam: Disconnected",
                "-",
                body[0],
                body[1],
                body[2],
                body[3],
                body[4],
                body[5],
                body[6],
                body[7]
            ]
        );
        let mut connected = vec![
            "LANRoam: Connected",
            "Home LAN · 18 ms",
            "Disconnect",
            "-",
            "Smith household",
            "✓ Home LAN",
        ];
        connected.extend(&body[2..]);
        let mut n = nets(true);
        n[0].latency_ms = Some(18);
        assert_eq!(texts(&tray_menu(&view(st(n, false))))[..connected.len()], connected[..]);
        let mut required = vec![
            "Update required to connect",
            "Installed 1.0.2, minimum 1.1.0",
            "Update LANRoam…",
            "-",
        ];
        required.extend(["Smith household", "Home LAN"]);
        required.extend(&body[2..]);
        assert_eq!(texts(&tray_menu(&view(st(nets(false), true))))[..required.len()], required[..]);
    }

    #[test]
    fn accounts_sharing_a_name_stay_separate_groups() {
        let v = view(st(
            vec![
                in_account(net("a", "Den", false), "acc_1", "Pat"),
                in_account(net("b", "Lab", false), "acc_2", "Pat"),
            ],
            false,
        ));
        assert_eq!(texts(&tray_menu(&v)).iter().filter(|t| *t == "Pat").count(), 2);
    }

    #[test]
    fn one_account_keeps_the_flat_networks_list() {
        let v = view(st(vec![in_account(net("a", "Home LAN", false), "acc_a", "Smith household")], false));
        assert!(texts(&tray_menu(&v)).contains(&"Networks".to_string()));
    }

    #[test]
    fn tray_icon_is_lit_only_while_connected() {
        assert_eq!(tray_icon(&view(st(vec![net("a", "Home LAN", true)], false))), TrayIcon::Connected);
        assert_eq!(
            tray_icon(&view(st(vec![net("a", "Home LAN", false)], false))),
            TrayIcon::Disconnected
        );
        assert_eq!(tray_icon(&view(st(vec![], false))), TrayIcon::Disconnected);
        for e in [DaemonError::NotInstalled, DaemonError::NotRunning, DaemonError::Denied("x".into())] {
            assert_eq!(tray_icon(&view(Err(e))), TrayIcon::Disconnected);
        }
    }

    #[test]
    fn connecting_wins_over_connected_in_the_icon_and_menu() {
        let mut studio = net("b", "Studio", false);
        studio.reconnecting = true;
        let v = view(st(vec![net("a", "Home LAN", true), studio], false));
        assert_eq!(tray_icon(&v), TrayIcon::Connecting(Frame::Roof));
        assert_eq!(texts(&tray_menu(&v))[..2], ["LANRoam: Connecting", "Studio · reconnecting"]);
    }

    #[test]
    fn a_blocked_network_can_always_be_disconnected_from_the_menu() {
        let blocked = |change: fn(&mut NetworkInfo)| {
            let mut n = net("a", "Home LAN", false);
            n.traffic_blocked = true;
            change(&mut n);
            n
        };
        for (n, required) in [
            (blocked(|n| n.reconnecting = true), false),
            (blocked(|n| n.revoked = true), false),
            (blocked(|n| n.suspended = true), false),
            (blocked(|n| n.reconnecting = true), true),
        ] {
            let menu = texts(&tray_menu(&view(st(vec![n], required))));
            assert!(menu.iter().any(|t| t.contains("Traffic is blocked")), "{menu:?}");
            assert_eq!(menu.iter().filter(|t| *t == "Disconnect").count(), 1, "{menu:?}");
        }
    }

    #[test]
    fn a_pending_connect_is_connecting_before_the_daemon_says_so() {
        let mut p = PendingConnects::default();
        p.begin("a");
        let off = || view(st(vec![net("a", "Home LAN", false), net("b", "Studio", false)], false));
        let v = off().with_pending(&p);
        assert_eq!(tray_icon(&v), TrayIcon::Connecting(Frame::Roof));
        assert_eq!(texts(&tray_menu(&v))[..2], ["LANRoam: Connecting", "Home LAN · starting"]);
        p.end("a");
        assert_eq!(off().with_pending(&p), off());
    }

    #[test]
    fn a_pending_connect_lasts_until_every_up_call_for_it_returns() {
        let mut p = PendingConnects::default();
        p.begin("a");
        p.begin("a");
        p.begin("b");
        let v = || view(st(vec![net("a", "Home LAN", false), net("b", "Studio", false)], false));
        assert_eq!(v().with_pending(&p).connecting().unwrap().id, "b");
        p.end("b");
        p.end("a");
        assert_eq!(v().with_pending(&p).connecting().unwrap().id, "a");
        p.end("a");
        assert_eq!(v().with_pending(&p), v());
        p.begin("a");
        p.clear();
        assert_eq!(v().with_pending(&p), v());
        p.end("a");
    }

    #[test]
    fn a_pending_connect_leaves_connected_suspended_and_revoked_networks_alone() {
        let mut p = PendingConnects::default();
        p.begin("a");
        let on = view(st(vec![net("a", "Home LAN", true)], false));
        assert_eq!(on.clone().with_pending(&p), on);
        let mut revoked = net("a", "Home LAN", false);
        revoked.revoked = true;
        let off = view(st(vec![revoked], false));
        assert_eq!(off.clone().with_pending(&p), off);
        let mut suspended = net("a", "Home LAN", false);
        suspended.suspended = true;
        let susp = view(st(vec![suspended], false));
        assert_eq!(susp.clone().with_pending(&p), susp);
    }

    #[test]
    fn frames_advance_only_while_connecting() {
        let start = TrayIcon::Connecting(Frame::Roof);
        let second = TrayIcon::Disconnected.then(start);
        assert_eq!(second, start);
        let second = start.then(start);
        assert_eq!(second, TrayIcon::Connecting(Frame::Walls));
        let third = second.then(start);
        assert_eq!(third, TrayIcon::Connecting(Frame::Net));
        assert_eq!(third.then(start), start);
        assert_eq!(third.then(TrayIcon::Connected), TrayIcon::Connected);
    }

    #[test]
    fn service_is_outdated_only_when_running_and_older_than_the_app() {
        let v = view(st(vec![], false)).with_app_version("1.0.3");
        assert_eq!(v.app_version, "1.0.3");
        assert!(v.service_outdated);
        assert!(!view(st(vec![], false)).with_app_version("1.0.2").service_outdated);
        assert!(!view(st(vec![], false)).with_app_version("1.0.1").service_outdated);
        assert!(!view(st(vec![], false)).with_app_version("0.0.0").service_outdated);
        for e in [DaemonError::NotInstalled, DaemonError::NotRunning, DaemonError::Denied("x".into())] {
            assert!(!view(Err(e)).with_app_version("9.0.0").service_outdated);
        }
    }

    #[test]
    fn disconnected_menu_matches_mockup() {
        let m = tray_menu(&view(st(vec![net("a", "Home LAN", false), net("b", "Studio", false)], false)));
        assert_eq!(
            texts(&m),
            [
                "LANRoam: Disconnected",
                "-",
                "Networks",
                "Home LAN",
                "Studio",
                "-",
                "Join another network…",
                "-",
                "Open LANRoam",
                "Settings…",
                "-",
                "Quit LANRoam"
            ]
        );
    }

    #[test]
    fn a_connect_in_progress_shows_its_step_and_the_last_error() {
        let mut home = net("a", "Home LAN", false);
        home.connect_phase = "waiting for the WireGuard handshake".into();
        home.last_error = "no DHCP lease".into();
        home.next_attempt = "2026-01-02T03:04:05Z".into();
        let v = view(st(vec![home], false));
        let n = &v.networks[0];
        assert_eq!(n.state, NetState::Connecting);
        assert_eq!(
            (n.connect_phase.as_str(), n.last_error.as_str()),
            ("waiting for the WireGuard handshake", "no DHCP lease")
        );
        assert_eq!(tray_icon(&v), TrayIcon::Connecting(Frame::Roof));
        let t = texts(&tray_menu(&v));
        assert_eq!(
            &t[..3],
            [
                "LANRoam: Connecting",
                "Home LAN · waiting for the WireGuard handshake",
                "Disconnect"
            ]
        );
    }

    #[test]
    fn the_sign_in_deadline_reaches_the_view_and_a_drop_is_not_connecting() {
        let mut n = net("a", "Home LAN", false);
        n.sign_in =
            serde_json::from_str(r#"{"due_at":"2030-01-05T12:00:00Z","blocked":true,"every_days":7,"url":"https://a.example/x"}"#).unwrap();
        let v = view(st(vec![n], false));
        assert_eq!(v.networks[0].state, NetState::Offline);
        assert!(v.networks[0].sign_in.as_ref().is_some_and(|s| s.blocked && !s.due_soon));
    }

    #[test]
    fn update_required_still_offers_to_disconnect() {
        let m = tray_menu(&view(st(vec![net("a", "Home LAN", true)], true)));
        assert!(m
            .iter()
            .any(|i| matches!(i, Action { id, enabled: true, .. } if id == MENU_DISCONNECT)));
    }

    #[test]
    fn update_required_disables_networks() {
        let m = tray_menu(&view(st(vec![net("a", "Home LAN", false)], true)));
        let t = texts(&m);
        assert_eq!(
            &t[..4],
            [
                "Update required to connect",
                "Installed 1.0.2, minimum 1.1.0",
                "Update LANRoam…",
                "-"
            ]
        );
        assert!(m
            .iter()
            .any(|i| matches!(i, Action { id, enabled: false, .. } if id == "network:a")));
    }

    #[test]
    fn signed_out_and_daemon_states() {
        assert_eq!(
            texts(&tray_menu(&view(st(vec![], false)))),
            [
                "LANRoam: Signed out",
                "Sign in…",
                "-",
                "Open LANRoam",
                "Settings…",
                "-",
                "Quit LANRoam"
            ]
        );
        assert_eq!(
            texts(&tray_menu(&view(Err(DaemonError::NotInstalled)))),
            [
                "LANRoam: Service not installed",
                "-",
                "Open LANRoam",
                "Settings…",
                "-",
                "Quit LANRoam"
            ]
        );
    }

    #[test]
    fn untrusted_pipe_and_io_errors_become_daemon_error_state() {
        let msg = r"\\.\pipe\lanroam is not served by the LANRoam service";
        let v = view(Err(DaemonError::Io(msg.into())));
        assert_eq!(v.daemon, DaemonState::Error);
        assert_eq!(v.daemon_message, msg);
        assert_eq!(serde_json::to_value(&v).unwrap()["daemon"], "error");
        assert_eq!(tray_icon(&v), TrayIcon::Disconnected);
        assert!(!v.clone().with_app_version("9.0.0").service_outdated);
        assert_eq!(
            texts(&tray_menu(&v)),
            ["LANRoam: Service error", "-", "Open LANRoam", "Settings…", "-", "Quit LANRoam"]
        );
        let api = view(Err(DaemonError::Api {
            status: 500,
            message: "internal error".into(),
        }));
        assert_eq!(api.daemon, DaemonState::Error);
        assert_eq!(api.daemon_message, "internal error");
    }

    #[test]
    fn revoked_device_is_revoked_and_cannot_be_chosen() {
        let mut n = net("a", "Studio", false);
        n.revoked = true;
        n.suspended = true;
        let v = view(st(vec![n], false));
        assert_eq!(v.networks[0].state, NetState::Revoked);
        assert_eq!(serde_json::to_value(&v.networks[0]).unwrap()["state"], "revoked");
        assert!(tray_menu(&v)
            .iter()
            .any(|i| matches!(i, Action { id, enabled: false, .. } if id == "network:a")));
    }

    #[test]
    fn disabled_device_says_so_and_cannot_be_chosen() {
        let mut n = net("a", "Home LAN", false);
        n.disabled = true;
        let v = view(st(vec![n], false));
        assert_eq!(v.networks[0].state, NetState::Disabled);
        assert!(!v.networks[0].state.can_connect());
    }

    #[test]
    fn suspended_device_is_suspended_and_cannot_be_chosen() {
        let mut n = net("a", "Studio", false);
        n.suspended = true;
        let v = view(st(vec![n], false));
        assert_eq!(v.networks[0].state, NetState::Suspended);
        assert_eq!(serde_json::to_value(&v.networks[0]).unwrap()["state"], "suspended");
        assert!(tray_menu(&v)
            .iter()
            .any(|i| matches!(i, Action { id, enabled: false, .. } if id == "network:a")));
    }

    #[test]
    fn contested_dns_reaches_the_view() {
        let mut n = net("a", "Home LAN", true);
        n.dns_contested = true;
        let v = view(st(vec![n], false));
        assert_eq!(serde_json::to_value(&v.networks[0]).unwrap()["dns_contested"], true);
    }

    #[test]
    fn missing_home_dns_reaches_the_view() {
        let mut n = net("a", "Home LAN", true);
        n.local_dns = true;
        let v = view(st(vec![n], false));
        assert_eq!(serde_json::to_value(&v.networks[0]).unwrap()["local_dns"], true);
    }

    #[test]
    fn refused_home_domain_reaches_the_view() {
        let mut n = net("a", "Home LAN", true);
        n.refused_domain = "com".into();
        let v = view(st(vec![n], false));
        assert_eq!(serde_json::to_value(&v.networks[0]).unwrap()["refused_domain"], "com");
    }

    #[test]
    fn degraded_teardown_state_reaches_the_view_while_remaining_connectable() {
        let mut n = net("a", "Home LAN", false);
        n.degraded = true;
        let v = view(st(vec![n], false));
        assert_eq!(v.networks[0].state, NetState::Offline);
        assert!(v.networks[0].degraded);
        assert_eq!(serde_json::to_value(&v.networks[0]).unwrap()["degraded"], true);
        assert!(tray_menu(&v)
            .iter()
            .any(|i| matches!(i, Action { id, enabled: true, .. } if id == "network:a")));
    }

    #[test]
    fn user_identity_reaches_the_view() {
        let home = net("a", "Home LAN", true);
        let mut s = st(vec![home], false).unwrap();
        s.user_name = "Jess Smith".into();
        s.user_email = "jess@example.net".into();
        let v = view(Ok(s));
        assert_eq!((v.user_name.as_str(), v.user_email.as_str()), ("Jess Smith", "jess@example.net"));
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["user_name"], "Jess Smith");
        assert_eq!(json["user_email"], "jess@example.net");
        let down = view(Err(DaemonError::NotRunning));
        assert!(down.user_name.is_empty() && down.user_email.is_empty());
    }

    #[test]
    fn signed_in_with_no_networks_only_after_a_session_sign_in() {
        assert!(!view(st(vec![], false)).signed_in);
        assert!(ViewState::from_status(st(vec![], false), SignInView::Idle, true).signed_in);
    }

    #[test]
    fn local_ipv6_defaults_to_block_and_passes_through_to_view() {
        let mut allowed = net("b", "Office", false);
        allowed.local_ipv6 = LocalIPv6::Allow;
        allowed.block_reconnecting = true;
        let v = view(st(vec![net("a", "Home", false), allowed], false));
        assert_eq!(v.networks[0].local_ipv6, LocalIPv6::Block);
        assert_eq!(v.networks[1].local_ipv6, LocalIPv6::Allow);
        assert!(!v.networks[0].block_reconnecting && v.networks[1].block_reconnecting);
        assert_eq!(serde_json::to_value(&v.networks[0]).unwrap()["local_ipv6"], "block");
        assert_eq!(serde_json::to_value(&v.networks[1]).unwrap()["local_ipv6"], "allow");
    }

    #[test]
    fn page_serialises_snake_case() {
        assert_eq!(serde_json::to_value(Page::Networks).unwrap(), "networks");
        assert_eq!(serde_json::to_value(Page::Settings).unwrap(), "settings");
        assert_eq!(serde_json::to_value(Page::Diagnostics).unwrap(), "diagnostics");
    }

    #[test]
    fn the_starting_menu_stays_open_when_the_service_answers() {
        let v = ViewState::from_status(Err(DaemonError::NotRunning), SignInView::Idle, false);
        let (starting, next) = (starting_tray_menu(), tray_menu(&v));
        assert_eq!(kept_items(&starting, &next), (0, starting.len()));
    }

    #[test]
    fn an_open_menu_keeps_every_item_that_only_changes_its_words() {
        let head = |s: &str| MenuItem::Head(s.into());
        let net = |id: &str| MenuItem::Action {
            id: id.into(),
            text: id.into(),
            enabled: true,
            checked: Some(false),
        };
        let quit = || action(MENU_QUIT, "Quit LANRoam");
        let connecting = |step: &str| {
            let step = MenuItem::Text(step.into());
            let stop = action(MENU_DISCONNECT, "Disconnect");
            vec![head("LANRoam: Connecting"), step, stop, MenuItem::Separator, net("a"), quit()]
        };
        assert_eq!(kept_items(&connecting("Home · reconnecting"), &connecting("Home · DHCP")), (6, 0));

        let off = vec![head("LANRoam: Disconnected"), MenuItem::Separator, net("a"), quit()];
        assert_eq!(kept_items(&off, &connecting("Home · DHCP")), (1, 3));
        assert_eq!(kept_items(&connecting("Home · DHCP"), &off), (1, 3));

        let two = vec![head("LANRoam: Disconnected"), MenuItem::Separator, net("a"), net("b"), quit()];
        assert_eq!(kept_items(&off, &two), (3, 1));
        assert_eq!(kept_items(&[], &off), (0, 0));
    }

    fn northwind(id: &str, name: &str, connected: bool) -> NetworkInfo {
        in_account(net(id, name, connected), "n", "Northwind Studio")
    }

    fn sign_in(blocked: bool) -> SignIn {
        SignIn {
            due_at: "2026-12-28T12:00:00Z".into(),
            blocked,
            due_soon: !blocked,
            url: "https://admin.example.net/sso".into(),
            ..Default::default()
        }
    }

    fn requirement(blocked: bool) -> Requirement {
        Requirement {
            minimum_version: "v1.2.0".into(),
            deadline: "2026-12-28T12:00:00Z".into(),
            blocked,
        }
    }

    fn two_accounts(edit: impl Fn(&mut NetworkInfo), connected: bool) -> ViewState {
        let mut nets = vec![northwind("h", "Head office", connected), northwind("s", "Studio", false)];
        nets.iter_mut().for_each(&edit);
        nets.push(in_account(net("r", "Home", false), "r", "Rivera home"));
        view(st(nets, false))
    }

    fn enabled(m: &[MenuItem], name: &str) -> bool {
        m.iter()
            .find_map(|i| match i {
                MenuItem::Action { text, enabled, .. } if text == name => Some(*enabled),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn a_dropped_account_greys_only_its_own_networks() {
        let v = two_accounts(|n| n.update_required = Some(requirement(true)), false);
        let m = tray_menu(&v);
        assert_eq!(
            texts(&m)[..4],
            [
                "Update required to connect",
                "Installed 1.0.2, minimum 1.2.0",
                "Update LANRoam…",
                "-"
            ]
        );
        assert!(!enabled(&m, "Head office") && !enabled(&m, "Studio") && enabled(&m, "Home"));
        assert_eq!(
            v.networks.iter().map(|n| n.held).collect::<Vec<_>>(),
            [Some(Held::Update), Some(Held::Update), None]
        );
    }

    #[test]
    fn a_due_ask_sits_under_the_connection_and_leaves_connect_alone() {
        let v = two_accounts(|n| n.sign_in = Some(sign_in(false)), true);
        let m = tray_menu(&v);
        let t = texts(&m);
        assert_eq!(t[..4], ["LANRoam: Connected", "Head office", "Disconnect", "-"]);
        assert!(t[4].starts_with("Sign in by "), "{t:?}");
        assert_eq!(t[5], "Sign in to Northwind Studio…");
        assert!(enabled(&m, "Studio"));
    }

    #[test]
    fn a_blocked_computer_disconnects_before_it_signs_in_or_updates() {
        let v = two_accounts(
            |n| {
                n.sign_in = Some(sign_in(true));
                n.traffic_blocked = n.network_id == "h";
            },
            false,
        );
        let t = texts(&tray_menu(&v));
        assert_eq!(t[..4], ["LANRoam: Traffic is blocked", "Disconnect", "-", "Sign in to connect"]);
        assert_eq!(t[5], "Disconnect and sign in to Northwind Studio…");
        let v = two_accounts(
            |n| {
                n.update_required = Some(requirement(true));
                n.traffic_blocked = n.network_id == "h";
            },
            false,
        );
        assert!(texts(&tray_menu(&v)).contains(&"Disconnect and update…".to_string()));
    }

    #[test]
    fn a_connected_network_shows_a_blocked_sibling_is_out_of_date() {
        let v = two_accounts(
            |n| {
                if n.network_id == "s" {
                    n.sign_in = Some(sign_in(true));
                }
            },
            true,
        );
        assert!(v.asks.is_empty());
    }

    #[test]
    fn a_sign_in_promises_a_reconnect_only_while_the_daemon_holds_the_network() {
        let promised = |held: bool, blocked: bool| {
            let v = two_accounts(
                |n| {
                    n.sign_in = Some(sign_in(true));
                    n.connects_again = held && n.network_id == "h";
                    n.traffic_blocked = blocked && n.network_id == "h";
                },
                false,
            );
            matches!(v.asks[0].what, What::SignIn { connects_again: true, .. })
        };
        assert!(promised(true, false));
        assert!(!promised(false, false));
        // Disconnect comes first while traffic is blocked, and that ends the hold.
        assert!(!promised(true, true));
    }
}
