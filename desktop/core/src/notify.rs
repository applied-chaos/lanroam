//! Which desktop notifications a change of daemon state calls for.
use crate::daemon::{LocalIPv6, Managed, RouteMode};
use crate::model::{DaemonState, NetState, NetworkView, Update, ViewState};
use crate::org::{Ask, What};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const REMEMBERED: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    #[serde(default)]
    notified: Vec<String>,
    #[serde(default, rename = "managed")]
    last_fixed: BTreeMap<String, BTreeMap<Managed, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: Option<String>,
}

fn note(title: String, body: Option<String>) -> Note {
    Note { title, body }
}

fn connected_note(n: &NetworkView) -> Note {
    note(
        format!("Connected to {}", n.name),
        Some(n.lan_ipv4.as_str())
            .filter(|a| !a.is_empty())
            .map(|a| format!("LAN address {a}")),
    )
}

fn dropped_by_account(v: &ViewState, network: &str) -> bool {
    v.networks.iter().any(|n| n.id == network && n.held.is_some())
}

/// `user_disconnect` is true when the person chose Disconnect or switched Networks since `prev`, so a drop is not a lost connection.
pub fn changes(prev: &ViewState, next: &ViewState, user_disconnect: bool) -> Vec<Note> {
    let mut out = vec![];
    // An unreachable daemon says nothing about connections, so only compare readings from a running one.
    if prev.daemon == DaemonState::Ok && next.daemon == DaemonState::Ok {
        match (prev.connected(), next.connected()) {
            (None, Some(n)) => out.push(connected_note(n)),
            (Some(a), Some(b)) if a.id != b.id => out.push(connected_note(b)),
            (Some(n), None) if user_disconnect => out.push(note(format!("Disconnected from {}", n.name), None)),
            (Some(n), None) if !dropped_by_account(next, &n.id) => {
                out.push(note(format!("Connection to {} lost", n.name), Some("Retrying.".into())));
            }
            _ => {}
        }
        if prev.update != Update::Required && next.update == Update::Required {
            let who = next.networks.first().map_or("LANRoam", |n| n.name.as_str());
            out.push(note(
                "Update required to connect".into(),
                Some(format!("{who} needs {} or later. You have {}.", next.min_version, next.version)),
            ));
        }
    }
    out
}

/// What Accounts now ask for, or have changed, that `memory` has not seen.
pub fn organisation(prev: &ViewState, next: &ViewState, memory: &mut Memory) -> Vec<Note> {
    if next.daemon != DaemonState::Ok {
        return vec![];
    }
    let mut out = vec![];
    for a in &next.asks {
        let key = match &a.what {
            What::Update { minimum, deadline } if !a.dropped => format!("update-due:{}:{minimum}:{deadline}", a.account_id),
            What::Update { minimum, .. } => format!("update-dropped:{}:{minimum}", a.account_id),
            What::SignIn { due_at, .. } if !a.dropped => format!("signin-due:{}:{due_at}", a.account_id),
            What::SignIn { due_at, .. } => format!("signin-dropped:{}:{due_at}", a.account_id),
        };
        if !memory.notified.contains(&key) {
            memory.notified.push(key);
            out.push(ask_note(prev, next, a));
        }
    }
    let excess = memory.notified.len().saturating_sub(REMEMBERED);
    memory.notified.drain(..excess);
    for n in &next.networks {
        out.extend(settings_note(n, memory));
    }
    out
}

fn ask_note(prev: &ViewState, next: &ViewState, a: &Ask) -> Note {
    let blocked = next.networks.iter().any(|n| n.traffic_blocked);
    let account = &a.account;
    let lost_network = prev
        .networks
        .iter()
        .find(|n| a.covers(n) && matches!(n.state, NetState::Connected | NetState::Connecting))
        .or_else(|| next.networks.iter().find(|n| a.covers(n) && n.traffic_blocked));
    let (title, body) = match (&a.what, a.dropped) {
        (What::Update { minimum, .. }, false) => {
            let first = if blocked { " Disconnect before you update." } else { "" };
            (
                format!("Update LANRoam by {}", a.when),
                format!(
                    "{account} needs {minimum}. You have {}.{first}",
                    next.version.trim_start_matches('v')
                ),
            )
        }
        (What::Update { minimum, .. }, true) => (
            lost_network.map_or_else(|| "Update required to connect".into(), |n| format!("{} disconnected", n.name)),
            if blocked {
                format!("Disconnect, then update LANRoam to {minimum} or later.")
            } else {
                format!("Update LANRoam to {minimum} or later to connect.")
            },
        ),
        (What::SignIn { .. }, false) => {
            let first = if blocked { " Disconnect before you sign in." } else { "" };
            (
                format!("Sign in to {account} by {}", a.when),
                format!("After that this device disconnects.{first}"),
            )
        }
        (What::SignIn { connects_again, .. }, true) => (
            lost_network.map_or_else(|| format!("Sign in to {account}"), |n| format!("{} disconnected", n.name)),
            if blocked {
                format!("Disconnect, then sign in to {account}.")
            } else if *connects_again {
                format!("Sign in to {account} to reconnect.")
            } else if lost_network.is_some() {
                format!("Sign in to {account}. Connect again after you sign in.")
            } else {
                "Connect again after you sign in.".into()
            },
        ),
    };
    note(title, Some(body))
}

fn settings_note(n: &NetworkView, memory: &mut Memory) -> Option<Note> {
    let subnet = n.mode == RouteMode::Subnet;
    let on_off = |on| if on { "on" } else { "off" };
    let mut now: BTreeMap<Managed, String> = n
        .managed
        .iter()
        .filter_map(|&m| {
            let value = match m {
                Managed::RouteMode if subnet => format!("Subnet {}", n.routes.join(" ")),
                Managed::RouteMode => "Full".into(),
                Managed::LocalIpv6 => on_off(n.local_ipv6 == LocalIPv6::Block).into(),
                Managed::BlockReconnecting => on_off(n.block_reconnecting).into(),
                // The daemon only reports it in Full mode.
                Managed::LocalLanAccess if subnet => String::new(),
                Managed::LocalLanAccess => on_off(!n.local_lan_blocked).into(),
                Managed::Unknown => return None,
            };
            Some((m, value))
        })
        .collect();
    let before = memory.last_fixed.get(&n.id);
    if let Some(before) = before {
        for (k, v) in &mut now {
            if v.is_empty() {
                v.clone_from(before.get(k).unwrap_or(&String::new()));
            }
        }
    }
    let changed = before.is_some_and(|b| now.iter().any(|(k, v)| b.get(k) != Some(v)));
    let mode_changed = changed && before.and_then(|b| b.get(&Managed::RouteMode)) != now.get(&Managed::RouteMode);
    let body = match now.get(&Managed::RouteMode) {
        Some(v) if mode_changed => format!("{} now uses {} routing.", n.name, v.split(' ').next().unwrap_or_default()),
        _ => format!("Check the settings for {}.", n.name),
    };
    memory.last_fixed.insert(n.id.clone(), now);
    changed.then(|| note("Settings updated by your organisation".into(), Some(body)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::InstallView;
    use crate::model::{NetState, NetworkView, SignInView};

    fn net(connected: bool) -> NetworkView {
        NetworkView {
            id: "a".into(),
            name: "Home LAN".into(),
            account_id: String::new(),
            account: String::new(),
            state: if connected { NetState::Connected } else { NetState::Offline },
            degraded: false,
            mode: crate::daemon::RouteMode::Full,
            routes: vec![],
            local_ipv6: crate::daemon::LocalIPv6::Block,
            block_reconnecting: false,
            address: String::new(),
            lan_ipv4: "192.168.1.84".into(),
            lan_ipv6: String::new(),
            local_dns: false,
            dns_contested: false,
            traffic_blocked: false,
            refused_domain: String::new(),
            mac_address: String::new(),
            active_routes: vec![],
            connect_phase: String::new(),
            last_error: String::new(),
            next_attempt: String::new(),
            latency_ms: None,
            sign_in: None,
            update_required: None,
            connects_again: false,
            managed: vec![],
            local_lan_blocked: false,
            held: None,
        }
    }
    fn view(connected: bool, update: Update) -> ViewState {
        ViewState {
            os: "",
            daemon: DaemonState::Ok,
            daemon_message: String::new(),
            version: "1.0.2".into(),
            min_version: "1.1.0".into(),
            socket: String::new(),
            signed_in: true,
            user_name: String::new(),
            user_email: String::new(),
            networks: vec![net(connected)],
            update,
            asks: vec![],
            signin: SignInView::Idle,
            install: InstallView::Idle,
            admin_url: String::new(),
            app_version: String::new(),
            service_outdated: false,
        }
    }
    fn titles(n: Vec<Note>) -> Vec<String> {
        n.into_iter().map(|n| n.title).collect()
    }

    #[test]
    fn connecting_disconnecting_and_losing_the_connection() {
        let off = view(false, Update::None);
        let on = view(true, Update::None);
        let n = changes(&off, &on, false);
        assert_eq!(titles(n.clone()), ["Connected to Home LAN"]);
        assert_eq!(n[0].body.as_deref(), Some("LAN address 192.168.1.84"));
        assert_eq!(titles(changes(&on, &off, true)), ["Disconnected from Home LAN"]);
        let lost = changes(&on, &off, false);
        assert_eq!(titles(lost.clone()), ["Connection to Home LAN lost"]);
        assert_eq!(lost[0].body.as_deref(), Some("Retrying."));
        assert!(changes(&on, &on, false).is_empty());
    }

    #[test]
    fn update_required_is_said_once_with_the_versions() {
        let ok = view(false, Update::None);
        let req = view(false, Update::Required);
        let n = changes(&ok, &req, false);
        assert_eq!(titles(n.clone()), ["Update required to connect"]);
        assert_eq!(n[0].body.as_deref(), Some("Home LAN needs 1.1.0 or later. You have 1.0.2."));
        assert!(changes(&req, &req, false).is_empty());
    }

    fn ask(dropped: bool, what: What) -> Ask {
        Ask {
            account_id: "a".into(),
            account: "Northwind Studio".into(),
            dropped,
            when: "tomorrow, 09:41".into(),
            what,
        }
    }
    fn sign_in() -> What {
        What::SignIn {
            connects_again: true,
            due_at: "2026-12-28T09:41:00Z".into(),
            network_id: "a".into(),
        }
    }
    fn update() -> What {
        What::Update {
            minimum: "1.2.0".into(),
            deadline: "2026-12-28T09:41:00Z".into(),
        }
    }
    fn asking(connected: bool, dropped: bool, what: What) -> ViewState {
        let mut v = view(connected, Update::None);
        v.asks = vec![ask(dropped, what)];
        v.networks[0].held = dropped.then_some(crate::org::Held::SignIn);
        v
    }
    fn lines(n: Vec<Note>) -> Vec<String> {
        n.into_iter()
            .map(|n| format!("{} / {}", n.title, n.body.unwrap_or_default()))
            .collect()
    }

    #[test]
    fn each_ask_is_said_once_and_not_again_after_a_restart() {
        let cases = [
            (
                false,
                sign_in(),
                "Sign in to Northwind Studio by tomorrow, 09:41 / After that this device disconnects.",
            ),
            (true, sign_in(), "Home LAN disconnected / Sign in to Northwind Studio to reconnect."),
            (
                false,
                update(),
                "Update LANRoam by tomorrow, 09:41 / Northwind Studio needs 1.2.0. You have 1.0.2.",
            ),
            (
                true,
                update(),
                "Home LAN disconnected / Update LANRoam to 1.2.0 or later to connect.",
            ),
        ];
        let mut memory = Memory::default();
        let on = view(true, Update::None);
        for (dropped, what, want) in cases {
            let next = asking(!dropped, dropped, what);
            assert_eq!(lines(organisation(&on, &next, &mut memory)), [want]);
            let mut restarted: Memory = serde_json::from_str(&serde_json::to_string(&memory).unwrap()).unwrap();
            assert!(organisation(&next, &next, &mut restarted).is_empty());
        }
    }

    #[test]
    fn a_network_the_daemon_will_not_connect_says_to_connect_again() {
        let mut what = sign_in();
        if let What::SignIn { connects_again, .. } = &mut what {
            *connects_again = false;
        }
        let off = asking(false, true, what);
        assert_eq!(
            lines(organisation(&off, &off, &mut Memory::default())),
            ["Sign in to Northwind Studio / Connect again after you sign in."]
        );
    }

    #[test]
    fn a_drop_the_account_asked_for_is_not_a_lost_connection() {
        let on = view(true, Update::None);
        assert!(changes(&on, &asking(false, true, sign_in()), false).is_empty());
    }

    #[test]
    fn a_blocked_computer_is_told_to_disconnect_first() {
        let mut off = asking(false, true, sign_in());
        off.networks[0].traffic_blocked = true;
        assert_eq!(
            lines(organisation(&off, &off, &mut Memory::default())),
            ["Home LAN disconnected / Disconnect, then sign in to Northwind Studio."]
        );
    }

    #[test]
    fn a_policy_change_is_said_once_and_the_first_sight_of_a_network_is_not() {
        let mut memory = Memory::default();
        let mut v = view(false, Update::None);
        v.networks[0].mode = RouteMode::Subnet;
        assert!(organisation(&v, &v, &mut memory).is_empty());
        v.networks[0].mode = RouteMode::Full;
        v.networks[0].managed = vec![Managed::RouteMode, Managed::LocalLanAccess];
        assert_eq!(
            lines(organisation(&v, &v, &mut memory)),
            ["Settings updated by your organisation / Home LAN now uses Full routing."]
        );
        assert!(organisation(&v, &v, &mut memory).is_empty());
        v.networks[0].local_lan_blocked = true;
        assert_eq!(
            lines(organisation(&v, &v, &mut memory)),
            ["Settings updated by your organisation / Check the settings for Home LAN."]
        );
        v.networks[0].managed = vec![];
        assert!(organisation(&v, &v, &mut memory).is_empty());
    }

    #[test]
    fn an_unreachable_daemon_is_not_a_lost_connection() {
        let on = view(true, Update::None);
        let mut gone = view(false, Update::None);
        gone.daemon = DaemonState::NotRunning;
        assert!(changes(&on, &gone, false).is_empty());
        assert!(changes(&gone, &on, false).is_empty());
    }
}
