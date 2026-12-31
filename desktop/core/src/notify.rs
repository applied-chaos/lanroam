//! Which desktop notifications a change of daemon state calls for.
use crate::model::{DaemonState, NetworkView, Update, ViewState};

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

/// `user_disconnect` is true when the person chose Disconnect or switched Networks since `prev`, so a drop is not a lost connection.
pub fn changes(prev: &ViewState, next: &ViewState, user_disconnect: bool) -> Vec<Note> {
    let mut out = vec![];
    // An unreachable daemon says nothing about connections, so only compare readings from a running one.
    if prev.daemon == DaemonState::Ok && next.daemon == DaemonState::Ok {
        match (prev.connected(), next.connected()) {
            (None, Some(n)) => out.push(connected_note(n)),
            (Some(a), Some(b)) if a.id != b.id => out.push(connected_note(b)),
            (Some(n), None) if user_disconnect => out.push(note(format!("Disconnected from {}", n.name), None)),
            (Some(n), None) => {
                let waiting_for_sign_in = next
                    .networks
                    .iter()
                    .any(|x| x.id == n.id && x.sign_in.as_ref().is_some_and(|s| s.blocked));
                out.push(note(
                    format!("Connection to {} lost", n.name),
                    (!waiting_for_sign_in).then(|| "Retrying.".into()),
                ));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::SignIn;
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

    #[test]
    fn a_drop_for_the_sign_in_does_not_say_retrying() {
        let on = view(true, Update::None);
        let mut off = view(false, Update::None);
        off.networks[0].sign_in = Some(SignIn {
            blocked: true,
            ..Default::default()
        });
        let n = changes(&on, &off, false);
        assert_eq!(titles(n.clone()), ["Connection to Home LAN lost"]);
        assert_eq!(n[0].body, None);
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
