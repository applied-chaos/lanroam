//! What an Account asks of this computer: a newer build, or a repeat single sign-on.
use crate::model::{NetState, NetworkView};
use chrono::{DateTime, Days, Local, TimeZone};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum What {
    Update {
        minimum: String,
        deadline: String,
    },
    SignIn {
        due_at: String,
        /// A Network whose sign-in page can be opened; empty when none is safe to open.
        network_id: String,
        /// Signing in is all it takes: lanroamd connects the Network itself.
        connects_again: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Held {
    Update,
    SignIn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ask {
    pub account_id: String,
    /// The Account's name, or a Network's when the daemon knows no Account name.
    pub account: String,
    /// The deadline passed and the Account's Networks are no longer served.
    pub dropped: bool,
    /// The deadline in words, in local time.
    pub when: String,
    #[serde(flatten)]
    pub what: What,
}

impl Ask {
    pub fn covers(&self, n: &NetworkView) -> bool {
        account_key(n) == self.account_id
    }
}

fn account_key(n: &NetworkView) -> &str {
    if n.account_id.is_empty() {
        &n.id
    } else {
        &n.account_id
    }
}

/// Names come from the server: control and bidirectional characters could rewrite what a line appears to say.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            !c.is_control() && !matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

fn date_text<Tz: TimeZone>(at: &DateTime<Tz>) -> String
where
    Tz::Offset: std::fmt::Display,
{
    at.format("%-d %B").to_string()
}

fn time_text<Tz: TimeZone>(at: &DateTime<Tz>, now: &DateTime<Tz>) -> String
where
    Tz::Offset: std::fmt::Display,
{
    let (day, today) = (at.date_naive(), now.date_naive());
    let day = if day == today {
        "today".into()
    } else if Some(day) == today.checked_add_days(Days::new(1)) {
        "tomorrow".into()
    } else if Some(day) == today.checked_sub_days(Days::new(1)) {
        "yesterday".into()
    } else {
        date_text(at)
    };
    format!("{day}, {}", at.format("%H:%M"))
}

fn local(rfc3339: &str) -> Option<DateTime<Local>> {
    DateTime::parse_from_rfc3339(rfc3339).ok().map(|t| t.with_timezone(&Local))
}

/// One Ask per Account and subject, the dropped ones first.
pub fn asks(networks: &[NetworkView], now: DateTime<Local>) -> Vec<Ask> {
    let mut keys: Vec<&str> = vec![];
    for n in networks {
        if n.state != NetState::Revoked && !keys.contains(&account_key(n)) {
            keys.push(account_key(n));
        }
    }
    let mut out = vec![];
    for key in keys {
        let nets: Vec<&NetworkView> = networks
            .iter()
            .filter(|n| account_key(n) == key && n.state != NetState::Revoked)
            .collect();
        let blocked_is_stale = nets.iter().any(|n| n.state == NetState::Connected);
        let name = nets.iter().find(|n| !n.account.is_empty()).map_or(&nets[0].name, |n| &n.account);
        let ask = |dropped, when, what| Ask {
            account_id: key.into(),
            account: name.clone(),
            dropped,
            when,
            what,
        };
        let updates = || nets.iter().filter_map(|n| n.update_required.as_ref());
        let update = updates().find(|u| u.blocked).or_else(|| updates().next());
        if let Some(u) = update.filter(|u| !(u.blocked && blocked_is_stale)) {
            out.push(ask(
                u.blocked,
                local(&u.deadline).map_or_else(|| "the deadline".into(), |t| date_text(&t)),
                What::Update {
                    minimum: u.minimum_version.trim_start_matches('v').into(),
                    deadline: u.deadline.clone(),
                },
            ));
            if u.blocked {
                continue;
            }
        }
        let sign_ins = || nets.iter().filter_map(|n| n.sign_in.as_ref().map(|s| (n, s)));
        let sign_in = sign_ins().find(|(_, s)| s.blocked).or_else(|| sign_ins().find(|(_, s)| s.due_soon));
        if let Some((_, s)) = sign_in.filter(|(_, s)| !(s.blocked && blocked_is_stale)) {
            out.push(ask(
                s.blocked,
                local(&s.due_at).map_or_else(|| "the deadline".into(), |t| time_text(&t, &now)),
                What::SignIn {
                    due_at: s.due_at.clone(),
                    connects_again: nets.iter().any(|n| n.connects_again && !n.traffic_blocked),
                    network_id: sign_ins()
                        .find(|(_, s)| !s.url.is_empty())
                        .map_or_else(String::new, |(n, _)| n.id.clone()),
                },
            ));
        }
    }
    out.sort_by_key(|a| !a.dropped);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    #[test]
    fn deadlines_read_as_the_mockup_words_them() {
        let zone = FixedOffset::east_opt(3600).unwrap();
        let at = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&zone);
        let now = at("2026-12-27T10:00:00+01:00");
        assert_eq!(time_text(&at("2026-12-28T09:41:00+01:00"), &now), "tomorrow, 09:41");
        assert_eq!(time_text(&at("2026-12-27T09:41:00+01:00"), &now), "today, 09:41");
        assert_eq!(time_text(&at("2026-12-26T09:41:00+01:00"), &now), "yesterday, 09:41");
        assert_eq!(time_text(&at("2026-12-04T23:05:00+01:00"), &now), "4 December, 23:05");
        assert_eq!(date_text(&at("2026-12-28T12:00:00Z")), "28 December");
    }

    #[test]
    fn server_names_lose_characters_that_could_rewrite_a_line() {
        assert_eq!(clean("a\u{202e}b\nc\u{2066}d <&>"), "abcd <&>");
    }
}
