//! Where the browser sign-in has got to. One value, changed only under the app's lock. The slow calls happen outside it and
//! report back with their attempt's ID, so a result that arrives after the person moved on changes nothing.
use crate::daemon::{DaemonError, SignInPreview};
use crate::loopback;
use crate::model::SignInView;
use crate::signin::SignInError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the browser has to come back.
pub const SIGN_IN_WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptId(u64);

#[derive(Debug, Default)]
enum Phase {
    #[default]
    Idle,
    /// Asking the daemon for the address to open.
    Starting {
        cancel: Arc<AtomicBool>,
    },
    Waiting {
        url: String,
        deadline: Instant,
        cancel: Arc<AtomicBool>,
    },
    /// The sign-in joined a Network; the Device is stored only once the person confirms it.
    Confirm(SignInPreview),
    Confirming(SignInPreview),
    Failed(String),
}

#[derive(Debug, Default)]
pub struct SignIn {
    attempt: u64,
    phase: Phase,
}

/// A new attempt. `decline` is the confirmation it replaces.
pub struct Started {
    pub id: AttemptId,
    pub cancel: Arc<AtomicBool>,
    pub decline: Option<String>,
}

impl SignIn {
    /// None while another attempt is under way.
    pub fn start(&mut self) -> Option<Started> {
        let decline = match &self.phase {
            Phase::Starting { .. } | Phase::Waiting { .. } | Phase::Confirming(_) => return None,
            Phase::Confirm(p) => Some(p.confirm_id.clone()),
            Phase::Idle | Phase::Failed(_) => None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.replace(Phase::Starting { cancel: cancel.clone() });
        Some(Started {
            id: AttemptId(self.attempt),
            cancel,
            decline,
        })
    }

    /// Records the address to open. False when the attempt is over, so nothing may be opened.
    pub fn opened(&mut self, id: AttemptId, url: &str, deadline: Instant) -> bool {
        if !self.is_current(id) {
            return false;
        }
        let Phase::Starting { cancel } = &self.phase else { return false };
        self.phase = Phase::Waiting {
            url: url.into(),
            deadline,
            cancel: cancel.clone(),
        };
        true
    }

    /// Ends the browser part of an attempt. Returns a confirmation nobody will see, for the caller to decline.
    pub fn finished(&mut self, id: AttemptId, result: Result<SignInPreview, SignInError>) -> Option<String> {
        if !self.is_current(id) {
            return result.ok().map(|p| p.confirm_id);
        }
        self.phase = match result {
            Ok(p) => Phase::Confirm(p),
            Err(SignInError::Browser(loopback::Error::Cancelled)) => Phase::Idle,
            Err(e) => Phase::Failed(e.to_string()),
        };
        None
    }

    /// Fails an attempt. False when it is already over.
    pub fn failed(&mut self, id: AttemptId, message: &str) -> bool {
        let current = self.is_current(id);
        if current {
            self.phase = Phase::Failed(message.into());
        }
        current
    }

    /// Ends an attempt that has not reached its confirmation.
    pub fn cancel(&mut self) {
        if matches!(self.phase, Phase::Starting { .. } | Phase::Waiting { .. }) {
            self.replace(Phase::Idle);
        }
    }

    /// The confirmation to send to the daemon. None unless one is waiting for an answer, so a second click sends nothing.
    pub fn confirm(&mut self) -> Option<(AttemptId, String)> {
        let Phase::Confirm(p) = &self.phase else { return None };
        let (p, confirm_id) = (p.clone(), p.confirm_id.clone());
        self.phase = Phase::Confirming(p);
        Some((AttemptId(self.attempt), confirm_id))
    }

    /// Records the daemon's answer to a confirmation. False when the attempt is over.
    pub fn confirmed<T>(&mut self, id: AttemptId, result: &Result<T, DaemonError>) -> bool {
        if !self.is_current(id) {
            return false;
        }
        let Phase::Confirming(p) = &self.phase else { return false };
        self.phase = match result {
            Ok(_) => Phase::Idle,
            Err(e @ DaemonError::Api { status: 404 | 410, .. }) => Phase::Failed(e.to_string()),
            // The daemon still holds the confirmation, so it can be tried again or declined.
            Err(_) => Phase::Confirm(p.clone()),
        };
        true
    }

    /// Turns down a waiting confirmation and returns it for the caller to decline.
    pub fn decline(&mut self) -> Option<String> {
        match &self.phase {
            Phase::Confirm(_) => self.abandon(),
            _ => None,
        }
    }

    /// Ends whatever is in progress. Returns a confirmation for the caller to decline.
    pub fn abandon(&mut self) -> Option<String> {
        match self.replace(Phase::Idle) {
            Phase::Confirm(p) | Phase::Confirming(p) => Some(p.confirm_id),
            _ => None,
        }
    }

    /// The address the browser was sent to, while it is still of use.
    pub fn url(&self) -> Option<&str> {
        match &self.phase {
            Phase::Waiting { url, .. } => Some(url),
            _ => None,
        }
    }

    pub fn view(&self, now: Instant) -> SignInView {
        let waiting = |left: Duration| SignInView::Waiting {
            expires_in: left.as_secs(),
        };
        match &self.phase {
            Phase::Idle => SignInView::Idle,
            Phase::Starting { .. } => waiting(SIGN_IN_WINDOW),
            Phase::Waiting { deadline, .. } => waiting(deadline.saturating_duration_since(now)),
            Phase::Confirm(p) | Phase::Confirming(p) => SignInView::Confirm {
                network: p.network.clone(),
                account: p.account.clone(),
                approver_email: p.approver_email.clone(),
            },
            Phase::Failed(m) => SignInView::Failed { message: m.clone() },
        }
    }

    fn is_current(&self, id: AttemptId) -> bool {
        id.0 == self.attempt
    }

    /// Moves to a new attempt, so that nothing the old one still reports is taken, and ends the old one's listener.
    fn replace(&mut self, phase: Phase) -> Phase {
        self.attempt += 1;
        let old = std::mem::replace(&mut self.phase, phase);
        if let Phase::Starting { cancel } | Phase::Waiting { cancel, .. } = &old {
            cancel.store(true, Ordering::Relaxed);
        }
        old
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preview(id: &str) -> SignInPreview {
        SignInPreview {
            confirm_id: id.into(),
            network: "Home".into(),
            ..Default::default()
        }
    }

    fn api(status: u16) -> Result<(), DaemonError> {
        Err(DaemonError::Api {
            status,
            message: "no".into(),
        })
    }

    fn waiting(s: &mut SignIn) -> Started {
        let a = s.start().unwrap();
        assert!(s.opened(a.id, "https://admin.example/", Instant::now() + SIGN_IN_WINDOW));
        a
    }

    fn confirm(id: &str) -> SignIn {
        let mut s = SignIn::default();
        let a = waiting(&mut s);
        assert_eq!(s.finished(a.id, Ok(preview(id))), None);
        s
    }

    fn view(s: &SignIn) -> SignInView {
        s.view(Instant::now())
    }

    #[test]
    fn a_stale_attempt_cannot_change_a_newer_one() {
        let mut s = SignIn::default();
        let old = waiting(&mut s);
        s.cancel();
        assert!(old.cancel.load(Ordering::Relaxed), "the old listener must end");
        let new = s.start().unwrap();
        assert!(!s.opened(old.id, "https://old.example/", Instant::now()));
        assert!(!s.failed(old.id, "late"));
        assert_eq!(s.finished(old.id, Err(SignInError::Browser(loopback::Error::TimedOut))), None);
        assert_eq!(s.finished(old.id, Ok(preview("late"))), Some("late".into()));
        assert!(!new.cancel.load(Ordering::Relaxed));
        assert!(s.opened(new.id, "https://new.example/", Instant::now()));
        assert_eq!(s.url(), Some("https://new.example/"));
    }

    #[test]
    fn a_cancelled_attempt_cannot_open_the_browser() {
        let mut s = SignIn::default();
        let a = s.start().unwrap();
        s.cancel();
        assert!(!s.opened(a.id, "https://admin.example/", Instant::now()));
        assert_eq!(view(&s), SignInView::Idle);
    }

    #[test]
    fn only_one_attempt_runs_at_a_time() {
        let mut s = SignIn::default();
        let a = s.start().unwrap();
        assert!(s.start().is_none());
        assert!(s.opened(a.id, "https://admin.example/", Instant::now()));
        assert!(s.start().is_none());
    }

    #[test]
    fn a_confirmation_is_sent_or_declined_once() {
        let mut s = confirm("c");
        let (id, confirm_id) = s.confirm().unwrap();
        assert_eq!(confirm_id, "c");
        assert!(s.confirm().is_none() && s.decline().is_none() && s.start().is_none());
        assert!(matches!(view(&s), SignInView::Confirm { .. }));
        assert!(s.confirmed(id, &Ok(())));
        assert_eq!(view(&s), SignInView::Idle);

        let mut s = confirm("c");
        assert_eq!(s.decline(), Some("c".into()));
        assert!(s.decline().is_none() && s.confirm().is_none());
    }

    #[test]
    fn a_refused_confirmation_can_be_retried_unless_the_daemon_dropped_it() {
        for (status, retry) in [(502, true), (403, true), (404, false), (410, false)] {
            let mut s = confirm("c");
            let (id, _) = s.confirm().unwrap();
            assert!(s.confirmed(id, &api(status)));
            assert_eq!(s.confirm().is_some(), retry, "{status}");
            assert_eq!(matches!(view(&s), SignInView::Failed { .. }), !retry, "{status}");
        }
    }

    #[test]
    fn starting_again_declines_the_confirmation_it_replaces() {
        let mut s = confirm("c");
        assert_eq!(s.start().unwrap().decline, Some("c".into()));
    }

    #[test]
    fn abandoning_ends_every_phase() {
        let mut s = SignIn::default();
        let a = waiting(&mut s);
        assert_eq!(s.abandon(), None);
        assert!(a.cancel.load(Ordering::Relaxed));

        let mut s = confirm("c");
        let (id, _) = s.confirm().unwrap();
        assert_eq!(s.abandon(), Some("c".into()));
        assert!(!s.confirmed(id, &Ok(())));
        assert_eq!(view(&s), SignInView::Idle);
    }
}
