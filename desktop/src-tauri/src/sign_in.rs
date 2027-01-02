use crate::{daemon_err, open, os_name, AppState};
use lanroam_core::attempt::SIGN_IN_WINDOW;
use lanroam_core::daemon::DaemonError;
use lanroam_core::signin;
use std::sync::Arc;
use std::time::Instant;
use tauri::AppHandle;

pub(crate) fn start(app: &AppHandle, st: &Arc<AppState>) -> Result<(), String> {
    if let Some(wait) = begin(st, |url| open(app, url))? {
        std::thread::spawn(wait);
    }
    Ok(())
}

type Wait = Box<dyn FnOnce() + Send>;

/// Opens the browser for a new attempt and returns the wait for its answer, or None when there is nothing to wait for.
fn begin(st: &Arc<AppState>, open_url: impl FnOnce(&str) -> Result<(), String>) -> Result<Option<Wait>, String> {
    let Some(attempt) = st.shared.lock().unwrap().signin.start() else {
        return Ok(None);
    };
    if let Some(id) = attempt.decline {
        decline(st, &id);
    }
    let fail = |message: String| match st.shared.lock().unwrap().signin.failed(attempt.id, &message) {
        true => Err(message),
        false => Ok(None),
    };
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let pending = match signin::begin(st.daemon.as_ref(), &host, os_name()) {
        Ok(p) => p,
        Err(e) => return fail(e.to_string()),
    };
    let deadline = Instant::now() + SIGN_IN_WINDOW;
    if !st.shared.lock().unwrap().signin.opened(attempt.id, &pending.url, deadline) {
        pending.abandon(st.daemon.as_ref());
        return Ok(None);
    }
    if let Err(e) = open_url(&pending.url) {
        pending.abandon(st.daemon.as_ref());
        return fail(e);
    }
    let st = st.clone();
    Ok(Some(Box::new(move || {
        let result = pending.complete(st.daemon.as_ref(), deadline, &attempt.cancel);
        let unseen = st.shared.lock().unwrap().signin.finished(attempt.id, result);
        if let Some(id) = unseen {
            decline(&st, &id);
        }
    })))
}

/// Best effort: the daemon drops a confirmation nobody answers.
fn decline(st: &AppState, confirm_id: &str) {
    if let Err(e) = st.daemon.login_decline(confirm_id) {
        eprintln!("decline sign-in: {e}");
    }
}

impl AppState {
    pub(crate) fn confirm_sign_in(&self) -> Result<(), String> {
        let Some((id, confirm_id)) = self.shared.lock().unwrap().signin.confirm() else {
            return Ok(());
        };
        let result = self.daemon.login_confirm(&confirm_id);
        let current = {
            let mut s = self.shared.lock().unwrap();
            let current = s.signin.confirmed(id, &result);
            if current && result.is_ok() {
                s.session_signed_in = true;
            }
            current
        };
        match result {
            Err(e) if current => Err(daemon_err(e)),
            // The person signed out while the daemon was storing this Device.
            Ok(n) if !current => self.log_out(&n.network_id),
            // Signing out declined it while the daemon had it in hand; the daemon takes it back when storing it fails.
            Err(_) => {
                decline(self, &confirm_id);
                Ok(())
            }
            Ok(_) => Ok(()),
        }
    }

    pub(crate) fn decline_sign_in(&self) {
        let declined = self.shared.lock().unwrap().signin.decline();
        if let Some(id) = declined {
            decline(self, &id);
        }
    }

    /// Leaves every Network it can and reports the first failure.
    pub(crate) fn sign_out(&self) -> Result<(), String> {
        let unanswered = {
            let mut s = self.shared.lock().unwrap();
            s.session_signed_in = false;
            s.suppress_next_disconnect_notice = true;
            s.pending.clear();
            s.signin.abandon()
        };
        if let Some(id) = unanswered {
            decline(self, &id);
        }
        let result = self.daemon.status().map_err(daemon_err).and_then(|status| {
            let results: Vec<_> = status.networks.iter().map(|n| self.log_out(&n.network_id)).collect();
            results.into_iter().collect()
        });
        self.wake();
        result
    }

    fn log_out(&self, network: &str) -> Result<(), String> {
        match self.daemon.logout(network) {
            Err(DaemonError::Api { status: 404, .. }) => Ok(()),
            r => r.map_err(daemon_err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{net_info, test_state, FakeDaemon};
    use lanroam_core::daemon::SignInPreview;
    use lanroam_core::model::SignInView;
    use std::io::Write;

    const URL: &str = "https://admin.example/oauth/authorize?x=1";

    fn view(st: &AppState) -> SignInView {
        st.shared.lock().unwrap().signin.view(Instant::now())
    }

    fn no_browser(_: &str) -> Result<(), String> {
        panic!("must not open the browser")
    }

    fn confirming(daemon: &Arc<FakeDaemon>, id: &str) -> Arc<AppState> {
        let st = test_state(daemon.clone());
        {
            let mut s = st.shared.lock().unwrap();
            let a = s.signin.start().unwrap();
            assert!(s.signin.opened(a.id, URL, Instant::now()));
            let preview = SignInPreview {
                confirm_id: id.into(),
                ..Default::default()
            };
            assert_eq!(s.signin.finished(a.id, Ok(preview)), None);
        }
        st
    }

    /// Answers the last authorize request as the browser would. The reply is left unread.
    fn redirect(daemon: &FakeDaemon) -> std::net::TcpStream {
        let a = daemon.authorized.lock().unwrap().last().unwrap().clone();
        let addr = a
            .redirect_uri
            .trim_start_matches("http://")
            .trim_end_matches("/callback")
            .to_string();
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        write!(c, "GET /callback?code=abc&state={} HTTP/1.1\r\n\r\n", a.state).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        c
    }

    #[test]
    fn restarting_sign_in_during_confirm_declines_the_pending_device() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = confirming(&daemon, "cf_old");

        let mut opened = String::new();
        let wait = begin(&st, |u| {
            opened = u.into();
            Ok(())
        });
        assert!(wait.unwrap().is_some());
        assert_eq!(*daemon.declined.lock().unwrap(), ["cf_old"]);
        assert_eq!(daemon.authorized.lock().unwrap().len(), 1);
        assert_eq!(opened, URL);
        assert!(matches!(view(&st), SignInView::Waiting { .. }));

        assert!(begin(&st, no_browser).unwrap().is_none());
        assert_eq!(daemon.authorized.lock().unwrap().len(), 1);
    }

    #[test]
    fn restarting_sign_in_during_confirm_still_declines_even_if_authorize_fails() {
        let daemon = FakeDaemon::with_networks(vec![]);
        *daemon.authorize_err.lock().unwrap() = Some(DaemonError::NotRunning);
        let st = confirming(&daemon, "cf_orphan");

        assert!(begin(&st, no_browser).is_err());
        assert_eq!(*daemon.declined.lock().unwrap(), ["cf_orphan"]);
        assert!(matches!(view(&st), SignInView::Failed { .. }));
    }

    #[test]
    fn a_browser_sign_in_waits_for_confirmation_and_is_stored_once() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = test_state(daemon.clone());
        let wait = begin(&st, |_| Ok(())).unwrap().unwrap();
        let _browser = redirect(&daemon);
        wait();
        assert!(matches!(view(&st), SignInView::Confirm { .. }));
        assert!(daemon.confirmed.lock().unwrap().is_empty());

        st.confirm_sign_in().unwrap();
        st.confirm_sign_in().unwrap();
        st.decline_sign_in();
        assert_eq!(*daemon.confirmed.lock().unwrap(), ["cf_new"]);
        assert!(daemon.declined.lock().unwrap().is_empty());
        assert!(st.shared.lock().unwrap().session_signed_in);
        assert_eq!(view(&st), SignInView::Idle);
    }

    #[test]
    fn cancelling_while_the_address_is_fetched_opens_nothing() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = test_state(daemon.clone());
        let clicked = st.clone();
        daemon.during("authorize", move || clicked.shared.lock().unwrap().signin.cancel());

        assert!(begin(&st, no_browser).unwrap().is_none());
        assert_eq!(daemon.cancelled.lock().unwrap().len(), 1);
        assert_eq!(view(&st), SignInView::Idle);
    }

    #[test]
    fn a_sign_in_cancelled_while_its_code_is_redeemed_is_declined_and_leaves_the_next_alone() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = test_state(daemon.clone());
        let wait = begin(&st, |_| Ok(())).unwrap().unwrap();
        let _browser = redirect(&daemon);
        let clicked = st.clone();
        daemon.during("login_code", move || {
            clicked.shared.lock().unwrap().signin.cancel();
            assert!(begin(&clicked, |_| Ok(())).unwrap().is_some());
        });
        wait();
        assert_eq!(*daemon.declined.lock().unwrap(), ["cf_new"]);
        assert!(matches!(view(&st), SignInView::Waiting { .. }));
    }

    #[test]
    fn a_sign_in_page_that_is_not_a_web_address_fails_the_attempt() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = test_state(daemon.clone());
        assert!(begin(&st, |_| Err("no".into())).is_err());
        assert_eq!(daemon.cancelled.lock().unwrap().len(), 1);
        assert_eq!(view(&st), SignInView::Failed { message: "no".into() });
    }

    #[test]
    fn signing_out_attempts_every_network_and_wakes_the_tray() {
        let nets = ["a", "b", "c"].map(|id| net_info(id, id, false, "")).to_vec();
        let daemon = FakeDaemon::with_networks(nets);
        let mut st = confirming(&daemon, "cf_old");
        let (wake, woken) = std::sync::mpsc::channel();
        Arc::get_mut(&mut st).unwrap().wake = wake;
        st.shared.lock().unwrap().pending.begin("a");
        *daemon.logout_err.lock().unwrap() = Some(DaemonError::NotRunning);

        assert_eq!(st.sign_out(), Err(daemon_err(DaemonError::NotRunning)));
        assert_eq!(*daemon.logged_out.lock().unwrap(), ["a", "b", "c"]);
        assert_eq!(*daemon.declined.lock().unwrap(), ["cf_old"]);
        assert_eq!(view(&st), SignInView::Idle);
        assert_eq!(st.shared.lock().unwrap().pending, Default::default());
        assert!(woken.try_recv().is_ok());
    }

    #[test]
    fn signing_out_ends_a_sign_in_that_is_with_the_browser() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = test_state(daemon.clone());
        let wait = begin(&st, |_| Ok(())).unwrap().unwrap();
        st.sign_out().unwrap();
        wait();
        assert_eq!(daemon.cancelled.lock().unwrap().len(), 1);
        assert_eq!(view(&st), SignInView::Idle);
    }

    #[test]
    fn a_confirmation_that_fails_while_signing_out_is_declined() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = confirming(&daemon, "cf_old");
        let clicked = st.clone();
        *daemon.confirm_err.lock().unwrap() = Some(DaemonError::NotRunning);
        let seen = daemon.clone();
        daemon.during("login_confirm", move || {
            clicked.sign_out().unwrap();
            seen.declined.lock().unwrap().clear(); // the daemon answers 404 while it has the confirmation in hand
        });

        st.confirm_sign_in().unwrap();
        assert_eq!(*daemon.declined.lock().unwrap(), ["cf_old"]);
        assert_eq!(view(&st), SignInView::Idle);
    }

    #[test]
    fn a_device_stored_while_signing_out_is_signed_out_too() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = confirming(&daemon, "cf_old");
        let clicked = st.clone();
        daemon.during("login_confirm", move || clicked.sign_out().unwrap());

        st.confirm_sign_in().unwrap();
        assert_eq!(*daemon.logged_out.lock().unwrap(), ["joined"]);
        assert!(!st.shared.lock().unwrap().session_signed_in);
    }
}
