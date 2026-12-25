//! Browser sign-in: PKCE and a loopback redirect, with the code and verifier handed to the daemon.
use crate::daemon::{AuthorizeRequest, CodeLogin, Daemon, DaemonError, SignInPreview};
use crate::loopback::{self, Loopback};
use crate::pkce::{random_token, Pkce};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

/// True for the `lanroam://signed-in` link the browser done page opens to bring the app forward.
pub fn is_signed_in_link(url: &str) -> bool {
    matches!(url.strip_prefix("lanroam://"), Some(rest) if rest.trim_end_matches('/').split(['?', '#']).next() == Some("signed-in"))
}

#[derive(Debug, PartialEq)]
pub enum SignInError {
    Daemon(DaemonError),
    Browser(loopback::Error),
}

impl std::fmt::Display for SignInError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignInError::Daemon(e) => write!(f, "{e}"),
            SignInError::Browser(loopback::Error::Cancelled) => write!(f, "Sign-in was cancelled."),
            SignInError::Browser(loopback::Error::TimedOut) => write!(f, "Sign-in timed out."),
            SignInError::Browser(loopback::Error::Denied(_)) => write!(f, "Sign-in was denied in the browser."),
            SignInError::Browser(loopback::Error::Io(e)) => write!(f, "{e}"),
        }
    }
}

/// A sign-in that has its browser URL and is waiting for the redirect.
pub struct PendingSignIn {
    /// Open this in the browser.
    pub url: String,
    pkce: Pkce,
    state: String,
    nonce: String,
    redirect_uri: String,
    loopback: Loopback,
}

pub fn begin(d: &dyn Daemon, name: &str, os: &str) -> Result<PendingSignIn, SignInError> {
    let loopback = Loopback::bind().map_err(|e| SignInError::Browser(loopback::Error::Io(e.to_string())))?;
    let (pkce, state, nonce, redirect_uri) = (Pkce::generate(), random_token(24), random_token(24), loopback.redirect_uri());
    let url = d
        .authorize(&AuthorizeRequest {
            name: name.into(),
            os: os.into(),
            redirect_uri: redirect_uri.clone(),
            code_challenge: pkce.challenge.clone(),
            state: state.clone(),
            nonce: nonce.clone(),
        })
        .map_err(SignInError::Daemon)?;
    Ok(PendingSignIn {
        url,
        pkce,
        state,
        nonce,
        redirect_uri,
        loopback,
    })
}

impl PendingSignIn {
    pub fn complete(self, d: &dyn Daemon, deadline: Instant, cancel: &AtomicBool) -> Result<SignInPreview, SignInError> {
        let nonce = self.nonce.clone();
        let result = self.redeem(d, deadline, cancel);
        if result.is_err() {
            // Best effort: the daemon expires the sign-in on its own.
            let _ = d.login_cancel(&nonce);
        }
        result
    }

    fn redeem(self, d: &dyn Daemon, deadline: Instant, cancel: &AtomicBool) -> Result<SignInPreview, SignInError> {
        let code = self
            .loopback
            .wait_for_code(&self.state, deadline, cancel)
            .map_err(SignInError::Browser)?;
        d.login_code(&CodeLogin {
            code,
            code_verifier: self.pkce.verifier,
            redirect_uri: self.redirect_uri,
            nonce: self.nonce,
        })
        .map_err(SignInError::Daemon)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{NetworkInfo, Status};
    use crate::pkce::challenge_for;
    use std::io::{Read, Write};
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Default)]
    struct Fake {
        authorize: Mutex<Option<AuthorizeRequest>>,
        code: Mutex<Option<CodeLogin>>,
        stored: Mutex<Vec<String>>,
        cancelled: Mutex<Vec<String>>,
        authorize_err: Option<DaemonError>,
    }

    impl Daemon for Fake {
        fn status(&self) -> Result<Status, DaemonError> {
            unimplemented!()
        }
        fn up(&self, _: &str) -> Result<NetworkInfo, DaemonError> {
            unimplemented!()
        }
        fn down(&self) -> Result<(), DaemonError> {
            unimplemented!()
        }
        fn logout(&self, _: &str) -> Result<(), DaemonError> {
            unimplemented!()
        }
        fn set_mode(&self, _: &str, _: &crate::daemon::RoutingUpdate) -> Result<NetworkInfo, DaemonError> {
            unimplemented!()
        }
        fn diag(&self) -> Result<String, DaemonError> {
            unimplemented!()
        }
        fn logs(&self) -> Result<Vec<crate::daemon::LogLine>, DaemonError> {
            unimplemented!()
        }
        fn set_server(&self, _: &str) -> Result<(), DaemonError> {
            unimplemented!()
        }
        fn authorize(&self, r: &AuthorizeRequest) -> Result<String, DaemonError> {
            if let Some(e) = &self.authorize_err {
                return Err(e.clone());
            }
            *self.authorize.lock().unwrap() = Some(r.clone());
            Ok("https://admin.example/oauth/authorize?x=1".into())
        }
        fn login_code(&self, r: &CodeLogin) -> Result<SignInPreview, DaemonError> {
            *self.code.lock().unwrap() = Some(r.clone());
            Ok(SignInPreview {
                confirm_id: "cf1".into(),
                network: "Home".into(),
                ..Default::default()
            })
        }
        fn login_confirm(&self, id: &str) -> Result<NetworkInfo, DaemonError> {
            self.stored.lock().unwrap().push(id.into());
            Ok(NetworkInfo::default())
        }
        fn login_decline(&self, _: &str) -> Result<(), DaemonError> {
            Ok(())
        }
        fn login_cancel(&self, nonce: &str) -> Result<(), DaemonError> {
            self.cancelled.lock().unwrap().push(nonce.into());
            Ok(())
        }
    }

    fn browser(redirect: &str, query: &str) {
        let port = redirect.rsplit(':').next().unwrap().split('/').next().unwrap().to_string();
        let mut c = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        write!(c, "GET /callback?{query} HTTP/1.1\r\n\r\n").unwrap();
        let mut s = String::new();
        let _ = c.read_to_string(&mut s);
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn hands_the_code_and_verifier_to_the_daemon() {
        let d = Fake::default();
        let p = begin(&d, "box", "darwin").unwrap();
        assert_eq!(p.url, "https://admin.example/oauth/authorize?x=1");
        let a = d.authorize.lock().unwrap().clone().unwrap();
        assert_eq!((a.name.as_str(), a.os.as_str()), ("box", "darwin"));
        assert!(a.redirect_uri.starts_with("http://127.0.0.1:") && a.redirect_uri.ends_with("/callback"));
        let (redirect, state) = (a.redirect_uri.clone(), a.state.clone());
        let t = std::thread::spawn(move || browser(&redirect, &format!("code=abc&state={state}")));
        let n = p.complete(&d, deadline(), &AtomicBool::new(false)).unwrap();
        t.join().unwrap();
        assert_eq!(n.network, "Home");
        assert!(
            d.stored.lock().unwrap().is_empty(),
            "completing a sign-in must not store the Device"
        );
        let c = d.code.lock().unwrap().clone().unwrap();
        assert_eq!(c.code, "abc");
        assert_eq!(challenge_for(&c.code_verifier), a.code_challenge);
        assert_eq!((c.nonce, c.redirect_uri), (a.nonce, a.redirect_uri));
        assert_ne!(a.state, c.code_verifier);
    }

    #[test]
    fn a_forged_redirect_with_the_wrong_state_never_reaches_the_daemon() {
        let d = Fake::default();
        let p = begin(&d, "box", "linux").unwrap();
        let redirect = d.authorize.lock().unwrap().clone().unwrap().redirect_uri;
        let t = std::thread::spawn(move || browser(&redirect, "code=evil&state=forged"));
        let r = p.complete(&d, Instant::now() + Duration::from_millis(300), &AtomicBool::new(false));
        t.join().unwrap();
        assert_eq!(r, Err(SignInError::Browser(loopback::Error::TimedOut)));
        assert!(d.code.lock().unwrap().is_none());
    }

    #[test]
    fn browser_denial_and_cancel_do_not_call_the_daemon() {
        let d = Fake::default();
        let p = begin(&d, "b", "linux").unwrap();
        let a = d.authorize.lock().unwrap().clone().unwrap();
        let state = a.state.clone();
        let t = std::thread::spawn(move || browser(&a.redirect_uri, &format!("error=access_denied&state={state}")));
        assert!(matches!(
            p.complete(&d, deadline(), &AtomicBool::new(false)),
            Err(SignInError::Browser(loopback::Error::Denied(_)))
        ));
        t.join().unwrap();
        assert_eq!(*d.cancelled.lock().unwrap(), [a.nonce]);
        let p = begin(&d, "b", "linux").unwrap();
        assert_eq!(
            p.complete(&d, deadline(), &AtomicBool::new(true)),
            Err(SignInError::Browser(loopback::Error::Cancelled))
        );
        assert!(d.code.lock().unwrap().is_none());
    }

    #[test]
    fn daemon_failure_to_authorize_is_reported() {
        let d = Fake {
            authorize_err: Some(DaemonError::NotRunning),
            ..Default::default()
        };
        assert!(matches!(begin(&d, "b", "linux"), Err(SignInError::Daemon(DaemonError::NotRunning))));
    }

    #[test]
    fn only_the_signed_in_link_is_recognised() {
        for ok in ["lanroam://signed-in", "lanroam://signed-in/", "lanroam://signed-in?x=1"] {
            assert!(is_signed_in_link(ok), "{ok}");
        }
        for bad in [
            "lanroam://other",
            "https://signed-in",
            "lanroam://signed-in.evil",
            "lanroam://x/signed-in",
            "",
        ] {
            assert!(!is_signed_in_link(bad), "{bad}");
        }
    }

    #[test]
    fn sign_in_error_messages_are_full_sentences() {
        assert_eq!(
            SignInError::Browser(loopback::Error::Cancelled).to_string(),
            "Sign-in was cancelled."
        );
        assert_eq!(SignInError::Browser(loopback::Error::TimedOut).to_string(), "Sign-in timed out.");
        assert_eq!(
            SignInError::Browser(loopback::Error::Denied("access_denied".into())).to_string(),
            "Sign-in was denied in the browser."
        );
    }
}
