use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Cancelled,
    TimedOut,
    /// The browser sent an `error` parameter, for example access_denied.
    Denied(String),
    Io(String),
}

/// One-shot listener for the browser sign-in redirect on 127.0.0.1.
pub struct Loopback {
    listener: TcpListener,
}

const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>LANRoam</title><body style=\"font:16px system-ui;text-align:center;margin-top:20vh\"><h1>Signed in</h1><p>Return to the LANRoam app.</p>";
const FAILED_PAGE: &str = "<!doctype html><meta charset=utf-8><title>LANRoam</title><body style=\"font:16px system-ui;text-align:center;margin-top:20vh\"><h1>Sign-in failed</h1><p>Return to the LANRoam app and try again.</p>";

impl Loopback {
    pub fn bind() -> std::io::Result<Loopback> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        Ok(Loopback { listener })
    }

    pub fn redirect_uri(&self) -> String {
        format!(
            "http://127.0.0.1:{}/callback",
            self.listener.local_addr().map(|a| a.port()).unwrap_or(0)
        )
    }

    /// Waits for `GET /callback?code=..&state=..` and returns the code. Requests with another path or a different state are answered and ignored,
    /// so a stray request cannot end the sign-in.
    pub fn wait_for_code(&self, state: &str, deadline: Instant, cancel: &AtomicBool) -> Result<String, Error> {
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(Error::TimedOut);
            }
            match self.listener.accept() {
                Ok((mut s, _)) => {
                    if let Some(r) = handle(&mut s, state) {
                        return r;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(Error::Io(e.to_string())),
            }
        }
    }
}

/// Some(result) ends the wait.
fn handle(s: &mut TcpStream, state: &str) -> Option<Result<String, Error>> {
    let _ = s.set_nonblocking(false);
    // One limit for the whole request, not per read, so a slow sender cannot hold off cancel or the deadline.
    let read_by = Instant::now() + Duration::from_secs(2);
    let mut buf = [0u8; 4096];
    let mut n = 0;
    // Read the whole header block: closing with unread bytes makes the OS reset the connection before the browser sees the reply.
    while n < buf.len() && !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
        let left = read_by.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let target = req
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("GET "))
        .and_then(|l| l.split(' ').next())
        .unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        respond(s, "404 Not Found", "");
        return None;
    }
    let (mut code, mut got_state, mut err) = (None, None, None);
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k {
            "code" => code = Some(decode(v)),
            "state" => got_state = Some(decode(v)),
            "error" => err = Some(decode(v)),
            _ => {}
        }
    }
    if got_state.as_deref().map(|g| ct_eq(g, state)) != Some(true) {
        respond(s, "400 Bad Request", FAILED_PAGE);
        return None;
    }
    if let Some(e) = err {
        respond(s, "200 OK", FAILED_PAGE);
        return Some(Err(Error::Denied(e)));
    }
    match code.filter(|c| !c.is_empty()) {
        Some(c) => {
            respond(s, "200 OK", DONE_PAGE);
            Some(Ok(c))
        }
        None => {
            respond(s, "400 Bad Request", FAILED_PAGE);
            None
        }
    }
}

fn respond(s: &mut TcpStream, status: &str, body: &str) {
    let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len());
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                Some(v) => {
                    out.push(v);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(uri: &str, path_and_query: &str) -> String {
        let port = uri.rsplit(':').next().unwrap().split('/').next().unwrap();
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        write!(c, "GET {path_and_query} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    }

    fn wait(lb: Loopback, state: &'static str) -> std::thread::JoinHandle<Result<String, Error>> {
        std::thread::spawn(move || lb.wait_for_code(state, Instant::now() + Duration::from_secs(5), &AtomicBool::new(false)))
    }

    #[test]
    fn redirect_uri_is_loopback_with_exact_callback_path() {
        let lb = Loopback::bind().unwrap();
        let u = lb.redirect_uri();
        assert!(u.starts_with("http://127.0.0.1:") && u.ends_with("/callback"), "{u}");
    }

    #[test]
    fn returns_code_when_state_matches() {
        let lb = Loopback::bind().unwrap();
        let uri = lb.redirect_uri();
        let h = wait(lb, "st");
        let page = get(&uri, "/callback?code=a%2Fb&state=st");
        assert!(page.contains("200 OK") && page.contains("Return to the LANRoam app"));
        assert_eq!(h.join().unwrap(), Ok("a/b".to_string()));
    }

    #[test]
    fn wrong_state_and_other_paths_are_ignored_until_the_right_request() {
        let lb = Loopback::bind().unwrap();
        let uri = lb.redirect_uri();
        let h = wait(lb, "st");
        assert!(get(&uri, "/callback?code=evil&state=nope").contains("400"));
        assert!(get(&uri, "/favicon.ico").contains("404"));
        assert!(get(&uri, "/callback?code=evil").contains("400"));
        get(&uri, "/callback?code=good&state=st");
        assert_eq!(h.join().unwrap(), Ok("good".to_string()));
    }

    #[test]
    fn browser_error_ends_the_wait() {
        let lb = Loopback::bind().unwrap();
        let uri = lb.redirect_uri();
        let h = wait(lb, "st");
        get(&uri, "/callback?error=access_denied&state=st");
        assert_eq!(h.join().unwrap(), Err(Error::Denied("access_denied".into())));
    }

    #[test]
    fn percent_before_non_ascii_bytes_does_not_end_the_wait() {
        let lb = Loopback::bind().unwrap();
        let uri = lb.redirect_uri();
        let h = wait(lb, "st");
        assert!(get(&uri, "/callback?state=%a\u{e9}").contains("400"));
        assert!(get(&uri, "/callback?code=%\u{20ac}&error=%\u{1f600}").contains("400"));
        get(&uri, "/callback?code=good&state=st");
        assert_eq!(h.join().unwrap(), Ok("good".to_string()));
    }

    #[test]
    fn a_trickling_connection_cannot_hold_off_the_deadline() {
        let lb = Loopback::bind().unwrap();
        let mut c = TcpStream::connect(lb.listener.local_addr().unwrap()).unwrap();
        std::thread::spawn(move || {
            for _ in 0..20 {
                if c.write_all(b"a").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        });
        let start = Instant::now();
        let r = lb.wait_for_code("s", start + Duration::from_secs(1), &AtomicBool::new(false));
        assert_eq!(r, Err(Error::TimedOut));
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    }

    #[test]
    fn cancel_and_deadline_end_the_wait() {
        let lb = Loopback::bind().unwrap();
        assert_eq!(
            lb.wait_for_code("s", Instant::now() + Duration::from_secs(5), &AtomicBool::new(true)),
            Err(Error::Cancelled)
        );
        assert_eq!(lb.wait_for_code("s", Instant::now(), &AtomicBool::new(false)), Err(Error::TimedOut));
    }
}
