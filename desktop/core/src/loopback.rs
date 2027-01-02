use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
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

/// How often the wait looks at its sockets, `cancel` and the deadline.
const SLICE: Duration = Duration::from_millis(20);
const MAX_PEERS: usize = 8;
/// Browsers send every cookie set on 127.0.0.1, whichever port set it.
const MAX_HEAD: usize = 64 * 1024;
/// How long an answered peer has to read the page and close.
const LINGER: Duration = Duration::from_millis(500);

/// One-shot listener for the browser sign-in redirect on 127.0.0.1.
pub struct Loopback {
    listener: TcpListener,
    request_limit: Duration,
}

const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>LANRoam</title><body style=\"font:16px system-ui;text-align:center;margin-top:20vh\"><h1>Signed in</h1><p>Return to the LANRoam app.</p>";
const FAILED_PAGE: &str = "<!doctype html><meta charset=utf-8><title>LANRoam</title><body style=\"font:16px system-ui;text-align:center;margin-top:20vh\"><h1>Sign-in failed</h1><p>Return to the LANRoam app and try again.</p>";

impl Loopback {
    pub fn bind() -> std::io::Result<Loopback> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        Ok(Loopback {
            listener,
            request_limit: Duration::from_secs(2),
        })
    }

    pub fn redirect_uri(&self) -> String {
        format!(
            "http://127.0.0.1:{}/callback",
            self.listener.local_addr().map(|a| a.port()).unwrap_or(0)
        )
    }

    /// Waits for `GET /callback?code=..&state=..` and returns the code. Requests with another path or a different state are answered and ignored,
    /// so a stray request cannot end the sign-in. No socket is ever waited on, so a slow peer cannot hold off the browser, `cancel` or the deadline.
    pub fn wait_for_code(&self, state: &str, deadline: Instant, cancel: &AtomicBool) -> Result<String, Error> {
        let mut peers: Vec<Peer> = Vec::new();
        let mut outcome = None;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return outcome.unwrap_or(Err(Error::TimedOut));
            }
            if outcome.is_none() {
                self.accept(&mut peers, now)?;
            }
            for mut p in std::mem::take(&mut peers) {
                match p.poll(now) {
                    Poll::Pending => peers.push(p),
                    Poll::Gone => {}
                    Poll::Request(target) => {
                        let (status, body, end) = answer(&target, state);
                        p.respond(status, body, now);
                        if end.is_some() {
                            outcome = end;
                            peers = vec![p];
                            break;
                        }
                        peers.push(p);
                    }
                }
            }
            match outcome.take() {
                Some(r) if peers.is_empty() => return r,
                o => outcome = o,
            }
            std::thread::sleep(SLICE);
        }
    }

    fn accept(&self, peers: &mut Vec<Peer>, now: Instant) -> Result<(), Error> {
        // The oldest has had at least one read, which is all a browser needs.
        if peers.len() >= MAX_PEERS {
            peers.remove(0);
        }
        while peers.len() < MAX_PEERS {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if stream.set_nonblocking(true).is_ok() {
                        peers.push(Peer {
                            stream,
                            until: now + self.request_limit,
                            stage: Stage::Reading(Vec::new()),
                        });
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                // The peer gave up before it was accepted.
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(Error::Io(e.to_string())),
            }
        }
        Ok(())
    }
}

enum Stage {
    Reading(Vec<u8>),
    /// Answered. Closing with unread bytes would reset the connection before the browser sees the page.
    Draining,
}

struct Peer {
    stream: TcpStream,
    until: Instant,
    stage: Stage,
}

enum Poll {
    Pending,
    Gone,
    /// The request target, or "" when it is not a GET.
    Request(String),
}

impl Peer {
    fn poll(&mut self, now: Instant) -> Poll {
        if now >= self.until {
            return Poll::Gone;
        }
        let mut buf = [0u8; 16 * 1024];
        let n = match self.stream.read(&mut buf) {
            Ok(0) => return Poll::Gone,
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => return Poll::Pending,
            Err(_) => return Poll::Gone,
        };
        let Stage::Reading(head) = &mut self.stage else {
            return Poll::Pending;
        };
        head.extend_from_slice(&buf[..n]);
        if head.len() < MAX_HEAD && !head.windows(4).any(|w| w == b"\r\n\r\n") {
            return Poll::Pending;
        }
        Poll::Request(target(&String::from_utf8_lossy(head)))
    }

    fn respond(&mut self, status: &str, body: &str, now: Instant) {
        let _ = write!(self.stream, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = self.stream.shutdown(Shutdown::Write);
        self.stage = Stage::Draining;
        self.until = now + LINGER;
    }
}

fn target(head: &str) -> String {
    head.split_once("\r\n")
        .and_then(|(line, _)| line.strip_prefix("GET "))
        .and_then(|l| l.split(' ').next())
        .unwrap_or("")
        .to_string()
}

/// The status and page for a request, and how the wait ends if this request ends it.
fn answer(target: &str, state: &str) -> (&'static str, &'static str, Option<Result<String, Error>>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        return ("404 Not Found", "", None);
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
        return ("400 Bad Request", FAILED_PAGE, None);
    }
    if let Some(e) = err {
        return ("200 OK", FAILED_PAGE, Some(Err(Error::Denied(e))));
    }
    match code.filter(|c| !c.is_empty()) {
        Some(c) => ("200 OK", DONE_PAGE, Some(Ok(c))),
        None => ("400 Bad Request", FAILED_PAGE, None),
    }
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
        std::thread::spawn(move || lb.wait_for_code(state, Instant::now() + HOUR, &AtomicBool::new(false)))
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

    const HOUR: Duration = Duration::from_secs(3600);

    /// A peer that has sent part of a request and then nothing.
    fn stalled(addr: std::net::SocketAddr) -> TcpStream {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /callback?co").unwrap();
        c
    }

    #[test]
    fn a_request_with_large_headers_gets_the_whole_page() {
        let lb = Loopback::bind().unwrap();
        let addr = lb.listener.local_addr().unwrap();
        let h = wait(lb, "st");
        let mut c = TcpStream::connect(addr).unwrap();
        let cookies = format!("Cookie: a={}\r\n", "x".repeat(8000)).repeat(5);
        write!(c, "GET /callback?code=good&state=st HTTP/1.1\r\nHost: x\r\n{cookies}\r\n").unwrap();
        let mut page = String::new();
        c.read_to_string(&mut page).unwrap();
        assert!(page.ends_with(DONE_PAGE), "{page}");
        drop(c);
        assert_eq!(h.join().unwrap(), Ok("good".to_string()));
    }

    #[test]
    fn a_request_without_an_end_is_answered_at_the_size_limit() {
        let lb = Loopback::bind().unwrap();
        let addr = lb.listener.local_addr().unwrap();
        let h = wait(lb, "st");
        let mut c = TcpStream::connect(addr).unwrap();
        write!(c, "GET /callback?code=good&state=st HTTP/1.1\r\nCookie: {}", "x".repeat(MAX_HEAD)).unwrap();
        let mut page = String::new();
        c.read_to_string(&mut page).unwrap();
        assert!(page.ends_with(DONE_PAGE), "{page}");
        drop(c);
        assert_eq!(h.join().unwrap(), Ok("good".to_string()));
    }

    #[test]
    fn stalled_peers_cannot_keep_the_browser_out() {
        let mut lb = Loopback::bind().unwrap();
        lb.request_limit = HOUR;
        let uri = lb.redirect_uri();
        let addr = lb.listener.local_addr().unwrap();
        let _peers: Vec<_> = (0..3 * MAX_PEERS).map(|_| stalled(addr)).collect();
        let h = wait(lb, "st");
        assert!(get(&uri, "/callback?code=good&state=st").contains("200 OK"));
        assert_eq!(h.join().unwrap(), Ok("good".to_string()));
    }

    #[test]
    fn a_half_sent_request_is_not_read_as_a_callback() {
        let lb = Loopback::bind().unwrap();
        let addr = lb.listener.local_addr().unwrap();
        let h = wait(lb, "st");
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /callback?state=st&code=go").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        assert_eq!(out, "");
        get(&format!("http://{addr}/callback"), "/callback?code=good&state=st");
        assert_eq!(h.join().unwrap(), Ok("good".to_string()));
    }

    #[test]
    fn cancel_ends_the_wait_while_a_peer_is_stalled() {
        let mut lb = Loopback::bind().unwrap();
        lb.request_limit = HOUR;
        let uri = lb.redirect_uri();
        let _peer = stalled(lb.listener.local_addr().unwrap());
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let seen = cancel.clone();
        let h = std::thread::spawn(move || lb.wait_for_code("st", Instant::now() + HOUR, &seen));
        // Connections are accepted in order, so an answer here means the stalled peer is being read.
        assert!(get(&uri, "/favicon.ico").contains("404"));
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(h.join().unwrap(), Err(Error::Cancelled));
    }

    #[test]
    fn a_stalled_peer_cannot_hold_off_the_deadline() {
        let mut lb = Loopback::bind().unwrap();
        lb.request_limit = HOUR;
        let _peer = stalled(lb.listener.local_addr().unwrap());
        let r = lb.wait_for_code("st", Instant::now() + Duration::from_millis(100), &AtomicBool::new(false));
        assert_eq!(r, Err(Error::TimedOut));
    }
}
