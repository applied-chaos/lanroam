//! The byte stream to lanroamd: its Unix socket, or its named pipe on Windows.
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(unix)]
mod unix {
    use std::io;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    pub const DEFAULT_SOCKET: &str = "/var/run/lanroam.sock";

    pub fn connect(path: &Path, read_timeout: Duration) -> io::Result<UnixStream> {
        let s = UnixStream::connect(path)?;
        let _ = s.set_read_timeout(Some(read_timeout));
        Ok(s)
    }

    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Unix installs are recognised by their service files instead.
    pub fn service_installed() -> bool {
        false
    }

    #[cfg(test)]
    pub struct Listener(std::os::unix::net::UnixListener);

    #[cfg(test)]
    impl Listener {
        pub fn bind(dir: &Path) -> (Listener, std::path::PathBuf) {
            let path = dir.join("s");
            (Listener(std::os::unix::net::UnixListener::bind(&path).unwrap()), path)
        }

        pub fn accept(self) -> UnixStream {
            self.0.accept().unwrap().0
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_PIPE_BUSY};
    use windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT;
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    };

    use crate::winsys::{current_user, owner_of, wide};

    pub const DEFAULT_SOCKET: &str = r"\\.\pipe\lanroam";
    /// Read and write without the right to serve the pipe, which the service does not grant.
    const PIPE_ACCESS: u32 = 0x0012_019b;
    const BUSY_WAIT: Duration = Duration::from_secs(5);
    const POLL: Duration = Duration::from_millis(5);

    #[derive(Debug)]
    pub struct Stream {
        pipe: File,
        read_timeout: Duration,
    }

    /// Opens the pipe and checks who serves it before anything is sent: sign-in codes go over it.
    pub fn connect(path: &Path, read_timeout: Duration) -> io::Result<Stream> {
        let deadline = Instant::now() + BUSY_WAIT;
        let pipe = loop {
            // Identification lets the server see who is calling but not act as them.
            let r = OpenOptions::new()
                .access_mode(PIPE_ACCESS)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(path);
            match r {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline => std::thread::sleep(POLL),
                r => break r?,
            }
        };
        let owner = owner_of(&pipe, SE_KERNEL_OBJECT)?;
        if !trusted_server(&owner, &current_user()?, path) {
            return Err(io::Error::other(format!(
                "{} is not served by the LANRoam service.",
                path.display()
            )));
        }
        Ok(Stream { pipe, read_timeout })
    }

    /// SYSTEM and Administrators run the service. A daemon run by hand belongs to its user and never has the default name's trust.
    pub(super) fn trusted_server(owner: &str, me: &str, path: &Path) -> bool {
        let default = path.as_os_str().eq_ignore_ascii_case(DEFAULT_SOCKET);
        owner == "S-1-5-18" || owner == "S-1-5-32-544" || (owner == me && !default)
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let deadline = Instant::now() + self.read_timeout;
            loop {
                let mut ready = 0;
                // SAFETY: the handle is open for as long as self, and only `ready` is written.
                let ok = unsafe { PeekNamedPipe(self.pipe.as_raw_handle(), null_mut(), 0, null_mut(), &mut ready, null_mut()) };
                if ok == 0 {
                    let e = io::Error::last_os_error();
                    return if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                        Ok(0)
                    } else {
                        Err(e)
                    };
                }
                if ready > 0 {
                    return self.pipe.read(buf);
                }
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(POLL);
            }
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.pipe.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Looking at a pipe's path would open it, so its presence is judged by connecting only.
    pub fn exists(_: &Path) -> bool {
        false
    }

    pub fn service_installed() -> bool {
        let name = wide("lanroamd");
        // SAFETY: both handles are checked before use and closed once; `name` outlives the call.
        unsafe {
            let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return false;
            }
            let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
            let found = !service.is_null();
            if found {
                CloseServiceHandle(service);
            }
            CloseServiceHandle(manager);
            found
        }
    }

    #[cfg(test)]
    pub struct Listener(File);

    #[cfg(test)]
    impl Listener {
        pub fn bind(_: &Path) -> (Listener, std::path::PathBuf) {
            use std::os::windows::io::FromRawHandle;
            use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
            use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
            use windows_sys::Win32::System::Pipes::CreateNamedPipeW;
            let path = format!(r"\\.\pipe\lanroam-test-{}", crate::pkce::random_token(12));
            let name = wide(&path);
            // SAFETY: `name` outlives the call and the handle is checked before File takes ownership of it.
            let f = unsafe {
                let h = CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX, 0, 1, 65536, 65536, 0, null());
                assert_ne!(h, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
                File::from_raw_handle(h)
            };
            (Listener(f), path.into())
        }

        pub fn accept(self) -> File {
            // SAFETY: the handle is open; a client that connected first makes this fail harmlessly.
            unsafe { windows_sys::Win32::System::Pipes::ConnectNamedPipe(self.0.as_raw_handle(), null_mut()) };
            self.0
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::path::Path;
    use std::time::Duration;

    #[test]
    fn only_the_service_may_serve_the_default_pipe() {
        let me = "S-1-5-21-1-1-1-1001";
        let default = Path::new(r"\\.\PIPE\LANRoam");
        let dev = Path::new(r"\\.\pipe\lanroam-dev");
        for owner in ["S-1-5-18", "S-1-5-32-544"] {
            assert!(windows::trusted_server(owner, me, default));
        }
        assert!(!windows::trusted_server(me, me, default));
        assert!(windows::trusted_server(me, me, dev));
        assert!(!windows::trusted_server("S-1-5-21-1-1-1-1002", me, dev));
    }

    #[test]
    fn a_silent_service_times_out() {
        let (l, path) = Listener::bind(Path::new(""));
        let mut s = connect(&path, Duration::from_millis(100)).unwrap();
        let _held = l.accept();
        assert_eq!(s.read(&mut [0; 1]).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }
}
