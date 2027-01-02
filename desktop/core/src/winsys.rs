//! Small wrappers over the Windows API.
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_OBJECT_TYPE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_NOTIFY,
    REG_NOTIFY_CHANGE_LAST_SET, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// # Safety
/// `sid` must point to a valid SID.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut p: PWSTR = null_mut();
    if ConvertSidToStringSidW(sid, &mut p) == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
    LocalFree(p.cast());
    Ok(s)
}

/// The SID that owns an open object.
pub fn owner_of(h: &impl AsRawHandle, kind: SE_OBJECT_TYPE) -> io::Result<String> {
    let (mut owner, mut sd) = (null_mut(), null_mut());
    // SAFETY: `owner` points into `sd`, which is freed only after its use.
    unsafe {
        let e = GetSecurityInfo(
            h.as_raw_handle(),
            kind,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        if e != 0 {
            return Err(io::Error::from_raw_os_error(e as i32));
        }
        let s = if owner.is_null() {
            Err(io::Error::other("The object has no owner."))
        } else {
            sid_string(owner)
        };
        LocalFree(sd);
        s
    }
}

/// The SID of the user running this process.
pub fn current_user() -> io::Result<String> {
    // SAFETY: the token is closed once, and the u64 buffer is aligned and large enough for any TOKEN_USER.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u64; 32];
        let mut n = 0;
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut n);
        let r = if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
        };
        CloseHandle(token);
        r
    }
}

/// Runs `exe` through the administrator prompt and waits for its exit code.
pub fn run_elevated(exe: &str, args: &str) -> io::Result<u32> {
    let (verb, file, args) = (wide("runas"), wide(exe), wide(args));
    // SAFETY: the struct is plain data for which zero is valid, its strings outlive the call, and the process is closed once.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = args.as_ptr();
        info.lpDirectory = null();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
        // Windows may hand the request to a running program and return no process to wait for.
        if info.hProcess.is_null() {
            return Err(io::Error::other("Windows did not say which program it started."));
        }
        let mut code = 1;
        WaitForSingleObject(info.hProcess, INFINITE);
        let ok = GetExitCodeProcess(info.hProcess, &mut code);
        let e = io::Error::last_os_error();
        CloseHandle(info.hProcess);
        if ok == 0 {
            Err(e)
        } else {
            Ok(code)
        }
    }
}

const THEME_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

/// Whether the installer registered `lanroam:` links for every user. A per-user registration would outlive an uninstall.
pub fn links_registered() -> bool {
    let (key, name) = (wide(r"Software\Classes\lanroam\shell\open\command"), wide(""));
    // SAFETY: the strings outlive the call, which only reports whether the value exists.
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            null_mut(),
            null_mut(),
        ) == 0
    }
}

/// Whether the taskbar is light. Apps have a separate setting.
pub fn taskbar_is_light() -> bool {
    user_dword(THEME_KEY, "SystemUsesLightTheme").is_some_and(|v| v != 0)
}

fn user_dword(key: &str, name: &str) -> Option<u32> {
    let (key, name) = (wide(key), wide(name));
    let (mut value, mut size) = (0u32, size_of::<u32>() as u32);
    // SAFETY: the strings outlive the call, and `size` is the size of `value`.
    let e = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    (e == 0).then_some(value)
}

/// Calls `changed` after each change to the theme settings, for as long as the app runs.
pub fn watch_theme(changed: impl Fn() + Send + 'static) {
    watch_user_key(THEME_KEY, changed);
}

fn watch_user_key(key: &str, changed: impl Fn() + Send + 'static) {
    let name = wide(key);
    std::thread::spawn(move || {
        let mut key: HKEY = null_mut();
        // SAFETY: `name` outlives the open, and the key is used only while open and closed once.
        unsafe {
            if RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, KEY_NOTIFY, &mut key) != 0 {
                return;
            }
            while RegNotifyChangeKeyValue(key, 0, REG_NOTIFY_CHANGE_LAST_SET, null_mut(), 0) == 0 {
                changed();
            }
            RegCloseKey(key);
        }
    });
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    fn reg(args: &[&str]) {
        assert!(Command::new("reg").args(args).output().unwrap().status.success(), "{args:?}");
    }

    #[test]
    fn a_changed_setting_is_noticed_and_read() {
        let key = format!("Software\\lanroam-test-{}", crate::pkce::random_token(8));
        let full = format!("HKCU\\{key}");
        let set = |v: &str| reg(&["add", &full, "/v", "Light", "/t", "REG_DWORD", "/d", v, "/f"]);
        assert_eq!(super::user_dword(&key, "Light"), None);
        set("0");
        let (tx, rx) = channel();
        super::watch_user_key(&key, move || {
            let _ = tx.send(());
        });
        // The watcher needs a moment to start, so write until it notices.
        let noticed = (0..50).any(|_| {
            set("1");
            rx.recv_timeout(Duration::from_millis(100)).is_ok()
        });
        let value = super::user_dword(&key, "Light");
        reg(&["delete", &full, "/f"]);
        assert!(noticed);
        assert_eq!(value, Some(1));
    }

    #[test]
    fn current_user_is_a_sid() {
        assert!(super::current_user().unwrap().starts_with("S-1-5-"));
    }
}
