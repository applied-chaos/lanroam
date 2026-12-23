//! Small wrappers over the Windows API.
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_OBJECT_TYPE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER};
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
        let s = sid_string(owner);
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

#[cfg(test)]
mod tests {
    #[test]
    fn current_user_is_a_sid() {
        assert!(super::current_user().unwrap().starts_with("S-1-5-"));
    }
}
