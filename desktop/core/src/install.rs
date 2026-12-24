//! Installs lanroamd from the files bundled in the app: one elevated shell script per OS.
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Linux,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan<'a> {
    pub os: Os,
    /// Directory holding lanroam, lanroamd and the service definition. None when a package already installed them.
    pub bundle: Option<&'a Path>,
    /// The account to add to the lanroam group.
    pub user: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InstallError(pub String);

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Single-quotes `s` for sh.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn safe_user(u: &str) -> bool {
    !u.is_empty() && u != "root" && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The root script. Safe to run again: it installs, repairs and upgrades alike.
pub fn script(plan: &Plan) -> Result<String, InstallError> {
    if !safe_user(plan.user) {
        return Err(InstallError("Cannot tell which account to add to the lanroam group.".into()));
    }
    let user = sh_quote(plan.user);
    let src = match plan.bundle {
        Some(p) => Some(sh_quote(
            p.to_str().ok_or_else(|| InstallError("The app path is not valid text.".into()))?,
        )),
        None => None,
    };
    let mut s = String::from("set -eu\n");
    match plan.os {
        Os::MacOs => {
            let src = src.ok_or_else(|| InstallError("This build does not include the service.".into()))?;
            s += &format!(
                "src={src}\nplist=/Library/LaunchDaemons/com.lanroam.lanroamd.plist\n\
                 base='/Library/Application Support/LANRoam'\n\
                 daemon_dir='/Library/Application Support/LANRoam/bin'\n\
                 daemon=\"$daemon_dir/lanroamd\"\n\
                 launchctl bootout system/com.lanroam.lanroamd 2>/dev/null || true\n\
                 i=0\n\
                 while launchctl print system/com.lanroam.lanroamd >/dev/null 2>&1 && [ \"$i\" -lt 25 ]; do sleep 0.2; i=$((i+1)); done\n\
                 mkdir -p /usr/local/bin /Library/LaunchDaemons\n\
                 if [ -L \"$base\" ] || [ -L \"$daemon_dir\" ]; then echo \"$base is a symlink\" >&2; exit 1; fi\n\
                 mkdir -p \"$daemon_dir\"\n\
                 chown root:wheel \"$base\" \"$daemon_dir\"\n\
                 chmod 0755 \"$base\" \"$daemon_dir\"\n\
                 install -m 0755 \"$src/lanroam\" /usr/local/bin/\n\
                 install -m 0755 -o root -g wheel \"$src/lanroamd\" \"$daemon\"\n\
                 rm -f /usr/local/bin/lanroamd\n\
                 install -m 0644 \"$src/com.lanroam.lanroamd.plist\" \"$plist\"\n\
                 chown root:wheel \"$plist\"\n\
                 xattr -c /usr/local/bin/lanroam \"$daemon\" \"$plist\"\n\
                 dseditgroup -o read lanroam >/dev/null 2>&1 || dseditgroup -o create lanroam >/dev/null\n\
                 dseditgroup -o edit -a {user} -t user lanroam\n\
                 launchctl bootstrap system \"$plist\"\n"
            );
        }
        Os::Linux => {
            if let Some(src) = src {
                s += &format!(
                    "src={src}\ninstall -m 0755 \"$src/lanroam\" \"$src/lanroamd\" /usr/bin/\n\
                     install -m 0644 \"$src/lanroamd.service\" /usr/lib/systemd/system/lanroamd.service\n"
                );
            }
            s += &format!(
                "getent group lanroam >/dev/null || groupadd --system lanroam\n\
                 usermod -aG lanroam {user}\n\
                 systemctl daemon-reload\n\
                 systemctl enable lanroamd\n\
                 systemctl restart lanroamd\n"
            );
        }
    }
    Ok(s)
}

/// The program and arguments that run `script` as root through the OS's own prompt. No shell is involved.
pub fn elevate(os: Os, script: &str) -> (&'static str, Vec<String>) {
    match os {
        Os::MacOs => {
            let esc = script.replace('\\', "\\\\").replace('"', "\\\"");
            (
                "osascript",
                vec!["-e".into(), format!("do shell script \"{esc}\" with administrator privileges")],
            )
        }
        Os::Linux => ("pkexec", vec!["/bin/sh".into(), "-c".into(), script.into()]),
    }
}

/// Arguments for the bundled `lanroamd install`, which does on Windows what `script` does elsewhere.
pub fn windows_args(user_sid: &str) -> Result<String, InstallError> {
    let digits = user_sid.strip_prefix("S-1-").unwrap_or("");
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Err(InstallError("Cannot tell which account to add to the lanroam group.".into()));
    }
    Ok(format!("install --user {user_sid}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    Done,
    RebootRequired(String),
    Failed(String),
}

/// Turns the result of running `lanroamd install` elevated into an install outcome for the window.
pub fn windows_outcome(r: std::io::Result<u32>) -> InstallOutcome {
    const ERROR_CANCELLED: i32 = 1223;
    const ERROR_SUCCESS_REBOOT_REQUIRED: u32 = 3010;
    match r {
        Ok(0) => InstallOutcome::Done,
        Ok(ERROR_SUCCESS_REBOOT_REQUIRED) => InstallOutcome::RebootRequired("Restart Windows to finish installing the service.".into()),
        Ok(code) => InstallOutcome::Failed(format!("The install did not finish (code {code}).")),
        Err(e) if e.raw_os_error() == Some(ERROR_CANCELLED) => InstallOutcome::Failed("The administrator prompt was cancelled.".into()),
        Err(e) => InstallOutcome::Failed(format!("The install did not finish: {}.", e.to_string().trim_end_matches('.'))),
    }
}

/// Turns the elevation program's exit into an install outcome for the window.
pub fn outcome(os: Os, code: Option<i32>, stderr: &str) -> InstallOutcome {
    if code == Some(0) {
        return InstallOutcome::Done;
    }
    let cancelled = match os {
        Os::MacOs => stderr.contains("(-128)"),
        Os::Linux => code == Some(126),
    };
    if cancelled {
        return InstallOutcome::Failed("The administrator prompt was cancelled.".into());
    }
    if os == Os::Linux && code == Some(127) {
        return InstallOutcome::Failed("The administrator password was not accepted.".into());
    }
    let detail = stderr.trim().lines().last().unwrap_or("");
    InstallOutcome::Failed(if detail.is_empty() {
        "The install did not finish.".into()
    } else {
        format!("The install did not finish: {}.", detail.trim_end_matches('.'))
    })
}

pub const DEFAULT_ADMIN_URL: &str = "https://admin.lanroam.com";

/// The Admin the daemon talks to: LANROAM_SERVER when it is a plain http(s) URL, else the hosted one.
pub fn admin_url(server: Option<&str>) -> String {
    let u = server.unwrap_or("").trim_end_matches('/');
    let plain =
        (u.starts_with("https://") || u.starts_with("http://")) && u.bytes().all(|b| b.is_ascii_alphanumeric() || b".:/_-".contains(&b));
    if plain {
        u.into()
    } else {
        DEFAULT_ADMIN_URL.into()
    }
}

/// Whether to upgrade an outdated service without a click: once per app version, after which the window offers it.
pub fn auto_upgrade(outdated: bool, app_version: &str, tried: Option<&str>) -> bool {
    outdated && tried != Some(app_version)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum InstallView {
    Idle,
    Installing,
    RebootRequired { message: String },
    Failed { message: String },
}

/// Allows one install at a time.
#[derive(Debug, Clone)]
pub struct Installer(pub InstallView);

impl Installer {
    pub fn begin(&mut self) -> bool {
        if self.0 == InstallView::Installing {
            return false;
        }
        self.0 = InstallView::Installing;
        true
    }

    pub fn finish(&mut self, r: InstallOutcome) {
        self.0 = match r {
            InstallOutcome::Done => InstallView::Idle,
            InstallOutcome::RebootRequired(message) => InstallView::RebootRequired { message },
            InstallOutcome::Failed(message) => InstallView::Failed { message },
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn mac<'a>(bundle: &'a Path, user: &'a str) -> Plan<'a> {
        Plan {
            os: Os::MacOs,
            bundle: Some(bundle),
            user,
        }
    }

    #[test]
    fn quotes_single_quotes() {
        assert_eq!(sh_quote("a'b c"), r"'a'\''b c'");
    }

    #[test]
    fn mac_script_installs_in_order() {
        let s = script(&mac(Path::new("/Applications/LANRoam.app/Contents/Resources/install"), "jess")).unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        assert!(s.starts_with("set -eu\n"));
        assert!(s.contains("src='/Applications/LANRoam.app/Contents/Resources/install'"));
        assert!(at("bootout") < at("install -m 0755"));
        assert!(at("install -m 0755") < at("dseditgroup -o edit -a 'jess'"));
        assert!(at("dseditgroup -o edit") < at("bootstrap"));
        assert!(at("bootout") < at("launchctl print system/com.lanroam.lanroamd"));
        assert!(at("launchctl print system/com.lanroam.lanroamd") < at("bootstrap"));
        assert!(at("install -m 0644") < at("xattr -c"));
        assert!(at("install -m 0755") < at("xattr -c"));
        assert!(at("xattr -c") < at("bootstrap"));
        assert!(s.contains("xattr -c /usr/local/bin/lanroam \"$daemon\" \"$plist\""));
    }

    #[test]
    fn mac_daemon_lives_in_a_root_owned_path() {
        let s = script(&mac(Path::new("/x"), "jess")).unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        assert!(s.contains("daemon_dir='/Library/Application Support/LANRoam/bin'"));
        assert!(s.contains("install -m 0755 -o root -g wheel \"$src/lanroamd\" \"$daemon\""));
        assert!(!s.contains("lanroamd /usr/local/bin"));
        assert!(s.contains("install -m 0755 \"$src/lanroam\" /usr/local/bin/"));
        assert!(s.contains("if [ -L \"$base\" ] || [ -L \"$daemon_dir\" ]; then"));
        assert!(s.contains("chown root:wheel \"$base\" \"$daemon_dir\""));
        assert!(s.contains("chmod 0755 \"$base\" \"$daemon_dir\""));
        assert!(at("chown root:wheel \"$base\"") < at("install -m 0755 -o root"));
    }

    #[test]
    fn mac_removes_the_legacy_daemon_after_installing_the_new_one() {
        let s = script(&mac(Path::new("/x"), "jess")).unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        assert!(at("bootout") < at("rm -f /usr/local/bin/lanroamd"));
        assert!(at("install -m 0755 -o root") < at("rm -f /usr/local/bin/lanroamd"));
        assert!(at("rm -f /usr/local/bin/lanroamd") < at("bootstrap"));
    }

    #[test]
    fn app_path_with_a_quote_cannot_break_out() {
        let s = script(&mac(Path::new("/tmp/it's $(x)"), "jess")).unwrap();
        assert!(s.contains(r"src='/tmp/it'\''s $(x)'"));
    }

    #[test]
    fn rejects_odd_users() {
        for u in ["", "root", "a b", "a;b", "$(x)"] {
            assert!(script(&mac(Path::new("/x"), u)).is_err(), "{u}");
        }
    }

    #[test]
    fn mac_needs_a_bundle() {
        assert!(script(&Plan {
            os: Os::MacOs,
            bundle: None,
            user: "jess"
        })
        .is_err());
    }

    #[test]
    fn linux_package_install_only_repairs_the_service() {
        let s = script(&Plan {
            os: Os::Linux,
            bundle: None,
            user: "jess",
        })
        .unwrap();
        assert!(!s.contains("install -m"));
        assert!(s.contains("usermod -aG lanroam 'jess'"));
        assert!(s.ends_with("systemctl restart lanroamd\n"));
    }

    #[test]
    fn linux_tarball_copies_the_bundle() {
        let s = script(&Plan {
            os: Os::Linux,
            bundle: Some(Path::new("/opt/lanroam/install")),
            user: "jess",
        })
        .unwrap();
        assert!(s.contains("install -m 0755 \"$src/lanroam\" \"$src/lanroamd\" /usr/bin/"));
        assert!(s.contains("lanroamd.service"));
    }

    #[test]
    fn macos_command_escapes_for_applescript() {
        let (prog, args) = elevate(Os::MacOs, "echo \"a\\b\"\n");
        assert_eq!(prog, "osascript");
        assert_eq!(args[0], "-e");
        assert_eq!(args[1], "do shell script \"echo \\\"a\\\\b\\\"\n\" with administrator privileges");
    }

    #[test]
    fn linux_command_passes_the_script_as_one_argument() {
        let (prog, args) = elevate(Os::Linux, "a b");
        assert_eq!((prog, args), ("pkexec", vec!["/bin/sh".to_string(), "-c".into(), "a b".into()]));
    }

    #[test]
    fn outcomes() {
        assert_eq!(outcome(Os::MacOs, Some(0), ""), InstallOutcome::Done);
        assert_eq!(
            outcome(Os::MacOs, Some(1), "execution error: User canceled. (-128)"),
            InstallOutcome::Failed("The administrator prompt was cancelled.".into())
        );
        assert_eq!(
            outcome(Os::Linux, Some(126), ""),
            InstallOutcome::Failed("The administrator prompt was cancelled.".into())
        );
        assert_eq!(
            outcome(Os::Linux, Some(127), ""),
            InstallOutcome::Failed("The administrator password was not accepted.".into())
        );
        assert_eq!(
            outcome(Os::MacOs, Some(1), "x\nlaunchctl: boom\n"),
            InstallOutcome::Failed("The install did not finish: launchctl: boom.".into())
        );
        assert_eq!(
            outcome(Os::Linux, None, ""),
            InstallOutcome::Failed("The install did not finish.".into())
        );
        assert_eq!(
            script(&mac(Path::new("/x"), "")).unwrap_err().to_string(),
            "Cannot tell which account to add to the lanroam group."
        );
        assert_eq!(
            script(&Plan {
                os: Os::MacOs,
                bundle: None,
                user: "jess"
            })
            .unwrap_err()
            .to_string(),
            "This build does not include the service."
        );
        assert_eq!(
            windows_args("bad").unwrap_err().to_string(),
            "Cannot tell which account to add to the lanroam group."
        );
        assert_eq!(
            windows_outcome(Err(std::io::Error::other("access denied"))),
            InstallOutcome::Failed("The install did not finish: access denied.".into())
        );
    }

    #[test]
    fn windows_install_takes_only_a_sid() {
        assert_eq!(windows_args("S-1-5-21-1-2-3-1001").unwrap(), "install --user S-1-5-21-1-2-3-1001");
        for bad in ["", "S-1-", "jess", "S-1-5 --purge", "S-1-5\"x"] {
            assert!(windows_args(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn windows_outcomes() {
        assert_eq!(windows_outcome(Ok(0)), InstallOutcome::Done);
        assert_eq!(
            windows_outcome(Ok(3010)),
            InstallOutcome::RebootRequired("Restart Windows to finish installing the service.".into())
        );
        assert_eq!(
            windows_outcome(Ok(1)),
            InstallOutcome::Failed("The install did not finish (code 1).".into())
        );
        assert_eq!(
            windows_outcome(Err(std::io::Error::from_raw_os_error(1223))),
            InstallOutcome::Failed("The administrator prompt was cancelled.".into())
        );
    }

    #[test]
    fn admin_url_uses_the_override_only_when_plain() {
        assert_eq!(admin_url(None), "https://admin.lanroam.com");
        assert_eq!(admin_url(Some("https://admin.example.net/")), "https://admin.example.net");
        for bad in ["", "ftp://x", "https://x; rm -rf /", "https://x'y", "https://x y"] {
            assert_eq!(admin_url(Some(bad)), "https://admin.lanroam.com", "{bad}");
        }
    }

    #[test]
    fn upgrades_the_service_by_itself_once_per_app_version() {
        assert!(auto_upgrade(true, "1.2.3", None));
        assert!(auto_upgrade(true, "1.2.3", Some("1.2.2")));
        assert!(!auto_upgrade(true, "1.2.3", Some("1.2.3")));
        assert!(!auto_upgrade(false, "1.2.3", None));
    }

    #[test]
    fn installer_allows_one_run_and_reports_outcomes() {
        let mut i = Installer(InstallView::Idle);
        assert!(i.begin());
        assert!(!i.begin());
        i.finish(InstallOutcome::Failed("no".into()));
        assert_eq!(i.0, InstallView::Failed { message: "no".into() });
        assert!(i.begin());
        i.finish(InstallOutcome::RebootRequired(
            "Restart Windows to finish installing the service.".into(),
        ));
        assert_eq!(
            serde_json::to_value(&i.0).unwrap(),
            serde_json::json!({
                "phase": "reboot_required",
                "message": "Restart Windows to finish installing the service.",
            })
        );
        assert!(i.begin());
        i.finish(InstallOutcome::Done);
        assert_eq!(i.0, InstallView::Idle);
    }
}
