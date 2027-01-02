//! Installs lanroamd from the files bundled in the macOS app, or repairs the packaged service on Linux: one elevated shell script per OS.
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Linux,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan<'a> {
    /// Installs lanroam and lanroamd from `bundle`, a directory in the app.
    MacOs { bundle: &'a Path, check: SignatureCheck },
    /// Repairs the service that the .deb or .rpm installed. Copies nothing.
    Linux,
}

/// Whether the macOS service files must carry LANRoam's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureCheck {
    /// Holds the SHA-256 of lanroam and of lanroamd, as the signature alone also fits every older release.
    Required(&'static str),
    Skipped,
}

/// Fixed at build time: a run-time switch would let any program on the account turn the check off.
pub const SIGNATURE_CHECK: SignatureCheck = match option_env!("LANROAM_UNSIGNED_SERVICE") {
    Some(v) if matches!(v.as_bytes(), b"1") => SignatureCheck::Skipped,
    _ => SignatureCheck::Required(match option_env!("LANROAM_SERVICE_SHA256") {
        Some(v) => v,
        None => "",
    }),
};

/// Seconds to wait for the old service to stop: longer than the property list lets launchd give it.
const MAC_STOP_WAIT: u32 = 70;

/// Built in because a plist in the app carries no signature of its own.
const MAC_PLIST: &str = include_str!("../../../packaging/macos/com.lanroam.lanroamd.plist");

/// A Developer ID Application certificate of LANRoam's team.
const MAC_SIGNER: &str = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
    and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"46A7P6HL4Z\"";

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

fn file_digests(s: &str) -> Option<(&str, &str)> {
    let hex = |d: &&str| d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let (cli, daemon) = s.split_once(' ')?;
    (hex(&cli) && hex(&daemon)).then_some((cli, daemon))
}

/// The root script. Safe to run again: it installs, repairs and upgrades alike.
pub fn script(plan: &Plan, user: &str) -> Result<String, InstallError> {
    if !safe_user(user) {
        return Err(InstallError("Cannot tell which account to add to the lanroam group.".into()));
    }
    let user = sh_quote(user);
    let mut s = String::from("set -eu\n");
    match plan {
        Plan::MacOs { bundle, check } => {
            let src = sh_quote(
                bundle
                    .to_str()
                    .ok_or_else(|| InstallError("The app path is not valid text.".into()))?,
            );
            let plist = sh_quote(MAC_PLIST);
            let check = match check {
                SignatureCheck::Required(digests) => {
                    let (cli, daemon) =
                        file_digests(digests).ok_or_else(|| InstallError("This build does not name its service files.".into()))?;
                    format!(
                        "for f in lanroam lanroamd; do\n\
                         codesign --verify --strict --all-architectures -R='{MAC_SIGNER} and identifier \"com.lanroam.'$f'\"' \"$stage/$f\" 2>/dev/null ||\n\
                         {{ echo \"$f was changed or is not signed by LANRoam; download the app again\" >&2; exit 1; }}\n\
                         case $f in lanroam) want={cli} ;; *) want={daemon} ;; esac\n\
                         [ \"$(shasum -a 256 < \"$stage/$f\")\" = \"$want  -\" ] ||\n\
                         {{ echo \"$f is not from this version of LANRoam; download the app again\" >&2; exit 1; }}\n\
                         done\n"
                    )
                }
                SignatureCheck::Skipped => String::new(),
            };
            // The app's files can change at any time, so only the root-only copies in $stage are checked and installed.
            s += &format!(
                "PATH=/usr/bin:/bin:/usr/sbin:/sbin\numask 022\n\
                 src={src}\nplist=/Library/LaunchDaemons/com.lanroam.lanroamd.plist\n\
                 base='/Library/Application Support/LANRoam'\n\
                 daemon_dir='/Library/Application Support/LANRoam/bin'\n\
                 daemon=\"$daemon_dir/lanroamd\"\n\
                 for f in lanroam lanroamd; do\n\
                 if [ -L \"$src/$f\" ] || [ ! -f \"$src/$f\" ]; then echo \"$f in the app is not a regular file; download the app again\" >&2; exit 1; fi\n\
                 done\n\
                 cli=/usr/local/bin/lanroam\n\
                 if [ -d \"$cli\" ]; then echo \"$cli is a folder; move it away and try again\" >&2; exit 1; fi\n\
                 mkdir -p /usr/local/bin /Library/LaunchDaemons\n\
                 if [ -L \"$base\" ] || [ -L \"$daemon_dir\" ]; then echo \"$base is a symlink\" >&2; exit 1; fi\n\
                 mkdir -p \"$daemon_dir\"\n\
                 chown root:wheel \"$base\" \"$daemon_dir\"\n\
                 chmod 0755 \"$base\" \"$daemon_dir\"\n\
                 rm -rf \"$base\"/install.*\n\
                 stage=$(mktemp -d \"$base/install.XXXXXX\")\n\
                 trap 'rm -rf \"$stage\"' EXIT\n\
                 cp \"$src/lanroam\" \"$src/lanroamd\" \"$stage/\"\n\
                 printf %s {plist} > \"$stage/plist\"\n\
                 chown root:wheel \"$stage\"/*\n\
                 chmod 0755 \"$stage/lanroam\" \"$stage/lanroamd\"\n\
                 chmod 0644 \"$stage/plist\"\n\
                 xattr -c \"$stage\"/*\n\
                 {check}\
                 launchctl bootout system/com.lanroam.lanroamd 2>/dev/null || true\n\
                 i=0\n\
                 while launchctl print system/com.lanroam.lanroamd >/dev/null 2>&1 && [ \"$i\" -lt {MAC_STOP_WAIT} ]; do sleep 1; i=$((i+1)); done\n\
                 if [ \"$i\" -ge {MAC_STOP_WAIT} ]; then echo 'the old service is still stopping; try again in a minute' >&2; exit 1; fi\n\
                 mv -f \"$stage/lanroam\" \"$cli\"\n\
                 mv -f \"$stage/lanroamd\" \"$daemon\"\n\
                 rm -f /usr/local/bin/lanroamd\n\
                 mv -f \"$stage/plist\" \"$plist\"\n\
                 dseditgroup -o read lanroam >/dev/null 2>&1 || dseditgroup -o create lanroam >/dev/null\n\
                 dseditgroup -o edit -a {user} -t user lanroam\n\
                 launchctl bootstrap system \"$plist\"\n"
            );
        }
        Plan::Linux => {
            s += &format!(
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin\numask 022\n\
                 systemctl cat lanroamd >/dev/null 2>&1 || {{ echo 'install the LANRoam .deb or .rpm package' >&2; exit 1; }}\n\
                 getent group lanroam >/dev/null || groupadd --system lanroam\n\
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
    let mut detail = stderr.trim().lines().last().unwrap_or("");
    // osascript wraps the script's own message as "0:99: execution error: MESSAGE (1)".
    if let Some((_, wrapped)) = detail.split_once("execution error: ") {
        detail = wrapped.rsplit_once(" (").map_or(wrapped, |(message, _)| message);
    }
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

    /// The digest of "genuine", for both files.
    const GENUINE: &str = "dfec22473777f0ddaea98d74045c22ae9029a8e3b75aa8fcce941aa29e5b073b \
        dfec22473777f0ddaea98d74045c22ae9029a8e3b75aa8fcce941aa29e5b073b";

    fn mac(bundle: &Path) -> Plan<'_> {
        Plan::MacOs {
            bundle,
            check: SignatureCheck::Required(GENUINE),
        }
    }

    #[test]
    fn mac_script_installs_in_order() {
        let s = script(&mac(Path::new("/Applications/LANRoam.app/Contents/Resources/install")), "jess").unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        // osascript hands the caller's PATH to the root shell.
        assert!(s.starts_with("set -eu\nPATH=/usr/bin:/bin:/usr/sbin:/sbin\n"));
        assert!(s.contains("src='/Applications/LANRoam.app/Contents/Resources/install'"));
        assert!(at("codesign --verify") < at("bootout"));
        assert!(at("xattr -c") < at("codesign --verify"));
        assert!(at("bootout") < at("launchctl print system/com.lanroam.lanroamd"));
        assert!(at("launchctl print system/com.lanroam.lanroamd") < at("mv -f"));
        assert!(at("mv -f") < at("dseditgroup -o edit -a 'jess'"));
        assert!(at("dseditgroup -o edit") < at("bootstrap"));
    }

    #[test]
    fn mac_build_without_file_digests_installs_nothing() {
        for d in ["", "abc", "x y", &GENUINE[..100], &GENUINE.replace('d', "'")] {
            let d: &'static str = d.to_string().leak();
            let plan = Plan::MacOs {
                bundle: Path::new("/x"),
                check: SignatureCheck::Required(d),
            };
            assert!(script(&plan, "jess").is_err(), "{d}");
        }
    }

    #[test]
    fn mac_daemon_lives_in_a_root_owned_path() {
        let s = script(&mac(Path::new("/x")), "jess").unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        assert!(s.contains("daemon_dir='/Library/Application Support/LANRoam/bin'"));
        assert!(s.contains("mv -f \"$stage/lanroamd\" \"$daemon\""));
        assert!(!s.contains("lanroamd /usr/local/bin"));
        assert!(s.contains("if [ -L \"$base\" ] || [ -L \"$daemon_dir\" ]; then"));
        assert!(s.contains("chown root:wheel \"$base\" \"$daemon_dir\""));
        assert!(s.contains("chmod 0755 \"$base\" \"$daemon_dir\""));
        assert!(at("chown root:wheel \"$base\"") < at("mktemp -d \"$base/"));
    }

    #[test]
    fn mac_removes_the_legacy_daemon_after_installing_the_new_one() {
        let s = script(&mac(Path::new("/x")), "jess").unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        assert!(at("bootout") < at("rm -f /usr/local/bin/lanroamd"));
        assert!(at("mv -f \"$stage/lanroamd\"") < at("rm -f /usr/local/bin/lanroamd"));
        assert!(at("rm -f /usr/local/bin/lanroamd") < at("bootstrap"));
    }

    #[test]
    fn app_path_with_a_quote_cannot_break_out() {
        let s = script(&mac(Path::new("/tmp/it's $(x)")), "jess").unwrap();
        assert!(s.contains(r"src='/tmp/it'\''s $(x)'"));
    }

    #[test]
    fn rejects_odd_users() {
        for u in ["", "root", "a b", "a;b", "$(x)"] {
            assert!(script(&mac(Path::new("/x")), u).is_err(), "{u}");
        }
    }

    /// Runs the Linux script with no PATH, so that any command but these stubs fails.
    #[cfg(unix)]
    fn run_linux(packaged: bool) -> (String, InstallOutcome) {
        let s = script(&Plan::Linux, "jess").unwrap();
        let path = "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n";
        assert!(s.starts_with(&format!("set -eu\n{path}umask 022\n")), "{s}");
        let s = s.replace(path, "");
        assert!(!s.replace("/dev/null", "").contains('/'), "runs or touches a file by path");
        let stubs = format!("systemctl() {{ [ \"$1\" != cat ] || {packaged} && echo \"systemctl $*\"; }}; getent() {{ :; }}; usermod() {{ echo \"usermod $*\"; }}\n");
        let o = std::process::Command::new("/bin/sh")
            .env("PATH", "")
            .args(["-c", &format!("{stubs}{s}")])
            .output()
            .unwrap();
        (
            String::from_utf8(o.stdout).unwrap(),
            outcome(Os::Linux, o.status.code(), &String::from_utf8_lossy(&o.stderr)),
        )
    }

    #[cfg(unix)]
    #[test]
    fn linux_only_repairs_the_packaged_service_and_copies_nothing() {
        assert_eq!(
            run_linux(true),
            (
                "usermod -aG lanroam jess\nsystemctl daemon-reload\nsystemctl enable lanroamd\nsystemctl restart lanroamd\n".into(),
                InstallOutcome::Done
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_without_a_packaged_service_asks_for_the_package() {
        assert_eq!(
            run_linux(false),
            (
                String::new(),
                InstallOutcome::Failed("The install did not finish: install the LANRoam .deb or .rpm package.".into())
            )
        );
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
            outcome(
                Os::MacOs,
                Some(1),
                "0:2914: execution error: lanroamd was changed or is not signed by LANRoam; download the app again (1)\n"
            ),
            InstallOutcome::Failed(
                "The install did not finish: lanroamd was changed or is not signed by LANRoam; download the app again.".into()
            )
        );
        assert_eq!(
            outcome(Os::Linux, None, ""),
            InstallOutcome::Failed("The install did not finish.".into())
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

    /// Runs on Linux too, where `xattr` is a stub.
    #[cfg(unix)]
    mod mac_run {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::process::Command;

        /// Runs the install script against a scratch root, with the commands that need root stubbed.
        struct Sandbox {
            dir: PathBuf,
        }

        impl Sandbox {
            fn new(name: &str) -> Self {
                let dir = std::env::temp_dir().join(format!("lanroam-install-{name}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                for d in ["stubs", "src", "root/Library"] {
                    std::fs::create_dir_all(dir.join(d)).unwrap();
                }
                let sb = Self { dir };
                for c in ["chown", "dseditgroup"] {
                    sb.stub(c, "exit 0");
                }
                if cfg!(not(target_os = "macos")) {
                    sb.stub("xattr", "exit 0");
                }
                sb.stub(
                    "launchctl",
                    &format!("echo \"$1\" >> '{}/launchctl'; [ \"$1\" != print ]", sb.dir.display()),
                );
                for f in ["lanroam", "lanroamd"] {
                    std::fs::write(sb.src(f), "genuine").unwrap();
                }
                sb
            }

            fn src(&self, f: &str) -> PathBuf {
                self.dir.join("src").join(f)
            }

            fn stub(&self, cmd: &str, body: &str) {
                let p = self.dir.join("stubs").join(cmd);
                std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }

            fn run(&self, check: SignatureCheck) -> Result<(), String> {
                let root = self.dir.join("root");
                let s = script(
                    &Plan::MacOs {
                        bundle: &self.dir.join("src"),
                        check,
                    },
                    "jess",
                )
                .unwrap()
                .replace("/Library/", &format!("{}/Library/", root.display()))
                .replace("/usr/local/", &format!("{}/usr/local/", root.display()))
                .replace("PATH=", &format!("PATH={}:", self.dir.join("stubs").display()));
                let o = Command::new("/bin/sh").args(["-c", &s]).output().unwrap();
                if o.status.success() {
                    Ok(())
                } else {
                    Err(String::from_utf8(o.stderr).unwrap())
                }
            }

            fn installed(&self, f: &str) -> Option<String> {
                std::fs::read_to_string(self.dir.join("root").join(f)).ok()
            }

            fn assert_untouched(&self) {
                assert_eq!(self.installed(CLI), None);
                assert_eq!(self.installed(DAEMON), None);
                assert_eq!(self.installed(PLIST_PATH), None);
                assert!(!self.dir.join("launchctl").exists(), "the running service was touched");
                self.assert_no_leftovers();
            }

            fn assert_no_leftovers(&self) {
                let left: Vec<_> = std::fs::read_dir(self.dir.join("root/Library/Application Support/LANRoam"))
                    .into_iter()
                    .flatten()
                    .map(|e| e.unwrap().file_name())
                    .collect();
                assert!(left.iter().all(|f| f == "bin"), "{left:?}");
            }
        }

        impl Drop for Sandbox {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        const CLI: &str = "usr/local/bin/lanroam";
        const DAEMON: &str = "Library/Application Support/LANRoam/bin/lanroamd";
        const PLIST_PATH: &str = "Library/LaunchDaemons/com.lanroam.lanroamd.plist";

        #[test]
        fn installs_the_files_it_checked_when_the_app_is_swapped_afterwards() {
            let sb = Sandbox::new("swap");
            sb.stub(
                "codesign",
                &format!(
                    "for f; do :; done; grep -qx genuine \"$f\" || exit 1; echo swapped | tee '{0}/lanroam' > '{0}/lanroamd'",
                    sb.dir.join("src").display()
                ),
            );
            sb.run(SignatureCheck::Required(GENUINE)).unwrap();
            assert_eq!(std::fs::read_to_string(sb.src("lanroamd")).unwrap(), "swapped\n");
            assert_eq!(sb.installed(CLI).unwrap(), "genuine");
            assert_eq!(sb.installed(DAEMON).unwrap(), "genuine");
            sb.assert_no_leftovers();
        }

        #[test]
        fn starts_the_new_service_only_once_the_old_one_has_gone() {
            let sb = Sandbox::new("slow-stop");
            sb.stub("sleep", "exit 0");
            let calls = sb.dir.join("launchctl");
            // Still listed for the whole time launchd may give it.
            sb.stub(
                "launchctl",
                &format!(
                    "echo \"$1\" >> '{0}'; [ \"$1\" != print ] || [ \"$(grep -c print '{0}')\" -le {1} ]",
                    calls.display(),
                    exit_time_out()
                ),
            );
            sb.run(SignatureCheck::Skipped).unwrap();
            let calls = std::fs::read_to_string(calls).unwrap();
            assert_eq!(calls.matches("print").count(), exit_time_out() + 1);
            assert!(calls.ends_with("print\nbootstrap\n"), "{calls}");
        }

        #[test]
        fn replaces_nothing_while_the_old_service_will_not_stop() {
            let sb = Sandbox::new("never-stops");
            sb.stub("sleep", "exit 0");
            sb.stub("launchctl", "exit 0");
            assert!(sb.run(SignatureCheck::Skipped).unwrap_err().contains("still stopping"));
            assert_eq!(sb.installed(DAEMON), None);
            sb.assert_no_leftovers();
        }

        fn exit_time_out() -> usize {
            let (_, after) = MAC_PLIST.split_once("<key>ExitTimeOut</key>").unwrap();
            let (_, after) = after.split_once("<integer>").unwrap();
            after.split_once('<').unwrap().0.parse().unwrap()
        }

        #[test]
        fn refuses_a_file_lanroam_did_not_sign() {
            for f in ["lanroam", "lanroamd"] {
                let sb = Sandbox::new(&format!("refuse-{f}"));
                sb.stub("codesign", &format!("for f; do :; done; [ \"${{f##*/}}\" != {f} ]"));
                assert_eq!(
                    sb.run(SignatureCheck::Required(GENUINE)).unwrap_err(),
                    format!("{f} was changed or is not signed by LANRoam; download the app again\n")
                );
                sb.assert_untouched();
            }
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn refuses_another_developers_signature() {
            let sb = Sandbox::new("other");
            for f in ["lanroam", "lanroamd"] {
                std::fs::copy("/bin/ls", sb.src(f)).unwrap();
            }
            let why = sb.dir.join("why");
            sb.stub("codesign", &format!("/usr/bin/codesign \"$@\" 2> '{}'", why.display()));
            assert!(sb
                .run(SignatureCheck::Required(GENUINE))
                .unwrap_err()
                .contains("not signed by LANRoam"));
            let why = std::fs::read_to_string(why).unwrap();
            assert!(why.contains("failed to satisfy specified code requirement"), "{why}");
            sb.assert_untouched();
        }

        #[test]
        fn refuses_a_signed_file_of_another_version() {
            for f in ["lanroam", "lanroamd"] {
                let sb = Sandbox::new(&format!("older-{f}"));
                sb.stub("codesign", "exit 0");
                std::fs::write(sb.src(f), "older").unwrap();
                assert_eq!(
                    sb.run(SignatureCheck::Required(GENUINE)).unwrap_err(),
                    format!("{f} is not from this version of LANRoam; download the app again\n")
                );
                sb.assert_untouched();
            }
        }

        #[test]
        fn refuses_a_bundled_file_that_is_not_a_regular_file() {
            for f in ["lanroam", "lanroamd"] {
                for kind in ["symlink", "folder", "missing"] {
                    let sb = Sandbox::new(&format!("odd-{f}-{kind}"));
                    sb.stub("codesign", "exit 0");
                    std::fs::rename(sb.src(f), sb.dir.join("elsewhere")).unwrap();
                    match kind {
                        "symlink" => std::os::unix::fs::symlink(sb.dir.join("elsewhere"), sb.src(f)).unwrap(),
                        "folder" => std::fs::create_dir(sb.src(f)).unwrap(),
                        _ => {}
                    }
                    assert_eq!(
                        sb.run(SignatureCheck::Skipped).unwrap_err(),
                        format!("{f} in the app is not a regular file; download the app again\n"),
                        "{kind}"
                    );
                    sb.assert_untouched();
                }
            }
        }

        #[test]
        fn refuses_to_install_the_command_into_a_folder_of_its_name() {
            for link in [false, true] {
                let sb = Sandbox::new(&format!("folder-{link}"));
                sb.stub("codesign", "exit 0");
                let cli = sb.dir.join("root").join(CLI);
                let folder = if link { sb.dir.join("elsewhere") } else { cli.clone() };
                std::fs::create_dir_all(&folder).unwrap();
                std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
                if link {
                    std::os::unix::fs::symlink(&folder, &cli).unwrap();
                }
                assert_eq!(
                    sb.run(SignatureCheck::Required(GENUINE)).unwrap_err(),
                    format!("{} is a folder; move it away and try again\n", cli.display())
                );
                assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
                sb.assert_untouched();
            }
        }

        #[test]
        fn takes_the_service_definition_from_the_app_itself() {
            let sb = Sandbox::new("plist");
            sb.stub("codesign", "exit 0");
            std::fs::write(sb.src("com.lanroam.lanroamd.plist"), "planted").unwrap();
            sb.run(SignatureCheck::Required(GENUINE)).unwrap();
            assert_eq!(
                sb.installed(PLIST_PATH).unwrap(),
                include_str!("../../../packaging/macos/com.lanroam.lanroamd.plist")
                    .replace("/Library/", &format!("{}/Library/", sb.dir.join("root").display()))
            );
        }

        #[test]
        fn an_unsigned_development_build_installs_without_the_check() {
            let sb = Sandbox::new("dev");
            sb.stub("codesign", "exit 1");
            sb.run(SignatureCheck::Skipped).unwrap();
            assert_eq!(sb.installed(DAEMON).unwrap(), "genuine");
        }
    }
}
