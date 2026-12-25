use crate::AppState;
use lanroam_core::install::{self as core_install, InstallOutcome};
#[cfg(not(windows))]
use lanroam_core::install::{Os, Plan};
use lanroam_core::model;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Manager};

#[cfg(windows)]
const DAEMON_EXE: &str = "lanroamd.exe";
#[cfg(not(windows))]
const DAEMON_EXE: &str = "lanroamd";

#[cfg(windows)]
fn elevated_install(bundle: Option<PathBuf>) -> InstallOutcome {
    let Some(bundle) = bundle else {
        return InstallOutcome::Failed("This build does not include the service.".into());
    };
    let exe = bundle.join(DAEMON_EXE);
    let Some(exe) = exe.to_str() else {
        return InstallOutcome::Failed("The app path is not valid text.".into());
    };
    let user = match lanroam_core::winsys::current_user() {
        Ok(u) => u,
        Err(e) => return InstallOutcome::Failed(e.to_string()),
    };
    let args = match core_install::windows_args(&user) {
        Ok(a) => a,
        Err(e) => return InstallOutcome::Failed(e.to_string()),
    };
    core_install::windows_outcome(lanroam_core::winsys::run_elevated(exe, &args))
}

#[cfg(not(windows))]
fn elevated_install(bundle: Option<PathBuf>) -> InstallOutcome {
    const OS: Os = if cfg!(target_os = "macos") { Os::MacOs } else { Os::Linux };
    let user = match std::process::Command::new("id").arg("-un").output() {
        Ok(u) => String::from_utf8_lossy(&u.stdout).trim().to_string(),
        Err(e) => return InstallOutcome::Failed(e.to_string()),
    };
    let plan = match (OS, bundle.as_deref()) {
        (Os::Linux, _) => Plan::Linux,
        (Os::MacOs, Some(bundle)) => Plan::MacOs {
            bundle,
            check: core_install::SIGNATURE_CHECK,
        },
        (Os::MacOs, None) => return InstallOutcome::Failed("This build does not include the service.".into()),
    };
    let script = match core_install::script(&plan, &user) {
        Ok(s) => s,
        Err(e) => return InstallOutcome::Failed(e.to_string()),
    };
    let (prog, args) = core_install::elevate(OS, &script);
    let out = match std::process::Command::new(prog).args(args).output() {
        Ok(o) => o,
        Err(e) => return InstallOutcome::Failed(format!("Could not run {prog}: {}.", e.to_string().trim_end_matches('.'))),
    };
    core_install::outcome(OS, out.status.code(), &String::from_utf8_lossy(&out.stderr))
}

fn run_install(st: &AppState, bundle: Option<PathBuf>) -> InstallOutcome {
    match elevated_install(bundle) {
        InstallOutcome::Done => {}
        other => return other,
    }
    // Keep the progress view up until the new daemon answers, so the window does not flash "not running".
    let mut v = st.view();
    for _ in 0..30 {
        if !matches!(v.daemon, model::DaemonState::NotInstalled | model::DaemonState::NotRunning) && !v.service_outdated {
            return InstallOutcome::Done;
        }
        std::thread::sleep(Duration::from_millis(500));
        v = st.view();
    }
    if v.service_outdated {
        return InstallOutcome::Failed(format!(
            "The service still reports version {}. Check again, or see Diagnostics.",
            v.version
        ));
    }
    InstallOutcome::Failed("The service was installed but did not start. Check again, or see Diagnostics.".into())
}

pub(crate) fn start_install(app: &AppHandle, st: &Arc<AppState>) {
    if !st.installer.lock().unwrap().begin() {
        return;
    }
    let st = st.clone();
    let bundle = app
        .path()
        .resource_dir()
        .ok()
        .map(|d| d.join("install"))
        .filter(|d| d.join(DAEMON_EXE).is_file());
    std::thread::spawn(move || {
        let r = run_install(&st, bundle);
        st.installer.lock().unwrap().finish(r);
    });
}

/// An app update replaces only the app; the root-owned service it installed keeps the old build until reinstalled.
pub(crate) fn upgrade_service_after_update(app: &AppHandle, st: &Arc<AppState>) {
    let (app, st) = (app.clone(), st.clone());
    std::thread::spawn(move || {
        for _ in 0..30 {
            let v = st.view();
            if v.daemon == model::DaemonState::Ok {
                let tried = st.settings.lock().unwrap().service_upgrade_tried.clone();
                if core_install::auto_upgrade(v.service_outdated, &v.app_version, tried.as_deref()) {
                    let _ = st.save_settings(|s| s.service_upgrade_tried = Some(v.app_version.clone()));
                    start_install(&app, &st);
                }
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}
