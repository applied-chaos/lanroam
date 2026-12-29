use crate::{blocking, now, open, AppState};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

pub(crate) const UPDATE_CHECK_POLL: Duration = Duration::from_secs(60 * 60);
pub(crate) const RELEASES_URL: &str = "https://github.com/applied-chaos/lanroam/releases/latest";

pub(crate) fn record_update_check(st: &AppState, found: Option<String>, checked_at: u64) {
    st.shared.lock().unwrap().app_update = found;
    let _ = st.save_settings(|s| s.last_checked = Some(checked_at));
}

/// macOS and Windows ask GitHub for the latest stable release. The updater cannot replace Linux packages, so Linux asks Admin.
pub(crate) async fn check_for_update(app: &AppHandle, st: &Arc<AppState>) -> Result<Option<String>, String> {
    if cfg!(any(target_os = "macos", windows)) {
        Ok(find_update(app).await?.map(|u| u.version))
    } else {
        let st = st.clone();
        blocking(move || ask_admin(&st)).await
    }
}

fn ask_admin(st: &AppState) -> Result<Option<String>, String> {
    let s = st.daemon.check_update().map_err(|e| e.to_string())?;
    Ok((s.update_required || s.update_available).then(|| "newer".to_string()))
}

pub(crate) fn step_auto_update_check(st: &AppState, now_secs: u64, check: impl FnOnce() -> Result<Option<String>, String>) -> Duration {
    let settings = st.settings.lock().unwrap().clone();
    if !settings.update_check_due(now_secs) {
        return settings
            .next_update_check_delay(now_secs)
            .map_or(UPDATE_CHECK_POLL, |d| d.min(UPDATE_CHECK_POLL));
    }
    match check() {
        Ok(found) => record_update_check(st, found, now_secs),
        Err(e) => eprintln!("auto update check: {e}"),
    }
    UPDATE_CHECK_POLL
}

pub(crate) fn start_auto_update_checks(app: &AppHandle, st: &Arc<AppState>, woken: Receiver<()>) {
    let (app, st) = (app.clone(), st.clone());
    std::thread::spawn(move || loop {
        let wait = step_auto_update_check(&st, now(), || tauri::async_runtime::block_on(check_for_update(&app, &st)));
        let _ = woken.recv_timeout(wait);
        while woken.try_recv().is_ok() {}
    });
}

async fn find_update(app: &AppHandle) -> Result<Option<tauri_plugin_updater::Update>, String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    updater.check().await.map_err(|e| e.to_string())
}

pub(crate) async fn install_app_update(app: &AppHandle) -> Result<(), String> {
    // Linux installs come from deb and rpm packages, which the updater cannot replace.
    if cfg!(any(target_os = "macos", windows)) {
        if let Some(u) = find_update(app).await? {
            // On Windows this ends the app: the installer asks for an administrator, then opens the new version.
            u.download_and_install(|_, _| {}, || {}).await.map_err(|e| e.to_string())?;
            app.restart();
        }
    } else {
        open(app, RELEASES_URL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{test_state, FakeDaemon};
    use lanroam_core::settings::UPDATE_CHECK_INTERVAL_SECS;

    #[test]
    fn updates_come_from_the_latest_stable_github_release() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let updater = &conf["plugins"]["updater"];
        assert_eq!(
            updater["endpoints"],
            serde_json::json!([format!("{RELEASES_URL}/download/latest.json")])
        );
        assert_eq!(updater["requireSignedVersion"], true);
        assert_eq!(updater["allowDowngrades"], false);
    }

    #[test]
    fn linux_check_reports_what_admin_says() {
        let daemon = FakeDaemon::with_networks(vec![]);
        let st = test_state(daemon.clone());
        assert_eq!(ask_admin(&st), Ok(None));
        daemon.status.lock().unwrap().update_available = true;
        assert_eq!(ask_admin(&st), Ok(Some("newer".into())));
    }

    #[test]
    fn daily_auto_update_check_runs_when_due_and_skips_when_disabled_or_recent() {
        let st = test_state(FakeDaemon::with_networks(vec![]));
        let mut ran = 0;

        st.settings.lock().unwrap().auto_update_check = false;
        let wait = step_auto_update_check(&st, 1_000, || {
            ran += 1;
            Ok(Some("1.2.0".into()))
        });
        assert_eq!(ran, 0);
        assert_eq!(wait, UPDATE_CHECK_POLL);

        st.settings.lock().unwrap().auto_update_check = true;
        let wait = step_auto_update_check(&st, 1_000, || {
            ran += 1;
            Ok(Some("1.2.0".into()))
        });
        assert_eq!(ran, 1);
        assert_eq!(wait, UPDATE_CHECK_POLL);
        assert_eq!(st.settings.lock().unwrap().last_checked, Some(1_000));
        assert_eq!(st.shared.lock().unwrap().app_update.as_deref(), Some("1.2.0"));

        let wait = step_auto_update_check(&st, 1_000 + UPDATE_CHECK_INTERVAL_SECS - 30, || {
            ran += 1;
            Ok(None)
        });
        assert_eq!(ran, 1);
        assert_eq!(wait, Duration::from_secs(30));

        let wait = step_auto_update_check(&st, 1_000 + UPDATE_CHECK_INTERVAL_SECS, || {
            ran += 1;
            Err("offline".into())
        });
        assert_eq!(ran, 2);
        assert_eq!(wait, UPDATE_CHECK_POLL);
        assert_eq!(st.settings.lock().unwrap().last_checked, Some(1_000));
        assert_eq!(st.shared.lock().unwrap().app_update.as_deref(), Some("1.2.0"));

        step_auto_update_check(&st, 1_000 + UPDATE_CHECK_INTERVAL_SECS + 60, || {
            ran += 1;
            Ok(None)
        });
        assert_eq!(ran, 3);
        assert_eq!(
            st.settings.lock().unwrap().last_checked,
            Some(1_000 + UPDATE_CHECK_INTERVAL_SECS + 60)
        );
        assert_eq!(st.shared.lock().unwrap().app_update, None);
    }
}
