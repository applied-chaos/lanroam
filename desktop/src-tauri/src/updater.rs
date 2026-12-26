use crate::{blocking, now, open, AppState};
use lanroam_core::daemon::DaemonError;
use lanroam_core::model;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

pub(crate) const UPDATE_CHECK_POLL: Duration = Duration::from_secs(60 * 60);
pub(crate) const RELEASES_URL: &str = "https://github.com/applied-chaos/lanroam/releases/latest";

fn release_version(recommended: &str) -> Option<&str> {
    let v = recommended.trim().trim_start_matches('v');
    let ok = !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    ok.then_some(v)
}

/// Where the updater finds the manifest for the release Admin recommends. GitHub's "latest" link skips
/// pre-releases, so a recommended release candidate is fetched by its tag. None when Admin recommends nothing.
pub(crate) fn update_manifest_url(recommended: &str) -> Option<String> {
    release_version(recommended).map(|v| format!("https://github.com/applied-chaos/lanroam/releases/download/v{v}/latest.json"))
}

/// The updater checks that the signed version is the one announced; this checks that it is the one Admin recommends.
fn match_recommended(found: &str, recommended: &str) -> Result<(), String> {
    match release_version(recommended) {
        Some(want) if want != found => Err(format!("The update is version {found}, not {want}. Nothing was installed.")),
        _ => Ok(()),
    }
}

pub(crate) fn record_update_check(st: &AppState, found: Option<String>, checked_at: u64) {
    st.shared.lock().unwrap().app_update = found;
    let _ = st.save_settings(|s| s.last_checked = Some(checked_at));
}

/// macOS asks GitHub. Windows and Linux go by Admin's "update available" flag, so they contact GitHub only to download.
pub(crate) async fn check_for_update(app: &AppHandle, st: &Arc<AppState>) -> Result<Option<String>, String> {
    if cfg!(target_os = "macos") {
        Ok(find_update(app, st).await?.map(|u| u.version))
    } else {
        let st = st.clone();
        let v = blocking(move || st.view()).await;
        if v.daemon != model::DaemonState::Ok {
            return Err(DaemonError::NotRunning.to_string());
        }
        Ok((v.update != model::Update::None).then(|| "newer".to_string()))
    }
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

async fn find_update(app: &AppHandle, st: &Arc<AppState>) -> Result<Option<tauri_plugin_updater::Update>, String> {
    let st = st.clone();
    let recommended = blocking(move || st.daemon.check_update())
        .await
        .map_err(|e| e.to_string())?
        .recommended_version;
    let updater = match update_manifest_url(&recommended) {
        Some(url) => {
            let url = tauri::Url::parse(&url).map_err(|e| e.to_string())?;
            app.updater_builder().endpoints(vec![url]).map_err(|e| e.to_string())?.build()
        }
        None => app.updater(),
    }
    .map_err(|e| e.to_string())?;
    let found = updater.check().await.map_err(|e| e.to_string())?;
    if let Some(u) = &found {
        match_recommended(&u.version, &recommended)?;
    }
    Ok(found)
}

pub(crate) async fn install_app_update(app: &AppHandle, st: &Arc<AppState>) -> Result<(), String> {
    // Linux installs come from deb and rpm packages, which the updater cannot replace.
    if cfg!(any(target_os = "macos", windows)) {
        if let Some(u) = find_update(app, st).await? {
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
    fn recommended_release_candidate_is_fetched_by_tag() {
        assert_eq!(
            update_manifest_url("0.1.0-rc.5").as_deref(),
            Some("https://github.com/applied-chaos/lanroam/releases/download/v0.1.0-rc.5/latest.json")
        );
        assert_eq!(
            update_manifest_url("v1.2.3").as_deref(),
            Some("https://github.com/applied-chaos/lanroam/releases/download/v1.2.3/latest.json")
        );
    }

    #[test]
    fn no_or_odd_recommendation_falls_back() {
        assert_eq!(update_manifest_url(""), None);
        assert_eq!(update_manifest_url("1.0/../x"), None);
    }

    #[test]
    fn only_the_recommended_version_is_accepted() {
        assert_eq!(match_recommended("1.2.3", "v1.2.3"), Ok(()));
        assert_eq!(match_recommended("1.2.3", ""), Ok(()));
        assert_eq!(match_recommended("1.2.3", "1.0/../x"), Ok(()));
        assert!(match_recommended("1.2.2", "1.2.3").unwrap_err().contains("1.2.2"));
        assert!(match_recommended("1.2.3-rc.1", "1.2.3").is_err());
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
