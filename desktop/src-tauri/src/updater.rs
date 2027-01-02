use crate::{blocking, now, open, AppState};
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

pub(crate) const UPDATE_CHECK_POLL: Duration = Duration::from_secs(60 * 60);
pub(crate) const RELEASES_URL: &str = "https://github.com/applied-chaos/lanroam/releases/latest";
const RELEASES_API: &str = "https://api.github.com/repos/applied-chaos/lanroam/releases?per_page=100";
pub(crate) const INSTALLS_UPDATES: bool = cfg!(any(target_os = "macos", windows));

pub(crate) fn record_update_check(st: &AppState, found: Option<String>, checked_at: u64) {
    st.shared.lock().unwrap().app_update = found;
    let _ = st.save_settings(|s| s.last_checked = Some(checked_at));
}

/// Linux asks Admin because `latest.json` lists no Linux packages.
pub(crate) async fn check_for_update(app: &AppHandle, st: &Arc<AppState>) -> Result<Option<String>, String> {
    if INSTALLS_UPDATES {
        Ok(find_update(app, st).await?.map(|u| u.version))
    } else {
        let st = st.clone();
        blocking(move || ask_admin(&st)).await
    }
}

/// The last result came from the other set of releases.
pub(crate) fn choose_release_candidates(st: &AppState, enabled: bool) -> Result<(), String> {
    st.save_settings(|s| {
        s.release_candidates = enabled;
        s.last_checked = None;
    })?;
    st.shared.lock().unwrap().app_update = None;
    let _ = st.update_wake.send(());
    Ok(())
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

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
}

fn newest_manifest_url(releases: &[Release]) -> Option<String> {
    releases
        .iter()
        .filter(|r| r.assets.iter().any(|a| a.name == "latest.json"))
        .filter_map(|r| semver::Version::parse(r.tag_name.strip_prefix('v')?).ok())
        .max()
        .map(|v| format!("https://github.com/applied-chaos/lanroam/releases/download/v{v}/latest.json"))
}

async fn list_releases() -> Result<Vec<Release>, reqwest::Error> {
    // reqwest panics without a default provider. An error means one is already set.
    #[expect(deprecated, reason = "the updater plugin uses ring, and a second provider would add a C library")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .user_agent("lanroam-desktop")
        .timeout(Duration::from_secs(30))
        .build()?;
    client.get(RELEASES_API).send().await?.error_for_status()?.json().await
}

async fn find_update(app: &AppHandle, st: &AppState) -> Result<Option<tauri_plugin_updater::Update>, String> {
    let mut builder = app.updater_builder();
    let release_candidates = st.settings.lock().unwrap().release_candidates;
    if release_candidates {
        let releases = list_releases().await.map_err(|e| e.to_string())?;
        let url = newest_manifest_url(&releases).ok_or("GitHub lists no release to update from.")?;
        let url = tauri::Url::parse(&url).map_err(|e| e.to_string())?;
        builder = builder.endpoints(vec![url]).map_err(|e| e.to_string())?;
    }
    let updater = builder.build().map_err(|e| e.to_string())?;
    updater.check().await.map_err(|e| e.to_string())
}

/// Held while an app update installs, and released however that ends.
struct Updating<'a>(&'a AtomicBool);

impl<'a> Updating<'a> {
    /// None while another install holds it.
    fn begin(flag: &'a AtomicBool) -> Option<Self> {
        (!flag.swap(true, Ordering::AcqRel)).then(|| Self(flag))
    }
}

impl Drop for Updating<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Does nothing while an update is already being installed.
pub(crate) async fn install_app_update(app: &AppHandle, st: &AppState) -> Result<(), String> {
    let Some(_updating) = Updating::begin(&st.updating) else {
        return Ok(());
    };
    if INSTALLS_UPDATES {
        if let Some(u) = find_update(app, st).await? {
            // On Windows this ends the app: the installer asks for an administrator, then opens the new version.
            u.download_and_install(|_, _| {}, || {}).await.map_err(|e| e.to_string())?;
            app.restart();
        }
    } else {
        open(app, RELEASES_URL)?;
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

    fn releases(list: &[(&str, &str)]) -> Vec<Release> {
        let json: Vec<_> = list
            .iter()
            .map(|(tag, asset)| serde_json::json!({ "tag_name": tag, "assets": [{ "name": asset }] }))
            .collect();
        serde_json::from_value(json.into()).unwrap()
    }

    #[test]
    fn release_candidates_give_the_highest_version_stable_or_not() {
        let url = |v: &str| {
            Some(format!(
                "https://github.com/applied-chaos/lanroam/releases/download/{v}/latest.json"
            ))
        };
        let m = "latest.json";
        assert_eq!(
            newest_manifest_url(&releases(&[("v1.1.3", m), ("v1.2.0-rc.2", m), ("v1.2.0-rc.10", m)])),
            url("v1.2.0-rc.10")
        );
        assert_eq!(newest_manifest_url(&releases(&[("v1.2.0-rc.2", m), ("v1.2.0", m)])), url("v1.2.0"));
        assert_eq!(
            newest_manifest_url(&releases(&[("v1.3.0-rc.1", "SHA256SUMS"), ("nightly", m), ("v1.2.0", m)])),
            url("v1.2.0")
        );
        assert_eq!(newest_manifest_url(&[]), None);
    }

    #[test]
    fn one_app_update_installs_at_a_time() {
        let st = test_state(FakeDaemon::with_networks(vec![]));
        let first = Updating::begin(&st.updating).unwrap();
        assert!(Updating::begin(&st.updating).is_none());
        assert!(Updating::begin(&st.updating).is_none(), "a refused install released the lock");
        drop(first);
        assert!(Updating::begin(&st.updating).is_some());
    }

    #[test]
    fn choosing_release_candidates_drops_the_last_result() {
        let st = test_state(FakeDaemon::with_networks(vec![]));
        record_update_check(&st, Some("1.2.0-rc.1".into()), 1_000);
        choose_release_candidates(&st, true).unwrap();
        let s = st.settings.lock().unwrap().clone();
        assert!(s.release_candidates && s.update_check_due(1_001));
        assert_eq!(st.shared.lock().unwrap().app_update, None);
    }

    #[tokio::test]
    #[ignore = "contacts GitHub"]
    async fn github_lists_a_release_to_update_from() {
        assert!(newest_manifest_url(&list_releases().await.unwrap()).is_some());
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
