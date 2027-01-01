use crate::{blocking, daemon_err, install, now, open, os_name, start_sign_in, updater, AppState, Phase};
use lanroam_core::daemon::{LocalIPv6, LogLine, RouteMode, RoutingUpdate};
use lanroam_core::model::{Page, ViewState};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_autostart::ManagerExt as _;

#[tauri::command]
pub(crate) fn install_service(app: AppHandle, st: State<'_, Arc<AppState>>) {
    install::start_install(&app, st.inner());
}

#[tauri::command]
pub(crate) async fn get_state(st: State<'_, Arc<AppState>>) -> Result<ViewState, String> {
    let st = st.inner().clone();
    Ok(blocking(move || st.view()).await)
}

#[tauri::command]
pub(crate) async fn sign_in(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || start_sign_in(&app, &st)).await
}

#[tauri::command]
pub(crate) fn cancel_sign_in(st: State<'_, Arc<AppState>>) {
    if let Phase::Waiting { cancel, .. } = &st.shared.lock().unwrap().phase {
        cancel.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
pub(crate) async fn confirm_sign_in(st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || {
        let Phase::Confirm { confirm_id, .. } = st.shared.lock().unwrap().phase.clone() else {
            return Ok(());
        };
        let r = st.daemon.login_confirm(&confirm_id);
        let mut s = st.shared.lock().unwrap();
        match r {
            Ok(_) => {
                s.session_signed_in = true;
                s.phase = Phase::Idle;
                Ok(())
            }
            Err(e) => {
                s.phase = Phase::Failed(e.to_string());
                Err(daemon_err(e))
            }
        }
    })
    .await
}

#[tauri::command]
pub(crate) async fn decline_sign_in(st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || {
        let Phase::Confirm { confirm_id, .. } = st.shared.lock().unwrap().phase.clone() else {
            return;
        };
        let _ = st.daemon.login_decline(&confirm_id);
        st.shared.lock().unwrap().phase = Phase::Idle;
    })
    .await;
    Ok(())
}

#[tauri::command]
pub(crate) fn reopen_browser(app: AppHandle, st: State<'_, Arc<AppState>>) {
    let url = match &st.shared.lock().unwrap().phase {
        Phase::Waiting { url, .. } => Some(url.clone()),
        _ => None,
    };
    if let Some(u) = url {
        open(&app, &u);
    }
}

/// Only the address the daemon gives is opened, so the window cannot choose it.
pub(crate) fn sign_in_url(st: &AppState, network: &str) -> Result<String, String> {
    st.daemon
        .status()
        .map_err(daemon_err)?
        .networks
        .into_iter()
        .find(|n| n.network_id == network)
        .and_then(|n| n.sign_in)
        .map(|s| s.url)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "The sign-in page is not available.".into())
}

#[tauri::command]
pub(crate) async fn sign_in_again(network: String, app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    let url = blocking(move || sign_in_url(&st, &network)).await?;
    open(&app, &url);
    Ok(())
}

#[tauri::command]
pub(crate) async fn connect(network: String, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    // A connect takes up to ~50 s. Quick refusals come back here; after that the status poll shows the step and any error.
    blocking(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = st.up(&network).map_err(daemon_err);
            if let Err(e) = &r {
                eprintln!("connect: {e}");
            }
            let _ = tx.send(r);
        });
        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap_or(Ok(()))
    })
    .await
}

#[tauri::command]
pub(crate) async fn disconnect(st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || st.down().map_err(daemon_err)).await
}

fn set_network_mode(st: &AppState, network_id: &str, update: &RoutingUpdate) -> Result<(), String> {
    let id = network_id.trim();
    if id.is_empty() {
        return Err("Network is required.".into());
    }
    st.daemon.set_mode(id, update).map(|_| ()).map_err(daemon_err)
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn set_mode(
    network_id: String,
    mode: RouteMode,
    routes: Vec<String>,
    local_ipv6: Option<LocalIPv6>,
    block_reconnecting: Option<bool>,
    st: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let st = st.inner().clone();
    let update = RoutingUpdate {
        mode,
        routes,
        local_ipv6,
        block_reconnecting,
    };
    blocking(move || set_network_mode(&st, &network_id, &update)).await
}

#[derive(Serialize)]
pub(crate) struct SettingsView {
    launch_at_login: bool,
    auto_update_check: bool,
    release_candidates: Option<bool>,
    last_checked: Option<u64>,
    version: String,
    app_update: Option<String>,
}

#[tauri::command]
pub(crate) async fn set_admin_server(url: String, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || {
        let trimmed = url.trim();
        st.daemon.set_server(trimmed).map_err(daemon_err)?;
        let cached = (!trimmed.is_empty()).then(|| trimmed.to_string());
        let _ = st.save_settings(|s| s.admin_url = cached);
        Ok(())
    })
    .await
}

#[tauri::command]
pub(crate) fn get_settings(app: AppHandle, st: State<'_, Arc<AppState>>) -> SettingsView {
    let launch_at_login = app.autolaunch().is_enabled().unwrap_or(false);
    let s = st.settings.lock().unwrap().clone();
    SettingsView {
        launch_at_login,
        auto_update_check: s.auto_update_check,
        release_candidates: updater::INSTALLS_UPDATES.then_some(s.release_candidates),
        last_checked: s.last_checked,
        version: app.package_info().version.to_string(),
        app_update: st.shared.lock().unwrap().app_update.clone(),
    }
}

#[tauri::command]
pub(crate) fn set_launch_at_login(enabled: bool, app: AppHandle) -> Result<(), String> {
    let l = app.autolaunch();
    (if enabled { l.enable() } else { l.disable() }).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn set_auto_update(enabled: bool, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    st.save_settings(|s| s.auto_update_check = enabled)?;
    if enabled {
        let _ = st.update_wake.send(());
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn set_release_candidates(enabled: bool, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    updater::choose_release_candidates(st.inner(), enabled)
}

#[tauri::command]
pub(crate) async fn check_update(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<Option<String>, String> {
    let found = updater::check_for_update(&app, st.inner()).await?;
    updater::record_update_check(st.inner(), found.clone(), now());
    Ok(found)
}

#[tauri::command]
pub(crate) async fn install_update(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    updater::install_app_update(&app, st.inner()).await
}

#[tauri::command]
pub(crate) async fn get_logs(st: State<'_, Arc<AppState>>) -> Result<Vec<LogLine>, String> {
    let st = st.inner().clone();
    blocking(move || st.daemon.logs().map_err(daemon_err)).await
}

#[tauri::command]
pub(crate) async fn export_diag(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<String, String> {
    let st = st.inner().clone();
    let (diag, logs) = blocking(move || (st.daemon.diag(), st.daemon.logs())).await;
    let bundle = serde_json::json!({
        "app_version": app.package_info().version.to_string(),
        "os": os_name(),
        "daemon": serde_json::from_str::<serde_json::Value>(&diag.map_err(daemon_err)?).map_err(|e| e.to_string())?,
        "logs": logs.map_err(daemon_err)?,
    });
    let dir = app.path().download_dir().map_err(|e| e.to_string())?;
    let path = dir.join(format!("lanroam-diagnostics-{}.json", now()));
    std::fs::write(&path, serde_json::to_string_pretty(&bundle).unwrap()).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
pub(crate) fn take_page(st: State<'_, Arc<AppState>>) -> Option<Page> {
    st.shared.lock().unwrap().want_page.take()
}

const LINKS: [&str; 4] = [
    "https://appliedentropy.dev",
    "https://github.com/applied-chaos/lanroam",
    "https://github.com/applied-chaos/lanroam/blob/main/LICENSE",
    updater::RELEASES_URL,
];

#[tauri::command]
pub(crate) fn open_link(url: String, app: AppHandle) {
    if LINKS.contains(&url.as_str()) {
        open(&app, &url);
    }
}

#[derive(Serialize)]
pub(crate) struct About {
    version: String,
}

#[tauri::command]
pub(crate) fn get_about(app: AppHandle) -> About {
    About {
        version: app.package_info().version.to_string(),
    }
}

#[tauri::command]
pub(crate) async fn sign_out(st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || {
        st.shared.lock().unwrap().session_signed_in = false;
        let status = st.daemon.status().map_err(daemon_err)?;
        for n in status.networks {
            st.daemon.logout(&n.network_id).map_err(daemon_err)?;
        }
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{net_info, test_state, FakeDaemon};

    #[test]
    fn only_the_daemons_sign_in_address_is_opened() {
        let mut home = net_info("a", "Home LAN", false, "");
        home.sign_in = Some(lanroam_core::daemon::SignIn {
            url: "https://admin.example.net/sso".into(),
            ..Default::default()
        });
        let st = test_state(FakeDaemon::with_networks(vec![home, net_info("b", "Office", false, "")]));
        assert_eq!(sign_in_url(&st, "a").unwrap(), "https://admin.example.net/sso");
        assert!(sign_in_url(&st, "b").is_err());
        assert!(sign_in_url(&st, "missing").is_err());
    }

    #[test]
    fn set_network_mode_rejects_a_blank_network_id() {
        let daemon = FakeDaemon::with_networks(vec![
            net_info("a", "Home LAN", true, "192.168.1.84"),
            net_info("b", "Office", false, ""),
        ]);
        let st = test_state(daemon.clone());

        assert!(set_network_mode(
            &st,
            "  ",
            &RoutingUpdate {
                mode: RouteMode::Full,
                routes: vec![],
                local_ipv6: None,
                block_reconnecting: None,
            },
        )
        .is_err());
        assert!(daemon.set_mode_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn set_mode_command_accepts_snake_case_network_id() {
        let daemon = FakeDaemon::with_networks(vec![
            net_info("a", "Home LAN", true, "192.168.1.84"),
            net_info("b", "Office", false, ""),
        ]);
        let st = test_state(daemon.clone());
        let app = tauri::test::mock_builder()
            .manage(st)
            .invoke_handler(tauri::generate_handler![set_mode])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
        let url = webview.url().unwrap();
        tauri::test::assert_ipc_response(
            &webview,
            tauri::webview::InvokeRequest {
                cmd: "set_mode".into(),
                callback: tauri::ipc::CallbackFn(0),
                error: tauri::ipc::CallbackFn(1),
                url: url.clone(),
                body: tauri::ipc::InvokeBody::Json(serde_json::json!({
                    "network_id": "b",
                    "mode": "subnet",
                    "routes": ["10.20.0.0/16"],
                })),
                headers: Default::default(),
                invoke_key: tauri::test::INVOKE_KEY.into(),
            },
            Ok(()),
        );
        tauri::test::assert_ipc_response(
            &webview,
            tauri::webview::InvokeRequest {
                cmd: "set_mode".into(),
                callback: tauri::ipc::CallbackFn(2),
                error: tauri::ipc::CallbackFn(3),
                url,
                body: tauri::ipc::InvokeBody::Json(serde_json::json!({
                    "network_id": "a",
                    "mode": "full",
                    "routes": [],
                    "local_ipv6": "allow",
                    "block_reconnecting": true,
                })),
                headers: Default::default(),
                invoke_key: tauri::test::INVOKE_KEY.into(),
            },
            Ok(()),
        );
        assert_eq!(
            *daemon.set_mode_calls.lock().unwrap(),
            vec![
                (
                    "b".into(),
                    RoutingUpdate {
                        mode: RouteMode::Subnet,
                        routes: vec!["10.20.0.0/16".into()],
                        local_ipv6: None,
                        block_reconnecting: None,
                    }
                ),
                (
                    "a".into(),
                    RoutingUpdate {
                        mode: RouteMode::Full,
                        routes: vec![],
                        local_ipv6: Some(LocalIPv6::Allow),
                        block_reconnecting: Some(true),
                    }
                ),
            ]
        );
    }
}
