mod commands;
mod install;
mod sign_in;
mod tray;
mod updater;

use lanroam_core::attempt::SignIn;
use lanroam_core::daemon::{Daemon, DaemonError, SocketDaemon};
use lanroam_core::install::{admin_url, InstallView, Installer};
use lanroam_core::model::{self, Page, PendingConnects, ViewState};
use lanroam_core::settings::Settings;
use lanroam_core::{notify, signin};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;

/// Passed by the login item so a background start shows no window or Dock icon.
const HIDDEN_ARG: &str = "--hidden";

pub(crate) struct Shared {
    pub(crate) signin: SignIn,
    pub(crate) session_signed_in: bool,
    pub(crate) suppress_next_disconnect_notice: bool,
    /// Version of an app update the updater found.
    pub(crate) app_update: Option<String>,
    /// Page the tray asked the window to show.
    pub(crate) want_page: Option<Page>,
    pub(crate) pending: PendingConnects,
}

pub(crate) struct AppState {
    pub(crate) daemon: Arc<dyn Daemon>,
    pub(crate) socket: String,
    pub(crate) shared: Mutex<Shared>,
    pub(crate) installer: Mutex<Installer>,
    pub(crate) settings: Mutex<Settings>,
    pub(crate) settings_path: OnceLock<PathBuf>,
    pub(crate) app_version: OnceLock<String>,
    /// Redraws the tray now instead of at its next poll.
    pub(crate) wake: Sender<()>,
    pub(crate) update_wake: Sender<()>,
    pub(crate) updating: AtomicBool,
}

pub(crate) fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl AppState {
    pub(crate) fn view(&self) -> ViewState {
        // Pending is read before the status, so a connect returning in between cannot flash "disconnected".
        let (signin, session, pending) = {
            let s = self.shared.lock().unwrap();
            (s.signin.view(Instant::now()), s.session_signed_in, s.pending.clone())
        };
        let mut v = ViewState {
            socket: self.socket.clone(),
            install: self.installer.lock().unwrap().0.clone(),
            ..ViewState::from_status(self.daemon.status(), signin, session)
                .with_app_version(self.app_version.get().map_or("", String::as_str))
                .with_pending(&pending)
        };
        if v.admin_url.is_empty() {
            let cached = self.settings.lock().unwrap().admin_url.clone();
            v.admin_url = cached.unwrap_or_else(|| admin_url(std::env::var("LANROAM_SERVER").ok().as_deref()));
        }
        v
    }

    pub(crate) fn cache_admin_url(&self, url: &str) {
        if url.is_empty() {
            return;
        }
        if self.settings.lock().unwrap().admin_url.as_deref() != Some(url) {
            let url = url.to_string();
            let _ = self.save_settings(|s| s.admin_url = Some(url));
        }
    }

    pub(crate) fn wake(&self) {
        let _ = self.wake.send(());
    }

    pub(crate) fn up(&self, network: &str) -> Result<(), DaemonError> {
        struct Done<'a>(&'a AppState, &'a str);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.shared.lock().unwrap().pending.end(self.1);
                self.0.wake();
            }
        }
        let prev_connected = self
            .daemon
            .status()
            .ok()
            .and_then(|st| st.networks.into_iter().find(|n| n.connected && n.network_id != network))
            .map(|n| n.network_id);
        {
            let mut s = self.shared.lock().unwrap();
            if prev_connected.is_some() {
                s.suppress_next_disconnect_notice = true;
            }
            s.pending.begin(network);
        }
        self.wake();
        let _done = Done(self, network);
        let res = self.daemon.up(network).map(|_| ());
        if res.is_err() {
            if let Some(prev_id) = prev_connected {
                let still_connected = self
                    .daemon
                    .status()
                    .ok()
                    .is_some_and(|st| st.networks.iter().any(|n| n.connected && n.network_id == prev_id));
                if still_connected {
                    self.shared.lock().unwrap().suppress_next_disconnect_notice = false;
                }
            }
        }
        res
    }

    pub(crate) fn notifications(&self, prev: &ViewState, next: &ViewState) -> Vec<notify::Note> {
        let user = {
            let mut sh = self.shared.lock().unwrap();
            let flag = sh.suppress_next_disconnect_notice;
            let prev_id = prev.connected().map(|n| n.id.as_str());
            let next_id = next.connected().map(|n| n.id.as_str());
            if next_id.is_none() || next_id != prev_id {
                sh.suppress_next_disconnect_notice = false;
            }
            flag
        };
        let mut notes = notify::changes(prev, next, user);
        let before = self.settings.lock().unwrap().notices.clone();
        let mut memory = before.clone();
        notes.extend(notify::organisation(prev, next, &mut memory));
        if memory != before {
            if let Err(e) = self.save_settings(|s| s.notices = memory) {
                eprintln!("settings: {e}");
            }
        }
        notes
    }

    pub(crate) fn down(&self) -> Result<(), DaemonError> {
        {
            let mut s = self.shared.lock().unwrap();
            s.suppress_next_disconnect_notice = true;
            s.pending.clear();
        }
        let r = self.daemon.down();
        self.wake();
        r
    }

    pub(crate) fn save_settings(&self, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
        let mut s = self.settings.lock().unwrap();
        f(&mut s);
        match self.settings_path.get() {
            Some(p) => s.save(p).map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }
}

pub(crate) fn os_name() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        o => o,
    }
}

/// Opens a web page in the browser. Any other kind of address could start a program.
pub(crate) fn open(app: &AppHandle, url: &str) -> Result<(), String> {
    let url = web_url(url)?;
    if let Err(e) = app.opener().open_url(url, None::<&str>) {
        eprintln!("open browser: {e}");
    }
    Ok(())
}

fn web_url(url: &str) -> Result<tauri::Url, String> {
    tauri::Url::parse(url)
        .ok()
        .filter(|u| matches!(u.scheme(), "https" | "http"))
        .ok_or_else(|| "The address is not a web page.".into())
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tauri::async_runtime::spawn_blocking(f).await.expect("task panicked")
}

pub(crate) fn daemon_err(e: DaemonError) -> String {
    e.to_string()
}

fn set_dock(app: &AppHandle, visible: bool) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.set_activation_policy(if visible {
            tauri::ActivationPolicy::Regular
        } else {
            tauri::ActivationPolicy::Accessory
        });
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (app, visible);
}

pub(crate) fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        set_dock(app, true);
        present(&w);
    }
}

/// A closed window is only hidden, so it must be shown again before it can take focus.
fn present(w: &WebviewWindow) {
    let _ = w.show();
    let _ = w.unminimize();
    let _ = w.set_focus();
}

pub(crate) fn show_about(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("about") {
        present(&w);
        return;
    }
    let _ = WebviewWindowBuilder::new(app, "about", WebviewUrl::App("about.html".into()))
        .title("About LANRoam")
        .inner_size(320.0, 400.0)
        .resizable(false)
        .minimizable(false)
        .build();
}

pub(crate) fn show_settings(app: &AppHandle) {
    app.state::<Arc<AppState>>().shared.lock().unwrap().want_page = Some(Page::Settings);
    show_main(app);
}

pub fn run() {
    let daemon = SocketDaemon::system();
    let (wake, woken): (Sender<()>, Receiver<()>) = std::sync::mpsc::channel();
    let (update_wake, update_woken): (Sender<()>, Receiver<()>) = std::sync::mpsc::channel();
    let state = Arc::new(AppState {
        socket: daemon.socket.to_string_lossy().into_owned(),
        daemon: Arc::new(daemon),
        shared: Mutex::new(Shared {
            signin: SignIn::default(),
            session_signed_in: false,
            suppress_next_disconnect_notice: false,
            app_update: None,
            want_page: None,
            pending: PendingConnects::default(),
        }),
        installer: Mutex::new(Installer(InstallView::Idle)),
        settings: Mutex::new(Settings::default()),
        settings_path: OnceLock::new(),
        app_version: OnceLock::new(),
        wake,
        update_wake,
        updating: AtomicBool::new(false),
    });
    let builder = tauri::Builder::default();
    // Windows and Linux start a new process for each lanroam: link; this hands it to the running app. It must come first.
    #[cfg(any(windows, target_os = "linux"))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| show_main(app)));
    builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec![HIDDEN_ARG])))
        .manage(state.clone())
        .invoke_handler(tauri::generate_handler![
            commands::get_state,
            commands::sign_in,
            commands::cancel_sign_in,
            commands::confirm_sign_in,
            commands::decline_sign_in,
            commands::reopen_browser,
            commands::sign_in_again,
            commands::connect,
            commands::disconnect,
            commands::sign_out,
            commands::set_mode,
            commands::get_settings,
            commands::set_launch_at_login,
            commands::set_auto_update,
            commands::set_release_candidates,
            commands::check_update,
            commands::install_update,
            commands::get_logs,
            commands::export_diag,
            commands::install_service,
            commands::set_admin_server,
            commands::take_page,
            commands::get_about,
            commands::open_link
        ])
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                api.prevent_close();
                let _ = w.hide();
                if w.label() == "main" {
                    set_dock(w.app_handle(), false);
                }
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Ok(dir) = handle.path().app_config_dir() {
                let path = dir.join("settings.json");
                *state.settings.lock().unwrap() = Settings::load(&path);
                let _ = state.settings_path.set(path);
            }
            let _ = state.app_version.set(handle.package_info().version.to_string());
            install::upgrade_service_after_update(&handle, &state);
            updater::start_auto_update_checks(&handle, &state, update_woken);
            if std::env::args().any(|a| a == HIDDEN_ARG) {
                set_dock(&handle, false);
            } else {
                show_main(&handle);
            }
            let link_handle = handle.clone();
            handle.deep_link().on_open_url(move |e| {
                if e.urls().iter().any(|u| signin::is_signed_in_link(u.as_str())) {
                    show_main(&link_handle);
                }
            });
            #[cfg(target_os = "linux")]
            let _ = handle.deep_link().register_all();
            #[cfg(windows)]
            if !lanroam_core::winsys::links_registered() {
                let _ = handle.deep_link().register_all();
            }
            let _ = handle.set_menu(tray::app_menu(&handle)?);
            handle.on_menu_event(|app, e| {
                if e.id().as_ref() == model::MENU_ABOUT || e.id().as_ref() == model::MENU_SETTINGS {
                    tray::on_menu(app, e.id().as_ref());
                }
            });
            let _ = handle.notification().request_permission();
            tray::setup_tray(app, state, woken)?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("run LANRoam");
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use lanroam_core::daemon::{
        AuthorizeRequest, CodeLogin, LocalIPv6, LogLine, NetworkInfo, RouteMode, RoutingUpdate, SignInPreview, Status,
    };

    type Hook = Box<dyn FnOnce() + Send>;
    pub(crate) type SetModeCall = (String, RoutingUpdate);

    #[derive(Default)]
    pub(crate) struct FakeDaemon {
        pub(crate) status: Mutex<Status>,
        pub(crate) set_mode_calls: Mutex<Vec<SetModeCall>>,
        pub(crate) declined: Mutex<Vec<String>>,
        pub(crate) authorized: Mutex<Vec<AuthorizeRequest>>,
        pub(crate) authorize_err: Mutex<Option<DaemonError>>,
        pub(crate) up_err: Mutex<Option<DaemonError>>,
        pub(crate) on_switch_after_disconnect: Mutex<Option<Hook>>,
        pub(crate) cancelled: Mutex<Vec<String>>,
        pub(crate) confirmed: Mutex<Vec<String>>,
        pub(crate) logged_out: Mutex<Vec<String>>,
        /// Fails the next logout.
        pub(crate) logout_err: Mutex<Option<DaemonError>>,
        pub(crate) confirm_err: Mutex<Option<DaemonError>>,
        during: Mutex<Option<(&'static str, Hook)>>,
    }

    impl FakeDaemon {
        pub(crate) fn with_networks(networks: Vec<NetworkInfo>) -> Arc<Self> {
            Arc::new(Self {
                status: Mutex::new(Status {
                    version: "1.0.2".into(),
                    networks,
                    ..Default::default()
                }),
                ..Default::default()
            })
        }

        /// Runs `f` inside the next call to `method`, as a click that lands while the daemon is working.
        pub(crate) fn during(&self, method: &'static str, f: impl FnOnce() + Send + 'static) {
            *self.during.lock().unwrap() = Some((method, Box::new(f)));
        }

        fn called(&self, method: &str) {
            let hook = self.during.lock().unwrap().take_if(|(m, _)| *m == method);
            if let Some((_, f)) = hook {
                f();
            }
        }

        pub(crate) fn set_connected(&self, id: Option<&str>) {
            let mut st = self.status.lock().unwrap();
            for n in &mut st.networks {
                n.connected = Some(n.network_id.as_str()) == id;
            }
        }
    }

    impl Daemon for FakeDaemon {
        fn status(&self) -> Result<Status, DaemonError> {
            Ok(self.status.lock().unwrap().clone())
        }
        fn check_update(&self) -> Result<Status, DaemonError> {
            self.status()
        }
        fn up(&self, network: &str) -> Result<NetworkInfo, DaemonError> {
            if let Some(err) = self.up_err.lock().unwrap().take() {
                return Err(err);
            }
            let already = self
                .status
                .lock()
                .unwrap()
                .networks
                .iter()
                .any(|n| n.network_id == network && n.connected);
            if !already {
                self.set_connected(None);
                if let Some(hook) = self.on_switch_after_disconnect.lock().unwrap().take() {
                    hook();
                }
                self.set_connected(Some(network));
            }
            let st = self.status.lock().unwrap();
            st.networks
                .iter()
                .find(|n| n.network_id == network)
                .cloned()
                .ok_or_else(|| DaemonError::Api {
                    status: 404,
                    message: "not found".into(),
                })
        }
        fn down(&self) -> Result<(), DaemonError> {
            self.set_connected(None);
            Ok(())
        }
        fn logout(&self, network: &str) -> Result<(), DaemonError> {
            self.logged_out.lock().unwrap().push(network.into());
            self.logout_err.lock().unwrap().take().map_or(Ok(()), Err)
        }
        fn set_mode(&self, network: &str, update: &RoutingUpdate) -> Result<NetworkInfo, DaemonError> {
            self.set_mode_calls.lock().unwrap().push((network.into(), update.clone()));
            Ok(NetworkInfo {
                network_id: network.into(),
                mode: update.mode,
                routes: update.routes.clone(),
                local_ipv6: update.local_ipv6.unwrap_or(LocalIPv6::Block),
                block_reconnecting: update.block_reconnecting.unwrap_or(false),
                ..Default::default()
            })
        }
        fn diag(&self) -> Result<String, DaemonError> {
            Ok("{}".into())
        }
        fn logs(&self) -> Result<Vec<LogLine>, DaemonError> {
            Ok(vec![])
        }
        fn authorize(&self, req: &AuthorizeRequest) -> Result<String, DaemonError> {
            if let Some(err) = self.authorize_err.lock().unwrap().clone() {
                return Err(err);
            }
            self.authorized.lock().unwrap().push(req.clone());
            self.called("authorize");
            Ok("https://admin.example/oauth/authorize?x=1".into())
        }
        fn login_code(&self, _: &CodeLogin) -> Result<SignInPreview, DaemonError> {
            self.called("login_code");
            Ok(SignInPreview {
                confirm_id: "cf_new".into(),
                ..Default::default()
            })
        }
        fn login_confirm(&self, confirm_id: &str) -> Result<NetworkInfo, DaemonError> {
            self.confirmed.lock().unwrap().push(confirm_id.into());
            self.called("login_confirm");
            if let Some(e) = self.confirm_err.lock().unwrap().take() {
                return Err(e);
            }
            Ok(net_info("joined", "Joined", false, ""))
        }
        fn login_cancel(&self, nonce: &str) -> Result<(), DaemonError> {
            self.cancelled.lock().unwrap().push(nonce.into());
            Ok(())
        }
        fn login_decline(&self, confirm_id: &str) -> Result<(), DaemonError> {
            self.declined.lock().unwrap().push(confirm_id.into());
            Ok(())
        }
        fn set_server(&self, _: &str) -> Result<(), DaemonError> {
            Ok(())
        }
    }

    pub(crate) fn test_state(daemon: Arc<FakeDaemon>) -> Arc<AppState> {
        let (wake, _woken) = std::sync::mpsc::channel();
        let (update_wake, _update_woken) = std::sync::mpsc::channel();
        Arc::new(AppState {
            daemon,
            socket: "/tmp/test.sock".into(),
            shared: Mutex::new(Shared {
                signin: SignIn::default(),
                session_signed_in: false,
                suppress_next_disconnect_notice: false,
                app_update: None,
                want_page: None,
                pending: PendingConnects::default(),
            }),
            installer: Mutex::new(Installer(InstallView::Idle)),
            settings: Mutex::new(Settings::default()),
            settings_path: OnceLock::new(),
            app_version: OnceLock::new(),
            wake,
            update_wake,
            updating: AtomicBool::new(false),
        })
    }

    pub(crate) fn net_info(id: &str, name: &str, connected: bool, lan_ipv4: &str) -> NetworkInfo {
        NetworkInfo {
            network_id: id.into(),
            network: name.into(),
            connected,
            lan_ipv4: lan_ipv4.into(),
            mode: RouteMode::Full,
            ..Default::default()
        }
    }

    fn note_titles(notes: Vec<notify::Note>) -> Vec<String> {
        notes.into_iter().map(|n| n.title).collect()
    }

    #[test]
    fn switching_networks_with_intermediate_disconnect_does_not_alert_connection_lost() {
        let daemon = FakeDaemon::with_networks(vec![
            net_info("a", "Home LAN", true, "192.168.1.84"),
            net_info("b", "Office", false, "10.0.2.15"),
        ]);
        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        *daemon.on_switch_after_disconnect.lock().unwrap() = Some(Box::new(move || {
            mid_tx.send(()).unwrap();
            resume_rx.recv().unwrap();
        }));
        let st = test_state(daemon.clone());
        let prev = st.view();

        let st_bg = st.clone();
        let handle = std::thread::spawn(move || st_bg.up("b").unwrap());
        mid_rx.recv().unwrap();

        let mid = st.view();
        assert_eq!(note_titles(st.notifications(&prev, &mid)), ["Disconnected from Home LAN"]);

        resume_tx.send(()).unwrap();
        handle.join().unwrap();

        let after = st.view();
        assert_eq!(note_titles(st.notifications(&mid, &after)), ["Connected to Office"]);

        daemon.set_connected(None);
        let lost = st.view();
        assert_eq!(note_titles(st.notifications(&after, &lost)), ["Connection to Office lost"]);
    }

    #[test]
    fn switching_networks_without_intermediate_poll_emits_connected_and_clears_deliberate_flag() {
        let daemon = FakeDaemon::with_networks(vec![
            net_info("a", "Home LAN", true, "192.168.1.84"),
            net_info("b", "Office", false, "10.0.2.15"),
        ]);
        let st = test_state(daemon.clone());
        let prev = st.view();

        st.up("b").unwrap();
        let after = st.view();
        assert_eq!(note_titles(st.notifications(&prev, &after)), ["Connected to Office"]);

        daemon.set_connected(None);
        let lost = st.view();
        assert_eq!(note_titles(st.notifications(&after, &lost)), ["Connection to Office lost"]);
    }

    #[test]
    fn clicking_the_already_connected_network_does_not_mask_a_later_connection_loss() {
        let daemon = FakeDaemon::with_networks(vec![net_info("a", "Home LAN", true, "192.168.1.84")]);
        let st = test_state(daemon.clone());
        let prev = st.view();

        st.up("a").unwrap();
        let same = st.view();
        assert!(st.notifications(&prev, &same).is_empty());

        daemon.set_connected(None);
        let lost = st.view();
        assert_eq!(note_titles(st.notifications(&same, &lost)), ["Connection to Home LAN lost"]);
    }

    #[test]
    fn failed_switch_leaving_previous_network_connected_does_not_mask_later_connection_loss() {
        let daemon = FakeDaemon::with_networks(vec![
            net_info("a", "Home LAN", true, "192.168.1.84"),
            net_info("b", "Office", false, "10.0.2.15"),
        ]);
        *daemon.up_err.lock().unwrap() = Some(DaemonError::Api {
            status: 502,
            message: "bridge unreachable".into(),
        });
        let st = test_state(daemon.clone());
        let prev = st.view();

        assert!(st.up("b").is_err());
        let still = st.view();
        assert!(st.notifications(&prev, &still).is_empty());

        daemon.set_connected(None);
        let lost = st.view();
        assert_eq!(note_titles(st.notifications(&still, &lost)), ["Connection to Home LAN lost"]);
    }

    #[test]
    fn only_web_addresses_are_opened() {
        for ok in ["https://admin.example/x?y=1", "http://127.0.0.1:8080/", "HTTPS://admin.example/"] {
            assert!(web_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "smb://host/share",
            "lanroam://signed-in",
            "ms-settings:",
            "C:\\Windows\\System32\\calc.exe",
            "/usr/bin/true",
            "--help",
            "https:",
            "",
        ] {
            assert!(web_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn view_is_side_effect_free_and_cache_admin_url_persists_explicitly() {
        let daemon = FakeDaemon::with_networks(vec![net_info("a", "Home LAN", true, "192.168.1.84")]);
        daemon.status.lock().unwrap().server = "https://admin.example.net".into();
        let st = test_state(daemon);
        let dir = std::env::temp_dir().join(format!("lrview{}", lanroam_core::pkce::random_token(6).replace(['-', '_'], "x")));
        let path = dir.join("settings.json");
        st.settings_path.set(path.clone()).unwrap();

        let v = st.view();
        assert_eq!(v.admin_url, "https://admin.example.net");
        let wrote_on_view = path.exists();
        let cached_on_view = st.settings.lock().unwrap().admin_url.clone();

        st.cache_admin_url(&v.admin_url);
        let saved = Settings::load(&path).admin_url;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(!wrote_on_view, "view() must not write settings.json to disk");
        assert_eq!(cached_on_view, None, "view() must not mutate settings in memory");
        assert_eq!(saved.as_deref(), Some("https://admin.example.net"));
    }
}
