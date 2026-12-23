use lanroam_core::daemon::{Daemon, DaemonError, LogLine, SocketDaemon};
use lanroam_core::install::{self, InstallView, Installer};
#[cfg(not(windows))]
use lanroam_core::install::{Os, Plan};
use lanroam_core::model::{self, Frame, MenuItem, Pending, SignInView, TrayIcon, ViewState};
use lanroam_core::settings::Settings;
use lanroam_core::{notify, signin};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::menu::{CheckMenuItem, Menu, MenuItem as NativeItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as _};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;
use tauri_plugin_updater::UpdaterExt;

const SIGN_IN_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Passed by the login item so a background start shows no window or Dock icon.
const HIDDEN_ARG: &str = "--hidden";
const RELEASES_URL: &str = "https://github.com/applied-chaos/lanroam/releases/latest";

#[derive(Clone)]
enum Phase {
    Idle,
    Waiting {
        url: String,
        deadline: Instant,
        cancel: Arc<AtomicBool>,
    },
    /// The sign-in joined a Network; the Device is stored only once the person confirms it.
    Confirm {
        confirm_id: String,
        network: String,
        account: String,
    },
    Failed(String),
}

struct Shared {
    phase: Phase,
    session_signed_in: bool,
    /// The person chose Disconnect since the last notification check.
    user_disconnect: bool,
    /// Version of an app update the updater found.
    app_update: Option<String>,
    /// Page the tray asked the window to show.
    want_page: Option<&'static str>,
    pending: Pending,
}

struct AppState {
    daemon: Arc<dyn Daemon>,
    socket: String,
    shared: Mutex<Shared>,
    installer: Mutex<Installer>,
    settings: Mutex<Settings>,
    settings_path: OnceLock<PathBuf>,
    app_version: OnceLock<String>,
    /// Redraws the tray now instead of at its next poll.
    wake: Sender<()>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl AppState {
    fn view(&self) -> ViewState {
        // Pending is read before the status, so a connect returning in between cannot flash "disconnected".
        let (phase, session, pending) = {
            let s = self.shared.lock().unwrap();
            (s.phase.clone(), s.session_signed_in, s.pending.clone())
        };
        let signin = match phase {
            Phase::Idle => SignInView::Idle,
            Phase::Waiting { deadline, .. } => SignInView::Waiting {
                expires_in: deadline.saturating_duration_since(Instant::now()).as_secs(),
            },
            Phase::Confirm { network, account, .. } => SignInView::Confirm { network, account },
            Phase::Failed(m) => SignInView::Failed { message: m },
        };
        let mut v = ViewState {
            socket: self.socket.clone(),
            install: self.installer.lock().unwrap().0.clone(),
            ..ViewState::from_status(self.daemon.status(), signin, session)
                .with_app_version(self.app_version.get().map_or("", String::as_str))
                .with_pending(&pending)
        };
        let cached = self.settings.lock().unwrap().admin_url.clone();
        if v.admin_url.is_empty() {
            v.admin_url = cached.unwrap_or_else(|| install::admin_url(std::env::var("LANROAM_SERVER").ok().as_deref()));
        } else if cached.as_deref() != Some(&v.admin_url) {
            let url = v.admin_url.clone();
            let _ = self.save_settings(|s| s.admin_url = Some(url));
        }
        v
    }

    fn wake(&self) {
        let _ = self.wake.send(());
    }

    fn up(&self, network: &str) -> Result<(), DaemonError> {
        struct Done<'a>(&'a AppState, &'a str);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.shared.lock().unwrap().pending.end(self.1);
                self.0.wake();
            }
        }
        self.shared.lock().unwrap().pending.begin(network);
        self.wake();
        let _done = Done(self, network);
        self.daemon.up(network).map(|_| ())
    }

    fn down(&self) -> Result<(), DaemonError> {
        {
            let mut s = self.shared.lock().unwrap();
            s.user_disconnect = true;
            s.pending.clear();
        }
        let r = self.daemon.down();
        self.wake();
        r
    }

    fn save_settings(&self, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
        let mut s = self.settings.lock().unwrap();
        f(&mut s);
        match self.settings_path.get() {
            Some(p) => s.save(p).map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }
}

fn os_name() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        o => o,
    }
}

fn open(app: &AppHandle, url: &str) {
    let _ = app.opener().open_url(url, None::<&str>);
}

fn start_sign_in(app: &AppHandle, st: &Arc<AppState>) -> Result<(), String> {
    if matches!(st.shared.lock().unwrap().phase, Phase::Waiting { .. }) {
        return Ok(());
    }
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let pending = signin::begin(st.daemon.as_ref(), &host, os_name()).map_err(|e| e.to_string())?;
    let cancel = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + SIGN_IN_WINDOW;
    open(app, &pending.url);
    st.shared.lock().unwrap().phase = Phase::Waiting {
        url: pending.url.clone(),
        deadline,
        cancel: cancel.clone(),
    };
    let st = st.clone();
    std::thread::spawn(move || {
        let r = pending.complete(st.daemon.as_ref(), deadline, &cancel);
        let mut s = st.shared.lock().unwrap();
        s.phase = match r {
            Ok(p) => Phase::Confirm {
                confirm_id: p.confirm_id,
                network: p.network,
                account: p.account,
            },
            Err(signin::SignInError::Browser(lanroam_core::loopback::Error::Cancelled)) => Phase::Idle,
            Err(e) => Phase::Failed(e.to_string()),
        };
    });
    Ok(())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tauri::async_runtime::spawn_blocking(f).await.expect("task panicked")
}

fn daemon_err(e: DaemonError) -> String {
    e.to_string()
}

#[cfg(windows)]
const DAEMON_EXE: &str = "lanroamd.exe";
#[cfg(not(windows))]
const DAEMON_EXE: &str = "lanroamd";

#[cfg(windows)]
fn elevated_install(bundle: Option<PathBuf>) -> Result<(), String> {
    let exe = bundle.ok_or("this build does not include the service")?.join(DAEMON_EXE);
    let exe = exe.to_str().ok_or("the app path is not valid text")?;
    let user = lanroam_core::winsys::current_user().map_err(|e| e.to_string())?;
    let args = install::windows_args(&user).map_err(|e| e.to_string())?;
    install::windows_outcome(lanroam_core::winsys::run_elevated(exe, &args))
}

#[cfg(not(windows))]
fn elevated_install(bundle: Option<PathBuf>) -> Result<(), String> {
    const OS: Os = if cfg!(target_os = "macos") { Os::MacOs } else { Os::Linux };
    let user = std::process::Command::new("id").arg("-un").output().map_err(|e| e.to_string())?;
    let user = String::from_utf8_lossy(&user.stdout).trim().to_string();
    let script = install::script(&Plan {
        os: OS,
        bundle: bundle.as_deref(),
        user: &user,
    })
    .map_err(|e| e.to_string())?;
    let (prog, args) = install::elevate(OS, &script);
    let out = std::process::Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("could not run {prog}: {e}"))?;
    install::outcome(OS, out.status.code(), &String::from_utf8_lossy(&out.stderr))
}

fn run_install(st: &AppState, bundle: Option<PathBuf>) -> Result<(), String> {
    elevated_install(bundle)?;
    // Keep the progress view up until the new daemon answers, so the window does not flash "not running".
    let mut v = st.view();
    for _ in 0..30 {
        if !matches!(v.daemon, model::DaemonState::NotInstalled | model::DaemonState::NotRunning) && !v.service_outdated {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
        v = st.view();
    }
    if v.service_outdated {
        return Err(format!(
            "The service still reports version {}. Check again, or see Diagnostics.",
            v.version
        ));
    }
    Err("The service was installed but did not start. Check again, or see Diagnostics.".into())
}

#[tauri::command]
fn install_service(app: AppHandle, st: State<'_, Arc<AppState>>) {
    start_install(&app, st.inner());
}

fn start_install(app: &AppHandle, st: &Arc<AppState>) {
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

#[tauri::command]
async fn get_state(st: State<'_, Arc<AppState>>) -> Result<ViewState, String> {
    let st = st.inner().clone();
    Ok(blocking(move || st.view()).await)
}

#[tauri::command]
async fn sign_in(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || start_sign_in(&app, &st)).await
}

#[tauri::command]
fn cancel_sign_in(st: State<'_, Arc<AppState>>) {
    if let Phase::Waiting { cancel, .. } = &st.shared.lock().unwrap().phase {
        cancel.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
async fn confirm_sign_in(st: State<'_, Arc<AppState>>) -> Result<(), String> {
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
async fn decline_sign_in(st: State<'_, Arc<AppState>>) -> Result<(), String> {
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
fn reopen_browser(app: AppHandle, st: State<'_, Arc<AppState>>) {
    let url = match &st.shared.lock().unwrap().phase {
        Phase::Waiting { url, .. } => Some(url.clone()),
        _ => None,
    };
    if let Some(u) = url {
        open(&app, &u);
    }
}

#[tauri::command]
async fn connect(network: String, st: State<'_, Arc<AppState>>) -> Result<(), String> {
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
async fn disconnect(st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || st.down().map_err(daemon_err)).await
}

fn current_network(st: &AppState) -> Result<String, String> {
    let v = st.view();
    v.connected()
        .or(v.networks.first())
        .map(|n| n.id.clone())
        .ok_or_else(|| "no network to change".to_string())
}

#[tauri::command]
async fn set_mode(mode: String, routes: Vec<String>, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || {
        let id = current_network(&st)?;
        st.daemon.set_mode(&id, &mode, &routes).map(|_| ()).map_err(daemon_err)
    })
    .await
}

#[derive(Serialize)]
struct SettingsView {
    launch_at_login: bool,
    auto_update_check: bool,
    last_checked: Option<u64>,
    version: String,
    app_update: Option<String>,
}

#[tauri::command]
async fn set_admin_server(url: String, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || st.daemon.set_server(url.trim()).map_err(daemon_err)).await
}

#[tauri::command]
fn get_settings(app: AppHandle, st: State<'_, Arc<AppState>>) -> SettingsView {
    let launch_at_login = app.autolaunch().is_enabled().unwrap_or(false);
    let s = st.settings.lock().unwrap().clone();
    SettingsView {
        launch_at_login,
        auto_update_check: s.auto_update_check,
        last_checked: s.last_checked,
        version: app.package_info().version.to_string(),
        app_update: st.shared.lock().unwrap().app_update.clone(),
    }
}

#[tauri::command]
fn set_launch_at_login(enabled: bool, app: AppHandle) -> Result<(), String> {
    let l = app.autolaunch();
    (if enabled { l.enable() } else { l.disable() }).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_auto_update(enabled: bool, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    st.save_settings(|s| s.auto_update_check = enabled)
}

/// The Tauri updater can replace a macOS app bundle. Linux installs come from deb and rpm packages, so
/// there Admin's "update available" flag stands in and installing opens the releases page.
async fn find_update(app: &AppHandle, st: &Arc<AppState>) -> Result<Option<String>, String> {
    let found = if cfg!(target_os = "macos") {
        let u = updater(app, st).await?.check().await.map_err(|e| e.to_string())?;
        u.map(|u| u.version)
    } else {
        let st = st.clone();
        let v = blocking(move || st.view()).await;
        (v.update != model::Update::None).then(|| "newer".to_string())
    };
    st.shared.lock().unwrap().app_update = found.clone();
    let _ = st.save_settings(|s| s.last_checked = Some(now()));
    Ok(found)
}

#[tauri::command]
async fn check_update(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<Option<String>, String> {
    find_update(&app, st.inner()).await
}

#[tauri::command]
async fn install_update(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<(), String> {
    install(&app, st.inner()).await
}

/// The updater for the release Admin recommends, else the configured "latest" endpoint.
async fn updater(app: &AppHandle, st: &Arc<AppState>) -> Result<tauri_plugin_updater::Updater, String> {
    let st = st.clone();
    let recommended = blocking(move || st.daemon.status().map(|s| s.recommended_version).unwrap_or_default()).await;
    match model::update_manifest_url(&recommended) {
        Some(url) => {
            let url = tauri::Url::parse(&url).map_err(|e| e.to_string())?;
            app.updater_builder()
                .endpoints(vec![url])
                .map_err(|e| e.to_string())?
                .build()
                .map_err(|e| e.to_string())
        }
        None => app.updater().map_err(|e| e.to_string()),
    }
}

async fn install(app: &AppHandle, st: &Arc<AppState>) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        if let Some(u) = updater(app, st).await?.check().await.map_err(|e| e.to_string())? {
            u.download_and_install(|_, _| {}, || {}).await.map_err(|e| e.to_string())?;
            app.restart();
        }
    } else {
        open(app, RELEASES_URL);
    }
    Ok(())
}

#[tauri::command]
async fn get_logs(st: State<'_, Arc<AppState>>) -> Result<Vec<LogLine>, String> {
    let st = st.inner().clone();
    blocking(move || st.daemon.logs().map_err(daemon_err)).await
}

/// Writes the daemon's redacted support bundle and its recent log lines to Downloads and returns the path.
#[tauri::command]
async fn export_diag(app: AppHandle, st: State<'_, Arc<AppState>>) -> Result<String, String> {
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
fn take_page(st: State<'_, Arc<AppState>>) -> Option<&'static str> {
    st.shared.lock().unwrap().want_page.take()
}

const LINKS: [&str; 4] = [
    "https://appliedentropy.dev",
    "https://github.com/applied-chaos/lanroam",
    "https://github.com/applied-chaos/lanroam/blob/main/LICENSE",
    RELEASES_URL,
];

#[tauri::command]
fn open_link(url: String, app: AppHandle) {
    if LINKS.contains(&url.as_str()) {
        open(&app, &url);
    }
}

#[derive(Serialize)]
struct About {
    version: String,
}

#[tauri::command]
fn get_about(app: AppHandle) -> About {
    About {
        version: app.package_info().version.to_string(),
    }
}

#[tauri::command]
async fn sign_out(st: State<'_, Arc<AppState>>) -> Result<(), String> {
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

/// An app update replaces only the app; the root-owned service it installed keeps the old build until reinstalled.
fn upgrade_service_after_update(app: &AppHandle, st: &Arc<AppState>) {
    let (app, st) = (app.clone(), st.clone());
    std::thread::spawn(move || {
        for _ in 0..30 {
            let v = st.view();
            if v.daemon == model::DaemonState::Ok {
                let tried = st.settings.lock().unwrap().service_upgrade_tried.clone();
                if install::auto_upgrade(v.service_outdated, &v.app_version, tried.as_deref()) {
                    let _ = st.save_settings(|s| s.service_upgrade_tried = Some(v.app_version.clone()));
                    start_install(&app, &st);
                }
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

fn build_menu(app: &AppHandle, items: &[MenuItem]) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::new(app)?;
    for i in items {
        match i {
            MenuItem::Separator => menu.append(&PredefinedMenuItem::separator(app)?)?,
            MenuItem::Head(t) | MenuItem::Text(t) => menu.append(&NativeItem::new(app, t, false, None::<&str>)?)?,
            MenuItem::Action {
                id,
                text,
                enabled,
                checked: Some(c),
            } => menu.append(&CheckMenuItem::with_id(app, id, text, *enabled, *c, None::<&str>)?)?,
            MenuItem::Action {
                id,
                text,
                enabled,
                checked: None,
            } => {
                let key = match id.as_str() {
                    model::MENU_SETTINGS => Some("CmdOrCtrl+,"),
                    model::MENU_QUIT => Some("CmdOrCtrl+Q"),
                    _ => None,
                };
                menu.append(&NativeItem::with_id(app, id, text, *enabled, key)?)?
            }
        }
    }
    Ok(menu)
}

/// Whether the tray sits on a light background and needs a dark icon. macOS tints one dark image itself.
fn dark_tray_icon() -> bool {
    #[cfg(windows)]
    return lanroam_core::winsys::taskbar_is_light();
    #[cfg(not(windows))]
    cfg!(target_os = "macos")
}

fn tray_image(icon: TrayIcon, dark: bool) -> tauri::Result<tauri::image::Image<'static>> {
    let bytes: &[u8] = match (dark, icon) {
        (true, TrayIcon::Connected) => include_bytes!("../icons/tray.png"),
        (true, TrayIcon::Disconnected) => include_bytes!("../icons/tray-off.png"),
        (false, TrayIcon::Connected) => include_bytes!("../icons/tray-light.png"),
        (false, TrayIcon::Disconnected) => include_bytes!("../icons/tray-light-off.png"),
        (true, TrayIcon::Connecting(Frame::Roof)) => include_bytes!("../icons/tray-connecting-1.png"),
        (true, TrayIcon::Connecting(Frame::Walls)) => include_bytes!("../icons/tray-connecting-2.png"),
        (true, TrayIcon::Connecting(Frame::Net)) => include_bytes!("../icons/tray-connecting-3.png"),
        (false, TrayIcon::Connecting(Frame::Roof)) => include_bytes!("../icons/tray-light-connecting-1.png"),
        (false, TrayIcon::Connecting(Frame::Walls)) => include_bytes!("../icons/tray-light-connecting-2.png"),
        (false, TrayIcon::Connecting(Frame::Net)) => include_bytes!("../icons/tray-light-connecting-3.png"),
    };
    tauri::image::Image::from_bytes(bytes)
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

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        set_dock(app, true);
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn show_about(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("about") {
        let _ = w.set_focus();
        return;
    }
    let _ = WebviewWindowBuilder::new(app, "about", WebviewUrl::App("about.html".into()))
        .title("About LANRoam")
        .inner_size(320.0, 400.0)
        .resizable(false)
        .minimizable(false)
        .build();
}

fn show_settings(app: &AppHandle) {
    app.state::<Arc<AppState>>().shared.lock().unwrap().want_page = Some("settings");
    show_main(app);
}

fn app_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let about = NativeItem::with_id(app, "about", "About LANRoam", true, None::<&str>)?;
    let settings = NativeItem::with_id(app, model::MENU_SETTINGS, "Settings…", true, Some("CmdOrCtrl+,"))?;
    let lanroam = Submenu::with_items(
        app,
        "LANRoam",
        true,
        &[
            &about,
            &settings,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::quit(app, None)?,
        ],
    )?;
    let edit = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    Menu::with_items(app, &[&lanroam, &edit])
}

fn on_menu(app: &AppHandle, id: &str) {
    let st = app.state::<Arc<AppState>>().inner().clone();
    let app = app.clone();
    let id = id.to_string();
    std::thread::spawn(move || match id.as_str() {
        model::MENU_OPEN => show_main(&app),
        model::MENU_SETTINGS => show_settings(&app),
        "about" => show_about(&app),
        model::MENU_QUIT => app.exit(0),
        model::MENU_SIGN_IN | model::MENU_JOIN => {
            show_main(&app);
            if let Err(e) = start_sign_in(&app, &st) {
                st.shared.lock().unwrap().phase = Phase::Failed(e);
            }
        }
        model::MENU_DISCONNECT => {
            let _ = st.down();
        }
        model::MENU_UPDATE => {
            if let Err(e) = tauri::async_runtime::block_on(install(&app, &st)) {
                eprintln!("update: {e}");
                open(&app, RELEASES_URL);
            }
        }
        other => {
            if let Some(n) = other.strip_prefix(model::MENU_NETWORK_PREFIX) {
                if let Err(e) = st.up(n) {
                    show_main(&app);
                    eprintln!("connect: {e}");
                }
            }
        }
    });
}

pub fn run() {
    let daemon = SocketDaemon::system();
    let (wake, woken): (Sender<()>, Receiver<()>) = std::sync::mpsc::channel();
    let state = Arc::new(AppState {
        socket: daemon.socket.to_string_lossy().into_owned(),
        daemon: Arc::new(daemon),
        shared: Mutex::new(Shared {
            phase: Phase::Idle,
            session_signed_in: false,
            user_disconnect: false,
            app_update: None,
            want_page: None,
            pending: Pending::default(),
        }),
        installer: Mutex::new(Installer(InstallView::Idle)),
        settings: Mutex::new(Settings::default()),
        settings_path: OnceLock::new(),
        app_version: OnceLock::new(),
        wake,
    });
    let builder = tauri::Builder::default();
    // Windows starts a new process for each lanroam: link; this hands it to the running app. It must come first.
    #[cfg(windows)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| show_main(app)));
    builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec![HIDDEN_ARG])))
        .manage(state.clone())
        .invoke_handler(tauri::generate_handler![
            get_state,
            sign_in,
            cancel_sign_in,
            confirm_sign_in,
            decline_sign_in,
            reopen_browser,
            connect,
            disconnect,
            sign_out,
            set_mode,
            get_settings,
            set_launch_at_login,
            set_auto_update,
            check_update,
            install_update,
            get_logs,
            export_diag,
            install_service,
            set_admin_server,
            take_page,
            get_about,
            open_link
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
            upgrade_service_after_update(&handle, &state);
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
            let _ = handle.set_menu(app_menu(&handle)?);
            handle.on_menu_event(|app, e| {
                if e.id().as_ref() == "about" || e.id().as_ref() == model::MENU_SETTINGS {
                    on_menu(app, e.id().as_ref());
                }
            });
            let _ = handle.notification().request_permission();
            let first = model::tray_menu(&state.view());
            // macOS wants a template image so the menu bar tints it for light and dark.
            let mut dark = dark_tray_icon();
            let image = tray_image(model::tray_icon(&state.view()), dark)?;
            #[cfg(windows)]
            {
                let st = state.clone();
                lanroam_core::winsys::watch_theme(move || st.wake());
            }
            let builder = TrayIconBuilder::with_id("main");
            // macOS wants a template image so the menu bar tints it for light and dark.
            let builder = if cfg!(target_os = "macos") {
                builder.icon_templated(image)
            } else {
                builder.icon(image)
            };
            let tray = builder
                .menu(&build_menu(&handle, &first)?)
                .on_menu_event(|app, e| on_menu(app, e.id().as_ref()))
                .build(app)?;
            let st = state.clone();
            let h2 = handle.clone();
            std::thread::spawn(move || {
                let mut shown = first;
                let mut prev = st.view();
                let mut shown_icon = model::tray_icon(&prev);
                loop {
                    let _ = woken.recv_timeout(shown_icon.poll_interval());
                    while woken.try_recv().is_ok() {}
                    let view = st.view();
                    let user = {
                        let mut sh = st.shared.lock().unwrap();
                        let flag = sh.user_disconnect;
                        if view.connected().is_none() {
                            sh.user_disconnect = false;
                        }
                        flag
                    };
                    for n in notify::changes(&prev, &view, user) {
                        let mut b = h2.notification().builder().title(n.title);
                        if let Some(body) = n.body {
                            b = b.body(body);
                        }
                        let _ = b.show();
                    }
                    prev = view;
                    let icon = shown_icon.then(model::tray_icon(&prev));
                    let now_dark = dark_tray_icon();
                    if icon != shown_icon || now_dark != dark {
                        if let Ok(img) = tray_image(icon, now_dark) {
                            let _ = if cfg!(target_os = "macos") {
                                tray.set_icon_templated(Some(img))
                            } else {
                                tray.set_icon(Some(img))
                            };
                            shown_icon = icon;
                            dark = now_dark;
                        }
                    }
                    let next = model::tray_menu(&prev);
                    if next != shown {
                        if let Ok(m) = build_menu(&handle, &next) {
                            let _ = tray.set_menu(Some(m));
                            shown = next;
                        }
                    }
                }
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("run LANRoam");
}
