use lanroam_core::daemon::{Daemon, DaemonError, SocketDaemon};
use lanroam_core::model::{self, MenuItem, SignInView, ViewState};
use lanroam_core::signin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::menu::{CheckMenuItem, Menu, MenuItem as NativeItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, State, WindowEvent};
use tauri_plugin_opener::OpenerExt;

const SIGN_IN_WINDOW: Duration = Duration::from_secs(5 * 60);
const RELEASES_URL: &str = "https://github.com/applied-chaos/lanroam/releases/latest";

#[derive(Clone)]
enum Phase {
    Idle,
    Waiting {
        url: String,
        deadline: Instant,
        cancel: Arc<AtomicBool>,
    },
    Failed(String),
}

struct Shared {
    phase: Phase,
    session_signed_in: bool,
}

struct AppState {
    daemon: Arc<dyn Daemon>,
    shared: Mutex<Shared>,
}

impl AppState {
    fn view(&self) -> ViewState {
        let (phase, session) = {
            let s = self.shared.lock().unwrap();
            (s.phase.clone(), s.session_signed_in)
        };
        let signin = match phase {
            Phase::Idle => SignInView::Idle,
            Phase::Waiting { deadline, .. } => SignInView::Waiting {
                expires_in: deadline.saturating_duration_since(Instant::now()).as_secs(),
            },
            Phase::Failed(m) => SignInView::Failed { message: m },
        };
        ViewState::from_status(self.daemon.status(), signin, session)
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
            Ok(_) => {
                s.session_signed_in = true;
                Phase::Idle
            }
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
    blocking(move || st.daemon.up(&network).map(|_| ()).map_err(daemon_err)).await
}

#[tauri::command]
async fn disconnect(st: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = st.inner().clone();
    blocking(move || st.daemon.down().map_err(daemon_err)).await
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
            } => menu.append(&NativeItem::with_id(app, id, text, *enabled, None::<&str>)?)?,
        }
    }
    Ok(menu)
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn on_menu(app: &AppHandle, id: &str) {
    let st = app.state::<Arc<AppState>>().inner().clone();
    let app = app.clone();
    let id = id.to_string();
    std::thread::spawn(move || match id.as_str() {
        model::MENU_OPEN => show_main(&app),
        model::MENU_QUIT => app.exit(0),
        model::MENU_SIGN_IN | model::MENU_JOIN => {
            show_main(&app);
            if let Err(e) = start_sign_in(&app, &st) {
                st.shared.lock().unwrap().phase = Phase::Failed(e);
            }
        }
        model::MENU_DISCONNECT => {
            let _ = st.daemon.down();
        }
        model::MENU_UPDATE => open(&app, RELEASES_URL),
        other => {
            if let Some(n) = other.strip_prefix(model::MENU_NETWORK_PREFIX) {
                if let Err(e) = st.daemon.up(n) {
                    show_main(&app);
                    eprintln!("connect: {e}");
                }
            }
        }
    });
}

pub fn run() {
    let state = Arc::new(AppState {
        daemon: Arc::new(SocketDaemon::system()),
        shared: Mutex::new(Shared {
            phase: Phase::Idle,
            session_signed_in: false,
        }),
    });
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(state.clone())
        .invoke_handler(tauri::generate_handler![
            get_state,
            sign_in,
            cancel_sign_in,
            reopen_browser,
            connect,
            disconnect,
            sign_out
        ])
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                api.prevent_close();
                let _ = w.hide();
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            let first = model::tray_menu(&state.view());
            let builder = TrayIconBuilder::with_id("main");
            // macOS wants a monochrome template image; Linux panels get the full-colour icon.
            let builder = if cfg!(target_os = "macos") {
                builder.icon_templated(tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?)
            } else {
                builder.icon(tauri::image::Image::from_bytes(include_bytes!("../icons/128x128.png"))?)
            };
            let tray = builder
                .menu(&build_menu(&handle, &first)?)
                .on_menu_event(|app, e| on_menu(app, e.id().as_ref()))
                .build(app)?;
            let st = state.clone();
            std::thread::spawn(move || {
                let mut shown = first;
                loop {
                    std::thread::sleep(Duration::from_secs(2));
                    let next = model::tray_menu(&st.view());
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
