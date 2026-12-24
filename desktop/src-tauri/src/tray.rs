//! System tray icon, native menus, and the background status poll loop.
use crate::{open, show_about, show_main, show_settings, start_sign_in, updater, AppState, Phase};
use lanroam_core::model::{self, Frame, MenuItem, TrayIcon};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use tauri::menu::{CheckMenuItem, Menu, MenuItem as NativeItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{App, AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;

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

pub(crate) fn app_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let about = NativeItem::with_id(app, model::MENU_ABOUT, "About LANRoam", true, None::<&str>)?;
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

pub(crate) fn on_menu(app: &AppHandle, id: &str) {
    let st = app.state::<Arc<AppState>>().inner().clone();
    let app = app.clone();
    let id = id.to_string();
    std::thread::spawn(move || match id.as_str() {
        model::MENU_OPEN => show_main(&app),
        model::MENU_SETTINGS => show_settings(&app),
        model::MENU_ABOUT => show_about(&app),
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
            if let Err(e) = tauri::async_runtime::block_on(updater::install_app_update(&app, &st)) {
                eprintln!("update: {e}");
                open(&app, updater::RELEASES_URL);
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

pub(crate) fn setup_tray(app: &mut App, state: Arc<AppState>, woken: Receiver<()>) -> tauri::Result<()> {
    let handle = app.handle().clone();
    let initial = state.view();
    if initial.daemon == model::DaemonState::Ok {
        state.cache_admin_url(&initial.admin_url);
    }
    let first = model::tray_menu(&initial);
    // macOS wants a template image so the menu bar tints it for light and dark.
    let mut dark = dark_tray_icon();
    let image = tray_image(model::tray_icon(&initial), dark)?;
    #[cfg(windows)]
    {
        let st = state.clone();
        lanroam_core::winsys::watch_theme(move || st.wake());
    }
    let builder = TrayIconBuilder::with_id("main");
    let builder = if cfg!(target_os = "macos") {
        builder.icon_templated(image)
    } else {
        builder.icon(image)
    };
    let tray = builder
        .menu(&build_menu(&handle, &first)?)
        .on_menu_event(|app, e| on_menu(app, e.id().as_ref()))
        .build(app)?;
    let st = state;
    let h2 = handle.clone();
    std::thread::spawn(move || {
        let mut shown = first;
        let mut prev = initial;
        let mut shown_icon = model::tray_icon(&prev);
        loop {
            let _ = woken.recv_timeout(shown_icon.poll_interval());
            while woken.try_recv().is_ok() {}
            let view = st.view();
            if view.daemon == model::DaemonState::Ok {
                st.cache_admin_url(&view.admin_url);
            }
            for n in st.notifications(&prev, &view) {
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
}
