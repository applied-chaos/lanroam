use crate::{commands, open, show_about, show_main, show_settings, sign_in, updater, AppState};
use lanroam_core::model::{self, Frame, MenuItem, TrayIcon, ViewState};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem as NativeItem, MenuItemKind, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{App, AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;

/// A lone `&` in a menu marks a keyboard shortcut, and Account and Network names may hold one.
fn menu_text(t: &str) -> String {
    t.replace('&', "&&")
}

/// Linux notification servers may read the body as markup.
fn note_body(body: String) -> String {
    if cfg!(target_os = "linux") {
        body.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    } else {
        body
    }
}

fn native_item(app: &AppHandle, item: &MenuItem) -> tauri::Result<Box<dyn IsMenuItem<tauri::Wry>>> {
    Ok(match item {
        MenuItem::Separator => Box::new(PredefinedMenuItem::separator(app)?),
        MenuItem::Head(t) | MenuItem::Text(t) => Box::new(NativeItem::new(app, menu_text(t), false, None::<&str>)?),
        MenuItem::Action {
            id,
            text,
            enabled,
            checked: Some(c),
        } => Box::new(CheckMenuItem::with_id(app, id, menu_text(text), *enabled, *c, None::<&str>)?),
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
            Box::new(NativeItem::with_id(app, id, menu_text(text), *enabled, key)?)
        }
    })
}

fn build_menu(app: &AppHandle, items: &[MenuItem]) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::new(app)?;
    for i in items {
        menu.append(native_item(app, i)?.as_ref())?;
    }
    Ok(menu)
}

/// Changes the menu item by item, so that it stays open if the user has it open.
fn update_menu(app: &AppHandle, menu: &Menu<tauri::Wry>, shown: &[MenuItem], next: &[MenuItem]) -> tauri::Result<()> {
    let (start, end) = model::kept_items(shown, next);
    for _ in start..shown.len() - end {
        menu.remove_at(start)?;
    }
    for (i, item) in next.iter().enumerate().take(next.len() - end).skip(start) {
        menu.insert(native_item(app, item)?.as_ref(), i)?;
    }
    let was = |i: usize| match i {
        i if i < start => shown.get(i),
        i if i >= next.len() - end => shown.get(i + shown.len() - next.len()),
        _ => None,
    };
    for (i, (native, item)) in menu.items()?.iter().zip(next).enumerate() {
        let changed = was(i).is_some_and(|w| w != item);
        match (native, item) {
            (MenuItemKind::MenuItem(n), MenuItem::Head(t) | MenuItem::Text(t)) if changed => n.set_text(menu_text(t))?,
            (MenuItemKind::MenuItem(n), MenuItem::Action { text, enabled, .. }) if changed => {
                n.set_text(menu_text(text))?;
                n.set_enabled(*enabled)?;
            }
            (
                MenuItemKind::Check(n),
                MenuItem::Action {
                    text, enabled, checked, ..
                },
            ) => {
                if changed {
                    n.set_text(menu_text(text))?;
                    n.set_enabled(*enabled)?;
                }
                // A click ticks the item by itself, whether or not the network then connects.
                let want = checked.unwrap_or(false);
                if n.is_checked()? != want {
                    n.set_checked(want)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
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

fn update_app(app: &AppHandle, st: &Arc<AppState>) {
    if let Err(e) = tauri::async_runtime::block_on(updater::install_app_update(app, st)) {
        eprintln!("update: {e}");
        if let Err(e) = open(app, updater::RELEASES_URL) {
            eprintln!("releases page: {e}");
        }
    }
}

fn sign_in_again(app: &AppHandle, st: &AppState, network: &str) {
    if let Err(e) = commands::sign_in_url(st, network).and_then(|url| open(app, &url)) {
        show_main(app);
        eprintln!("sign in: {e}");
    }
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
            // The window shows the failure.
            let _ = sign_in::start(&app, &st);
        }
        model::MENU_DISCONNECT => {
            let _ = st.down();
        }
        model::MENU_UPDATE => update_app(&app, &st),
        model::MENU_DISCONNECT_UPDATE => match st.down() {
            Ok(()) => update_app(&app, &st),
            Err(e) => {
                show_main(&app);
                eprintln!("disconnect: {e}");
            }
        },
        other => {
            if let Some(n) = other.strip_prefix(model::MENU_SIGN_IN_AGAIN) {
                sign_in_again(&app, &st, n);
            }
            if let Some(n) = other.strip_prefix(model::MENU_DISCONNECT_SIGN_IN) {
                match st.down() {
                    Ok(()) => sign_in_again(&app, &st, n),
                    Err(e) => {
                        show_main(&app);
                        eprintln!("disconnect: {e}");
                    }
                }
            }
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
    // lanroamd may take a minute to answer, so the thread below asks it and this one only draws.
    let first = model::starting_tray_menu();
    let mut dark = dark_tray_icon();
    let mut shown_icon = TrayIcon::Disconnected;
    let image = tray_image(shown_icon, dark)?;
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
    let mut menu = build_menu(&handle, &first)?;
    let tray = builder
        .menu(&menu)
        .on_menu_event(|app, e| on_menu(app, e.id().as_ref()))
        .build(app)?;
    let st = state;
    let h2 = handle.clone();
    std::thread::spawn(move || {
        let mut shown = first;
        let mut prev: Option<ViewState> = None;
        loop {
            if prev.is_some() {
                let _ = woken.recv_timeout(shown_icon.poll_interval());
            }
            while woken.try_recv().is_ok() {}
            let view = st.view();
            if view.daemon == model::DaemonState::Ok {
                st.cache_admin_url(&view.admin_url);
            }
            for n in prev.iter().flat_map(|p| st.notifications(p, &view)) {
                let mut b = h2.notification().builder().title(n.title);
                if let Some(body) = n.body {
                    b = b.body(note_body(body));
                }
                let _ = b.show();
            }
            let icon = shown_icon.then(model::tray_icon(&view));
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
            let next = model::tray_menu(&view);
            prev = Some(view);
            if let Err(e) = update_menu(&handle, &menu, &shown, &next) {
                eprintln!("menu: {e}");
                let Ok(m) = build_menu(&handle, &next) else { continue };
                let _ = tray.set_menu(Some(m.clone()));
                menu = m;
            }
            shown = next;
        }
    });
    Ok(())
}
