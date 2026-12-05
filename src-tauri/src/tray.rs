use tauri::{
    image::Image,
    menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};
use touched_app_bridge::{
    navigation::{
        resolve_tray_action_url_for_origin, validate_tray_route_for_origin, NativeTheme,
    },
    node_config::is_same_node_origin,
};

use crate::app_state::{local_offline_reader_url, AppPrefsState};

pub fn to_tauri_theme(theme: NativeTheme) -> tauri::Theme {
    match theme {
        NativeTheme::Dark => tauri::Theme::Dark,
        NativeTheme::Light => tauri::Theme::Light,
    }
}

pub fn apply_window_theme<R: tauri::Runtime>(
    window: &tauri::Window<R>,
    webview: &tauri::Webview<R>,
    theme: NativeTheme,
) {
    let rgba = theme.background_rgba();
    let bg = tauri::window::Color(rgba[0], rgba[1], rgba[2], rgba[3]);
    let _ = window.set_theme(Some(to_tauri_theme(theme)));
    let _ = window.set_background_color(Some(bg));
    let _ = webview.set_background_color(Some(bg));
}

pub fn restore_main_window<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> Option<tauri::WebviewWindow<R>> {
    let main_window = app.get_webview_window("main")?;
    let _ = main_window.unminimize();
    let _ = main_window.show();
    let _ = main_window.set_focus();
    Some(main_window)
}

pub fn attach_close_to_tray_handler<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    main_window: &tauri::WebviewWindow<R>,
) {
    let close_handle = app.clone();
    let win_clone = main_window.clone();
    main_window.on_window_event(move |event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            let state = close_handle.state::<AppPrefsState>();
            if state.should_hide_on_close() {
                api.prevent_close();
                let _ = win_clone.hide();
            }
        }
    });
}

pub fn setup_desktop_tray<R: tauri::Runtime>(app: &tauri::App<R>) -> tauri::Result<()> {
    let open_item = MenuItemBuilder::with_id("open", "Open touched").build(app)?;
    let discover_item = MenuItemBuilder::with_id("discover", "Discover").build(app)?;
    let search_item = MenuItemBuilder::with_id("search", "Search & Add").build(app)?;
    let write_item = MenuItemBuilder::with_id("write", "Write Post").build(app)?;
    let offline_item =
        MenuItemBuilder::with_id("offline-reader", "Offline Reader / Switch Node").build(app)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItemBuilder::with_id("quit", "Quit").build(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[
            &open_item,
            &discover_item,
            &search_item,
            &write_item,
            &offline_item,
            &separator,
            &quit_item,
        ])
        .build()?;

    let tray_icon = Image::from_bytes(include_bytes!("../icons/32x32.png"))?;

    let mut builder = TrayIconBuilder::with_id("touched-tray")
        .icon(tray_icon)
        .tooltip("touched.page")
        .menu(&menu);

    #[cfg(not(target_os = "macos"))]
    {
        builder = builder.show_menu_on_left_click(false);
    }

    builder
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            if id == "quit" {
                app.state::<AppPrefsState>().mark_quitting();
                app.exit(0);
                return;
            }
            if id == "offline-reader" {
                if let Some(main_window) = restore_main_window(app) {
                    let _ = main_window.navigate(local_offline_reader_url());
                }
                return;
            }
            let active_origin = app.state::<AppPrefsState>().active_node_origin();
            let Ok(target_route) = resolve_tray_action_url_for_origin(id, &active_origin) else {
                return;
            };
            let Some(main_window) = restore_main_window(app) else {
                return;
            };
            let target_url = match target_route {
                Some(url_str) => Some(url_str),
                None => {
                    let already_on_active = main_window
                        .url()
                        .ok()
                        .map(|u| is_same_node_origin(&u, &active_origin))
                        .unwrap_or(false);
                    if already_on_active {
                        None
                    } else {
                        validate_tray_route_for_origin("/", &active_origin).ok()
                    }
                }
            };
            if let Some(url_str) = target_url {
                if let Ok(parsed) = tauri::Url::parse(&url_str) {
                    let _ = main_window.navigate(parsed);
                }
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = restore_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    app.state::<AppPrefsState>().mark_tray_ready();
    Ok(())
}
