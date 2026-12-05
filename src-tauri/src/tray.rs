use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

use tauri::{
    image::Image,
    menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};
use touched_app_bridge::{
    navigation::{
        read_desktop_prefs, resolve_tray_action_url, validate_tray_route, write_desktop_prefs,
        DesktopPrefs, NativeTheme,
    },
    ssrf::is_trusted_touched_origin,
};

const DESKTOP_PREFS_FILENAME: &str = "desktop-prefs.json";

pub struct DesktopTrayState {
    minimize_to_tray: AtomicBool,
    is_quitting: AtomicBool,
    tray_ready: AtomicBool,
    theme: Mutex<Option<NativeTheme>>,
    prefs_path: Option<PathBuf>,
}

impl DesktopTrayState {
    pub fn load<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Self {
        let prefs_path = app
            .path()
            .app_config_dir()
            .ok()
            .map(|dir| dir.join(DESKTOP_PREFS_FILENAME));
        let prefs = prefs_path
            .as_deref()
            .map(read_desktop_prefs)
            .unwrap_or_default();
        Self {
            minimize_to_tray: AtomicBool::new(prefs.minimize_to_tray),
            is_quitting: AtomicBool::new(false),
            tray_ready: AtomicBool::new(false),
            theme: Mutex::new(prefs.theme),
            prefs_path,
        }
    }

    pub fn minimize_to_tray(&self) -> bool {
        self.minimize_to_tray.load(Ordering::Acquire)
    }

    pub fn set_minimize_to_tray(&self, enabled: bool) -> Result<bool, String> {
        self.minimize_to_tray.store(enabled, Ordering::Release);
        self.persist()?;
        Ok(enabled)
    }

    pub fn current_theme(&self) -> Option<NativeTheme> {
        *self.theme.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_theme(&self, theme: NativeTheme) {
        {
            let mut guard = self.theme.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(theme);
        }
        if let Err(err) = self.persist() {
            eprintln!("[touched] Desktop theme preference persistence skipped: {err}");
        }
    }

    pub fn mark_tray_ready(&self) {
        self.tray_ready.store(true, Ordering::Release);
    }

    pub fn mark_quitting(&self) {
        self.is_quitting.store(true, Ordering::Release);
    }

    pub fn should_hide_on_close(&self) -> bool {
        self.tray_ready.load(Ordering::Acquire)
            && !self.is_quitting.load(Ordering::Acquire)
            && self.minimize_to_tray.load(Ordering::Acquire)
    }

    fn persist(&self) -> Result<(), String> {
        let Some(path) = self.prefs_path.as_deref() else {
            return Ok(());
        };
        let prefs = DesktopPrefs {
            minimize_to_tray: self.minimize_to_tray.load(Ordering::Acquire),
            theme: self.current_theme(),
        };
        write_desktop_prefs(path, &prefs).map_err(|err| err.to_string())
    }
}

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
            let state = close_handle.state::<DesktopTrayState>();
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
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItemBuilder::with_id("quit", "Quit").build(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[
            &open_item,
            &discover_item,
            &search_item,
            &write_item,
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
                app.state::<DesktopTrayState>().mark_quitting();
                app.exit(0);
                return;
            }
            let Ok(target_route) = resolve_tray_action_url(id) else {
                return;
            };
            let Some(main_window) = restore_main_window(app) else {
                return;
            };
            let target_url = match target_route {
                Some(url_str) => Some(url_str),
                None => {
                    let already_on_touched = main_window
                        .url()
                        .ok()
                        .map(|u| is_trusted_touched_origin(u.as_str()))
                        .unwrap_or(false);
                    if already_on_touched {
                        None
                    } else {
                        validate_tray_route("/").ok()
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

    app.state::<DesktopTrayState>().mark_tray_ready();
    Ok(())
}
