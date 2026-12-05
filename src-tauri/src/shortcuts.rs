use tauri::Manager;
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};
use touched_app_bridge::{
    navigation::validate_tray_route_for_origin,
    node_config::is_same_node_origin,
};

use crate::{app_state::AppPrefsState, tray};

const FOCUS_SEARCH_INPUT_JS: &str = r#"(function(){
  try {
    var el = document.querySelector('[data-ws-search-input], input[type="search"], input[name="q"]');
    if (el && typeof el.focus === 'function') {
      el.focus();
      if (typeof el.select === 'function') el.select();
    }
  } catch (err) {
    console.warn('[touched] Quick search focus skipped:', err);
  }
})();"#;

pub fn quick_add_shortcut() -> Shortcut {
    Shortcut::new(Some(Modifiers::ALT | Modifiers::SHIFT), Code::KeyK)
}

pub fn trigger_quick_add<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    let Some(main_window) = tray::restore_main_window(app) else {
        return;
    };
    let active_origin = app.state::<AppPrefsState>().active_node_origin();
    let already_on_search = main_window
        .url()
        .ok()
        .map(|u| {
            is_same_node_origin(&u, &active_origin)
                && matches!(u.path(), "/works/search" | "/works/search/")
        })
        .unwrap_or(false);

    if already_on_search {
        let _ = main_window.eval(FOCUS_SEARCH_INPUT_JS);
        return;
    }

    if let Ok(target_str) = validate_tray_route_for_origin("/works/search", &active_origin) {
        if let Ok(parsed) = tauri::Url::parse(&target_str) {
            let _ = main_window.navigate(parsed);
        }
    }
}

pub fn init_desktop_shortcuts<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    let plugin = tauri_plugin_global_shortcut::Builder::new()
        .with_handler(|app_handle, shortcut, event| {
            if event.state == ShortcutState::Pressed && *shortcut == quick_add_shortcut() {
                trigger_quick_add(app_handle);
            }
        })
        .build();

    if let Err(err) = app.plugin(plugin) {
        eprintln!("[touched] Global shortcut plugin initialization skipped: {err}");
        return;
    }

    let state = app.state::<AppPrefsState>();
    state.mark_shortcuts_ready();
    if state.quick_add_shortcut_enabled() {
        let handle = app.clone();
        // Register off the main thread because `global_shortcut().register()` dispatches back
        // to the main thread via `run_on_main_thread` and blocks until the event loop executes it.
        tauri::async_runtime::spawn_blocking(move || {
            if let Err(err) = apply_quick_add_shortcut(&handle, true) {
                eprintln!("[touched] Global shortcut Alt+Shift+K registration skipped: {err}");
            }
        });
    }
}

pub fn apply_quick_add_shortcut<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    enabled: bool,
) -> Result<(), String> {
    let shortcut = quick_add_shortcut();
    if !app.state::<AppPrefsState>().shortcuts_ready() {
        if enabled {
            return Err("global_shortcut_unavailable".to_string());
        }
        return Ok(());
    }
    let gs = app.global_shortcut();
    if enabled {
        if !gs.is_registered(shortcut) {
            gs.register(shortcut)
                .map_err(|err| format!("global_shortcut_register_failed: {err}"))?;
        }
        Ok(())
    } else {
        if gs.is_registered(shortcut) {
            gs.unregister(shortcut)
                .map_err(|err| format!("global_shortcut_unregister_failed: {err}"))?;
        }
        Ok(())
    }
}
