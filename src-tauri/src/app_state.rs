use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
#[cfg(desktop)]
use std::time::{Duration, Instant};

use tauri::Manager;
#[cfg(desktop)]
use touched_app_bridge::game_launch::InstalledGameKey;
use touched_app_bridge::{
    navigation::{read_desktop_prefs, write_desktop_prefs, DesktopPrefs, NativeTheme},
    node_config::{validate_node_origin, DEFAULT_NODE_ORIGIN},
    offline_snapshot::{
        read_offline_snapshot, read_offline_snapshot_meta,
        validate_and_sanitize_offline_snapshot, write_offline_snapshot_atomic, OfflineSnapshotMeta,
        OfflineSnapshotV1, OFFLINE_SNAPSHOT_FILENAME,
    },
};

const DESKTOP_PREFS_FILENAME: &str = "desktop-prefs.json";
#[cfg(desktop)]
const INSTALLED_GAMES_CACHE_TTL: Duration = Duration::from_secs(60);

pub struct AppPrefsState {
    minimize_to_tray: AtomicBool,
    quick_add_shortcut_enabled: AtomicBool,
    #[cfg(desktop)]
    is_quitting: AtomicBool,
    #[cfg(desktop)]
    tray_ready: AtomicBool,
    #[cfg(desktop)]
    shortcuts_ready: AtomicBool,
    #[cfg(desktop)]
    installed_games_cache: Mutex<Option<(Instant, Vec<InstalledGameKey>)>>,
    theme: Mutex<Option<NativeTheme>>,
    active_node_origin: Mutex<String>,
    prefs_path: Option<PathBuf>,
    snapshot_path: Option<PathBuf>,
}

impl AppPrefsState {
    pub fn load<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Self {
        let prefs_path = app
            .path()
            .app_config_dir()
            .ok()
            .map(|dir| dir.join(DESKTOP_PREFS_FILENAME));
        let snapshot_path = app
            .path()
            .app_data_dir()
            .ok()
            .map(|dir| dir.join(OFFLINE_SNAPSHOT_FILENAME));
        let prefs = prefs_path
            .as_deref()
            .map(read_desktop_prefs)
            .unwrap_or_default();
        let active_origin = validate_node_origin(&prefs.active_node_origin)
            .unwrap_or_else(|_| DEFAULT_NODE_ORIGIN.to_string());
        Self {
            minimize_to_tray: AtomicBool::new(prefs.minimize_to_tray),
            quick_add_shortcut_enabled: AtomicBool::new(prefs.quick_add_shortcut_enabled),
            #[cfg(desktop)]
            is_quitting: AtomicBool::new(false),
            #[cfg(desktop)]
            tray_ready: AtomicBool::new(false),
            #[cfg(desktop)]
            shortcuts_ready: AtomicBool::new(false),
            #[cfg(desktop)]
            installed_games_cache: Mutex::new(None),
            theme: Mutex::new(prefs.theme),
            active_node_origin: Mutex::new(active_origin),
            prefs_path,
            snapshot_path,
        }
    }

    pub fn active_node_origin(&self) -> String {
        self.active_node_origin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_active_node_origin(&self, raw_origin: &str) -> Result<String, String> {
        let canonical = validate_node_origin(raw_origin)?;
        {
            let mut guard = self
                .active_node_origin
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = canonical.clone();
        }
        self.persist()?;
        Ok(canonical)
    }

    #[cfg(desktop)]
    pub fn minimize_to_tray(&self) -> bool {
        self.minimize_to_tray.load(Ordering::Acquire)
    }

    #[cfg(desktop)]
    pub fn set_minimize_to_tray(&self, enabled: bool) -> Result<bool, String> {
        self.minimize_to_tray.store(enabled, Ordering::Release);
        self.persist()?;
        Ok(enabled)
    }

    #[cfg(desktop)]
    pub fn quick_add_shortcut_enabled(&self) -> bool {
        self.quick_add_shortcut_enabled.load(Ordering::Acquire)
    }

    #[cfg(desktop)]
    pub fn set_quick_add_shortcut_enabled(&self, enabled: bool) -> Result<bool, String> {
        self.quick_add_shortcut_enabled
            .store(enabled, Ordering::Release);
        self.persist()?;
        Ok(enabled)
    }

    #[cfg(desktop)]
    pub fn mark_shortcuts_ready(&self) {
        self.shortcuts_ready.store(true, Ordering::Release);
    }

    #[cfg(desktop)]
    pub fn shortcuts_ready(&self) -> bool {
        self.shortcuts_ready.load(Ordering::Acquire)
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
            eprintln!("[touched] Theme preference persistence skipped: {err}");
        }
    }

    #[cfg(desktop)]
    pub fn mark_tray_ready(&self) {
        self.tray_ready.store(true, Ordering::Release);
    }

    #[cfg(desktop)]
    pub fn mark_quitting(&self) {
        self.is_quitting.store(true, Ordering::Release);
    }

    #[cfg(desktop)]
    pub fn should_hide_on_close(&self) -> bool {
        self.tray_ready.load(Ordering::Acquire)
            && !self.is_quitting.load(Ordering::Acquire)
            && self.minimize_to_tray.load(Ordering::Acquire)
    }

    #[cfg(desktop)]
    pub fn cached_installed_games(&self) -> Option<Vec<InstalledGameKey>> {
        let guard = self
            .installed_games_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (ts, keys) = guard.as_ref()?;
        if ts.elapsed() < INSTALLED_GAMES_CACHE_TTL {
            Some(keys.clone())
        } else {
            None
        }
    }

    #[cfg(desktop)]
    pub fn set_cached_installed_games(&self, keys: Vec<InstalledGameKey>) {
        let mut guard = self
            .installed_games_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some((Instant::now(), keys));
    }

    pub fn save_offline_snapshot(&self, raw_json: &str) -> Result<OfflineSnapshotMeta, String> {
        let sanitized = validate_and_sanitize_offline_snapshot(raw_json)?;
        let path = self
            .snapshot_path
            .as_deref()
            .ok_or_else(|| "snapshot_dir_unavailable".to_string())?;
        write_offline_snapshot_atomic(path, &sanitized)
    }

    pub fn read_offline_snapshot(&self) -> Result<Option<OfflineSnapshotV1>, String> {
        let Some(path) = self.snapshot_path.as_deref() else {
            return Ok(None);
        };
        read_offline_snapshot(path)
    }

    pub fn read_offline_snapshot_meta(&self) -> OfflineSnapshotMeta {
        let Some(path) = self.snapshot_path.as_deref() else {
            return OfflineSnapshotMeta::default();
        };
        read_offline_snapshot_meta(path)
    }

    fn persist(&self) -> Result<(), String> {
        let Some(path) = self.prefs_path.as_deref() else {
            return Ok(());
        };
        let prefs = DesktopPrefs {
            minimize_to_tray: self.minimize_to_tray.load(Ordering::Acquire),
            quick_add_shortcut_enabled: self.quick_add_shortcut_enabled.load(Ordering::Acquire),
            theme: self.current_theme(),
            active_node_origin: self.active_node_origin(),
        };
        write_desktop_prefs(path, &prefs).map_err(|err| err.to_string())
    }
}

pub fn local_offline_reader_url() -> tauri::Url {
    #[cfg(any(windows, target_os = "android"))]
    let raw = "http://tauri.localhost/index.html?mode=offline";
    #[cfg(not(any(windows, target_os = "android")))]
    let raw = "tauri://localhost/index.html?mode=offline";
    tauri::Url::parse(raw).expect("valid local offline reader url")
}
