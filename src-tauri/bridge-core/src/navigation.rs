use std::fs;
use std::path::Path;

use url::Url;

use crate::{
    node_config::{
        is_same_node_host_only, is_same_node_origin, validate_node_origin, DEFAULT_NODE_ORIGIN,
    },
    ssrf::{is_trusted_touched_hostname, is_trusted_touched_origin, validate_https_public_url},
    BridgeError,
};

pub const TOUCHED_ORIGIN: &str = DEFAULT_NODE_ORIGIN;
pub const DARK_WINDOW_BG_RGBA: [u8; 4] = [11, 15, 23, 255]; // #0B0F17
pub const LIGHT_WINDOW_BG_RGBA: [u8; 4] = [248, 250, 252, 255]; // #F8FAFC

const ALLOWED_TRAY_PATHS: &[&str] = &["/", "/works/search", "/write", "/notifications", "/settings"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavigationDecision {
    InApp,
    ExternalBrowser,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeTheme {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowChromeMode {
    Overlay,
    Frameless,
    Native,
}

impl WindowChromeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Overlay => "overlay",
            Self::Frameless => "frameless",
            Self::Native => "native",
        }
    }

    pub fn uses_custom_window_controls(self) -> bool {
        matches!(self, Self::Frameless)
    }

    pub fn needs_macos_traffic_light_inset(self) -> bool {
        matches!(self, Self::Overlay)
    }
}

pub fn window_chrome_for_target_os(os: &str) -> WindowChromeMode {
    match os.trim().to_ascii_lowercase().as_str() {
        "macos" => WindowChromeMode::Overlay,
        "windows" | "linux" | "freebsd" | "dragonfly" | "netbsd" | "openbsd" => {
            WindowChromeMode::Frameless
        }
        _ => WindowChromeMode::Native,
    }
}

pub fn current_window_chrome() -> WindowChromeMode {
    window_chrome_for_target_os(std::env::consts::OS)
}

impl NativeTheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    pub fn background_rgba(self) -> [u8; 4] {
        match self {
            Self::Dark => DARK_WINDOW_BG_RGBA,
            Self::Light => LIGHT_WINDOW_BG_RGBA,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopPrefs {
    pub minimize_to_tray: bool,
    pub quick_add_shortcut_enabled: bool,
    pub theme: Option<NativeTheme>,
    pub active_node_origin: String,
}

pub type AppPrefs = DesktopPrefs;

impl Default for DesktopPrefs {
    fn default() -> Self {
        Self {
            minimize_to_tray: true,
            quick_add_shortcut_enabled: true,
            theme: None,
            active_node_origin: TOUCHED_ORIGIN.to_string(),
        }
    }
}

pub fn parse_native_theme(raw: &str) -> Result<NativeTheme, BridgeError> {
    match raw {
        "dark" => Ok(NativeTheme::Dark),
        "light" => Ok(NativeTheme::Light),
        _ => Err(BridgeError::InvalidTheme("expected 'dark' or 'light'")),
    }
}

pub fn is_oauth_in_app_url(url: &Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() || url.port().is_some() {
        return false;
    }
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();

    if host == "connect.linux.do" || host == "linux.do" {
        return true;
    }
    if host == "accounts.google.com"
        || host == "accounts.youtube.com"
        || host.ends_with(".googleusercontent.com")
    {
        return true;
    }
    if host == "github.com" {
        let path = url.path();
        return path == "/login"
            || path.starts_with("/login/")
            || path == "/session"
            || path.starts_with("/session/")
            || path == "/sessions"
            || path.starts_with("/sessions/");
    }

    false
}

pub fn classify_webview_navigation_for_origin(
    url: &Url,
    active_node_origin: &str,
) -> NavigationDecision {
    let canonical_active =
        validate_node_origin(active_node_origin).unwrap_or_else(|_| TOUCHED_ORIGIN.to_string());

    match url.scheme() {
        "about" => {
            if url.as_str() == "about:blank" {
                NavigationDecision::InApp
            } else {
                NavigationDecision::Block
            }
        }
        "tauri" => {
            if matches!(url.host_str(), Some("localhost"))
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
            {
                NavigationDecision::InApp
            } else {
                NavigationDecision::Block
            }
        }
        "http" => {
            if matches!(url.host_str(), Some("tauri.localhost"))
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
            {
                return NavigationDecision::InApp;
            }
            if is_same_node_origin(url, &canonical_active) {
                return NavigationDecision::InApp;
            }
            NavigationDecision::Block
        }
        "https" => {
            if matches!(url.host_str(), Some("tauri.localhost"))
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
            {
                return NavigationDecision::InApp;
            }
            if is_same_node_origin(url, &canonical_active) {
                return NavigationDecision::InApp;
            }
            // Reject non-standard ports or credentials targeting active node or trusted touched.page origins.
            if is_same_node_host_only(url, &canonical_active)
                || url
                    .host_str()
                    .map(is_trusted_touched_hostname)
                    .unwrap_or(false)
            {
                if is_trusted_touched_origin(url.as_str()) {
                    return NavigationDecision::ExternalBrowser;
                }
                return NavigationDecision::Block;
            }
            if is_oauth_in_app_url(url) {
                return NavigationDecision::InApp;
            }
            if validate_https_public_url(url.as_str()).is_ok() {
                NavigationDecision::ExternalBrowser
            } else {
                NavigationDecision::Block
            }
        }
        _ => NavigationDecision::Block,
    }
}

pub fn classify_webview_navigation(url: &Url) -> NavigationDecision {
    classify_webview_navigation_for_origin(url, TOUCHED_ORIGIN)
}

pub fn validate_external_browser_url(raw: &str) -> Result<String, BridgeError> {
    let parsed = validate_https_public_url(raw)?;
    Ok(parsed.to_string())
}

pub fn validate_tray_route_for_origin(
    raw_path: &str,
    active_node_origin: &str,
) -> Result<String, BridgeError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(BridgeError::InvalidNavigation("tray_route_not_allowed"));
    }

    if !ALLOWED_TRAY_PATHS.contains(&trimmed) {
        return Err(BridgeError::InvalidNavigation("tray_route_not_allowed"));
    }

    let canonical_origin = validate_node_origin(active_node_origin)
        .map_err(|_| BridgeError::InvalidNavigation("invalid_base_origin"))?;
    let base = Url::parse(&canonical_origin)
        .map_err(|_| BridgeError::InvalidNavigation("invalid_base_origin"))?;
    let joined = base
        .join(trimmed)
        .map_err(|_| BridgeError::InvalidNavigation("malformed_tray_route"))?;
    if !is_same_node_origin(&joined, &canonical_origin) {
        return Err(BridgeError::InvalidNavigation("untrusted_tray_origin"));
    }
    Ok(joined.to_string())
}

pub fn validate_tray_route(raw_path: &str) -> Result<String, BridgeError> {
    validate_tray_route_for_origin(raw_path, TOUCHED_ORIGIN)
}

pub fn resolve_tray_action_url_for_origin(
    action_id: &str,
    active_node_origin: &str,
) -> Result<Option<String>, BridgeError> {
    match action_id {
        "open" => Ok(None),
        "discover" => validate_tray_route_for_origin("/", active_node_origin).map(Some),
        "search" => validate_tray_route_for_origin("/works/search", active_node_origin).map(Some),
        "write" => validate_tray_route_for_origin("/write", active_node_origin).map(Some),
        _ => Err(BridgeError::InvalidNavigation("unknown_tray_action")),
    }
}

pub fn resolve_tray_action_url(action_id: &str) -> Result<Option<String>, BridgeError> {
    resolve_tray_action_url_for_origin(action_id, TOUCHED_ORIGIN)
}

pub fn parse_desktop_prefs_json(raw: &str) -> DesktopPrefs {
    let mut prefs = DesktopPrefs::default();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return prefs;
    };
    let Some(obj) = val.as_object() else {
        return prefs;
    };
    if let Some(flag) = obj.get("minimizeToTray").and_then(|v| v.as_bool()) {
        prefs.minimize_to_tray = flag;
    }
    if let Some(flag) = obj.get("quickAddShortcutEnabled").and_then(|v| v.as_bool()) {
        prefs.quick_add_shortcut_enabled = flag;
    }
    if let Some(theme_str) = obj.get("theme").and_then(|v| v.as_str()) {
        if let Ok(theme) = parse_native_theme(theme_str) {
            prefs.theme = Some(theme);
        }
    }
    if let Some(origin_str) = obj.get("activeNodeOrigin").and_then(|v| v.as_str()) {
        if let Ok(valid_origin) = validate_node_origin(origin_str) {
            prefs.active_node_origin = valid_origin;
        }
    }
    prefs
}

pub fn serialize_desktop_prefs_json(prefs: &DesktopPrefs) -> String {
    let safe_origin = validate_node_origin(&prefs.active_node_origin)
        .unwrap_or_else(|_| TOUCHED_ORIGIN.to_string());
    let mut map = serde_json::Map::new();
    map.insert(
        "minimizeToTray".to_string(),
        serde_json::Value::Bool(prefs.minimize_to_tray),
    );
    map.insert(
        "quickAddShortcutEnabled".to_string(),
        serde_json::Value::Bool(prefs.quick_add_shortcut_enabled),
    );
    if let Some(theme) = prefs.theme {
        map.insert(
            "theme".to_string(),
            serde_json::Value::String(theme.as_str().to_string()),
        );
    }
    map.insert(
        "activeNodeOrigin".to_string(),
        serde_json::Value::String(safe_origin),
    );
    format!(
        "{}\n",
        serde_json::Value::Object(map)
    )
}

pub fn read_desktop_prefs(path: &Path) -> DesktopPrefs {
    match fs::read_to_string(path) {
        Ok(raw) => parse_desktop_prefs_json(&raw),
        Err(_) => DesktopPrefs::default(),
    }
}

pub fn write_desktop_prefs(path: &Path, prefs: &DesktopPrefs) -> Result<(), BridgeError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    }
    let payload = serialize_desktop_prefs_json(prefs);
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, payload.as_bytes())
        .map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        fs::write(path, payload.as_bytes()).map_err(|write_err| {
            BridgeError::IoFailed(format!("{rename_err}; fallback: {write_err}"))
        })?;
    }
    Ok(())
}
