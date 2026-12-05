use std::fs;
use std::path::Path;

use url::Url;

use crate::{
    ssrf::{is_trusted_touched_origin, validate_https_public_url},
    BridgeError,
};

pub const TOUCHED_ORIGIN: &str = "https://touched.page";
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopPrefs {
    pub minimize_to_tray: bool,
    pub theme: Option<NativeTheme>,
}

impl Default for DesktopPrefs {
    fn default() -> Self {
        Self {
            minimize_to_tray: true,
            theme: None,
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

pub fn classify_webview_navigation(url: &Url) -> NavigationDecision {
    match url.scheme() {
        "about" => {
            if url.as_str() == "about:blank" {
                NavigationDecision::InApp
            } else {
                NavigationDecision::Block
            }
        }
        "tauri" => {
            if matches!(url.host_str(), Some("localhost")) {
                NavigationDecision::InApp
            } else {
                NavigationDecision::Block
            }
        }
        "http" => {
            if matches!(url.host_str(), Some("tauri.localhost")) {
                NavigationDecision::InApp
            } else {
                NavigationDecision::Block
            }
        }
        "https" => {
            if matches!(url.host_str(), Some("tauri.localhost")) && url.port().is_none() {
                return NavigationDecision::InApp;
            }
            if is_trusted_touched_origin(url.as_str()) {
                return NavigationDecision::InApp;
            }
            // Reject non-standard ports or credentials targeting touched.page itself.
            if let Some(host) = url.host_str() {
                if host.trim_end_matches('.').eq_ignore_ascii_case("touched.page") {
                    return NavigationDecision::Block;
                }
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

pub fn validate_tray_route(raw_path: &str) -> Result<String, BridgeError> {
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

    let base = Url::parse(TOUCHED_ORIGIN)
        .map_err(|_| BridgeError::InvalidNavigation("invalid_base_origin"))?;
    let joined = base
        .join(trimmed)
        .map_err(|_| BridgeError::InvalidNavigation("malformed_tray_route"))?;
    if !is_trusted_touched_origin(joined.as_str()) {
        return Err(BridgeError::InvalidNavigation("untrusted_tray_origin"));
    }
    Ok(joined.to_string())
}

pub fn resolve_tray_action_url(action_id: &str) -> Result<Option<String>, BridgeError> {
    match action_id {
        "open" => Ok(None),
        "discover" => validate_tray_route("/").map(Some),
        "search" => validate_tray_route("/works/search").map(Some),
        "write" => validate_tray_route("/write").map(Some),
        _ => Err(BridgeError::InvalidNavigation("unknown_tray_action")),
    }
}

pub fn parse_desktop_prefs_json(raw: &str) -> DesktopPrefs {
    let mut prefs = DesktopPrefs::default();
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("\"minimizeToTray\":false") {
        prefs.minimize_to_tray = false;
    } else if compact.contains("\"minimizeToTray\":true") {
        prefs.minimize_to_tray = true;
    }
    if compact.contains("\"theme\":\"light\"") {
        prefs.theme = Some(NativeTheme::Light);
    } else if compact.contains("\"theme\":\"dark\"") {
        prefs.theme = Some(NativeTheme::Dark);
    }
    prefs
}

pub fn serialize_desktop_prefs_json(prefs: &DesktopPrefs) -> String {
    match prefs.theme {
        Some(theme) => format!(
            "{{\"minimizeToTray\":{},\"theme\":\"{}\"}}\n",
            prefs.minimize_to_tray,
            theme.as_str()
        ),
        None => format!("{{\"minimizeToTray\":{}}}\n", prefs.minimize_to_tray),
    }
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
        fs::write(path, payload.as_bytes())
            .map_err(|write_err| BridgeError::IoFailed(format!("{rename_err}; fallback: {write_err}")))?;
    }
    Ok(())
}
