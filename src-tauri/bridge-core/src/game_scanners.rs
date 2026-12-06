use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::game_launch::{
    is_valid_epic_launch_id, is_valid_gog_launch_id, InstalledGameKey,
};
use crate::steam_scanner::{
    default_steam_roots, is_safe_steam_path_str, scan_steam_roots, MAX_GAMES_RETURNED,
};
use crate::BridgeError;

pub const MAX_SINGLE_MANIFEST_BYTES: usize = 512 * 1024;
pub const MAX_MANIFEST_JSON_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_FILES_SCANNED_PER_STORE: usize = 2000;
const MAX_GAME_NAME_CHARS: usize = 200;
const MAX_GOG_SUBDIRS_PER_ROOT: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedLocalGame {
    pub store: String,
    pub external_id: String,
    pub launch_id: String,
    pub name: String,
    pub canonical_url: String,
    pub cover_url: Option<String>,
    pub last_played: Option<u64>,
    pub size_on_disk: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalGamesScanResult {
    pub games: Vec<ScannedLocalGame>,
    pub stores_found: Vec<String>,
    pub roots_scanned: Vec<String>,
    pub total_found: usize,
    pub truncated: bool,
}

fn sanitize_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    cleaned.chars().take(MAX_GAME_NAME_CHARS).collect()
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    let mut limited = file.take((max_bytes + 1) as u64);
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    let raw = String::from_utf8_lossy(&buf);
    Some(raw.strip_prefix('\u{feff}').unwrap_or(&raw).to_string())
}

fn json_str(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_u64(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => n.as_u64().filter(|&v| v > 0),
        Value::String(s) => s.trim().parse::<u64>().ok().filter(|&v| v > 0),
        _ => None,
    }
}

fn json_bool(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn sanitize_verified_store_cover(raw: Option<&str>, allowed_suffixes: &[&str]) -> Option<String> {
    let candidate = raw?.trim();
    if candidate.is_empty() || candidate.len() > 2048 || candidate.chars().any(|c| c.is_control()) {
        return None;
    }
    let parsed = url::Url::parse(candidate).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let allowed = allowed_suffixes.iter().any(|suffix| {
        if let Some(base) = suffix.strip_prefix('.') {
            host == base || host.ends_with(suffix)
        } else {
            host == *suffix
        }
    });
    if allowed {
        Some(parsed.to_string())
    } else {
        None
    }
}

pub fn is_epic_non_game(app_name: &str, display_name: &str, categories: &[String]) -> bool {
    let app_lower = app_name.trim().to_ascii_lowercase();
    let name_lower = display_name.trim().to_ascii_lowercase();
    if app_lower.is_empty() || name_lower.is_empty() {
        return true;
    }
    if app_lower.starts_with("ue_")
        || app_lower.starts_with("unrealengine")
        || app_lower.starts_with("quixel")
        || app_lower.starts_with("fab_")
        || app_lower == "eosoverlay"
    {
        return true;
    }
    if name_lower.starts_with("unreal engine")
        || name_lower.starts_with("epic online services")
        || name_lower.starts_with("quixel bridge")
        || name_lower.starts_with("twinmotion")
        || name_lower.starts_with("metahuman")
        || name_lower.starts_with("fab ")
        || name_lower.ends_with(" dedicated server")
        || name_lower.ends_with(" mod kit")
        || name_lower.ends_with(" editor")
    {
        return true;
    }
    if !categories.is_empty() {
        let lower_cats: Vec<String> = categories
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .collect();
        let has_game = lower_cats.iter().any(|c| c == "games");
        let is_tool = lower_cats.iter().any(|c| {
            matches!(
                c.as_str(),
                "engines" | "editors" | "plugins" | "tools" | "mods" | "applications"
            )
        });
        if is_tool && !has_game {
            return true;
        }
    }
    false
}

pub fn parse_epic_item_manifest(content: &str) -> Option<ScannedLocalGame> {
    let parsed: Value = serde_json::from_str(content).ok()?;
    let obj = parsed.as_object()?;

    if json_bool(obj.get("bIsIncompleteInstall")) || json_bool(obj.get("is_dlc")) {
        return None;
    }

    let app_name = json_str(obj.get("AppName"))?;
    if !is_valid_epic_launch_id(&app_name) {
        return None;
    }

    if let Some(main_app) = json_str(obj.get("MainGameAppName")) {
        if !main_app.eq_ignore_ascii_case(&app_name) {
            return None;
        }
    }

    let raw_name = json_str(obj.get("DisplayName"))?;
    let name = sanitize_name(&raw_name);
    if name.is_empty() {
        return None;
    }

    let categories: Vec<String> = obj
        .get("AppCategories")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    if is_epic_non_game(&app_name, &name, &categories) {
        return None;
    }

    let size_on_disk = json_u64(obj.get("InstallSize"));
    let cover_url = sanitize_verified_store_cover(
        obj.get("CoverImage").and_then(Value::as_str),
        &[".epicgames.com"],
    );

    Some(ScannedLocalGame {
        store: "epic".to_string(),
        canonical_url: format!("https://store.epicgames.com/p/{app_name}"),
        external_id: app_name.clone(),
        launch_id: app_name,
        name,
        cover_url,
        last_played: None,
        size_on_disk,
    })
}

pub fn parse_legendary_installed_json(content: &str) -> Vec<ScannedLocalGame> {
    let Ok(parsed) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let Some(map) = parsed.as_object() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (key, val) in map {
        let Some(entry) = val.as_object() else {
            continue;
        };
        if json_bool(entry.get("is_dlc")) {
            continue;
        }
        let app_name = json_str(entry.get("app_name")).unwrap_or_else(|| key.trim().to_string());
        if !is_valid_epic_launch_id(&app_name) {
            continue;
        }
        let Some(raw_title) = json_str(entry.get("title")) else {
            continue;
        };
        let name = sanitize_name(&raw_title);
        if name.is_empty() || is_epic_non_game(&app_name, &name, &[]) {
            continue;
        }
        let size_on_disk = json_u64(entry.get("install_size"));
        let last_played = json_u64(entry.get("last_played"));
        let cover_url = sanitize_verified_store_cover(
            entry
                .get("art_cover")
                .or_else(|| entry.get("art_square"))
                .and_then(Value::as_str),
            &[".epicgames.com"],
        );
        out.push(ScannedLocalGame {
            store: "epic".to_string(),
            canonical_url: format!("https://store.epicgames.com/p/{app_name}"),
            external_id: app_name.clone(),
            launch_id: app_name,
            name,
            cover_url,
            last_played,
            size_on_disk,
        });
    }
    out
}

pub fn parse_gog_info_manifest(content: &str) -> Option<ScannedLocalGame> {
    let parsed: Value = serde_json::from_str(content).ok()?;
    let obj = parsed.as_object()?;

    let raw_id = json_str(obj.get("gameId"))?;
    if !is_valid_gog_launch_id(&raw_id) {
        return None;
    }
    let game_id = raw_id.parse::<u64>().ok()?.to_string();

    if let Some(root_raw) = json_str(obj.get("rootGameId")) {
        if let Ok(root_num) = root_raw.parse::<u64>() {
            if root_num > 0 && root_num.to_string() != game_id {
                return None;
            }
        } else if root_raw != game_id {
            return None;
        }
    }

    let raw_name = json_str(obj.get("name"))?;
    let name = sanitize_name(&raw_name);
    if name.is_empty() || name.eq_ignore_ascii_case("gog galaxy") {
        return None;
    }

    Some(ScannedLocalGame {
        store: "gog".to_string(),
        canonical_url: format!("https://www.gog.com/en/game/{game_id}"),
        external_id: game_id.clone(),
        launch_id: game_id,
        name,
        cover_url: None,
        last_played: None,
        size_on_disk: None,
    })
}

fn parse_heroic_gog_library_meta(content: &str) -> HashMap<String, (String, Option<String>)> {
    let mut map = HashMap::new();
    let Ok(parsed) = serde_json::from_str::<Value>(content) else {
        return map;
    };
    let games = parsed
        .as_object()
        .and_then(|o| o.get("games"))
        .and_then(Value::as_array)
        .or_else(|| parsed.as_array());
    let Some(items) = games else {
        return map;
    };
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(app_name) = json_str(obj.get("app_name").or_else(|| obj.get("appName"))) else {
            continue;
        };
        if !is_valid_gog_launch_id(&app_name) {
            continue;
        }
        let Ok(num) = app_name.parse::<u64>() else {
            continue;
        };
        let norm_id = num.to_string();
        let Some(raw_title) = json_str(obj.get("title").or_else(|| obj.get("name"))) else {
            continue;
        };
        let title = sanitize_name(&raw_title);
        if title.is_empty() {
            continue;
        }
        let cover_url = sanitize_verified_store_cover(
            obj.get("art_cover")
                .or_else(|| obj.get("art_square"))
                .and_then(Value::as_str),
            &[".gog-statics.com", "images.gog.com"],
        );
        map.insert(norm_id, (title, cover_url));
    }
    map
}

pub fn parse_heroic_gog_installed_json(
    content: &str,
    library_meta: &HashMap<String, (String, Option<String>)>,
) -> Vec<ScannedLocalGame> {
    let Ok(parsed) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let entries = parsed
        .as_object()
        .and_then(|o| o.get("installed"))
        .and_then(Value::as_array)
        .or_else(|| parsed.as_array());
    let Some(items) = entries else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if json_bool(obj.get("is_dlc")) {
            continue;
        }
        let Some(raw_id) = json_str(obj.get("appName").or_else(|| obj.get("gameId"))) else {
            continue;
        };
        if !is_valid_gog_launch_id(&raw_id) {
            continue;
        }
        let Ok(num) = raw_id.parse::<u64>() else {
            continue;
        };
        let game_id = num.to_string();

        let lib_entry = library_meta.get(&game_id);
        let inline_name = json_str(obj.get("title").or_else(|| obj.get("name")))
            .map(|s| sanitize_name(&s))
            .filter(|s| !s.is_empty());

        let mut resolved_name = inline_name.or_else(|| lib_entry.map(|(t, _)| t.clone()));

        // Fallback: inspect goggame-<id>.info inside install_path when safe
        if resolved_name.is_none() {
            if let Some(install_path) = json_str(obj.get("install_path")) {
                if is_safe_steam_path_str(&install_path) {
                    let info_path = PathBuf::from(&install_path)
                        .join(format!("goggame-{game_id}.info"));
                    if let Some(info_text) = read_bounded_utf8(&info_path, MAX_SINGLE_MANIFEST_BYTES)
                    {
                        if let Some(parsed_info) = parse_gog_info_manifest(&info_text) {
                            resolved_name = Some(parsed_info.name);
                        }
                    }
                }
            }
        }

        let Some(name) = resolved_name else {
            continue;
        };
        if name.is_empty() || name.eq_ignore_ascii_case("gog galaxy") {
            continue;
        }

        let cover_url = sanitize_verified_store_cover(
            obj.get("art_cover").and_then(Value::as_str),
            &[".gog-statics.com", "images.gog.com"],
        )
        .or_else(|| lib_entry.and_then(|(_, c)| c.clone()));

        let size_on_disk = json_u64(obj.get("install_size"));
        let last_played = json_u64(obj.get("last_played"));

        out.push(ScannedLocalGame {
            store: "gog".to_string(),
            canonical_url: format!("https://www.gog.com/en/game/{game_id}"),
            external_id: game_id.clone(),
            launch_id: game_id,
            name,
            cover_url,
            last_played,
            size_on_disk,
        });
    }
    out
}

fn is_gog_info_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.starts_with("goggame-") || !lower.ends_with(".info") {
        return false;
    }
    let id_part = &lower["goggame-".len()..lower.len() - ".info".len()];
    is_valid_gog_launch_id(id_part)
}

fn is_epic_item_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".item") && lower.len() > ".item".len()
}

fn is_safe_path(path: &Path) -> bool {
    if let Some(s) = path.to_str() {
        if !is_safe_steam_path_str(s) {
            return false;
        }
    }
    !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn scan_gog_info_in_dir(
    dir: &Path,
    files_scanned: &mut usize,
    out: &mut Vec<ScannedLocalGame>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *files_scanned >= MAX_FILES_SCANNED_PER_STORE {
            break;
        }
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !is_gog_info_filename(name_str) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        *files_scanned += 1;
        if let Some(content) = read_bounded_utf8(&path, MAX_SINGLE_MANIFEST_BYTES) {
            if let Some(game) = parse_gog_info_manifest(&content) {
                out.push(game);
            }
        }
    }
}

fn scan_gog_dir_root(
    root: &Path,
    visited: &mut HashSet<PathBuf>,
    roots_scanned: &mut Vec<String>,
    files_scanned: &mut usize,
    out: &mut Vec<ScannedLocalGame>,
) {
    if !is_safe_path(root) {
        return;
    }
    let Ok(canonical) = std::fs::canonicalize(root) else {
        return;
    };
    if !canonical.is_dir() || !visited.insert(canonical.clone()) {
        return;
    }

    let before_len = out.len();
    // Depth 0: directly in root
    scan_gog_info_in_dir(&canonical, files_scanned, out);

    // Depth 1: immediate game subdirectories (+ macOS *.app/Contents/Resources/game)
    let Ok(entries) = std::fs::read_dir(&canonical) else {
        return;
    };
    let mut subdirs_checked = 0usize;
    for entry in entries.flatten() {
        if *files_scanned >= MAX_FILES_SCANNED_PER_STORE
            || subdirs_checked >= MAX_GOG_SUBDIRS_PER_ROOT
        {
            break;
        }
        let sub_path = entry.path();
        let Ok(meta) = std::fs::metadata(&sub_path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        subdirs_checked += 1;
        let is_mac_bundle = sub_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("app"))
            .unwrap_or(false);
        if is_mac_bundle {
            let bundle_game_dir = sub_path.join("Contents").join("Resources").join("game");
            if bundle_game_dir.is_dir() {
                scan_gog_info_in_dir(&bundle_game_dir, files_scanned, out);
            }
        } else {
            scan_gog_info_in_dir(&sub_path, files_scanned, out);
        }
    }

    if out.len() > before_len {
        roots_scanned.push(canonical.to_string_lossy().into_owned());
    }
}

fn scan_epic_manifests_dir(
    dir: &Path,
    visited: &mut HashSet<PathBuf>,
    roots_scanned: &mut Vec<String>,
    files_scanned: &mut usize,
    out: &mut Vec<ScannedLocalGame>,
) {
    if !is_safe_path(dir) {
        return;
    }
    let Ok(canonical) = std::fs::canonicalize(dir) else {
        return;
    };
    if !canonical.is_dir() || !visited.insert(canonical.clone()) {
        return;
    }

    let before_len = out.len();
    let Ok(entries) = std::fs::read_dir(&canonical) else {
        return;
    };
    for entry in entries.flatten() {
        if *files_scanned >= MAX_FILES_SCANNED_PER_STORE {
            break;
        }
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !is_epic_item_filename(name_str) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        *files_scanned += 1;
        if let Some(content) = read_bounded_utf8(&path, MAX_SINGLE_MANIFEST_BYTES) {
            if let Some(game) = parse_epic_item_manifest(&content) {
                out.push(game);
            }
        }
    }
    if out.len() > before_len {
        roots_scanned.push(canonical.to_string_lossy().into_owned());
    }
}

fn scan_legendary_installed_file(
    file_path: &Path,
    visited_files: &mut HashSet<PathBuf>,
    roots_scanned: &mut Vec<String>,
    out: &mut Vec<ScannedLocalGame>,
) {
    if !is_safe_path(file_path) {
        return;
    }
    let Ok(canonical) = std::fs::canonicalize(file_path) else {
        return;
    };
    if !visited_files.insert(canonical.clone()) {
        return;
    }
    if let Some(content) = read_bounded_utf8(&canonical, MAX_MANIFEST_JSON_BYTES) {
        let games = parse_legendary_installed_json(&content);
        if !games.is_empty() {
            roots_scanned.push(canonical.to_string_lossy().into_owned());
            out.extend(games);
        }
    }
}

fn scan_heroic_gog_installed_file(
    file_path: &Path,
    visited_files: &mut HashSet<PathBuf>,
    roots_scanned: &mut Vec<String>,
    out: &mut Vec<ScannedLocalGame>,
) {
    if !is_safe_path(file_path) {
        return;
    }
    let Ok(canonical) = std::fs::canonicalize(file_path) else {
        return;
    };
    if !visited_files.insert(canonical.clone()) {
        return;
    }
    let Some(content) = read_bounded_utf8(&canonical, MAX_MANIFEST_JSON_BYTES) else {
        return;
    };
    let library_meta = canonical
        .parent()
        .map(|p| p.join("library.json"))
        .and_then(|lib_path| read_bounded_utf8(&lib_path, MAX_MANIFEST_JSON_BYTES))
        .map(|raw| parse_heroic_gog_library_meta(&raw))
        .unwrap_or_default();
    let games = parse_heroic_gog_installed_json(&content, &library_meta);
    if !games.is_empty() {
        roots_scanned.push(canonical.to_string_lossy().into_owned());
        out.extend(games);
    }
}

pub fn default_gog_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(target_os = "windows")]
    {
        dirs.push(PathBuf::from(r"C:\Program Files (x86)\GOG Galaxy\Games"));
        dirs.push(PathBuf::from(r"C:\Program Files\GOG Galaxy\Games"));
        dirs.push(PathBuf::from(r"C:\GOG Games"));
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            let p = PathBuf::from(pf86).join("GOG Galaxy").join("Games");
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                dirs.push(PathBuf::from(&home).join("GOG Games"));
                dirs.push(PathBuf::from(&home).join("Games").join("Heroic"));
            }
        }
        dirs.push(PathBuf::from("/Applications"));
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let h = PathBuf::from(home);
                dirs.push(h.join("GOG Games"));
                dirs.push(h.join("Games").join("Heroic"));
            }
        }
    }
    dirs
}

pub fn default_gog_installed_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                files.push(
                    PathBuf::from(appdata)
                        .join("heroic")
                        .join("gog_store")
                        .join("installed.json"),
                );
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                files.push(
                    PathBuf::from(profile)
                        .join(".config")
                        .join("heroic")
                        .join("gog_store")
                        .join("installed.json"),
                );
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let h = PathBuf::from(home);
                files.push(h.join("Library/Application Support/heroic/gog_store/installed.json"));
                files.push(h.join(".config/heroic/gog_store/installed.json"));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let h = PathBuf::from(home);
                files.push(h.join(".config/heroic/gog_store/installed.json"));
                files.push(
                    h.join(".var/app/com.heroicgameslauncher.hgl/config/heroic/gog_store/installed.json"),
                );
            }
        }
    }
    files
}

pub fn default_epic_manifest_dirs() -> Vec<PathBuf> {
    #[allow(unused_mut)]
    let mut dirs = Vec::new();
    #[cfg(target_os = "windows")]
    {
        dirs.push(PathBuf::from(
            r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests",
        ));
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            if !pd.trim().is_empty() {
                let p = PathBuf::from(pd)
                    .join("Epic")
                    .join("EpicGamesLauncher")
                    .join("Data")
                    .join("Manifests");
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                dirs.push(
                    PathBuf::from(home)
                        .join("Library/Application Support/Epic/EpicGamesLauncher/Data/Manifests"),
                );
            }
        }
    }
    dirs
}

pub fn default_epic_installed_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                let p = PathBuf::from(profile);
                files.push(p.join(".config").join("legendary").join("installed.json"));
                files.push(
                    p.join(".config")
                        .join("heroic")
                        .join("legendaryConfig")
                        .join("legendary")
                        .join("installed.json"),
                );
            }
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                files.push(
                    PathBuf::from(appdata)
                        .join("heroic")
                        .join("legendaryConfig")
                        .join("legendary")
                        .join("installed.json"),
                );
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let h = PathBuf::from(home);
                files.push(h.join(".config/legendary/installed.json"));
                files.push(
                    h.join("Library/Application Support/heroic/legendaryConfig/legendary/installed.json"),
                );
                files.push(h.join(".config/heroic/legendaryConfig/legendary/installed.json"));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let h = PathBuf::from(home);
                files.push(h.join(".config/legendary/installed.json"));
                files.push(h.join(".config/heroic/legendaryConfig/legendary/installed.json"));
                files.push(
                    h.join(".var/app/com.heroicgameslauncher.hgl/config/heroic/legendaryConfig/legendary/installed.json"),
                );
            }
        }
    }
    files
}

fn should_replace_game(existing: &ScannedLocalGame, candidate: &ScannedLocalGame) -> bool {
    let cur_lp = existing.last_played.unwrap_or(0);
    let next_lp = candidate.last_played.unwrap_or(0);
    if next_lp != cur_lp {
        return next_lp > cur_lp;
    }
    if existing.cover_url.is_none() && candidate.cover_url.is_some() {
        return true;
    }
    existing.size_on_disk.is_none() && candidate.size_on_disk.is_some()
}

pub fn scan_game_sources<P: AsRef<Path>>(
    steam_roots: &[P],
    gog_dirs: &[P],
    gog_installed_files: &[P],
    epic_manifest_dirs: &[P],
    epic_installed_files: &[P],
) -> LocalGamesScanResult {
    let mut roots_scanned: Vec<String> = Vec::new();
    let mut collected: Vec<ScannedLocalGame> = Vec::new();

    // 1. Steam
    let steam_res = scan_steam_roots(steam_roots);
    roots_scanned.extend(steam_res.roots_scanned);
    for g in steam_res.games {
        collected.push(ScannedLocalGame {
            store: "steam".to_string(),
            canonical_url: format!("https://store.steampowered.com/app/{}/", g.app_id),
            external_id: g.app_id.clone(),
            launch_id: g.app_id,
            name: g.name,
            cover_url: Some(g.cover_url),
            last_played: g.last_played,
            size_on_disk: g.size_on_disk,
        });
    }

    // 2. GOG
    let mut gog_visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut gog_visited_files: HashSet<PathBuf> = HashSet::new();
    let mut gog_files_scanned = 0usize;
    for dir in gog_dirs {
        scan_gog_dir_root(
            dir.as_ref(),
            &mut gog_visited_dirs,
            &mut roots_scanned,
            &mut gog_files_scanned,
            &mut collected,
        );
    }
    for file in gog_installed_files {
        scan_heroic_gog_installed_file(
            file.as_ref(),
            &mut gog_visited_files,
            &mut roots_scanned,
            &mut collected,
        );
    }

    // 3. Epic / Legendary / Heroic
    let mut epic_visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut epic_visited_files: HashSet<PathBuf> = HashSet::new();
    let mut epic_files_scanned = 0usize;
    for dir in epic_manifest_dirs {
        scan_epic_manifests_dir(
            dir.as_ref(),
            &mut epic_visited_dirs,
            &mut roots_scanned,
            &mut epic_files_scanned,
            &mut collected,
        );
    }
    for file in epic_installed_files {
        scan_legendary_installed_file(
            file.as_ref(),
            &mut epic_visited_files,
            &mut roots_scanned,
            &mut collected,
        );
    }

    // Deduplicate by (store, external_id)
    let mut by_key: HashMap<(String, String), ScannedLocalGame> = HashMap::new();
    for game in collected {
        let key = (game.store.clone(), game.external_id.clone());
        match by_key.get(&key) {
            Some(existing) if !should_replace_game(existing, &game) => {}
            _ => {
                by_key.insert(key, game);
            }
        }
    }

    let mut games: Vec<ScannedLocalGame> = by_key.into_values().collect();
    games.sort_by(|a, b| {
        b.last_played
            .unwrap_or(0)
            .cmp(&a.last_played.unwrap_or(0))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.store.cmp(&b.store))
            .then_with(|| a.external_id.cmp(&b.external_id))
    });

    let total_found = games.len();
    let truncated = total_found > MAX_GAMES_RETURNED;
    if truncated {
        games.truncate(MAX_GAMES_RETURNED);
    }

    let mut store_set: HashSet<&str> = HashSet::new();
    for g in &games {
        store_set.insert(g.store.as_str());
    }
    let stores_found: Vec<String> = ["steam", "gog", "epic"]
        .iter()
        .filter(|s| store_set.contains(**s))
        .map(|s| (*s).to_string())
        .collect();

    // Deduplicate roots_scanned while preserving order
    let mut seen_roots: HashSet<String> = HashSet::new();
    roots_scanned.retain(|r| seen_roots.insert(r.clone()));

    LocalGamesScanResult {
        games,
        stores_found,
        roots_scanned,
        total_found,
        truncated,
    }
}

pub fn scan_local_game_libraries(
    custom_dir: Option<&str>,
) -> Result<LocalGamesScanResult, BridgeError> {
    if let Some(raw) = custom_dir {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if !is_safe_steam_path_str(trimmed) {
                return Err(BridgeError::InvalidSteamPath(
                    "custom game library path is invalid",
                ));
            }
            let dir = PathBuf::from(trimmed);
            let installed_json = dir.join("installed.json");
            let mut gog_files = Vec::new();
            let mut epic_files = Vec::new();
            if installed_json.is_file() {
                gog_files.push(installed_json.clone());
                epic_files.push(installed_json);
            }
            return Ok(scan_game_sources(
                &[dir.clone()],
                &[dir.clone()],
                &gog_files,
                &[dir],
                &epic_files,
            ));
        }
    }

    let steam_roots = default_steam_roots();
    let gog_dirs = default_gog_dirs();
    let gog_files = default_gog_installed_files();
    let epic_dirs = default_epic_manifest_dirs();
    let epic_files = default_epic_installed_files();

    Ok(scan_game_sources(
        &steam_roots,
        &gog_dirs,
        &gog_files,
        &epic_dirs,
        &epic_files,
    ))
}

pub fn to_installed_game_keys(games: &[ScannedLocalGame]) -> Vec<InstalledGameKey> {
    games
        .iter()
        .map(|g| InstalledGameKey {
            store: g.store.clone(),
            external_id: g.external_id.clone(),
            launch_id: g.launch_id.clone(),
            name: g.name.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "touched_multistore_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_epic_item_manifests_and_filters_dlcs_engines_and_incomplete() {
        let base_game = r#"{
            "AppName": "77f2b98e2cef40c8a7437518bfac20e7",
            "MainGameAppName": "77f2b98e2cef40c8a7437518bfac20e7",
            "DisplayName": "Alan Wake 2",
            "InstallSize": 94500000000,
            "bIsIncompleteInstall": false,
            "AppCategories": ["public", "games"]
        }"#;
        let parsed = parse_epic_item_manifest(base_game).unwrap();
        assert_eq!(parsed.store, "epic");
        assert_eq!(parsed.external_id, "77f2b98e2cef40c8a7437518bfac20e7");
        assert_eq!(parsed.launch_id, "77f2b98e2cef40c8a7437518bfac20e7");
        assert_eq!(parsed.name, "Alan Wake 2");
        assert_eq!(
            parsed.canonical_url,
            "https://store.epicgames.com/p/77f2b98e2cef40c8a7437518bfac20e7"
        );
        assert_eq!(parsed.size_on_disk, Some(94500000000));

        // DLC rejected when MainGameAppName != AppName
        let dlc = r#"{
            "AppName": "aw2_night_springs_dlc",
            "MainGameAppName": "77f2b98e2cef40c8a7437518bfac20e7",
            "DisplayName": "Alan Wake 2 - Night Springs",
            "AppCategories": ["public", "games"]
        }"#;
        assert_eq!(parse_epic_item_manifest(dlc), None);

        // Unreal Engine and tools filtered out
        let ue = r#"{
            "AppName": "UE_5.4",
            "MainGameAppName": "UE_5.4",
            "DisplayName": "Unreal Engine 5.4",
            "AppCategories": ["public", "engines"]
        }"#;
        assert_eq!(parse_epic_item_manifest(ue), None);

        let incomplete = r#"{
            "AppName": "Sugar",
            "MainGameAppName": "Sugar",
            "DisplayName": "Rocket League",
            "bIsIncompleteInstall": true
        }"#;
        assert_eq!(parse_epic_item_manifest(incomplete), None);

        // Bad/unsafe AppName rejected
        let bad_id = r#"{
            "AppName": "../evil",
            "MainGameAppName": "../evil",
            "DisplayName": "Evil"
        }"#;
        assert_eq!(parse_epic_item_manifest(bad_id), None);
    }

    #[test]
    fn parses_legendary_and_heroic_epic_installed_json() {
        let json = r#"{
            "Sugar": {
                "app_name": "Sugar",
                "title": "Rocket League",
                "is_dlc": false,
                "install_size": 24000000000
            },
            "SugarDLC": {
                "app_name": "SugarDLC",
                "title": "Rocket League Pack",
                "is_dlc": true,
                "install_size": 100
            },
            "UE_5.3": {
                "app_name": "UE_5.3",
                "title": "Unreal Engine 5.3",
                "is_dlc": false
            },
            "HadesEpic": {
                "app_name": "HadesEpic",
                "title": "Hades",
                "is_dlc": false,
                "art_cover": "https://cdn1.epicgames.com/salesEvent/hades.jpg"
            }
        }"#;
        let games = parse_legendary_installed_json(json);
        assert_eq!(games.len(), 2);
        let names: HashSet<&str> = games.iter().map(|g| g.name.as_str()).collect();
        assert!(names.contains("Rocket League"));
        assert!(names.contains("Hades"));
        let hades = games.iter().find(|g| g.external_id == "HadesEpic").unwrap();
        assert_eq!(
            hades.cover_url.as_deref(),
            Some("https://cdn1.epicgames.com/salesEvent/hades.jpg")
        );
    }

    #[test]
    fn parses_gog_info_and_heroic_gog_installed_json_and_filters_dlcs() {
        let gog_base = r#"{
            "gameId": "1207658924",
            "rootGameId": "1207658924",
            "name": "The Witcher 3: Wild Hunt"
        }"#;
        let parsed = parse_gog_info_manifest(gog_base).unwrap();
        assert_eq!(parsed.store, "gog");
        assert_eq!(parsed.external_id, "1207658924");
        assert_eq!(parsed.launch_id, "1207658924");
        assert_eq!(parsed.name, "The Witcher 3: Wild Hunt");
        assert_eq!(parsed.canonical_url, "https://www.gog.com/en/game/1207658924");

        // DLC filtered when rootGameId != gameId
        let gog_dlc = r#"{
            "gameId": "1640424747",
            "rootGameId": "1207658924",
            "name": "The Witcher 3: Blood and Wine"
        }"#;
        assert_eq!(parse_gog_info_manifest(gog_dlc), None);

        // Heroic GOG installed.json + library.json metadata lookup
        let library_json = r#"{
            "games": [
                {
                    "app_name": "1495134320",
                    "title": "Cyberpunk 2077",
                    "art_cover": "https://images.gog-statics.com/cp2077.jpg"
                }
            ]
        }"#;
        let lib_meta = parse_heroic_gog_library_meta(library_json);
        let installed_json = r#"{
            "installed": [
                {
                    "appName": "1495134320",
                    "install_size": 70000000000,
                    "is_dlc": false
                },
                {
                    "appName": "1555555555",
                    "title": "Phantom Liberty DLC",
                    "is_dlc": true
                },
                {
                    "appName": "1423049311",
                    "title": "Hollow Knight",
                    "is_dlc": false
                }
            ]
        }"#;
        let heroic_games = parse_heroic_gog_installed_json(installed_json, &lib_meta);
        assert_eq!(heroic_games.len(), 2);
        let cp = heroic_games
            .iter()
            .find(|g| g.external_id == "1495134320")
            .unwrap();
        assert_eq!(cp.name, "Cyberpunk 2077");
        assert_eq!(
            cp.cover_url.as_deref(),
            Some("https://images.gog-statics.com/cp2077.jpg")
        );
        assert_eq!(cp.size_on_disk, Some(70000000000));
    }

    #[test]
    fn scans_multistore_tempdir_dedups_sorts_and_converts_installed_keys() {
        let base = make_temp_dir("combined");
        let steam_root = base.join("Steam");
        let steamapps = steam_root.join("steamapps");
        let gog_root = base.join("GOG Games");
        let gog_game_dir = gog_root.join("Witcher3");
        let heroic_gog_dir = base.join("heroic_gog");
        let epic_manifests = base.join("EpicManifests");
        let legendary_dir = base.join("legendary");

        fs::create_dir_all(&steamapps).unwrap();
        fs::create_dir_all(&gog_game_dir).unwrap();
        fs::create_dir_all(&heroic_gog_dir).unwrap();
        fs::create_dir_all(&epic_manifests).unwrap();
        fs::create_dir_all(&legendary_dir).unwrap();

        // Steam: Disco Elysium (lastPlayed 5000)
        fs::write(
            steamapps.join("appmanifest_632470.acf"),
            r#""AppState" { "appid" "632470" "name" "Disco Elysium" "LastPlayed" "5000" }"#,
        )
        .unwrap();

        // GOG: goggame info (base + DLC) + Heroic duplicate with cover
        fs::write(
            gog_game_dir.join("goggame-1207658924.info"),
            r#"{"gameId":"1207658924","rootGameId":"1207658924","name":"The Witcher 3: Wild Hunt"}"#,
        )
        .unwrap();
        fs::write(
            gog_game_dir.join("goggame-1640424747.info"),
            r#"{"gameId":"1640424747","rootGameId":"1207658924","name":"Blood and Wine DLC"}"#,
        )
        .unwrap();
        fs::write(
            heroic_gog_dir.join("library.json"),
            r#"{"games":[{"app_name":"1207658924","title":"The Witcher 3: Wild Hunt","art_cover":"https://images.gog-statics.com/w3.jpg"}]}"#,
        )
        .unwrap();
        fs::write(
            heroic_gog_dir.join("installed.json"),
            r#"{"installed":[{"appName":"1207658924","is_dlc":false,"last_played":3000}]}"#,
        )
        .unwrap();

        // Epic: .item manifest (Alan Wake 2) + Legendary (Hades)
        fs::write(
            epic_manifests.join("aw2.item"),
            r#"{"AppName":"AW2Main","MainGameAppName":"AW2Main","DisplayName":"Alan Wake 2","AppCategories":["games"]}"#,
        )
        .unwrap();
        fs::write(
            legendary_dir.join("installed.json"),
            r#"{"HadesEpic":{"app_name":"HadesEpic","title":"Hades","is_dlc":false}}"#,
        )
        .unwrap();

        let result = scan_game_sources(
            &[steam_root.as_path()],
            &[gog_root.as_path()],
            &[heroic_gog_dir.join("installed.json").as_path()],
            &[epic_manifests.as_path()],
            &[legendary_dir.join("installed.json").as_path()],
        );

        assert_eq!(result.stores_found, vec!["steam", "gog", "epic"]);
        assert_eq!(result.total_found, 4);
        assert!(!result.truncated);

        // Sort order: Disco Elysium (5000), Witcher 3 (3000, deduped keeping cover+lastPlayed), Alan Wake 2 (None, 'a'), Hades (None, 'h')
        let summary: Vec<(&str, &str)> = result
            .games
            .iter()
            .map(|g| (g.store.as_str(), g.external_id.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("steam", "632470"),
                ("gog", "1207658924"),
                ("epic", "AW2Main"),
                ("epic", "HadesEpic"),
            ]
        );
        assert_eq!(
            result.games[1].cover_url.as_deref(),
            Some("https://images.gog-statics.com/w3.jpg")
        );

        let keys = to_installed_game_keys(&result.games);
        assert_eq!(keys.len(), 4);
        assert_eq!(keys[2].store, "epic");
        assert_eq!(keys[2].launch_id, "AW2Main");

        // Custom dir scanning works for a single folder and rejects traversal
        let custom_gog = scan_local_game_libraries(Some(gog_root.to_str().unwrap())).unwrap();
        assert_eq!(custom_gog.stores_found, vec!["gog"]);
        assert_eq!(custom_gog.total_found, 1);

        assert!(matches!(
            scan_local_game_libraries(Some("../etc/passwd")),
            Err(BridgeError::InvalidSteamPath(_))
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
