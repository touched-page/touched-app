use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::BridgeError;

pub const MAX_VDF_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ACF_FILE_BYTES: usize = 512 * 1024;
pub const MAX_LIBRARY_ROOTS: usize = 32;
pub const MAX_ACF_FILES_SCANNED: usize = 4000;
pub const MAX_GAMES_RETURNED: usize = 500;
const MAX_VDF_DEPTH: usize = 16;
const MAX_PATH_CHARS: usize = 1024;
const MAX_GAME_NAME_CHARS: usize = 200;

const BLOCKED_RUNTIME_APP_IDS: &[&str] = &[
    "1007",    // Steamworks SDK Redist
    "228980",  // Steamworks Common Redistributables
    "250820",  // SteamVR
    "431960",  // Wallpaper Engine
    "1070560", // Steam Linux Runtime 1.0 (scout)
    "1161040", // Proton BattlEye Runtime
    "1391110", // Steam Linux Runtime 2.0 (soldier)
    "1628350", // Steam Linux Runtime 3.0 (sniper)
    "1826330", // Proton EasyAntiCheat Runtime
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SteamScannedGame {
    pub app_id: String,
    pub name: String,
    pub last_played: Option<u64>,
    pub size_on_disk: Option<u64>,
    pub cover_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SteamScanResult {
    pub games: Vec<SteamScannedGame>,
    pub roots_scanned: Vec<String>,
    pub total_found: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
enum VdfValue {
    Str(String),
    Map(Vec<(String, VdfValue)>),
}

impl VdfValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            Self::Map(_) => None,
        }
    }

    fn as_map(&self) -> Option<&[(String, VdfValue)]> {
        match self {
            Self::Map(entries) => Some(entries.as_slice()),
            Self::Str(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Atom(String),
    LBrace,
    RBrace,
}

fn tokenize_vdf(input: &str) -> Vec<Token> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut tokens = Vec::new();
    let mut chars = trimmed.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '/' {
            chars.next();
            if chars.peek() == Some(&'/') {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\n' {
                        break;
                    }
                }
                continue;
            }
            // Bare '/' outside comment: treat as unquoted atom start
            let mut atom = String::from("/");
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || c == '{' || c == '}' || c == '"' {
                    break;
                }
                atom.push(c);
                chars.next();
            }
            tokens.push(Token::Atom(atom));
            continue;
        }
        if ch == '{' {
            chars.next();
            tokens.push(Token::LBrace);
            continue;
        }
        if ch == '}' {
            chars.next();
            tokens.push(Token::RBrace);
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut val = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '"' {
                    closed = true;
                    break;
                }
                if c == '\\' {
                    match chars.next() {
                        Some('\\') => val.push('\\'),
                        Some('"') => val.push('"'),
                        Some('n') => val.push('\n'),
                        Some('r') => val.push('\r'),
                        Some('t') => val.push('\t'),
                        Some(other) => {
                            val.push('\\');
                            val.push(other);
                        }
                        None => break,
                    }
                } else {
                    val.push(c);
                }
            }
            if closed {
                tokens.push(Token::Atom(val));
            }
            continue;
        }

        let mut atom = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() || c == '{' || c == '}' || c == '"' {
                break;
            }
            atom.push(c);
            chars.next();
        }
        if !atom.is_empty() {
            tokens.push(Token::Atom(atom));
        }
    }

    tokens
}

fn parse_vdf_map(tokens: &[Token], idx: &mut usize, depth: usize) -> Vec<(String, VdfValue)> {
    let mut entries = Vec::new();
    if depth > MAX_VDF_DEPTH {
        while *idx < tokens.len() {
            if tokens[*idx] == Token::RBrace {
                *idx += 1;
                break;
            }
            *idx += 1;
        }
        return entries;
    }

    while *idx < tokens.len() {
        match &tokens[*idx] {
            Token::RBrace => {
                *idx += 1;
                break;
            }
            Token::LBrace => {
                *idx += 1;
                let _ = parse_vdf_map(tokens, idx, depth + 1);
            }
            Token::Atom(key) => {
                let key_owned = key.clone();
                *idx += 1;
                if *idx >= tokens.len() {
                    break;
                }
                match &tokens[*idx] {
                    Token::Atom(val) => {
                        entries.push((key_owned, VdfValue::Str(val.clone())));
                        *idx += 1;
                    }
                    Token::LBrace => {
                        *idx += 1;
                        let nested = parse_vdf_map(tokens, idx, depth + 1);
                        entries.push((key_owned, VdfValue::Map(nested)));
                    }
                    Token::RBrace => {
                        // Malformed key without value before closing brace
                        break;
                    }
                }
            }
        }
    }

    entries
}

fn parse_vdf_root(content: &str) -> Vec<(String, VdfValue)> {
    let tokens = tokenize_vdf(content);
    let mut idx = 0;
    parse_vdf_map(&tokens, &mut idx, 0)
}

fn find_ci<'a>(entries: &'a [(String, VdfValue)], key: &str) -> Option<&'a VdfValue> {
    entries
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

pub fn is_safe_steam_path_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PATH_CHARS {
        return false;
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return false;
    }
    for seg in trimmed.split(['/', '\\']) {
        if seg == ".." {
            return false;
        }
    }
    !Path::new(trimmed)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

pub fn parse_library_folders_vdf(content: &str) -> Vec<String> {
    let root = parse_vdf_root(content);
    let section = find_ci(&root, "libraryfolders")
        .and_then(VdfValue::as_map)
        .unwrap_or(root.as_slice());

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for (key, value) in section {
        let is_numeric_slot = !key.is_empty() && key.bytes().all(|b| b.is_ascii_digit());
        let candidate = match value {
            // Legacy format: "1" "D:\\SteamLibrary"
            VdfValue::Str(s) if is_numeric_slot => Some(s.as_str()),
            // Modern format: "0" { "path" "C:\\Program Files (x86)\\Steam" ... }
            VdfValue::Map(inner) => find_ci(inner, "path").and_then(VdfValue::as_str),
            _ => None,
        };
        if let Some(raw_path) = candidate {
            let trimmed = raw_path.trim();
            if is_safe_steam_path_str(trimmed) {
                let dedup_key = trimmed.to_ascii_lowercase();
                if seen.insert(dedup_key) {
                    out.push(trimmed.to_string());
                }
            }
        }
    }

    out
}

pub fn steam_cover_url(app_id: &str) -> String {
    format!(
        "https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/{app_id}/library_600x900_2x.jpg"
    )
}

pub fn is_non_game_runtime(app_id: &str, name: &str) -> bool {
    if BLOCKED_RUNTIME_APP_IDS.contains(&app_id) {
        return true;
    }
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    lower == "proton"
        || lower.starts_with("proton ")
        || lower.starts_with("steam linux runtime")
        || lower.starts_with("steamworks common redistributables")
        || lower.starts_with("steamworks sdk")
        || lower == "steamvr"
        || lower.starts_with("steamvr ")
        || lower == "wallpaper engine"
        || lower.starts_with("wallpaper engine")
        || lower.starts_with("source sdk")
        || lower.ends_with(" dedicated server")
        || lower.ends_with("- dedicated server")
}

fn sanitize_game_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    cleaned.chars().take(MAX_GAME_NAME_CHARS).collect()
}

pub fn parse_app_manifest_acf(content: &str) -> Option<SteamScannedGame> {
    let root = parse_vdf_root(content);
    let state = find_ci(&root, "AppState")
        .and_then(VdfValue::as_map)
        .unwrap_or(root.as_slice());

    let raw_id = find_ci(state, "appid").and_then(VdfValue::as_str)?.trim();
    if raw_id.is_empty()
        || raw_id.len() > 10
        || !raw_id.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let parsed_id: u64 = raw_id.parse().ok()?;
    if parsed_id == 0 {
        return None;
    }
    let app_id = parsed_id.to_string();

    let raw_name = find_ci(state, "name").and_then(VdfValue::as_str)?;
    let name = sanitize_game_name(raw_name);
    if name.is_empty() || is_non_game_runtime(&app_id, &name) {
        return None;
    }

    let last_played = find_ci(state, "LastPlayed")
        .and_then(VdfValue::as_str)
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0);

    let size_on_disk = find_ci(state, "SizeOnDisk")
        .and_then(VdfValue::as_str)
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0);

    Some(SteamScannedGame {
        cover_url: steam_cover_url(&app_id),
        app_id,
        name,
        last_played,
        size_on_disk,
    })
}

pub fn default_steam_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    #[cfg(target_os = "windows")]
    {
        roots.push(PathBuf::from(r"C:\Program Files (x86)\Steam"));
        roots.push(PathBuf::from(r"C:\Program Files\Steam"));
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            let p = PathBuf::from(pf86).join("Steam");
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            let p = PathBuf::from(pf).join("Steam");
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                roots.push(
                    PathBuf::from(home)
                        .join("Library")
                        .join("Application Support")
                        .join("Steam"),
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let h = PathBuf::from(home);
                roots.push(h.join(".local/share/Steam"));
                roots.push(h.join(".steam/steam"));
                roots.push(h.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"));
            }
        }
    }

    roots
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
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn resolve_steamapps_dir(canonical_root: &Path) -> Option<PathBuf> {
    if let Some(name) = canonical_root.file_name().and_then(|n| n.to_str()) {
        if name.eq_ignore_ascii_case("steamapps") {
            return Some(canonical_root.to_path_buf());
        }
    }
    for sub in ["steamapps", "SteamApps"] {
        let candidate = canonical_root.join(sub);
        if let Ok(resolved) = std::fs::canonicalize(&candidate) {
            if resolved.is_dir() {
                return Some(resolved);
            }
        }
    }
    None
}

fn is_appmanifest_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.starts_with("appmanifest_") || !lower.ends_with(".acf") {
        return false;
    }
    let id_part = &lower["appmanifest_".len()..lower.len() - ".acf".len()];
    !id_part.is_empty() && id_part.bytes().all(|b| b.is_ascii_digit())
}

pub fn scan_steam_roots<P: AsRef<Path>>(roots: &[P]) -> SteamScanResult {
    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    for root in roots {
        let p = root.as_ref();
        if let Some(s) = p.to_str() {
            if !is_safe_steam_path_str(s) {
                continue;
            }
        }
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            continue;
        }
        queue.push_back(p.to_path_buf());
    }

    let mut visited_roots: HashSet<PathBuf> = HashSet::new();
    let mut visited_steamapps: HashSet<PathBuf> = HashSet::new();
    let mut roots_scanned: Vec<String> = Vec::new();
    let mut games_by_id: HashMap<String, SteamScannedGame> = HashMap::new();
    let mut files_scanned: usize = 0;

    while let Some(candidate) = queue.pop_front() {
        if visited_roots.len() >= MAX_LIBRARY_ROOTS {
            break;
        }
        if candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            continue;
        }
        let Ok(canonical_root) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !canonical_root.is_dir() || !visited_roots.insert(canonical_root.clone()) {
            continue;
        }

        let steamapps_dir = resolve_steamapps_dir(&canonical_root);

        // Follow extra Steam library folders declared in libraryfolders.vdf
        let mut vdf_candidates = Vec::new();
        if let Some(ref sa) = steamapps_dir {
            vdf_candidates.push(sa.join("libraryfolders.vdf"));
        }
        vdf_candidates.push(canonical_root.join("config").join("libraryfolders.vdf"));
        vdf_candidates.push(canonical_root.join("libraryfolders.vdf"));

        for vdf_path in vdf_candidates {
            if let Some(vdf_content) = read_bounded_utf8(&vdf_path, MAX_VDF_FILE_BYTES) {
                for extra_root in parse_library_folders_vdf(&vdf_content) {
                    if visited_roots.len() + queue.len() >= MAX_LIBRARY_ROOTS * 2 {
                        break;
                    }
                    queue.push_back(PathBuf::from(extra_root));
                }
            }
        }

        let Some(sa_dir) = steamapps_dir else {
            continue;
        };
        if !visited_steamapps.insert(sa_dir.clone()) {
            continue;
        }
        roots_scanned.push(sa_dir.to_string_lossy().into_owned());

        let Ok(entries) = std::fs::read_dir(&sa_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if files_scanned >= MAX_ACF_FILES_SCANNED {
                break;
            }
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if !is_appmanifest_filename(name_str) {
                continue;
            }
            let path = entry.path();
            // Reject broken symlinks safely via metadata()
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            files_scanned += 1;

            let Some(acf_content) = read_bounded_utf8(&path, MAX_ACF_FILE_BYTES) else {
                continue;
            };
            let Some(game) = parse_app_manifest_acf(&acf_content) else {
                continue;
            };

            match games_by_id.get(&game.app_id) {
                Some(existing)
                    if existing.last_played.unwrap_or(0) >= game.last_played.unwrap_or(0) => {}
                _ => {
                    games_by_id.insert(game.app_id.clone(), game);
                }
            }
        }
    }

    let mut games: Vec<SteamScannedGame> = games_by_id.into_values().collect();
    games.sort_by(|a, b| {
        b.last_played
            .unwrap_or(0)
            .cmp(&a.last_played.unwrap_or(0))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.app_id.cmp(&b.app_id))
    });

    let total_found = games.len();
    let truncated = total_found > MAX_GAMES_RETURNED;
    if truncated {
        games.truncate(MAX_GAMES_RETURNED);
    }

    SteamScanResult {
        games,
        roots_scanned,
        total_found,
        truncated,
    }
}

pub fn scan_local_steam_library(custom_dir: Option<&str>) -> Result<SteamScanResult, BridgeError> {
    if let Some(raw) = custom_dir {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if !is_safe_steam_path_str(trimmed) {
                return Err(BridgeError::InvalidSteamPath(
                    "custom steam library path is invalid",
                ));
            }
            return Ok(scan_steam_roots(&[PathBuf::from(trimmed)]));
        }
    }
    let defaults = default_steam_roots();
    Ok(scan_steam_roots(&defaults))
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
            "touched_steam_scan_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_modern_and_legacy_libraryfolders_vdf_and_rejects_traversal() {
        let modern = r#"
// Steam modern library folders
"libraryfolders"
{
	"0"
	{
		"path"		"C:\\Program Files (x86)\\Steam"
		"label"		""
		"apps"
		{
			"1091500"		"70000000000"
		}
	}
	"1"
	{
		"path"		"D:\\SteamLibrary"
		"totalsize"	"1000000000"
	}
	"2"
	{
		"path"		"/mnt/games/../etc/passwd"
	}
	"3"
	{
		"path"		"d:\\steamlibrary"
	}
}
"#;
        let paths = parse_library_folders_vdf(modern);
        assert_eq!(
            paths,
            vec![
                r"C:\Program Files (x86)\Steam".to_string(),
                r"D:\SteamLibrary".to_string(),
            ]
        );

        let legacy = "\u{feff}\"LibraryFolders\"\r\n{\r\n\t\"TimeNextStatsReport\"\t\t\"1610000000\"\r\n\t\"ContentStatsID\"\t\t\"-123456\"\r\n\t\"1\"\t\t\"E:\\\\Games\\\\Steam\"\r\n\t\"2\"\t\t\"/mnt/ssd/SteamLibrary\"\r\n\t\"3\"\t\t\"..\\\\escape\"\r\n}\r\n";
        let legacy_paths = parse_library_folders_vdf(legacy);
        assert_eq!(
            legacy_paths,
            vec![
                r"E:\Games\Steam".to_string(),
                "/mnt/ssd/SteamLibrary".to_string(),
            ]
        );
    }

    #[test]
    fn parses_app_manifest_acf_and_filters_non_game_runtimes() {
        let valid_acf = r#"
"AppState"
{
	"appid"		"632470"
	"Universe"		"1"
	"name"		"Disco Elysium"
	"StateFlags"		"4"
	"LastPlayed"		"1733200000"
	"SizeOnDisk"		"9876543210"
}
"#;
        let game = parse_app_manifest_acf(valid_acf).unwrap();
        assert_eq!(game.app_id, "632470");
        assert_eq!(game.name, "Disco Elysium");
        assert_eq!(game.last_played, Some(1733200000));
        assert_eq!(game.size_on_disk, Some(9876543210));
        assert_eq!(
            game.cover_url,
            "https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/632470/library_600x900_2x.jpg"
        );

        // Zero LastPlayed becomes None
        let never_played = r#""AppState" { "appid" "367520" "name" "Hollow Knight" "LastPlayed" "0" "SizeOnDisk" "0" }"#;
        let hk = parse_app_manifest_acf(never_played).unwrap();
        assert_eq!(hk.app_id, "367520");
        assert_eq!(hk.last_played, None);
        assert_eq!(hk.size_on_disk, None);

        // Runtimes and tools strictly filtered out
        let filtered_samples = [
            r#""AppState" { "appid" "228980" "name" "Steamworks Common Redistributables" }"#,
            r#""AppState" { "appid" "1493710" "name" "Proton Experimental" }"#,
            r#""AppState" { "appid" "2805730" "name" "Proton 9.0 (Beta)" }"#,
            r#""AppState" { "appid" "1628350" "name" "Steam Linux Runtime 3.0 (sniper)" }"#,
            r#""AppState" { "appid" "250820" "name" "SteamVR" }"#,
            r#""AppState" { "appid" "431960" "name" "Wallpaper Engine" }"#,
            r#""AppState" { "appid" "999999" "name" "Palworld Dedicated Server" }"#,
        ];
        for sample in filtered_samples {
            assert_eq!(
                parse_app_manifest_acf(sample),
                None,
                "expected runtime/tool to be filtered: {sample}"
            );
        }
    }

    #[test]
    fn handles_malformed_and_corrupt_vdf_without_panicking() {
        let malformed = [
            "",
            "   \n\t  ",
            "\"unterminated quote",
            "\"AppState\" { \"appid\" \"123\" \"name\" ",
            "{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{",
            "}}}}}",
            "\0\x01\x02binary garbage",
            "\"AppState\" { \"appid\" \"abc\" \"name\" \"Bad ID\" }",
            "\"AppState\" { \"appid\" \"0\" \"name\" \"Zero ID\" }",
            "\"AppState\" { \"appid\" \"1091500\" \"name\" \"   \" }",
        ];
        for raw in malformed {
            assert_eq!(parse_app_manifest_acf(raw), None);
            assert!(parse_library_folders_vdf(raw).is_empty());
        }
    }

    #[test]
    fn scans_real_tempdir_follows_extra_library_dedups_sorts_and_ignores_broken_symlinks() {
        let base = make_temp_dir("roundtrip");
        let root_a = base.join("steam_main");
        let sa_a = root_a.join("steamapps");
        let root_b = base.join("steam_extra");
        let sa_b = root_b.join("steamapps");
        fs::create_dir_all(&sa_a).unwrap();
        fs::create_dir_all(&sa_b).unwrap();

        let root_b_escaped = root_b.to_string_lossy().replace('\\', "\\\\");
        let vdf = format!(
            r#""libraryfolders"
{{
    "0"
    {{
        "path" "{}"
    }}
    "1"
    {{
        "path" "{}"
    }}
    "2"
    {{
        "path" "/nonexistent/../escape"
    }}
}}"#,
            root_a.to_string_lossy().replace('\\', "\\\\"),
            root_b_escaped
        );
        fs::write(sa_a.join("libraryfolders.vdf"), vdf).unwrap();

        // Root A games + runtime + older duplicate of 632470
        fs::write(
            sa_a.join("appmanifest_632470.acf"),
            r#""AppState" { "appid" "632470" "name" "Disco Elysium" "LastPlayed" "1000" }"#,
        )
        .unwrap();
        fs::write(
            sa_a.join("appmanifest_228980.acf"),
            r#""AppState" { "appid" "228980" "name" "Steamworks Common Redistributables" "LastPlayed" "999999" }"#,
        )
        .unwrap();
        fs::write(
            sa_a.join("appmanifest_1493710.acf"),
            r#""AppState" { "appid" "1493710" "name" "Proton Experimental" }"#,
        )
        .unwrap();
        fs::write(
            sa_a.join("appmanifest_367520.acf"),
            r#""AppState" { "appid" "367520" "name" "Hollow Knight" "LastPlayed" "0" }"#,
        )
        .unwrap();
        // Non-manifest file ignored
        fs::write(sa_a.join("notes.txt"), "ignore me").unwrap();

        // Broken symlink ignored safely on Unix
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(
                base.join("does_not_exist.acf"),
                sa_a.join("appmanifest_888888.acf"),
            );
        }

        // Root B games: newer duplicate of 632470 + another game + unplayed alphabetical tie-breaker
        fs::write(
            sa_b.join("appmanifest_632470.acf"),
            r#""AppState" { "appid" "632470" "name" "Disco Elysium" "LastPlayed" "2000" "SizeOnDisk" "555" }"#,
        )
        .unwrap();
        fs::write(
            sa_b.join("appmanifest_1091500.acf"),
            r#""AppState" { "appid" "1091500" "name" "Cyberpunk 2077" "LastPlayed" "3000" }"#,
        )
        .unwrap();
        fs::write(
            sa_b.join("appmanifest_504230.acf"),
            r#""AppState" { "appid" "504230" "name" "Celeste" }"#,
        )
        .unwrap();

        let result = scan_steam_roots(&[&root_a]);
        assert_eq!(result.roots_scanned.len(), 2);
        assert_eq!(result.total_found, 4);
        assert!(!result.truncated);

        let ids: Vec<&str> = result.games.iter().map(|g| g.app_id.as_str()).collect();
        // Order: Cyberpunk 2077 (3000), Disco Elysium (2000, deduped to newer), Celeste (None, 'c'), Hollow Knight (None, 'h')
        assert_eq!(ids, vec!["1091500", "632470", "504230", "367520"]);
        assert_eq!(result.games[1].last_played, Some(2000));
        assert_eq!(result.games[1].size_on_disk, Some(555));

        // Scanning steamapps directly also works
        let direct = scan_local_steam_library(Some(sa_b.to_str().unwrap())).unwrap();
        assert_eq!(direct.total_found, 3);

        // Rejects path traversal in custom_dir
        assert!(matches!(
            scan_local_steam_library(Some("../etc/passwd")),
            Err(BridgeError::InvalidSteamPath(_))
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
