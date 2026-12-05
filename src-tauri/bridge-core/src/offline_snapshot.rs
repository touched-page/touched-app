use std::fs;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_config::validate_node_origin;

pub const OFFLINE_SNAPSHOT_VERSION: u32 = 1;
pub const MAX_OFFLINE_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
pub const OFFLINE_SNAPSHOT_FILENAME: &str = "offline-snapshot.json";

const MAX_WORKS_COUNT: usize = 10_000;
const MAX_POSTS_COUNT: usize = 2_000;

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "email",
    "emails",
    "cookie",
    "cookies",
    "setcookie",
    "token",
    "accesstoken",
    "refreshtoken",
    "sessiontoken",
    "idtoken",
    "csrftoken",
    "password",
    "passwd",
    "passwordhash",
    "secret",
    "secrets",
    "apikey",
    "apikeys",
    "ownerkey",
    "privatekey",
    "authorization",
    "credential",
    "credentials",
    "session",
    "sessions",
    "sessionid",
    "oauth",
    "oauthtoken",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineProfile {
    pub handle: String,
    pub display_name: String,
    pub bio: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineWorkItem {
    pub public_id: String,
    pub title: String,
    pub category: String,
    pub rating: Option<u8>,
    pub tier_label: String,
    pub status_text: String,
    pub summary_note: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflinePostItem {
    pub slug: String,
    pub title: String,
    pub summary: String,
    pub published_at: String,
    pub body_markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineSnapshotV1 {
    pub version: u32,
    pub synced_at: String,
    pub node_origin: String,
    pub profile: OfflineProfile,
    pub works: Vec<OfflineWorkItem>,
    pub posts: Vec<OfflinePostItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineSnapshotMeta {
    pub exists: bool,
    pub synced_at: Option<String>,
    pub node_origin: Option<String>,
    pub works_count: usize,
    pub posts_count: usize,
    pub bytes: u64,
}

impl Default for OfflineSnapshotMeta {
    fn default() -> Self {
        Self {
            exists: false,
            synced_at: None,
            node_origin: None,
            works_count: 0,
            posts_count: 0,
            bytes: 0,
        }
    }
}

fn normalize_key_for_secret_check(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn find_forbidden_secret_key(value: &Value, depth: usize) -> Option<String> {
    if depth > 16 {
        return Some("nesting_depth_exceeded".to_string());
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let norm = normalize_key_for_secret_check(key);
                if FORBIDDEN_SECRET_KEYS.contains(&norm.as_str())
                    || norm.ends_with("secret")
                    || norm.ends_with("token")
                    || norm.ends_with("password")
                    || norm.ends_with("apikey")
                    || norm.ends_with("cookie")
                {
                    return Some(key.clone());
                }
                if let Some(found) = find_forbidden_secret_key(child, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items {
                if let Some(found) = find_forbidden_secret_key(item, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn sanitize_single_line(raw: Option<&str>, max_chars: usize) -> String {
    let Some(text) = raw else {
        return String::new();
    };
    text.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_multiline(raw: Option<&str>, max_chars: usize) -> String {
    let Some(text) = raw else {
        return String::new();
    };
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn normalize_category(raw: Option<&str>) -> String {
    match raw
        .unwrap_or("other")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "game" | "games" => "game".to_string(),
        "screen" | "movie" | "film" | "tv" | "anime" | "video" => "screen".to_string(),
        "book" | "books" | "novel" | "manga" | "comic" => "book".to_string(),
        "audio" | "music" | "album" | "podcast" => "audio".to_string(),
        _ => "other".to_string(),
    }
}

/// Validates and sanitizes an incoming offline snapshot JSON payload against schema v1.
///
/// Enforces:
/// - Raw size <= 4 MB
/// - Rejects any secret/credential/cookie/token/email fields anywhere in the JSON tree
/// - Schema version == 1 and canonical `nodeOrigin`
/// - Strictly whitelisted fields only (drops any unexpected extra keys)
pub fn validate_and_sanitize_offline_snapshot(raw_json: &str) -> Result<OfflineSnapshotV1, String> {
    if raw_json.is_empty() {
        return Err("invalid_snapshot: empty payload".to_string());
    }
    if raw_json.len() > MAX_OFFLINE_SNAPSHOT_BYTES {
        return Err("invalid_snapshot: payload_too_large".to_string());
    }

    let root: Value = serde_json::from_str(raw_json)
        .map_err(|_| "invalid_snapshot: malformed json".to_string())?;
    let obj = root
        .as_object()
        .ok_or_else(|| "invalid_snapshot: root must be a json object".to_string())?;

    if let Some(forbidden) = find_forbidden_secret_key(&root, 0) {
        return Err(format!("invalid_snapshot: forbidden_secret_field ({forbidden})"));
    }

    let version = obj
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "invalid_snapshot: version must be 1".to_string())?;
    if version != OFFLINE_SNAPSHOT_VERSION as u64 {
        return Err("invalid_snapshot: unsupported version".to_string());
    }

    let synced_at = sanitize_single_line(obj.get("syncedAt").and_then(|v| v.as_str()), 64);
    if synced_at.is_empty() {
        return Err("invalid_snapshot: syncedAt is required".to_string());
    }

    let raw_origin = obj
        .get("nodeOrigin")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "invalid_snapshot: nodeOrigin is required".to_string())?;
    let node_origin = validate_node_origin(raw_origin)?;

    let profile_obj = obj
        .get("profile")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "invalid_snapshot: profile object is required".to_string())?;
    let handle = sanitize_single_line(profile_obj.get("handle").and_then(|v| v.as_str()), 64);
    if handle.is_empty() {
        return Err("invalid_snapshot: profile.handle is required".to_string());
    }
    let display_name = sanitize_single_line(
        profile_obj.get("displayName").and_then(|v| v.as_str()),
        80,
    );
    let bio = sanitize_multiline(profile_obj.get("bio").and_then(|v| v.as_str()), 400);

    let works_arr = obj
        .get("works")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "invalid_snapshot: works array is required".to_string())?;
    if works_arr.len() > MAX_WORKS_COUNT {
        return Err("invalid_snapshot: works count exceeds limit".to_string());
    }

    let mut works = Vec::with_capacity(works_arr.len());
    for item in works_arr {
        let Some(w) = item.as_object() else {
            return Err("invalid_snapshot: work entry must be an object".to_string());
        };
        let public_id = sanitize_single_line(w.get("publicId").and_then(|v| v.as_str()), 64);
        let title = sanitize_single_line(w.get("title").and_then(|v| v.as_str()), 240);
        if public_id.is_empty() || title.is_empty() {
            continue;
        }
        let rating = match w.get("rating") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => match n.as_u64() {
                Some(r @ 1..=5) => Some(r as u8),
                _ => return Err("invalid_snapshot: work rating must be 1..=5 or null".to_string()),
            },
            _ => return Err("invalid_snapshot: work rating must be 1..=5 or null".to_string()),
        };
        works.push(OfflineWorkItem {
            public_id,
            title,
            category: normalize_category(w.get("category").and_then(|v| v.as_str())),
            rating,
            tier_label: sanitize_single_line(w.get("tierLabel").and_then(|v| v.as_str()), 32),
            status_text: sanitize_single_line(w.get("statusText").and_then(|v| v.as_str()), 160),
            summary_note: sanitize_multiline(w.get("summaryNote").and_then(|v| v.as_str()), 4000),
            updated_at: sanitize_single_line(w.get("updatedAt").and_then(|v| v.as_str()), 64),
        });
    }

    let posts_arr = obj
        .get("posts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "invalid_snapshot: posts array is required".to_string())?;
    if posts_arr.len() > MAX_POSTS_COUNT {
        return Err("invalid_snapshot: posts count exceeds limit".to_string());
    }

    let mut posts = Vec::with_capacity(posts_arr.len());
    for item in posts_arr {
        let Some(p) = item.as_object() else {
            return Err("invalid_snapshot: post entry must be an object".to_string());
        };
        let slug = sanitize_single_line(p.get("slug").and_then(|v| v.as_str()), 160);
        let title = sanitize_single_line(p.get("title").and_then(|v| v.as_str()), 240);
        if slug.is_empty() && title.is_empty() {
            continue;
        }
        posts.push(OfflinePostItem {
            slug,
            title,
            summary: sanitize_multiline(p.get("summary").and_then(|v| v.as_str()), 600),
            published_at: sanitize_single_line(p.get("publishedAt").and_then(|v| v.as_str()), 64),
            body_markdown: sanitize_multiline(
                p.get("bodyMarkdown").and_then(|v| v.as_str()),
                100_000,
            ),
        });
    }

    let sanitized = OfflineSnapshotV1 {
        version: OFFLINE_SNAPSHOT_VERSION,
        synced_at,
        node_origin,
        profile: OfflineProfile {
            handle,
            display_name,
            bio,
        },
        works,
        posts,
    };

    let serialized_len = serde_json::to_vec(&sanitized)
        .map_err(|err| format!("invalid_snapshot: serialize_failed: {err}"))?
        .len();
    if serialized_len > MAX_OFFLINE_SNAPSHOT_BYTES {
        return Err("invalid_snapshot: payload_too_large".to_string());
    }

    Ok(sanitized)
}

fn write_bytes_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| format!("snapshot_io_failed: {err}"))?;
        file.write_all(bytes)
            .map_err(|err| format!("snapshot_io_failed: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("snapshot_io_failed: {err}"))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("snapshot_chmod_failed: {err}"))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|err| format!("snapshot_io_failed: {err}"))?;
        file.write_all(bytes)
            .map_err(|err| format!("snapshot_io_failed: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("snapshot_io_failed: {err}"))?;
        Ok(())
    }
}

pub fn write_offline_snapshot_atomic(
    path: &Path,
    snapshot: &OfflineSnapshotV1,
) -> Result<OfflineSnapshotMeta, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("snapshot_dir_failed: {err}"))?;
    }
    let bytes = serde_json::to_vec(snapshot)
        .map_err(|err| format!("snapshot_serialize_failed: {err}"))?;
    if bytes.len() > MAX_OFFLINE_SNAPSHOT_BYTES {
        return Err("invalid_snapshot: payload_too_large".to_string());
    }

    let tmp_path = path.with_extension("json.tmp");
    write_bytes_0600(&tmp_path, &bytes)?;
    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        write_bytes_0600(path, &bytes)
            .map_err(|fallback_err| format!("{rename_err}; fallback: {fallback_err}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(OfflineSnapshotMeta {
        exists: true,
        synced_at: Some(snapshot.synced_at.clone()),
        node_origin: Some(snapshot.node_origin.clone()),
        works_count: snapshot.works.len(),
        posts_count: snapshot.posts.len(),
        bytes: bytes.len() as u64,
    })
}

pub fn read_offline_snapshot(path: &Path) -> Result<Option<OfflineSnapshotV1>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let metadata = fs::metadata(path).map_err(|err| format!("snapshot_stat_failed: {err}"))?;
    if metadata.len() as usize > MAX_OFFLINE_SNAPSHOT_BYTES {
        return Err("invalid_snapshot: payload_too_large".to_string());
    }
    let raw = fs::read_to_string(path).map_err(|err| format!("snapshot_read_failed: {err}"))?;
    validate_and_sanitize_offline_snapshot(&raw).map(Some)
}

pub fn read_offline_snapshot_meta(path: &Path) -> OfflineSnapshotMeta {
    let Ok(metadata) = fs::metadata(path) else {
        return OfflineSnapshotMeta::default();
    };
    let bytes = metadata.len();
    match read_offline_snapshot(path) {
        Ok(Some(snap)) => OfflineSnapshotMeta {
            exists: true,
            synced_at: Some(snap.synced_at),
            node_origin: Some(snap.node_origin),
            works_count: snap.works.len(),
            posts_count: snap.posts.len(),
            bytes,
        },
        _ => OfflineSnapshotMeta::default(),
    }
}
