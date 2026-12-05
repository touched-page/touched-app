use std::cmp::Ordering;
use std::fmt;
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use url::Url;

pub const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/touched-page/touched-app/releases?per_page=5";
pub const PINNED_RELEASES_HOST: &str = "github.com";
pub const PINNED_RELEASES_PATH_PREFIX: &str = "/touched-page/touched-app/releases/";
pub const UPDATE_CHECK_TIMEOUT_SECS: u64 = 5;
pub const MAX_RELEASES_JSON_BYTES: usize = 512 * 1024;
const MAX_RELEASE_URL_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PreIdent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric(n) => write!(f, "{n}"),
            Self::AlphaNumeric(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<PreIdent>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            f.write_str("-")?;
            for (idx, ident) in self.pre.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                write!(f, "{ident}")?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub platform: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub status: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub download_url: Option<String>,
    pub published_at: Option<String>,
}

fn parse_strict_numeric_part(raw: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_semver: non-numeric version component".to_string());
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err("invalid_semver: leading zero not allowed".to_string());
    }
    raw.parse::<u64>()
        .map_err(|_| "invalid_semver: version component overflow".to_string())
}

fn validate_build_meta(meta: &str) -> Result<(), String> {
    if meta.is_empty() {
        return Err("invalid_semver: empty build metadata".to_string());
    }
    for seg in meta.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("invalid_semver: invalid build metadata".to_string());
        }
    }
    Ok(())
}

/// Parses a SemVer 2.0.0 string with optional leading `v`/`V` prefix (e.g. `v0.1.0`, `0.1.0-alpha.1`, `v0.2.0`).
pub fn parse_semver(raw: &str) -> Result<SemVer, String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("invalid_semver: contains control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("invalid_semver: empty or too long".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err("invalid_semver: contains whitespace".to_string());
    }
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    let without_build = match without_v.split_once('+') {
        Some((head, build)) => {
            validate_build_meta(build)?;
            head
        }
        None => without_v,
    };

    let (core_part, pre_part) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (without_build, None),
    };

    let mut nums = core_part.split('.');
    let major = nums
        .next()
        .ok_or_else(|| "invalid_semver: missing major".to_string())
        .and_then(parse_strict_numeric_part)?;
    let minor = nums
        .next()
        .ok_or_else(|| "invalid_semver: missing minor".to_string())
        .and_then(parse_strict_numeric_part)?;
    let patch = nums
        .next()
        .ok_or_else(|| "invalid_semver: missing patch".to_string())
        .and_then(parse_strict_numeric_part)?;
    if nums.next().is_some() {
        return Err("invalid_semver: too many numeric segments".to_string());
    }

    let mut pre = Vec::new();
    if let Some(pre_str) = pre_part {
        if pre_str.is_empty() {
            return Err("invalid_semver: empty prerelease".to_string());
        }
        for seg in pre_str.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err("invalid_semver: invalid prerelease identifier".to_string());
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                let n = parse_strict_numeric_part(seg)?;
                pre.push(PreIdent::Numeric(n));
            } else {
                pre.push(PreIdent::AlphaNumeric(seg.to_string()));
            }
        }
    }

    Ok(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Returns `true` strictly when both versions parse as valid SemVer and `candidate > current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    let Ok(cur) = parse_semver(current) else {
        return false;
    };
    let Ok(cand) = parse_semver(candidate) else {
        return false;
    };
    cand > cur
}

/// Validates that a release URL is pinned strictly to `https://github.com/touched-page/touched-app/releases/...`.
pub fn validate_pinned_release_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RELEASE_URL_LEN {
        return Err("invalid_release_url: empty or too long".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("invalid_release_url: whitespace or control chars".to_string());
    }
    if trimmed.contains("..") || trimmed.contains('\\') {
        return Err("invalid_release_url: path traversal rejected".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|_| "invalid_release_url: malformed".to_string())?;
    if parsed.scheme() != "https" {
        return Err("invalid_release_url: https required".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.port().is_some() {
        return Err("invalid_release_url: credentials or port not allowed".to_string());
    }
    let host_ok = parsed
        .host_str()
        .map(|h| h.eq_ignore_ascii_case(PINNED_RELEASES_HOST))
        .unwrap_or(false);
    if !host_ok {
        return Err("invalid_release_url: untrusted host".to_string());
    }
    if !parsed.path().starts_with(PINNED_RELEASES_PATH_PREFIX)
        || parsed.path().len() <= PINNED_RELEASES_PATH_PREFIX.len()
    {
        return Err("invalid_release_url: untrusted release path".to_string());
    }
    Ok(parsed.to_string())
}

fn sanitize_published_at(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.len() > 64 || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_string())
}

/// Parses the JSON array from GitHub's `/repos/touched-page/touched-app/releases` endpoint.
/// Strictly ignores draft releases, validates pinned `github.com/touched-page/touched-app/releases/...`
/// URLs, and gracefully returns `status: "up_to_date"` when the repository has 0 published releases.
pub fn parse_latest_release(
    current_version: &str,
    raw_json: &str,
) -> Result<UpdateCheckResult, String> {
    let current_sv = parse_semver(current_version)?;
    let current_norm = current_sv.to_string();

    let parsed: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|_| "update_check_invalid_json".to_string())?;
    let releases = parsed
        .as_array()
        .ok_or_else(|| "update_check_expected_array".to_string())?;

    let mut best: Option<(SemVer, String, Option<String>)> = None;

    for item in releases {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let is_prerelease_flag = obj
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let Some(tag_name) = obj.get("tag_name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(candidate_sv) = parse_semver(tag_name) else {
            continue;
        };
        if current_sv.pre.is_empty() && (is_prerelease_flag || !candidate_sv.pre.is_empty()) {
            continue;
        }
        let Some(html_url) = obj.get("html_url").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(pinned_url) = validate_pinned_release_url(html_url) else {
            continue;
        };
        let published_at =
            sanitize_published_at(obj.get("published_at").and_then(|v| v.as_str()));

        let replace = match &best {
            None => true,
            Some((best_sv, _, _)) => candidate_sv > *best_sv,
        };
        if replace {
            best = Some((candidate_sv, pinned_url, published_at));
        }
    }

    match best {
        Some((best_sv, download_url, published_at)) if best_sv > current_sv => {
            Ok(UpdateCheckResult {
                status: "update_available".to_string(),
                current_version: current_norm,
                latest_version: Some(best_sv.to_string()),
                download_url: Some(download_url),
                published_at,
            })
        }
        Some((best_sv, _, published_at)) => Ok(UpdateCheckResult {
            status: "up_to_date".to_string(),
            current_version: current_norm,
            latest_version: Some(best_sv.to_string()),
            download_url: None,
            published_at,
        }),
        None => Ok(UpdateCheckResult {
            status: "up_to_date".to_string(),
            current_version: current_norm,
            latest_version: None,
            download_url: None,
            published_at: None,
        }),
    }
}

pub async fn check_app_update_from_url(
    current_version: &str,
    endpoint_url: &str,
) -> Result<UpdateCheckResult, String> {
    let current_sv = parse_semver(current_version)?;
    let user_agent = format!("touched-app/{current_sv}");

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(UPDATE_CHECK_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(UPDATE_CHECK_TIMEOUT_SECS))
        .user_agent(user_agent)
        .build()
        .map_err(|err| format!("update_check_client_error: {err}"))?;

    let response = client
        .get(endpoint_url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|err| format!("update_check_request_failed: {err}"))?;

    if response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "update_check_http_status: {}",
            response.status().as_u16()
        ));
    }

    if let Some(len) = response.content_length() {
        if len as usize > MAX_RELEASES_JSON_BYTES {
            return Err("update_check_payload_too_large".to_string());
        }
    }

    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| format!("update_check_read_failed: {err}"))?;
        if bytes.len().saturating_add(chunk.len()) > MAX_RELEASES_JSON_BYTES {
            return Err("update_check_payload_too_large".to_string());
        }
        bytes.extend_from_slice(&chunk);
    }

    let raw_json =
        String::from_utf8(bytes).map_err(|_| "update_check_invalid_utf8".to_string())?;
    parse_latest_release(&current_sv.to_string(), &raw_json)
}

/// Checks GitHub Releases for `touched-page/touched-app` with a 5s timeout and zero cookies.
pub async fn check_app_update(current_version: &str) -> Result<UpdateCheckResult, String> {
    check_app_update_from_url(current_version, GITHUB_RELEASES_API_URL).await
}
