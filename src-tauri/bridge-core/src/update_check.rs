use std::cmp::Ordering;
use std::fmt;
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::android_updater::{
    fetch_pinned_release_text_asset, validate_pinned_apk_url, validate_sha256_hex,
};

pub const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/touched-page/touched-app/releases?per_page=5";
pub const PINNED_RELEASES_HOST: &str = "github.com";
pub const PINNED_RELEASES_PATH_PREFIX: &str = "/touched-page/touched-app/releases/";
pub const PINNED_RELEASES_DOWNLOAD_PREFIX: &str = "/touched-page/touched-app/releases/download/";
pub const ANDROID_APK_ASSET_NAME: &str = "touched-android-arm64.apk";
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
pub const LATEST_JSON_ASSET_NAME: &str = "latest.json";
pub const UPDATE_CHECK_TIMEOUT_SECS: u64 = 5;
pub const MAX_RELEASES_JSON_BYTES: usize = 512 * 1024;
pub const MAX_CHECKSUM_ASSET_BYTES: usize = 128 * 1024;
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
    pub release_url: Option<String>,
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apk_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apk_sha256: Option<String>,
    pub can_install_in_app: bool,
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

/// Validates that a release download asset URL is strictly pinned to
/// `https://github.com/touched-page/touched-app/releases/download/...`.
pub fn validate_pinned_release_download_url(raw: &str) -> Result<String, String> {
    let validated = validate_pinned_release_url(raw)?;
    let parsed = Url::parse(&validated).map_err(|_| "invalid_release_url: malformed".to_string())?;
    if !parsed.path().starts_with(PINNED_RELEASES_DOWNLOAD_PREFIX)
        || parsed.path().len() <= PINNED_RELEASES_DOWNLOAD_PREFIX.len()
    {
        return Err("invalid_release_url: untrusted download path".to_string());
    }
    Ok(validated)
}

/// Parses a GNU `sha256sum`-style `SHA256SUMS.txt` file and returns the lowercase 64-hex
/// SHA-256 digest matching `asset_name`, if present and valid.
pub fn parse_sha256sums_for_asset(content: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    if target.is_empty() {
        return None;
    }
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let Ok(hash) = validate_sha256_hex(hash_raw) else {
            continue;
        };
        let cleaned_name = name_raw
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./");
        let base_name = cleaned_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(cleaned_name);
        if base_name == target {
            return Some(hash);
        }
    }
    None
}

/// Extracts `android.sha256` from a `latest.json` manifest if valid 64-hex.
pub fn parse_latest_json_android_sha256(raw_json: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let sha_raw = parsed
        .get("android")
        .and_then(|v| v.get("sha256"))
        .and_then(|v| v.as_str())?;
    validate_sha256_hex(sha_raw).ok()
}

fn parse_github_asset_digest(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    let hex = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))?;
    validate_sha256_hex(hex).ok()
}

#[derive(Debug, Clone, Default)]
struct ReleaseAssetHints {
    apk_url: Option<String>,
    apk_inline_sha256: Option<String>,
    sha256sums_url: Option<String>,
    latest_json_url: Option<String>,
}

fn extract_release_asset_hints(
    release_obj: &serde_json::Map<String, serde_json::Value>,
    allow_unpinned_meta_urls: bool,
) -> ReleaseAssetHints {
    let mut hints = ReleaseAssetHints::default();
    let Some(assets) = release_obj.get("assets").and_then(|v| v.as_array()) else {
        return hints;
    };
    for asset in assets {
        let Some(obj) = asset.as_object() else {
            continue;
        };
        let Some(name) = obj.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(raw_url) = obj.get("browser_download_url").and_then(|v| v.as_str()) else {
            continue;
        };
        if name == ANDROID_APK_ASSET_NAME {
            if let Ok(validated) = validate_pinned_apk_url(raw_url) {
                hints.apk_url = Some(validated.to_string());
                hints.apk_inline_sha256 =
                    parse_github_asset_digest(obj.get("digest").and_then(|v| v.as_str()));
            }
        } else if name == SHA256SUMS_ASSET_NAME {
            if let Ok(validated) = validate_pinned_release_download_url(raw_url) {
                hints.sha256sums_url = Some(validated);
            } else if allow_unpinned_meta_urls {
                hints.sha256sums_url = Some(raw_url.trim().to_string());
            }
        } else if name == LATEST_JSON_ASSET_NAME {
            if let Ok(validated) = validate_pinned_release_download_url(raw_url) {
                hints.latest_json_url = Some(validated);
            } else if allow_unpinned_meta_urls {
                hints.latest_json_url = Some(raw_url.trim().to_string());
            }
        }
    }
    hints
}

pub fn compute_can_install_in_app(
    status: &str,
    target_os: &str,
    apk_url: Option<&str>,
    apk_sha256: Option<&str>,
) -> bool {
    if status != "update_available" {
        return false;
    }
    match target_os {
        "linux" | "macos" | "windows" => true,
        "android" => apk_url.is_some() && apk_sha256.is_some(),
        _ => false,
    }
}

struct ParsedBestRelease {
    result: UpdateCheckResult,
    sha256sums_url: Option<String>,
    latest_json_url: Option<String>,
}

fn parse_latest_release_internal(
    current_version: &str,
    raw_json: &str,
    sha256sums_txt: Option<&str>,
    latest_json: Option<&str>,
    target_os: &str,
    allow_unpinned_meta_urls: bool,
) -> Result<ParsedBestRelease, String> {
    let current_sv = parse_semver(current_version)?;
    let current_norm = current_sv.to_string();

    let parsed: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|_| "update_check_invalid_json".to_string())?;
    let releases = parsed
        .as_array()
        .ok_or_else(|| "update_check_expected_array".to_string())?;

    let mut best: Option<(SemVer, String, Option<String>, ReleaseAssetHints)> = None;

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
        let hints = extract_release_asset_hints(obj, allow_unpinned_meta_urls);

        let replace = match &best {
            None => true,
            Some((best_sv, _, _, _)) => candidate_sv > *best_sv,
        };
        if replace {
            best = Some((candidate_sv, pinned_url, published_at, hints));
        }
    }

    match best {
        Some((best_sv, release_url, published_at, hints)) if best_sv > current_sv => {
            let apk_sha256 = hints
                .apk_inline_sha256
                .or_else(|| {
                    sha256sums_txt
                        .and_then(|txt| parse_sha256sums_for_asset(txt, ANDROID_APK_ASSET_NAME))
                })
                .or_else(|| latest_json.and_then(parse_latest_json_android_sha256));
            let can_install_in_app = compute_can_install_in_app(
                "update_available",
                target_os,
                hints.apk_url.as_deref(),
                apk_sha256.as_deref(),
            );
            Ok(ParsedBestRelease {
                result: UpdateCheckResult {
                    status: "update_available".to_string(),
                    current_version: current_norm,
                    latest_version: Some(best_sv.to_string()),
                    download_url: Some(release_url.clone()),
                    release_url: Some(release_url),
                    published_at,
                    apk_url: hints.apk_url,
                    apk_sha256,
                    can_install_in_app,
                },
                sha256sums_url: hints.sha256sums_url,
                latest_json_url: hints.latest_json_url,
            })
        }
        Some((best_sv, _, published_at, _)) => Ok(ParsedBestRelease {
            result: UpdateCheckResult {
                status: "up_to_date".to_string(),
                current_version: current_norm,
                latest_version: Some(best_sv.to_string()),
                download_url: None,
                release_url: None,
                published_at,
                apk_url: None,
                apk_sha256: None,
                can_install_in_app: false,
            },
            sha256sums_url: None,
            latest_json_url: None,
        }),
        None => Ok(ParsedBestRelease {
            result: UpdateCheckResult {
                status: "up_to_date".to_string(),
                current_version: current_norm,
                latest_version: None,
                download_url: None,
                release_url: None,
                published_at: None,
                apk_url: None,
                apk_sha256: None,
                can_install_in_app: false,
            },
            sha256sums_url: None,
            latest_json_url: None,
        }),
    }
}

/// Parses GitHub Releases JSON along with optional `SHA256SUMS.txt` / `latest.json` checksum sources
/// and computes platform-specific `can_install_in_app`.
pub fn parse_latest_release_with_metadata(
    current_version: &str,
    raw_json: &str,
    sha256sums_txt: Option<&str>,
    latest_json: Option<&str>,
    target_os: &str,
) -> Result<UpdateCheckResult, String> {
    parse_latest_release_internal(
        current_version,
        raw_json,
        sha256sums_txt,
        latest_json,
        target_os,
        false,
    )
    .map(|p| p.result)
}

/// Parses the JSON array from GitHub's `/repos/touched-page/touched-app/releases` endpoint.
/// Strictly ignores draft releases, validates pinned `github.com/touched-page/touched-app/releases/...`
/// URLs, and gracefully returns `status: "up_to_date"` when the repository has 0 published releases.
pub fn parse_latest_release(
    current_version: &str,
    raw_json: &str,
) -> Result<UpdateCheckResult, String> {
    parse_latest_release_with_metadata(current_version, raw_json, None, None, std::env::consts::OS)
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
    let enforce_pinned_https = endpoint_url.starts_with("https://api.github.com/");
    let mut parsed = parse_latest_release_internal(
        &current_sv.to_string(),
        &raw_json,
        None,
        None,
        std::env::consts::OS,
        !enforce_pinned_https,
    )?;

    // Resolve Android APK SHA-256 from SHA256SUMS.txt or latest.json if not already present inline
    if parsed.result.status == "update_available"
        && parsed.result.apk_url.is_some()
        && parsed.result.apk_sha256.is_none()
    {
        if let Some(sums_url) = parsed.sha256sums_url.as_deref() {
            if let Ok(sums_txt) = fetch_pinned_release_text_asset(
                sums_url,
                MAX_CHECKSUM_ASSET_BYTES,
                UPDATE_CHECK_TIMEOUT_SECS,
                enforce_pinned_https,
            )
            .await
            {
                parsed.result.apk_sha256 =
                    parse_sha256sums_for_asset(&sums_txt, ANDROID_APK_ASSET_NAME);
            }
        }
        if parsed.result.apk_sha256.is_none() {
            if let Some(latest_url) = parsed.latest_json_url.as_deref() {
                if let Ok(latest_txt) = fetch_pinned_release_text_asset(
                    latest_url,
                    MAX_CHECKSUM_ASSET_BYTES,
                    UPDATE_CHECK_TIMEOUT_SECS,
                    enforce_pinned_https,
                )
                .await
                {
                    parsed.result.apk_sha256 = parse_latest_json_android_sha256(&latest_txt);
                }
            }
        }
        parsed.result.can_install_in_app = compute_can_install_in_app(
            &parsed.result.status,
            std::env::consts::OS,
            parsed.result.apk_url.as_deref(),
            parsed.result.apk_sha256.as_deref(),
        );
    }

    Ok(parsed.result)
}

/// Checks GitHub Releases for `touched-page/touched-app` with a 5s timeout and zero cookies.
pub async fn check_app_update(current_version: &str) -> Result<UpdateCheckResult, String> {
    check_app_update_from_url(current_version, GITHUB_RELEASES_API_URL).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_sha256sums_and_latest_json_and_computes_platform_install_capability() {
        let valid_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let other_sha = "1111111111111111111111111111111111111111111111111111111111111111";
        let sums = format!(
            "# checksums\n{other_sha}  touched-ios-unsigned.ipa\n{}  *./touched-android-arm64.apk\n",
            valid_sha.to_uppercase()
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, ANDROID_APK_ASSET_NAME).as_deref(),
            Some(valid_sha)
        );
        assert_eq!(parse_sha256sums_for_asset(&sums, "missing.apk"), None);
        assert_eq!(
            parse_sha256sums_for_asset("not-a-hash  touched-android-arm64.apk", ANDROID_APK_ASSET_NAME),
            None
        );

        let latest_json = format!(
            r#"{{"version":"0.2.0","platforms":{{}},"android":{{"url":"https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk","sha256":"{}"}}}}"#,
            valid_sha
        );
        assert_eq!(
            parse_latest_json_android_sha256(&latest_json).as_deref(),
            Some(valid_sha)
        );
        assert_eq!(
            parse_latest_json_android_sha256(r#"{"android":{"sha256":"bad"}}"#),
            None
        );

        let releases_json = r#"[{
            "tag_name": "v0.2.0",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/touched-page/touched-app/releases/tag/v0.2.0",
            "assets": [
                {
                    "name": "touched-android-arm64.apk",
                    "browser_download_url": "https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/touched-page/touched-app/releases/download/v0.2.0/SHA256SUMS.txt"
                }
            ]
        }]"#;

        // Android with SHA256SUMS.txt -> canInstallInApp = true
        let android_ok = parse_latest_release_with_metadata(
            "0.1.0",
            releases_json,
            Some(&sums),
            None,
            "android",
        )
        .unwrap();
        assert_eq!(android_ok.status, "update_available");
        assert_eq!(
            android_ok.release_url.as_deref(),
            Some("https://github.com/touched-page/touched-app/releases/tag/v0.2.0")
        );
        assert_eq!(
            android_ok.apk_url.as_deref(),
            Some("https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk")
        );
        assert_eq!(android_ok.apk_sha256.as_deref(), Some(valid_sha));
        assert!(android_ok.can_install_in_app);

        // Android without SHA-256 -> canInstallInApp = false (strictly requires verified digest)
        let android_no_sha =
            parse_latest_release_with_metadata("0.1.0", releases_json, None, None, "android")
                .unwrap();
        assert!(android_no_sha.apk_url.is_some());
        assert_eq!(android_no_sha.apk_sha256, None);
        assert!(!android_no_sha.can_install_in_app);

        // Android with latest.json fallback -> canInstallInApp = true
        let android_from_latest = parse_latest_release_with_metadata(
            "0.1.0",
            releases_json,
            None,
            Some(&latest_json),
            "android",
        )
        .unwrap();
        assert_eq!(android_from_latest.apk_sha256.as_deref(), Some(valid_sha));
        assert!(android_from_latest.can_install_in_app);

        // Desktop -> canInstallInApp = true; iOS -> canInstallInApp = false
        for os in ["linux", "macos", "windows"] {
            let desktop =
                parse_latest_release_with_metadata("0.1.0", releases_json, None, None, os).unwrap();
            assert!(desktop.can_install_in_app, "expected {os} canInstallInApp=true");
        }
        let ios = parse_latest_release_with_metadata("0.1.0", releases_json, Some(&sums), None, "ios")
            .unwrap();
        assert!(!ios.can_install_in_app);

        // Untrusted APK asset URL is strictly rejected
        let evil_assets = r#"[{
            "tag_name": "v0.2.0",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/touched-page/touched-app/releases/tag/v0.2.0",
            "assets": [
                {
                    "name": "touched-android-arm64.apk",
                    "browser_download_url": "https://evil.example/touched-android-arm64.apk"
                }
            ]
        }]"#;
        let parsed_evil =
            parse_latest_release_with_metadata("0.1.0", evil_assets, Some(&sums), None, "android")
                .unwrap();
        assert_eq!(parsed_evil.apk_url, None);
        assert!(!parsed_evil.can_install_in_app);
    }

    #[tokio::test]
    async fn check_app_update_fetches_sha256sums_for_android_apk() {
        let expected_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

        let sums_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sums_addr = sums_listener.local_addr().unwrap();
        let sums_body = format!("{expected_sha}  touched-android-arm64.apk\n");
        let sums_task = tokio::spawn(async move {
            let (mut sock, _) = sums_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sums_body.len(),
                sums_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let rel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rel_addr = rel_listener.local_addr().unwrap();
        let rel_body = format!(
            r#"[{{"tag_name":"v0.2.0","draft":false,"prerelease":false,"html_url":"https://github.com/touched-page/touched-app/releases/tag/v0.2.0","assets":[{{"name":"touched-android-arm64.apk","browser_download_url":"https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk"}},{{"name":"SHA256SUMS.txt","browser_download_url":"http://127.0.0.1:{}/SHA256SUMS.txt"}}]}}]"#,
            sums_addr.port()
        );
        let rel_task = tokio::spawn(async move {
            let (mut sock, _) = rel_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                rel_body.len(),
                rel_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let res = check_app_update_from_url(
            "0.1.0",
            &format!("http://127.0.0.1:{}/releases", rel_addr.port()),
        )
        .await
        .unwrap();
        assert_eq!(res.status, "update_available");
        assert_eq!(res.apk_sha256.as_deref(), Some(expected_sha));
        assert_eq!(
            res.apk_url.as_deref(),
            Some("https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk")
        );
        rel_task.await.unwrap();
        sums_task.await.unwrap();
    }
}
