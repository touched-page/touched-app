use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::{
    generate_bridge_nonce,
    ssrf::{resolve_public_socket_addrs, validate_https_public_url},
    BridgeError,
};

pub const PINNED_APK_HOST: &str = "github.com";
pub const PINNED_APK_DOWNLOAD_PREFIX: &str = "/touched-page/touched-app/releases/download/";
pub const MAX_APK_BYTES: usize = 60 * 1024 * 1024;
pub const APK_DOWNLOAD_TIMEOUT_SECS: u64 = 120;
pub const APK_CONNECT_TIMEOUT_SECS: u64 = 15;
pub const APK_MAX_REDIRECTS: usize = 5;
const MAX_APK_URL_LEN: usize = 512;

pub const ALLOWED_APK_REDIRECT_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidApkDownloadResult {
    pub path: PathBuf,
    pub bytes: usize,
    pub sha256: String,
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Validates and normalizes a 64-character hexadecimal SHA-256 digest into lowercase.
pub fn validate_sha256_hex(raw: &str) -> Result<String, BridgeError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BridgeError::InvalidChecksum(
            "expected 64-character hex sha256 digest",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Constant-time comparison for normalized 64-char hex SHA-256 digests.
pub fn constant_time_eq_hex(expected: &str, actual: &str) -> bool {
    let a = expected.as_bytes();
    let b = actual.as_bytes();
    if a.len() != 64 || b.len() != 64 {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_allowed_apk_redirect_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    ALLOWED_APK_REDIRECT_HOSTS.contains(&clean.as_str())
}

/// Validates that an APK download URL is strictly pinned to
/// `https://github.com/touched-page/touched-app/releases/download/.../*.apk`.
pub fn validate_pinned_apk_url(raw: &str) -> Result<Url, BridgeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_APK_URL_LEN {
        return Err(BridgeError::InvalidUrl("apk url must be 1..=512 characters"));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(BridgeError::InvalidUrl(
            "apk url must not contain whitespace or control characters",
        ));
    }
    if trimmed.contains("..") || trimmed.contains('\\') {
        return Err(BridgeError::InvalidUrl("apk url traversal rejected"));
    }

    let parsed = validate_https_public_url(trimmed)?;
    if parsed.port().is_some() {
        return Err(BridgeError::InvalidUrl("apk url custom port not allowed"));
    }
    let host_ok = parsed
        .host_str()
        .map(|h| h.eq_ignore_ascii_case(PINNED_APK_HOST))
        .unwrap_or(false);
    if !host_ok {
        return Err(BridgeError::BlockedDestination("untrusted apk host"));
    }

    let path = parsed.path();
    if !path.starts_with(PINNED_APK_DOWNLOAD_PREFIX)
        || path.len() <= PINNED_APK_DOWNLOAD_PREFIX.len()
        || !path.to_ascii_lowercase().ends_with(".apk")
    {
        return Err(BridgeError::BlockedDestination("untrusted apk release path"));
    }
    Ok(parsed)
}

/// Validates a redirect hop for GitHub Release asset downloads against the strict
/// GitHub release-asset host allowlist and public HTTPS SSRF rules.
pub fn validate_apk_redirect_target(base: &Url, location: &str) -> Result<Url, BridgeError> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(BridgeError::InvalidUrl("invalid redirect location"));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(BridgeError::InvalidUrl(
            "redirect location contains invalid characters",
        ));
    }
    let next = base
        .join(trimmed)
        .map_err(|_| BridgeError::InvalidUrl("malformed redirect location"))?;
    let validated = validate_https_public_url(next.as_str())?;
    if validated.port().is_some() {
        return Err(BridgeError::BlockedDestination(
            "redirect custom port not allowed",
        ));
    }
    let host_ok = validated
        .host_str()
        .map(is_allowed_apk_redirect_host)
        .unwrap_or(false);
    if !host_ok {
        return Err(BridgeError::BlockedDestination(
            "redirect host not in release asset allowlist",
        ));
    }
    Ok(validated)
}

fn format_sha256_hex(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

async fn build_hop_client(
    url: &Url,
    enforce_pinned_https: bool,
    timeout_secs: u64,
) -> Result<reqwest::Client, BridgeError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(APK_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("touched-app/0.1");

    if enforce_pinned_https {
        let host = url
            .host_str()
            .ok_or(BridgeError::InvalidUrl("url host is required"))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);
        let pinned_addrs = resolve_public_socket_addrs(&host, port).await?;
        let resolve_host = host.trim_start_matches('[').trim_end_matches(']');
        builder = builder
            .https_only(true)
            .resolve_to_addrs(resolve_host, &pinned_addrs);
    }

    builder
        .build()
        .map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))
}

async fn download_and_verify_apk_inner(
    initial_url: Url,
    expected_sha256_lower: &str,
    dest_path: &Path,
    max_bytes: usize,
    enforce_pinned_https: bool,
) -> Result<AndroidApkDownloadResult, BridgeError> {
    let mut current = initial_url;
    let mut response_opt = None;

    for hop in 0..=APK_MAX_REDIRECTS {
        let client = build_hop_client(&current, enforce_pinned_https, APK_DOWNLOAD_TIMEOUT_SECS).await?;
        let response = client
            .get(current.clone())
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .send()
            .await
            .map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;

        if response.status().is_redirection() {
            if hop >= APK_MAX_REDIRECTS {
                return Err(BridgeError::TooManyRedirects);
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(BridgeError::InvalidUrl("redirect missing location header"))?;
            current = if enforce_pinned_https {
                validate_apk_redirect_target(&current, location)?
            } else {
                current
                    .join(location.trim())
                    .map_err(|_| BridgeError::InvalidUrl("malformed redirect location"))?
            };
            continue;
        }

        if !response.status().is_success() {
            return Err(BridgeError::HttpRequestFailed(format!(
                "http status {}",
                response.status().as_u16()
            )));
        }

        response_opt = Some(response);
        break;
    }

    let response = response_opt.ok_or(BridgeError::TooManyRedirects)?;

    if let Some(content_len) = response.content_length() {
        if content_len == 0 {
            return Err(BridgeError::EmptyPayload);
        }
        if content_len as usize > max_bytes {
            return Err(BridgeError::PayloadTooLarge);
        }
    }

    let parent = dest_path
        .parent()
        .ok_or_else(|| BridgeError::IoFailed("destination path missing parent directory".to_string()))?;
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|err| BridgeError::IoFailed(err.to_string()))?;

    let suffix = generate_bridge_nonce()?;
    let tmp_name = format!(
        ".touched-update-{}-{}.part",
        std::process::id(),
        &suffix[..16]
    );
    let tmp_path = parent.join(tmp_name);
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let mut file = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|err| BridgeError::IoFailed(err.to_string()))?;

    let mut hasher = Sha256::new();
    let mut total_bytes: usize = 0;
    let mut stream = response.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;
        total_bytes = total_bytes
            .checked_add(chunk.len())
            .ok_or(BridgeError::PayloadTooLarge)?;
        if total_bytes > max_bytes {
            drop(file);
            return Err(BridgeError::PayloadTooLarge);
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    }

    if total_bytes == 0 {
        drop(file);
        return Err(BridgeError::EmptyPayload);
    }

    file.flush()
        .await
        .map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    file.sync_all()
        .await
        .map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    drop(file);

    let actual_sha256 = format_sha256_hex(&hasher.finalize());
    if !constant_time_eq_hex(expected_sha256_lower, &actual_sha256) {
        // Explicit removal before returning error; guard also acts as a safety net.
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(BridgeError::ChecksumMismatch);
    }

    tokio::fs::rename(&tmp_path, dest_path)
        .await
        .map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    guard.disarm();

    Ok(AndroidApkDownloadResult {
        path: dest_path.to_path_buf(),
        bytes: total_bytes,
        sha256: actual_sha256,
    })
}

/// Downloads an Android APK from a strictly pinned GitHub Releases URL for
/// `touched-page/touched-app`, enforces redirect allowlist + DNS pinning + 60 MB cap + 120s timeout,
/// verifies its streaming SHA-256 digest in constant time, and atomically moves it into `dest_path`.
/// On ANY error or checksum mismatch, the temporary download file is deleted immediately.
pub async fn download_and_verify_android_apk(
    apk_url: &str,
    expected_sha256: &str,
    dest_path: &Path,
) -> Result<AndroidApkDownloadResult, BridgeError> {
    let pinned_url = validate_pinned_apk_url(apk_url)?;
    let expected_hex = validate_sha256_hex(expected_sha256)?;
    download_and_verify_apk_inner(pinned_url, &expected_hex, dest_path, MAX_APK_BYTES, true).await
}

/// Fetches a small UTF-8 release metadata asset (such as `SHA256SUMS.txt` or `latest.json`)
/// from a strictly pinned GitHub Release download URL with redirect-host allowlist enforcement.
pub async fn fetch_pinned_release_text_asset(
    raw_url: &str,
    max_bytes: usize,
    timeout_secs: u64,
    enforce_pinned_https: bool,
) -> Result<String, BridgeError> {
    let mut current = if enforce_pinned_https {
        let parsed = validate_https_public_url(raw_url)?;
        if parsed.port().is_some() {
            return Err(BridgeError::InvalidUrl("custom port not allowed"));
        }
        let host_ok = parsed
            .host_str()
            .map(|h| h.eq_ignore_ascii_case(PINNED_APK_HOST))
            .unwrap_or(false);
        if !host_ok || !parsed.path().starts_with(PINNED_APK_DOWNLOAD_PREFIX) {
            return Err(BridgeError::BlockedDestination("untrusted release asset url"));
        }
        parsed
    } else {
        Url::parse(raw_url.trim()).map_err(|_| BridgeError::InvalidUrl("malformed url"))?
    };

    for hop in 0..=APK_MAX_REDIRECTS {
        let client = build_hop_client(&current, enforce_pinned_https, timeout_secs).await?;
        let response = client
            .get(current.clone())
            .header(reqwest::header::ACCEPT, "text/plain, application/json;q=0.9, */*;q=0.1")
            .send()
            .await
            .map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;

        if response.status().is_redirection() {
            if hop >= APK_MAX_REDIRECTS {
                return Err(BridgeError::TooManyRedirects);
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(BridgeError::InvalidUrl("redirect missing location header"))?;
            current = if enforce_pinned_https {
                validate_apk_redirect_target(&current, location)?
            } else {
                current
                    .join(location.trim())
                    .map_err(|_| BridgeError::InvalidUrl("malformed redirect location"))?
            };
            continue;
        }

        if !response.status().is_success() {
            return Err(BridgeError::HttpRequestFailed(format!(
                "http status {}",
                response.status().as_u16()
            )));
        }

        if let Some(len) = response.content_length() {
            if len as usize > max_bytes {
                return Err(BridgeError::PayloadTooLarge);
            }
        }

        let mut bytes = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                return Err(BridgeError::PayloadTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }

        return String::from_utf8(bytes)
            .map_err(|_| BridgeError::InvalidUrl("release metadata asset is not valid utf-8"));
    }

    Err(BridgeError::TooManyRedirects)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sha256_of(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        format_sha256_hex(&h.finalize())
    }

    #[test]
    fn validates_pinned_apk_urls_and_redirect_host_allowlist_strictly() {
        let ok_url = "https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk";
        let parsed = validate_pinned_apk_url(ok_url).unwrap();
        assert_eq!(parsed.as_str(), ok_url);

        for bad in [
            "",
            "http://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk",
            "https://github.com/other-org/touched-app/releases/download/v0.2.0/touched-android-arm64.apk",
            "https://github.com/touched-page/touched-app/releases/tag/v0.2.0",
            "https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched.exe",
            "https://github.com/touched-page/touched-app/releases/download/../evil.apk",
            "https://github.com:8443/touched-page/touched-app/releases/download/v0.2.0/app.apk",
            "https://user:pass@github.com/touched-page/touched-app/releases/download/v0.2.0/app.apk",
            "https://evil.example/touched-page/touched-app/releases/download/v0.2.0/app.apk",
            "https://127.0.0.1/touched-android-arm64.apk",
        ] {
            assert!(
                validate_pinned_apk_url(bad).is_err(),
                "expected pinned apk url {bad:?} to be rejected"
            );
        }

        for ok_redirect in [
            "https://objects.githubusercontent.com/github-production-release-asset-123/file.apk?token=abc",
            "https://release-assets.githubusercontent.com/assets/touched-android-arm64.apk",
            "https://github-releases.githubusercontent.com/12345/touched-android-arm64.apk",
            "https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk",
        ] {
            assert!(
                validate_apk_redirect_target(&parsed, ok_redirect).is_ok(),
                "expected redirect {ok_redirect} to be allowed"
            );
        }

        for bad_redirect in [
            "http://objects.githubusercontent.com/downgrade.apk",
            "https://evil.example/fake.apk",
            "https://objects.githubusercontent.com.evil.example/fake.apk",
            "https://127.0.0.1/internal.apk",
            "https://169.254.169.254/latest/meta-data/",
            "https://objects.githubusercontent.com:8443/custom-port.apk",
            "https://touched.page/api/proxy/image?url=x",
        ] {
            assert!(
                validate_apk_redirect_target(&parsed, bad_redirect).is_err(),
                "expected redirect {bad_redirect} to be rejected"
            );
        }

        assert!(validate_sha256_hex(&"A".repeat(64)).unwrap() == "a".repeat(64));
        assert!(validate_sha256_hex("short").is_err());
        assert!(validate_sha256_hex(&"g".repeat(64)).is_err());
    }

    #[tokio::test]
    async fn downloads_verifies_sha256_and_deletes_temp_on_mismatch_or_oversize() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "touched_android_updater_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let dest = tmp_dir.join("updates").join("touched-update.apk");

        let payload = b"PK\x03\x04fake-android-apk-payload-for-sha256-verification-0123456789";
        let valid_sha = sha256_of(payload);

        // 1. Valid download with 302 redirect + exact SHA-256 -> atomic move to dest
        let asset_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let asset_addr = asset_listener.local_addr().unwrap();
        let payload_vec = payload.to_vec();
        let asset_task = tokio::spawn(async move {
            let (mut sock, _) = asset_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.android.package-archive\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload_vec.len()
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.write_all(&payload_vec).await.unwrap();
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_task = tokio::spawn(async move {
            let (mut sock, _) = redirect_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/asset.apk\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                asset_addr.port()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let start_url = Url::parse(&format!(
            "http://127.0.0.1:{}/releases/download/v0.2.0/touched-android-arm64.apk",
            redirect_addr.port()
        ))
        .unwrap();
        let ok = download_and_verify_apk_inner(start_url, &valid_sha, &dest, MAX_APK_BYTES, false)
            .await
            .unwrap();
        assert_eq!(ok.bytes, payload.len());
        assert_eq!(ok.sha256, valid_sha);
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        redirect_task.await.unwrap();
        asset_task.await.unwrap();

        // 2. SHA-256 mismatch -> Err(ChecksumMismatch), temp file deleted immediately, dest untouched
        let bad_dest = tmp_dir.join("updates").join("mismatch.apk");
        let mismatch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mismatch_addr = mismatch_listener.local_addr().unwrap();
        let tampered = b"PK\x03\x04tampered-apk-bytes".to_vec();
        let mismatch_task = tokio::spawn(async move {
            let (mut sock, _) = mismatch_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                tampered.len()
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.write_all(&tampered).await.unwrap();
        });

        let mismatch_url =
            Url::parse(&format!("http://127.0.0.1:{}/bad.apk", mismatch_addr.port())).unwrap();
        let err = download_and_verify_apk_inner(
            mismatch_url,
            &valid_sha,
            &bad_dest,
            MAX_APK_BYTES,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err, BridgeError::ChecksumMismatch);
        assert!(!bad_dest.exists());
        // Verify ZERO lingering .part temp files remain in updates/
        let leftovers: Vec<_> = std::fs::read_dir(tmp_dir.join("updates"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftovers.is_empty(), "expected temp .part files to be deleted");
        mismatch_task.await.unwrap();

        // 3. Size cap enforcement (custom small cap simulating > 60 MB overflow) -> PayloadTooLarge + temp deleted
        let big_dest = tmp_dir.join("updates").join("oversized.apk");
        let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        let big_body = vec![b'X'; 4096];
        let big_task = tokio::spawn(async move {
            let (mut sock, _) = big_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            // Send without Content-Length to test streaming cap too
            let header = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
            sock.write_all(header.as_bytes()).await.unwrap();
            let _ = sock.write_all(&big_body).await;
        });

        let big_url = Url::parse(&format!("http://127.0.0.1:{}/big.apk", big_addr.port())).unwrap();
        let big_err =
            download_and_verify_apk_inner(big_url, &valid_sha, &big_dest, 1024, false)
                .await
                .unwrap_err();
        assert_eq!(big_err, BridgeError::PayloadTooLarge);
        assert!(!big_dest.exists());
        let leftovers2: Vec<_> = std::fs::read_dir(tmp_dir.join("updates"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftovers2.is_empty(), "expected oversized .part files to be deleted");
        big_task.await.unwrap();

        // 4. Real entrypoint blocks unpinned URLs before network
        assert!(matches!(
            download_and_verify_android_apk(
                "https://evil.example/touched-android-arm64.apk",
                &valid_sha,
                &bad_dest
            )
            .await,
            Err(BridgeError::BlockedDestination(_))
        ));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
