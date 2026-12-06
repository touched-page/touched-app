use std::fmt;

pub mod android_updater;
pub mod app_oauth;
pub mod deep_link;
pub mod game_launch;
pub mod game_scanners;
pub mod image_bridge;
pub mod navigation;
pub mod node_config;
pub mod notification;
pub mod offline_snapshot;
pub mod poster_save;
pub mod ssrf;
pub mod steam_scanner;
pub mod text_bridge;
pub mod update_check;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    InvalidUrl(&'static str),
    BlockedDestination(&'static str),
    DnsResolutionFailed(String),
    HttpRequestFailed(String),
    TooManyRedirects,
    PayloadTooLarge,
    EmptyPayload,
    UnsupportedMediaType,
    InvalidBase64,
    InvalidPngSignature,
    InvalidNotificationPayload(&'static str),
    InvalidNavigation(&'static str),
    InvalidTheme(&'static str),
    InvalidSteamPath(&'static str),
    InvalidLaunchRequest(&'static str),
    GameNotInstalled,
    InvalidChecksum(&'static str),
    ChecksumMismatch,
    IoFailed(String),
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid_url: {msg}"),
            Self::BlockedDestination(msg) => write!(f, "blocked_destination: {msg}"),
            Self::DnsResolutionFailed(msg) => write!(f, "dns_resolution_failed: {msg}"),
            Self::HttpRequestFailed(msg) => write!(f, "http_request_failed: {msg}"),
            Self::TooManyRedirects => write!(f, "too_many_redirects"),
            Self::PayloadTooLarge => write!(f, "payload_too_large"),
            Self::EmptyPayload => write!(f, "empty_payload"),
            Self::UnsupportedMediaType => write!(f, "unsupported_media_type"),
            Self::InvalidBase64 => write!(f, "invalid_base64"),
            Self::InvalidPngSignature => write!(f, "invalid_png_signature"),
            Self::InvalidNotificationPayload(msg) => {
                write!(f, "invalid_notification_payload: {msg}")
            }
            Self::InvalidNavigation(msg) => write!(f, "invalid_navigation: {msg}"),
            Self::InvalidTheme(msg) => write!(f, "invalid_theme: {msg}"),
            Self::InvalidSteamPath(msg) => write!(f, "invalid_steam_path: {msg}"),
            Self::InvalidLaunchRequest(msg) => write!(f, "invalid_launch_request: {msg}"),
            Self::GameNotInstalled => write!(f, "game_not_installed"),
            Self::InvalidChecksum(msg) => write!(f, "invalid_checksum: {msg}"),
            Self::ChecksumMismatch => write!(f, "checksum_mismatch"),
            Self::IoFailed(msg) => write!(f, "io_failed: {msg}"),
        }
    }
}

impl std::error::Error for BridgeError {}

pub fn generate_bridge_nonce() -> Result<String, BridgeError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

pub fn verify_bridge_nonce(expected: &str, provided: &str) -> bool {
    let exp = expected.as_bytes();
    let got = provided.trim().as_bytes();
    if exp.len() != 64 || got.len() != 64 {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in exp.iter().zip(got.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use base64::Engine as _;

    use crate::{
        generate_bridge_nonce,
        image_bridge::{
            encode_image_data_url, encode_image_data_url_with_header, fetch_image_data_url,
            sniff_image_mime, validate_declared_content_type, MAX_IMAGE_BYTES,
        },
        poster_save::{
            create_unique_scratch_poster_file, decode_and_validate_poster_png,
            sanitize_poster_filename, write_poster_png_to_path, PNG_SIGNATURE,
        },
        ssrf::{
            is_allowed_webview_navigation, is_public_ip, is_trusted_touched_origin,
            resolve_public_socket_addrs, resolve_redirect_target, validate_bridge_image_url,
            validate_https_public_url,
        },
        verify_bridge_nonce, BridgeError,
    };

    #[test]
    fn rejects_private_and_reserved_ips() {
        let blocked_v4 = [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        for ip in blocked_v4 {
            assert!(!is_public_ip(IpAddr::V4(ip)), "expected {ip} to be blocked");
        }

        let blocked_v6 = [
            "::1".parse::<Ipv6Addr>().unwrap(),
            "::".parse::<Ipv6Addr>().unwrap(),
            "fc00::1".parse::<Ipv6Addr>().unwrap(),
            "fd00::1".parse::<Ipv6Addr>().unwrap(),
            "fe80::1".parse::<Ipv6Addr>().unwrap(),
            "ff02::1".parse::<Ipv6Addr>().unwrap(),
            "::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap(),
            "::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap(),
            "::ffff:169.254.169.254".parse::<Ipv6Addr>().unwrap(),
            "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
        ];
        for ip in blocked_v6 {
            assert!(!is_public_ip(IpAddr::V6(ip)), "expected {ip} to be blocked");
        }
    }

    #[test]
    fn accepts_public_ips() {
        let allowed = [
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
        ];
        for ip in allowed {
            assert!(is_public_ip(ip), "expected {ip} to be public");
        }
    }

    #[test]
    fn validates_https_public_urls_and_blocks_ssrf_and_touched_proxy() {
        let blocked = [
            "http://example.com/a.png",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:image/png;base64,AAAA",
            "https://user:pass@example.com/a.png",
            "https://localhost/a.png",
            "https://sub.localhost/a.png",
            "https://printer.local/a.png",
            "https://metadata.internal/a.png",
            "https://127.0.0.1/a.png",
            "https://0x7f000001/a.png",
            "https://10.0.0.1/a.png",
            "https://172.16.0.1/a.png",
            "https://192.168.1.1/a.png",
            "https://100.64.0.1/a.png",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/a.png",
            "https://[fd00::1]/a.png",
            "https://[fe80::1]/a.png",
            "https://[::ffff:127.0.0.1]/a.png",
        ];
        for url in blocked {
            assert!(
                validate_https_public_url(url).is_err(),
                "expected {url} to be rejected"
            );
        }

        // Disallow touched.page and its subdomains/proxy endpoints as bridge destinations
        for disallowed in [
            "https://touched.page/api/proxy/image?url=https%3A%2F%2F127.0.0.1%2Fa.png",
            "https://touched.page/favicon-32.png",
            "https://dev.touched.page/api/proxy/image?url=https%3A%2F%2F127.0.0.1%2Fa.png",
            "https://dev.touched.page/favicon-32.png",
            "https://img.touched.page/cover.png",
        ] {
            assert!(
                matches!(
                    validate_bridge_image_url(disallowed),
                    Err(BridgeError::BlockedDestination(_))
                ),
                "expected {disallowed} to be blocked as bridge destination"
            );
        }

        assert!(validate_bridge_image_url("https://lain.bgm.tv/pic/cover/l/ab/cd.jpg").is_ok());
    }

    #[test]
    fn redirect_validation_blocks_touched_proxy_and_private_targets() {
        let base = validate_bridge_image_url("https://cdn.example.com/covers/1.png").unwrap();

        assert!(
            resolve_redirect_target(&base, "https://touched.page/api/proxy/image?url=x").is_err()
        );
        assert!(
            resolve_redirect_target(&base, "https://touched.page/api/image-proxy?url=x").is_err()
        );
        assert!(resolve_redirect_target(&base, "//touched.page/api/proxy/image").is_err());
        assert!(resolve_redirect_target(&base, "https://touched.page/other.png").is_err());
        assert!(resolve_redirect_target(&base, "https://127.0.0.1/internal.png").is_err());
        assert!(resolve_redirect_target(&base, "//127.0.0.1/internal.png").is_err());
        assert!(resolve_redirect_target(&base, "https://169.254.169.254/latest").is_err());
        assert!(resolve_redirect_target(&base, "http://cdn.example.com/downgraded.png").is_err());
        assert!(resolve_redirect_target(&base, "https://[::ffff:127.0.0.1]/v6.png").is_err());

        let ok_redirect =
            resolve_redirect_target(&base, "https://media.example.org/2.webp").unwrap();
        assert_eq!(ok_redirect.as_str(), "https://media.example.org/2.webp");
    }

    #[tokio::test]
    async fn fetch_image_data_url_blocks_ssrf_and_touched_proxy_before_network() {
        assert!(matches!(
            fetch_image_data_url("https://touched.page/api/proxy/image?url=https://a.example/x.png").await,
            Err(BridgeError::BlockedDestination(_))
        ));
        assert!(matches!(
            fetch_image_data_url("https://touched.page/api/image-proxy?url=https://a.example/x.png").await,
            Err(BridgeError::BlockedDestination(_))
        ));
        assert!(matches!(
            fetch_image_data_url("https://127.0.0.1/a.png").await,
            Err(BridgeError::BlockedDestination(_))
        ));
        assert!(matches!(
            fetch_image_data_url("http://93.184.216.34/a.png").await,
            Err(BridgeError::InvalidUrl(_))
        ));
    }

    #[tokio::test]
    async fn dns_resolution_blocks_localhost() {
        let res = resolve_public_socket_addrs("localhost", 443).await;
        assert!(res.is_err());
    }

    #[test]
    fn validates_trusted_touched_origin_strictly() {
        use crate::ssrf::trusted_touched_origin;

        assert!(is_trusted_touched_origin("https://touched.page"));
        assert!(is_trusted_touched_origin("https://touched.page/@lin/poster"));
        assert!(is_trusted_touched_origin("https://touched.page:443/settings"));
        assert_eq!(
            trusted_touched_origin("https://touched.page/@lin/poster"),
            Some("https://touched.page")
        );

        assert!(is_trusted_touched_origin("https://dev.touched.page"));
        assert!(is_trusted_touched_origin("https://dev.touched.page/@lin/poster"));
        assert!(is_trusted_touched_origin("https://dev.touched.page:443/settings"));
        assert!(is_trusted_touched_origin("https://DEV.TOUCHED.PAGE/works/search"));
        assert_eq!(
            trusted_touched_origin("https://dev.touched.page/login"),
            Some("https://dev.touched.page")
        );

        for untrusted in [
            "http://touched.page",
            "http://dev.touched.page",
            "http://dev.touched.page/@lin/poster",
            "https://touched.page:8443/",
            "https://dev.touched.page:8443/",
            "https://touched.page.evil.com/",
            "https://dev.touched.page.evil.com/",
            "https://evil.touched.page/",
            "https://sub.touched.page/",
            "https://staging.touched.page/",
            "https://a.dev.touched.page/",
            "https://touched.page@evil.com/",
            "https://dev.touched.page@evil.com/",
            "https://user:pass@dev.touched.page/",
            "https://touched.page./",
            "https://dev.touched.page./",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://evil.example",
            "https://attacker.example",
            "https://my-selfhosted-node.example/",
        ] {
            assert!(
                !is_trusted_touched_origin(untrusted),
                "expected origin {untrusted:?} to be rejected"
            );
            assert_eq!(
                trusted_touched_origin(untrusted),
                None,
                "expected trusted_touched_origin({untrusted:?}) to be None"
            );
        }
    }

    #[test]
    fn sniffs_and_encodes_supported_image_magic_bytes() {
        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 16];
        let webp = b"RIFF\x24\x00\x00\x00WEBPVP8 ";
        let gif = b"GIF89a\x01\x00\x01\x00";

        assert_eq!(sniff_image_mime(&png), Some("image/png"));
        assert_eq!(sniff_image_mime(&jpeg), Some("image/jpeg"));
        assert_eq!(sniff_image_mime(webp), Some("image/webp"));
        assert_eq!(sniff_image_mime(gif), Some("image/gif"));

        assert!(encode_image_data_url(&png)
            .unwrap()
            .starts_with("data:image/png;base64,"));
        assert!(encode_image_data_url(&jpeg)
            .unwrap()
            .starts_with("data:image/jpeg;base64,"));
        assert!(encode_image_data_url(webp)
            .unwrap()
            .starts_with("data:image/webp;base64,"));
        assert!(encode_image_data_url(gif)
            .unwrap()
            .starts_with("data:image/gif;base64,"));

        assert_eq!(sniff_image_mime(b"<svg></svg>"), None);
        assert_eq!(sniff_image_mime(b"<!doctype html>"), None);
        assert_eq!(sniff_image_mime(b"{\"ok\":true}"), None);
        assert_eq!(sniff_image_mime(b""), None);

        assert_eq!(
            encode_image_data_url(b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
            Err(BridgeError::UnsupportedMediaType)
        );
        assert_eq!(encode_image_data_url(b""), Err(BridgeError::EmptyPayload));

        let mut oversized = vec![0u8; MAX_IMAGE_BYTES + 1];
        oversized[..8].copy_from_slice(PNG_SIGNATURE);
        assert_eq!(
            encode_image_data_url(&oversized),
            Err(BridgeError::PayloadTooLarge)
        );
    }

    #[test]
    fn poster_save_sanitizes_filenames_and_roundtrips_png() {
        assert_eq!(sanitize_poster_filename("../../etc/passwd"), "passwd.png");
        assert_eq!(sanitize_poster_filename(".."), "touched-page-poster.png");
        assert_eq!(sanitize_poster_filename(""), "touched-page-poster.png");
        assert_eq!(
            sanitize_poster_filename("C:\\Users\\alice\\poster-2026.PNG"),
            "poster-2026.png"
        );
        assert_eq!(
            sanitize_poster_filename("  /@lin:poster*?.png  "),
            "@linposter.png"
        );

        let mut sample_png = PNG_SIGNATURE.to_vec();
        sample_png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        let raw_b64 = base64::engine::general_purpose::STANDARD.encode(&sample_png);
        let data_url = format!("data:image/png;base64,{raw_b64}");

        assert_eq!(
            decode_and_validate_poster_png(&raw_b64).unwrap(),
            sample_png
        );
        assert_eq!(
            decode_and_validate_poster_png(&data_url).unwrap(),
            sample_png
        );

        let svg_b64 = base64::engine::general_purpose::STANDARD.encode(b"<svg></svg>");
        assert_eq!(
            decode_and_validate_poster_png(&svg_b64),
            Err(BridgeError::InvalidPngSignature)
        );
        assert_eq!(
            decode_and_validate_poster_png(&format!("data:image/svg+xml;base64,{svg_b64}")),
            Err(BridgeError::InvalidPngSignature)
        );
        assert_eq!(
            decode_and_validate_poster_png("not-valid-base64!!!"),
            Err(BridgeError::InvalidBase64)
        );

        let tmp_dir = std::env::temp_dir().join(format!(
            "touched_bridge_test_{}_{}",
            std::process::id(),
            sanitize_poster_filename("../my-poster.png")
        ));
        let written = write_poster_png_to_path(&tmp_dir, &sample_png).unwrap();
        let disk_bytes = std::fs::read(&written).unwrap();
        assert_eq!(disk_bytes, sample_png);
        let _ = std::fs::remove_file(&written);
    }

    #[test]
    fn unique_scratch_poster_preserves_existing_file_and_avoids_races() {
        let scratch_dir = std::env::temp_dir().join(format!(
            "touched_scratch_dir_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&scratch_dir).unwrap();

        let pre_existing_path = scratch_dir.join("my-poster.png");
        std::fs::write(&pre_existing_path, b"user-existing-file").unwrap();

        let mut sample_png = PNG_SIGNATURE.to_vec();
        sample_png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);

        let s1 = create_unique_scratch_poster_file(&scratch_dir, "my-poster.png", &sample_png)
            .unwrap();
        let s2 = create_unique_scratch_poster_file(&scratch_dir, "my-poster.png", &sample_png)
            .unwrap();

        assert_ne!(s1.path, pre_existing_path);
        assert_ne!(s2.path, pre_existing_path);
        assert_ne!(s1.path, s2.path);
        assert_eq!(std::fs::read(&s1.path).unwrap(), sample_png);
        assert_eq!(std::fs::read(&s2.path).unwrap(), sample_png);
        assert_eq!(
            std::fs::read(&pre_existing_path).unwrap(),
            b"user-existing-file"
        );

        let p1 = s1.path.clone();
        let p2 = s2.path.clone();
        drop(s1);
        drop(s2);

        assert!(!p1.exists());
        assert!(!p2.exists());
        assert_eq!(
            std::fs::read(&pre_existing_path).unwrap(),
            b"user-existing-file"
        );
        let _ = std::fs::remove_dir_all(&scratch_dir);
    }

    #[test]
    fn enforces_mime_header_match_and_rejects_explicit_mismatch() {
        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 16];
        let gif = b"GIF89a\x01\x00\x01\x00";
        let webp = b"RIFF\x24\x00\x00\x00WEBPVP8 ";

        assert!(validate_declared_content_type(Some("image/png")).is_ok());
        assert!(validate_declared_content_type(Some("image/jpeg; charset=utf-8")).is_ok());
        assert!(validate_declared_content_type(Some("application/octet-stream")).is_ok());
        assert!(validate_declared_content_type(None).is_ok());

        for disallowed in [
            "text/html",
            "text/html; charset=utf-8",
            "image/svg+xml",
            "application/javascript",
            "application/json",
            "text/plain",
        ] {
            assert_eq!(
                validate_declared_content_type(Some(disallowed)),
                Err(BridgeError::UnsupportedMediaType),
                "expected {disallowed} header to be rejected"
            );
            assert_eq!(
                encode_image_data_url_with_header(gif, Some(disallowed)),
                Err(BridgeError::UnsupportedMediaType),
                "expected polyglot gif with {disallowed} to be rejected"
            );
        }

        // Explicit mismatch between Content-Type and magic bytes
        assert_eq!(
            encode_image_data_url_with_header(&jpeg, Some("image/png")),
            Err(BridgeError::UnsupportedMediaType)
        );
        assert_eq!(
            encode_image_data_url_with_header(&png, Some("image/jpeg")),
            Err(BridgeError::UnsupportedMediaType)
        );
        assert_eq!(
            encode_image_data_url_with_header(webp, Some("image/gif")),
            Err(BridgeError::UnsupportedMediaType)
        );

        // Exact matches & octet-stream fallback
        assert!(encode_image_data_url_with_header(&png, Some("image/png; charset=binary")).is_ok());
        assert!(encode_image_data_url_with_header(&jpeg, Some("image/jpg")).is_ok());
        assert!(
            encode_image_data_url_with_header(webp, Some("application/octet-stream")).is_ok()
        );
    }

    #[test]
    fn enforces_fail_closed_webview_navigation() {
        let allowed = [
            "https://touched.page/",
            "https://github.com/login/oauth/authorize",
            "tauri://localhost/index.html",
            "http://tauri.localhost/index.html",
            "about:blank",
        ];
        for raw in allowed {
            let parsed = url::Url::parse(raw).unwrap();
            assert!(
                is_allowed_webview_navigation(&parsed),
                "expected navigation {raw} to be allowed"
            );
        }

        let blocked = [
            "http://touched.page/",
            "http://example.com/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "tauri://evil.example/index.html",
        ];
        for raw in blocked {
            let parsed = url::Url::parse(raw).unwrap();
            assert!(
                !is_allowed_webview_navigation(&parsed),
                "expected navigation {raw} to be blocked"
            );
        }
    }

    #[test]
    fn generates_and_verifies_per_shell_bridge_nonce() {
        let n1 = generate_bridge_nonce().unwrap();
        let n2 = generate_bridge_nonce().unwrap();

        assert_eq!(n1.len(), 64);
        assert_eq!(n2.len(), 64);
        assert_ne!(n1, n2);
        assert!(n1.chars().all(|c| c.is_ascii_hexdigit()));

        assert!(verify_bridge_nonce(&n1, &n1));
        assert!(verify_bridge_nonce(&n1, &format!("  {n1}  ")));
        assert!(!verify_bridge_nonce(&n1, ""));
        assert!(!verify_bridge_nonce(&n1, &n2));
        assert!(!verify_bridge_nonce(&n1, &n1[..63]));
        assert!(!verify_bridge_nonce("", ""));
    }

    #[test]
    fn validates_notification_payload_clamps_lengths_and_restricts_urls() {
        use crate::notification::{
            derive_notification_id, validate_notification_payload, validate_notification_url,
            MAX_NOTIFICATION_BODY_CHARS, MAX_NOTIFICATION_TITLE_CHARS,
        };

        // Empty or whitespace/control-only title or body is rejected
        assert_eq!(
            validate_notification_payload("   \n\t\x00 ", "hello", None, None),
            Err(BridgeError::InvalidNotificationPayload("title_required"))
        );
        assert_eq!(
            validate_notification_payload("touched.page", "  \r\n\x07 ", None, None),
            Err(BridgeError::InvalidNotificationPayload("body_required"))
        );

        // Length clamping preserves CJK UTF-8 boundaries and strips control chars
        let long_title = format!("  {}\x00\n{}  ", "评".repeat(80), "论".repeat(80));
        let long_body = format!("  {}\t\r\n{}  ", "字".repeat(200), "节".repeat(200));
        let validated = validate_notification_payload(
            &long_title,
            &long_body,
            Some("/articles/hello#comment-42"),
            Some("550e8400-e29b-41d4-a716-446655440000"),
        )
        .unwrap();
        assert_eq!(validated.title.chars().count(), MAX_NOTIFICATION_TITLE_CHARS);
        assert_eq!(validated.body.chars().count(), MAX_NOTIFICATION_BODY_CHARS);
        assert!(!validated.title.contains('\0'));
        assert!(!validated.title.contains('\n'));
        assert_eq!(
            validated.url.as_deref(),
            Some("https://touched.page/articles/hello#comment-42")
        );
        assert!(validated.id.unwrap() > 0);
        assert_eq!(
            validated.id,
            derive_notification_id("550e8400-e29b-41d4-a716-446655440000")
        );

        // Positive numeric id preserved directly; blank id yields None
        assert_eq!(derive_notification_id("42"), Some(42));
        assert_eq!(derive_notification_id("   "), None);

        // Same-origin relative paths and https://touched.page/... are allowed
        for allowed in [
            "/notifications",
            "/@alice",
            "/articles/demo?hl=zh-CN#comment-9",
            "https://touched.page/notifications",
            "https://touched.page/@lin?tab=blog",
        ] {
            let resolved = validate_notification_url(allowed).unwrap();
            assert!(
                resolved.starts_with("https://touched.page/"),
                "expected {allowed} to resolve under https://touched.page/, got {resolved}"
            );
        }

        // Phishing hosts, protocol-relative URLs, backslashes, and arbitrary schemes are rejected
        for blocked in [
            "//evil.example/phish",
            "/\\evil.example/phish",
            "http://touched.page/notifications",
            "https://evil.example/notifications",
            "https://touched.page.evil.example/",
            "https://sub.touched.page/notifications",
            "https://touched.page:8443/notifications",
            "https://user:pass@touched.page/notifications",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "mailto:test@example.com",
            "customscheme://launch",
            "relative-without-leading-slash",
            "/path with spaces",
            "/path\nwith-newline",
        ] {
            assert!(
                matches!(
                    validate_notification_url(blocked),
                    Err(BridgeError::InvalidNotificationPayload(_))
                ),
                "expected notification url {blocked} to be rejected"
            );
        }

        // Overlong URL rejected
        let overlong = format!("/{}", "a".repeat(2100));
        assert_eq!(
            validate_notification_url(&overlong),
            Err(BridgeError::InvalidNotificationPayload("url_too_long"))
        );

        // Relative paths resolve against caller's active trusted origin (prod or dev)
        use crate::notification::{
            validate_notification_payload_for_origin, validate_notification_url_for_origin,
        };
        assert_eq!(
            validate_notification_url_for_origin("/notifications", "https://dev.touched.page")
                .unwrap(),
            "https://dev.touched.page/notifications"
        );
        assert_eq!(
            validate_notification_url_for_origin(
                "https://dev.touched.page/@lin?tab=blog",
                "https://dev.touched.page"
            )
            .unwrap(),
            "https://dev.touched.page/@lin?tab=blog"
        );
        let dev_notif = validate_notification_payload_for_origin(
            "touched.page",
            "Dev comment",
            Some("/articles/dev-1"),
            None,
            "https://dev.touched.page",
        )
        .unwrap();
        assert_eq!(
            dev_notif.url.as_deref(),
            Some("https://dev.touched.page/articles/dev-1")
        );
        assert!(
            validate_notification_url_for_origin("/notifications", "https://evil.touched.page")
                .is_err()
        );
        assert!(
            validate_notification_url_for_origin("http://dev.touched.page/notifications", "https://dev.touched.page")
                .is_err()
        );
        assert!(
            validate_notification_url_for_origin("https://dev.touched.page:8443/notifications", "https://dev.touched.page")
                .is_err()
        );

        // Blank optional URL resolves cleanly to None
        let no_url = validate_notification_payload("touched.page", "New follower", Some("   "), None)
            .unwrap();
        assert_eq!(no_url.url, None);
    }

    #[test]
    fn classifies_in_app_oauth_external_browser_and_blocked_navigation() {
        use crate::navigation::{classify_webview_navigation, is_oauth_in_app_url, NavigationDecision};

        let in_app_urls = [
            "https://touched.page/",
            "https://touched.page/@alice?tab=library",
            "https://touched.page/works/search",
            "https://touched.page/share?text=hello",
            "https://connect.linux.do/oauth2/authorize?client_id=abc",
            "https://linux.do/login",
            "https://linux.do/session/sso",
            "https://github.com/login",
            "https://github.com/login/oauth/authorize?client_id=abc",
            "https://github.com/session",
            "https://github.com/sessions/two-factor/app",
            "https://github.com/sessions/verified-device",
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc",
            "https://lh3.googleusercontent.com/a/example",
            "https://accounts.youtube.com/accounts/SetSID",
            "tauri://localhost/index.html",
            "http://tauri.localhost/index.html",
            "https://tauri.localhost/index.html",
            "about:blank",
        ];
        for raw in in_app_urls {
            let parsed = url::Url::parse(raw).unwrap();
            assert_eq!(
                classify_webview_navigation(&parsed),
                NavigationDecision::InApp,
                "expected {raw} to stay InApp"
            );
        }

        assert!(is_oauth_in_app_url(
            &url::Url::parse("https://connect.linux.do/oauth2/authorize").unwrap()
        ));
        assert!(is_oauth_in_app_url(
            &url::Url::parse("https://github.com/login/oauth/authorize").unwrap()
        ));
        assert!(!is_oauth_in_app_url(
            &url::Url::parse("https://github.com/touched-page/touched-app/issues").unwrap()
        ));
        assert!(!is_oauth_in_app_url(
            &url::Url::parse("https://github.com/login-fake").unwrap()
        ));
        assert!(!is_oauth_in_app_url(
            &url::Url::parse("https://evil-linux.do/login").unwrap()
        ));

        let external_urls = [
            "https://store.steampowered.com/app/1091500/Cyberpunk_2077/",
            "https://bgm.tv/subject/400602",
            "https://book.douban.com/subject/2567698/",
            "https://neodb.social/book/7OGqnJkxiQZImAxD9aAgMr",
            "https://www.xbox.com/en-US/games/store/foo/9NBLGGH4NNS1",
            "https://github.com/touched-page/touched-app/issues",
            "https://github.com/touched-page/touched-frontend",
            "https://blog.example.org/posts/hello",
        ];
        for raw in external_urls {
            let parsed = url::Url::parse(raw).unwrap();
            assert_eq!(
                classify_webview_navigation(&parsed),
                NavigationDecision::ExternalBrowser,
                "expected {raw} to open in ExternalBrowser"
            );
            assert!(
                !is_allowed_webview_navigation(&parsed),
                "external URL {raw} must not be classified as InApp"
            );
        }

        let blocked_urls = [
            "http://touched.page/",
            "http://example.com/",
            "https://touched.page:8443/",
            "https://user:pass@touched.page/",
            "https://user:pass@example.com/",
            "https://127.0.0.1/admin",
            "https://localhost:3000/",
            "https://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "mailto:test@example.com",
            "tauri://evil.example/index.html",
            "about:srcdoc",
        ];
        for raw in blocked_urls {
            let parsed = url::Url::parse(raw).unwrap();
            assert_eq!(
                classify_webview_navigation(&parsed),
                NavigationDecision::Block,
                "expected {raw} to be Blocked"
            );
        }
    }

    #[test]
    fn validates_tray_routes_and_actions_strictly() {
        use crate::navigation::{resolve_tray_action_url, validate_tray_route};

        assert_eq!(validate_tray_route("/").unwrap(), "https://touched.page/");
        assert_eq!(
            validate_tray_route("/works/search").unwrap(),
            "https://touched.page/works/search"
        );
        assert_eq!(
            validate_tray_route("/write").unwrap(),
            "https://touched.page/write"
        );
        assert_eq!(
            validate_tray_route("/notifications").unwrap(),
            "https://touched.page/notifications"
        );
        assert_eq!(
            validate_tray_route("/settings").unwrap(),
            "https://touched.page/settings"
        );

        assert_eq!(resolve_tray_action_url("open").unwrap(), None);
        assert_eq!(
            resolve_tray_action_url("discover").unwrap().as_deref(),
            Some("https://touched.page/")
        );
        assert_eq!(
            resolve_tray_action_url("search").unwrap().as_deref(),
            Some("https://touched.page/works/search")
        );
        assert_eq!(
            resolve_tray_action_url("write").unwrap().as_deref(),
            Some("https://touched.page/write")
        );
        assert!(resolve_tray_action_url("quit").is_err());
        assert!(resolve_tray_action_url("evil").is_err());

        for bad in [
            "",
            "//evil.example/",
            "https://evil.example/",
            "https://touched.page/",
            "/works/search?q=1",
            "/write#top",
            "/../etc/passwd",
            "/\\evil.example",
            "/admin",
            "javascript:alert(1)",
        ] {
            assert!(
                matches!(
                    validate_tray_route(bad),
                    Err(BridgeError::InvalidNavigation(_))
                ),
                "expected tray route {bad} to be rejected"
            );
        }
    }

    #[test]
    fn validates_native_theme_and_persists_desktop_prefs() {
        use crate::navigation::{
            parse_desktop_prefs_json, parse_native_theme, read_desktop_prefs,
            serialize_desktop_prefs_json, write_desktop_prefs, DesktopPrefs, NativeTheme,
            DARK_WINDOW_BG_RGBA, LIGHT_WINDOW_BG_RGBA,
        };

        assert_eq!(parse_native_theme("dark").unwrap(), NativeTheme::Dark);
        assert_eq!(parse_native_theme("light").unwrap(), NativeTheme::Light);
        assert_eq!(NativeTheme::Dark.background_rgba(), DARK_WINDOW_BG_RGBA);
        assert_eq!(NativeTheme::Light.background_rgba(), LIGHT_WINDOW_BG_RGBA);
        assert_eq!(DARK_WINDOW_BG_RGBA, [11, 15, 23, 255]);
        assert_eq!(LIGHT_WINDOW_BG_RGBA, [248, 250, 252, 255]);

        for invalid in ["", "system", "DARK", "Light", "blue", "dark\n", " dark "] {
            assert!(
                matches!(parse_native_theme(invalid), Err(BridgeError::InvalidTheme(_))),
                "expected theme {invalid:?} to be rejected"
            );
        }

        // Default minimize_to_tray and quick_add_shortcut_enabled are true when file is missing or corrupt
        assert_eq!(DesktopPrefs::default().minimize_to_tray, true);
        assert_eq!(DesktopPrefs::default().quick_add_shortcut_enabled, true);
        assert_eq!(parse_desktop_prefs_json("not json").minimize_to_tray, true);
        assert_eq!(parse_desktop_prefs_json("not json").quick_add_shortcut_enabled, true);
        assert_eq!(parse_desktop_prefs_json("{}").minimize_to_tray, true);
        assert_eq!(parse_desktop_prefs_json("{}").quick_add_shortcut_enabled, true);

        let prefs_false = DesktopPrefs {
            minimize_to_tray: false,
            quick_add_shortcut_enabled: false,
            theme: Some(NativeTheme::Light),
            active_node_origin: "https://node.example.com:8443".to_string(),
        };
        let serialized = serialize_desktop_prefs_json(&prefs_false);
        assert_eq!(parse_desktop_prefs_json(&serialized), prefs_false);

        // Legacy desktop-prefs.json without activeNodeOrigin or quickAddShortcutEnabled defaults cleanly
        let legacy = parse_desktop_prefs_json("{\"minimizeToTray\":false,\"theme\":\"light\"}");
        assert_eq!(legacy.minimize_to_tray, false);
        assert_eq!(legacy.quick_add_shortcut_enabled, true);
        assert_eq!(legacy.theme, Some(NativeTheme::Light));
        assert_eq!(legacy.active_node_origin, "https://touched.page");

        // Tampered activeNodeOrigin falls back cleanly to official origin
        let tampered = parse_desktop_prefs_json(
            "{\"minimizeToTray\":true,\"activeNodeOrigin\":\"javascript:alert(1)\"}",
        );
        assert_eq!(tampered.active_node_origin, "https://touched.page");

        let prefs_path = std::env::temp_dir()
            .join(format!("touched_desktop_prefs_test_{}", std::process::id()))
            .join("desktop-prefs.json");
        assert_eq!(read_desktop_prefs(&prefs_path), DesktopPrefs::default());

        write_desktop_prefs(&prefs_path, &prefs_false).unwrap();
        assert_eq!(read_desktop_prefs(&prefs_path), prefs_false);

        let prefs_true_dark = DesktopPrefs {
            minimize_to_tray: true,
            quick_add_shortcut_enabled: true,
            theme: Some(NativeTheme::Dark),
            active_node_origin: "http://127.0.0.1:4411".to_string(),
        };
        write_desktop_prefs(&prefs_path, &prefs_true_dark).unwrap();
        assert_eq!(read_desktop_prefs(&prefs_path), prefs_true_dark);

        let _ = std::fs::remove_dir_all(prefs_path.parent().unwrap());
    }

    #[test]
    fn validates_node_origins_and_dynamic_navigation_classification() {
        use crate::navigation::{
            classify_webview_navigation_for_origin, resolve_tray_action_url_for_origin,
            NavigationDecision,
        };
        use crate::node_config::{is_local_tauri_origin, validate_node_origin};

        assert_eq!(
            validate_node_origin("https://touched.page").unwrap(),
            "https://touched.page"
        );
        assert_eq!(
            validate_node_origin("https://dev.touched.page").unwrap(),
            "https://dev.touched.page"
        );
        assert_eq!(
            validate_node_origin("  HTTPS://DEV.TOUCHED.PAGE/  ").unwrap(),
            "https://dev.touched.page"
        );
        assert_eq!(
            validate_node_origin("  HTTPS://My-Node.Example.COM/  ").unwrap(),
            "https://my-node.example.com"
        );
        assert_eq!(
            validate_node_origin("https://node.example.com:8443").unwrap(),
            "https://node.example.com:8443"
        );
        assert_eq!(
            validate_node_origin("https://nas.local:4411").unwrap(),
            "https://nas.local:4411"
        );
        assert_eq!(
            validate_node_origin("https://192.168.1.25:4411").unwrap(),
            "https://192.168.1.25:4411"
        );
        assert_eq!(
            validate_node_origin("http://127.0.0.1:4411").unwrap(),
            "http://127.0.0.1:4411"
        );
        assert_eq!(
            validate_node_origin("http://LOCALHOST:4411/").unwrap(),
            "http://localhost:4411"
        );

        for invalid in [
            "",
            "   ",
            "http://example.com",
            "http://example.com:4411",
            "http://touched.page",
            "http://dev.touched.page",
            "http://192.168.1.25:4411",
            "http://127.0.0.1",
            "http://localhost",
            "http://127.0.0.1:0",
            "https://touched.page:8443",
            "https://dev.touched.page:8443",
            "https://node.example.com/path",
            "https://node.example.com/?a=1",
            "https://node.example.com/#frag",
            "https://user:pass@node.example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
            "ftp://node.example.com",
            "not-a-url",
            "https://node..example.com",
        ] {
            assert!(
                validate_node_origin(invalid).is_err(),
                "expected node origin {invalid:?} to be rejected"
            );
        }

        // Local tauri origin detection
        assert!(is_local_tauri_origin("tauri://localhost/index.html"));
        assert!(is_local_tauri_origin("http://tauri.localhost/index.html?mode=offline"));
        assert!(is_local_tauri_origin("https://tauri.localhost/index.html"));
        assert!(!is_local_tauri_origin("https://touched.page/"));
        assert!(!is_local_tauri_origin("tauri://evil.example/index.html"));
        assert!(!is_local_tauri_origin("http://tauri.localhost:8080/index.html"));

        // Dynamic navigation for https://dev.touched.page trusted staging node
        let dev_node = "https://dev.touched.page";
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://dev.touched.page/settings").unwrap(),
                dev_node
            ),
            NavigationDecision::InApp
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://touched.page/@lin").unwrap(),
                dev_node
            ),
            NavigationDecision::ExternalBrowser
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://dev.touched.page:8443/settings").unwrap(),
                dev_node
            ),
            NavigationDecision::Block
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("http://dev.touched.page/settings").unwrap(),
                dev_node
            ),
            NavigationDecision::Block
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://user:pass@dev.touched.page/settings").unwrap(),
                dev_node
            ),
            NavigationDecision::Block
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://touched.page:8443/settings").unwrap(),
                dev_node
            ),
            NavigationDecision::Block
        );

        // Dynamic navigation for custom https self-hosted node
        let custom_https = "https://my-node.example:8443";
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://my-node.example:8443/@me?tab=library").unwrap(),
                custom_https
            ),
            NavigationDecision::InApp
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://github.com/login/oauth/authorize").unwrap(),
                custom_https
            ),
            NavigationDecision::InApp
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://store.steampowered.com/app/1091500").unwrap(),
                custom_https
            ),
            NavigationDecision::ExternalBrowser
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://my-node.example:9999/@me").unwrap(),
                custom_https
            ),
            NavigationDecision::Block
        );

        // Dynamic navigation for loopback http self-hosted node
        let local_http = "http://127.0.0.1:4411";
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("http://127.0.0.1:4411/@me").unwrap(),
                local_http
            ),
            NavigationDecision::InApp
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("http://127.0.0.1:9999/admin").unwrap(),
                local_http
            ),
            NavigationDecision::Block
        );
        assert_eq!(
            classify_webview_navigation_for_origin(
                &url::Url::parse("https://bgm.tv/subject/1").unwrap(),
                local_http
            ),
            NavigationDecision::ExternalBrowser
        );

        // Tray routes follow active node origin
        assert_eq!(
            resolve_tray_action_url_for_origin("search", custom_https)
                .unwrap()
                .as_deref(),
            Some("https://my-node.example:8443/works/search")
        );
        assert_eq!(
            resolve_tray_action_url_for_origin("write", local_http)
                .unwrap()
                .as_deref(),
            Some("http://127.0.0.1:4411/write")
        );
    }

    #[tokio::test]
    async fn probes_loopback_node_health_and_rejects_invalid_responses() {
        use crate::node_config::probe_node_health;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Invalid origin rejected before network
        assert!(probe_node_health("http://example.com").await.is_err());
        assert!(probe_node_health("javascript:alert(1)").await.is_err());

        // Healthy loopback /healthz server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"ok":true,"mode":"personal-node","storage":"pglite"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let origin = format!("http://127.0.0.1:{}", addr.port());
        let health = probe_node_health(&origin).await.unwrap();
        assert_eq!(health.ok, true);
        assert_eq!(health.origin, origin);
        assert_eq!(health.mode.as_deref(), Some("personal-node"));
        assert_eq!(health.storage.as_deref(), Some("pglite"));
        server_task.await.unwrap();

        // Unhealthy ok:false JSON rejected
        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_task = tokio::spawn(async move {
            let (mut socket, _) = bad_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"ok":false}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let bad_origin = format!("http://127.0.0.1:{}", bad_addr.port());
        assert!(probe_node_health(&bad_origin).await.is_err());
        bad_task.await.unwrap();
    }

    #[test]
    fn validates_sanitizes_and_persists_offline_snapshot_atomically() {
        use crate::offline_snapshot::{
            read_offline_snapshot, read_offline_snapshot_meta,
            validate_and_sanitize_offline_snapshot, write_offline_snapshot_atomic,
            MAX_OFFLINE_SNAPSHOT_BYTES,
        };

        let sample = r###"{
          "version": 1,
          "syncedAt": "2026-12-05T21:30:00.000Z",
          "nodeOrigin": "https://touched.page/",
          "profile": {
            "handle": "lin",
            "displayName": "Lin",
            "bio": "Games & books.",
            "extraIgnored": "should-be-stripped"
          },
          "works": [
            {
              "publicId": "k7m4p9x2",
              "title": "Disco Elysium",
              "category": "game",
              "rating": 5,
              "tierLabel": "夯",
              "statusText": "二周目通关",
              "summaryNote": "第一行引言\n详细评语",
              "updatedAt": "2026-12-05T10:00:00.000Z",
              "extraField": 123
            }
          ],
          "posts": [
            {
              "slug": "winter-notes",
              "title": "冬日阅读笔记",
              "summary": "三本书的笔记",
              "publishedAt": "2026-12-04T08:00:00.000Z",
              "bodyMarkdown": "## 标题\n\n正文内容"
            }
          ],
          "unexpectedTopLevel": "stripped"
        }"###;

        let sanitized = validate_and_sanitize_offline_snapshot(sample).unwrap();
        assert_eq!(sanitized.version, 1);
        assert_eq!(sanitized.node_origin, "https://touched.page");
        assert_eq!(sanitized.profile.handle, "lin");
        assert_eq!(sanitized.works.len(), 1);
        assert_eq!(sanitized.works[0].rating, Some(5));
        assert_eq!(sanitized.posts.len(), 1);
        let reserialized = serde_json::to_string(&sanitized).unwrap();
        assert!(!reserialized.contains("extraIgnored"));
        assert!(!reserialized.contains("extraField"));
        assert!(!reserialized.contains("unexpectedTopLevel"));

        // Rejects secret keys, tokens, cookies, emails anywhere in the JSON tree
        for forbidden_json in [
            r#"{"version":1,"syncedAt":"2026-12-05T00:00:00Z","nodeOrigin":"https://touched.page","profile":{"handle":"lin","displayName":"Lin","bio":"","email":"a@b.com"},"works":[],"posts":[]}"#,
            r#"{"version":1,"syncedAt":"2026-12-05T00:00:00Z","nodeOrigin":"https://touched.page","profile":{"handle":"lin","displayName":"Lin","bio":""},"works":[],"posts":[],"apiKey":"tp_live_123"}"#,
            r#"{"version":1,"syncedAt":"2026-12-05T00:00:00Z","nodeOrigin":"https://touched.page","profile":{"handle":"lin","displayName":"Lin","bio":""},"works":[{"publicId":"a","title":"b","cookie":"sess=1"}],"posts":[]}"#,
            r#"{"version":1,"syncedAt":"2026-12-05T00:00:00Z","nodeOrigin":"https://touched.page","profile":{"handle":"lin","displayName":"Lin","bio":""},"works":[],"posts":[{"slug":"a","title":"b","accessToken":"secret"}]}"#,
        ] {
            assert!(
                validate_and_sanitize_offline_snapshot(forbidden_json).is_err(),
                "expected secret payload to be rejected"
            );
        }

        // Rejects wrong version, invalid rating, and > 4MB payload
        assert!(validate_and_sanitize_offline_snapshot(
            r#"{"version":2,"syncedAt":"2026-12-05T00:00:00Z","nodeOrigin":"https://touched.page","profile":{"handle":"lin","displayName":"","bio":""},"works":[],"posts":[]}"#
        )
        .is_err());
        assert!(validate_and_sanitize_offline_snapshot(
            r#"{"version":1,"syncedAt":"2026-12-05T00:00:00Z","nodeOrigin":"https://touched.page","profile":{"handle":"lin","displayName":"","bio":""},"works":[{"publicId":"a","title":"b","rating":6}],"posts":[]}"#
        )
        .is_err());
        let oversized = " ".repeat(MAX_OFFLINE_SNAPSHOT_BYTES + 1);
        assert!(validate_and_sanitize_offline_snapshot(&oversized).is_err());

        // Atomic persistence + 0600 Unix permissions + meta readout
        let snap_path = std::env::temp_dir()
            .join(format!("touched_offline_snap_test_{}", std::process::id()))
            .join("offline-snapshot.json");
        assert!(!read_offline_snapshot_meta(&snap_path).exists);
        assert_eq!(read_offline_snapshot(&snap_path).unwrap(), None);

        let meta = write_offline_snapshot_atomic(&snap_path, &sanitized).unwrap();
        assert!(meta.exists);
        assert_eq!(meta.works_count, 1);
        assert_eq!(meta.posts_count, 1);
        assert!(meta.bytes > 0);
        assert_eq!(read_offline_snapshot(&snap_path).unwrap(), Some(sanitized));
        assert_eq!(read_offline_snapshot_meta(&snap_path), meta);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&snap_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 file permissions on offline snapshot");
        }

        let _ = std::fs::remove_dir_all(snap_path.parent().unwrap());
    }

    #[test]
    fn parses_and_compares_semver_versions_accurately() {
        use crate::update_check::{is_newer_version, parse_semver};

        let v010 = parse_semver("v0.1.0").unwrap();
        let v010_plain = parse_semver("0.1.0").unwrap();
        let v010_alpha1 = parse_semver("v0.1.0-alpha.1").unwrap();
        let v010_alpha2 = parse_semver("v0.1.0-alpha.2").unwrap();
        let v010_alpha10 = parse_semver("v0.1.0-alpha.10").unwrap();
        let v020 = parse_semver("v0.2.0+build.12").unwrap();

        assert_eq!(v010, v010_plain);
        assert_eq!(v010.to_string(), "0.1.0");
        assert_eq!(v010_alpha1.to_string(), "0.1.0-alpha.1");
        assert!(v010_alpha1 < v010_alpha2);
        assert!(v010_alpha2 < v010_alpha10);
        assert!(v010_alpha10 < v010);
        assert!(v010 < v020);

        assert!(!is_newer_version("0.1.0", "v0.1.0"));
        assert!(!is_newer_version("0.1.0", "v0.1.0-alpha.1"));
        assert!(is_newer_version("0.1.0-alpha.1", "v0.1.0"));
        assert!(is_newer_version("0.1.0-alpha.1", "v0.1.0-alpha.2"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(!is_newer_version("0.1.0", "not-a-version"));
        assert!(!is_newer_version("bad", "v0.2.0"));

        for invalid in [
            "",
            "v",
            "0.1",
            "0.1.0.1",
            "01.0.0",
            "0.1.0-",
            "0.1.0+",
            "0.1.0-alpha..1",
            "0.1.0-alpha.01",
            "0.1.0\n",
        ] {
            assert!(
                parse_semver(invalid).is_err(),
                "expected semver {invalid:?} to be rejected"
            );
        }
    }

    #[test]
    fn parses_github_releases_ignores_drafts_pins_urls_and_handles_empty_repo() {
        use crate::update_check::{parse_latest_release, validate_pinned_release_url};

        // 0 releases yet -> graceful up_to_date
        let empty = parse_latest_release("0.1.0", "[]").unwrap();
        assert_eq!(empty.status, "up_to_date");
        assert_eq!(empty.current_version, "0.1.0");
        assert_eq!(empty.latest_version, None);
        assert_eq!(empty.download_url, None);

        // Drafts and unpinned/evil URLs are strictly ignored; prerelease ignored on stable channel
        let mixed_json = r#"[
            {
                "tag_name": "v0.9.0",
                "draft": true,
                "prerelease": false,
                "html_url": "https://github.com/touched-page/touched-app/releases/tag/v0.9.0"
            },
            {
                "tag_name": "v0.8.0",
                "draft": false,
                "prerelease": false,
                "html_url": "https://evil.example/touched-page/touched-app/releases/tag/v0.8.0"
            },
            {
                "tag_name": "v0.3.0-rc.1",
                "draft": false,
                "prerelease": true,
                "html_url": "https://github.com/touched-page/touched-app/releases/tag/v0.3.0-rc.1"
            },
            {
                "tag_name": "v0.2.0",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/touched-page/touched-app/releases/tag/v0.2.0",
                "published_at": "2026-12-05T12:00:00Z"
            },
            {
                "tag_name": "v0.1.0",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/touched-page/touched-app/releases/tag/v0.1.0"
            }
        ]"#;
        let found = parse_latest_release("0.1.0", mixed_json).unwrap();
        assert_eq!(found.status, "update_available");
        assert_eq!(found.latest_version.as_deref(), Some("0.2.0"));
        assert_eq!(
            found.download_url.as_deref(),
            Some("https://github.com/touched-page/touched-app/releases/tag/v0.2.0")
        );
        assert_eq!(found.published_at.as_deref(), Some("2026-12-05T12:00:00Z"));

        // Already on 0.2.0 -> up_to_date with download_url = None
        let current_latest = parse_latest_release("0.2.0", mixed_json).unwrap();
        assert_eq!(current_latest.status, "up_to_date");
        assert_eq!(current_latest.latest_version.as_deref(), Some("0.2.0"));
        assert_eq!(current_latest.download_url, None);

        // Prerelease user can upgrade to higher prerelease
        let pre_upgrade = parse_latest_release("0.1.0-alpha.1", mixed_json).unwrap();
        assert_eq!(pre_upgrade.status, "update_available");
        assert_eq!(pre_upgrade.latest_version.as_deref(), Some("0.3.0-rc.1"));

        // Pinned URL validation
        assert!(validate_pinned_release_url(
            "https://github.com/touched-page/touched-app/releases/tag/v0.2.0"
        )
        .is_ok());
        for bad_url in [
            "http://github.com/touched-page/touched-app/releases/tag/v0.2.0",
            "https://github.com/other-org/touched-app/releases/tag/v0.2.0",
            "https://github.com/touched-page/touched-app/releases/",
            "https://github.com/touched-page/touched-app/releases/../../evil/releases/tag/v1",
            "https://evil.github.com/touched-page/touched-app/releases/tag/v0.2.0",
            "https://user:pass@github.com/touched-page/touched-app/releases/tag/v0.2.0",
            "https://github.com:8443/touched-page/touched-app/releases/tag/v0.2.0",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_pinned_release_url(bad_url).is_err(),
                "expected release url {bad_url} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn checks_app_update_over_http_with_zero_releases_and_new_release() {
        use crate::update_check::check_app_update_from_url;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Empty releases array -> up_to_date
        let empty_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let empty_addr = empty_listener.local_addr().unwrap();
        let empty_task = tokio::spawn(async move {
            let (mut socket, _) = empty_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = socket.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("touched-app/0.1.0"), "expected User-Agent header");
            let body = "[]";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });
        let empty_res = check_app_update_from_url(
            "0.1.0",
            &format!("http://127.0.0.1:{}/releases", empty_addr.port()),
        )
        .await
        .unwrap();
        assert_eq!(empty_res.status, "up_to_date");
        empty_task.await.unwrap();

        // 2. Valid newer release -> update_available
        let rel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rel_addr = rel_listener.local_addr().unwrap();
        let rel_task = tokio::spawn(async move {
            let (mut socket, _) = rel_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let body = r#"[{"tag_name":"v0.2.0","draft":false,"prerelease":false,"html_url":"https://github.com/touched-page/touched-app/releases/tag/v0.2.0"}]"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });
        let rel_res = check_app_update_from_url(
            "0.1.0",
            &format!("http://127.0.0.1:{}/releases", rel_addr.port()),
        )
        .await
        .unwrap();
        assert_eq!(rel_res.status, "update_available");
        assert_eq!(rel_res.latest_version.as_deref(), Some("0.2.0"));
        rel_task.await.unwrap();
    }

    #[test]
    fn maps_allowlisted_deep_links_and_rejects_traversal_or_injection() {
        use crate::deep_link::{extract_first_deep_link_arg, resolve_deep_link_url};

        let official = "https://touched.page";
        let custom = "https://my-node.example:8443";

        assert_eq!(resolve_deep_link_url("touched://", official).unwrap(), "https://touched.page/");
        assert_eq!(
            resolve_deep_link_url("touched://discover", official).unwrap(),
            "https://touched.page/"
        );
        assert_eq!(
            resolve_deep_link_url("touched://works/k7m4p9x2", official).unwrap(),
            "https://touched.page/works/k7m4p9x2"
        );
        assert_eq!(
            resolve_deep_link_url("touched://work/three-body", custom).unwrap(),
            "https://my-node.example:8443/works/three-body"
        );
        assert_eq!(
            resolve_deep_link_url("touched://u/lin_01", official).unwrap(),
            "https://touched.page/@lin_01"
        );
        assert_eq!(
            resolve_deep_link_url("touched://@lin-dev", custom).unwrap(),
            "https://my-node.example:8443/@lin-dev"
        );
        assert_eq!(
            resolve_deep_link_url("touched://search", official).unwrap(),
            "https://touched.page/works/search"
        );
        assert_eq!(
            resolve_deep_link_url("touched://search?q=%E6%9E%81%E4%B9%90%E8%BF%AA%E6%96%AF%E7%A7%91&ignored=1", official).unwrap(),
            "https://touched.page/works/search?q=%E6%9E%81%E4%B9%90%E8%BF%AA%E6%96%AF%E7%A7%91"
        );
        assert_eq!(
            resolve_deep_link_url(
                "touched://share?url=https%3A%2F%2Fbgm.tv%2Fsubject%2F1&title=Test&text=Hello+World",
                official
            )
            .unwrap(),
            "https://touched.page/share?url=https%3A%2F%2Fbgm.tv%2Fsubject%2F1&text=Hello+World&title=Test"
        );
        // Non-http(s) url param inside share is stripped cleanly
        assert_eq!(
            resolve_deep_link_url("touched://share?url=javascript%3Aalert(1)&title=Safe", official)
                .unwrap(),
            "https://touched.page/share?title=Safe"
        );
        assert_eq!(
            resolve_deep_link_url("touched://write", official).unwrap(),
            "https://touched.page/write"
        );
        assert_eq!(
            resolve_deep_link_url("touched://notifications", official).unwrap(),
            "https://touched.page/notifications"
        );
        assert_eq!(
            resolve_deep_link_url("touched://settings", custom).unwrap(),
            "https://my-node.example:8443/settings"
        );

        // Strict rejections
        let oversized = format!("touched://search?q={}", "a".repeat(2050));
        for bad in [
            "",
            "https://touched.page/works/abc",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "touched://admin",
            "touched://evil.example/works/abc",
            "touched://works/",
            "touched://works/../settings",
            "touched://works/a%2e%2eb",
            "touched://works/a%2fb",
            "touched://works/a/b",
            "touched://works/k7m4p9x2?foo=bar",
            "touched://u/",
            "touched://@",
            "touched://@../admin",
            "touched://user:pass@works/k7m4p9x2",
            "touched://works/k7m4p9x2#frag",
            "touched://works/k7m4p9x2\n",
            "touched://works\\k7m4p9x2",
            "touched://settings?admin=1",
            "touched://write/extra",
            "touched://notifications/extra",
            oversized.as_str(),
        ] {
            assert!(
                resolve_deep_link_url(bad, official).is_err(),
                "expected deep link {bad:?} to be rejected"
            );
        }

        // Arg scanner picks first touched:// argument
        let args = vec![
            "/usr/bin/touched".to_string(),
            "--flag".to_string(),
            "TOUCHED://works/k7m4p9x2".to_string(),
        ];
        assert_eq!(
            extract_first_deep_link_arg(args.iter().skip(1)),
            Some("TOUCHED://works/k7m4p9x2")
        );
        let no_link = vec!["/usr/bin/touched".to_string(), "--minimized".to_string()];
        assert_eq!(extract_first_deep_link_arg(no_link.iter().skip(1)), None);
    }

    #[test]
    fn resolves_platform_window_chrome_mode_cleanly() {
        use crate::navigation::{
            current_window_chrome, window_chrome_for_target_os, WindowChromeMode,
        };

        assert_eq!(window_chrome_for_target_os("macos"), WindowChromeMode::Overlay);
        assert_eq!(window_chrome_for_target_os("macOS"), WindowChromeMode::Overlay);
        assert_eq!(WindowChromeMode::Overlay.as_str(), "overlay");
        assert!(WindowChromeMode::Overlay.needs_macos_traffic_light_inset());
        assert!(!WindowChromeMode::Overlay.uses_custom_window_controls());

        for desktop_os in ["windows", "Windows", "linux", "freebsd"] {
            let mode = window_chrome_for_target_os(desktop_os);
            assert_eq!(mode, WindowChromeMode::Frameless, "os={desktop_os}");
            assert_eq!(mode.as_str(), "frameless");
            assert!(mode.uses_custom_window_controls());
            assert!(!mode.needs_macos_traffic_light_inset());
        }

        for mobile_or_other in ["android", "ios", "", "unknown"] {
            let mode = window_chrome_for_target_os(mobile_or_other);
            assert_eq!(mode, WindowChromeMode::Native, "os={mobile_or_other}");
            assert_eq!(mode.as_str(), "native");
            assert!(!mode.uses_custom_window_controls());
            assert!(!mode.needs_macos_traffic_light_inset());
        }

        assert_eq!(
            current_window_chrome(),
            window_chrome_for_target_os(std::env::consts::OS)
        );
    }

    #[test]
    fn validates_external_browser_urls_and_classifies_external_work_links() {
        use crate::navigation::{
            classify_webview_navigation, validate_external_browser_url, NavigationDecision,
        };

        for ok_url in [
            "https://bgm.tv/subject/400602",
            "https://store.steampowered.com/app/632470/Disco_Elysium/",
            "https://vndb.org/v17",
            "https://movie.douban.com/subject/1292052/",
        ] {
            let validated = validate_external_browser_url(ok_url).unwrap();
            let parsed = url::Url::parse(&validated).unwrap();
            assert_eq!(
                classify_webview_navigation(&parsed),
                NavigationDecision::ExternalBrowser,
                "url={ok_url}"
            );
        }

        for bad_url in [
            "",
            "http://bgm.tv/subject/400602",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "intent://bgm.tv/#Intent;scheme=https;end",
            "https://user:pass@bgm.tv/subject/1",
            "https://127.0.0.1/admin",
            "https://192.168.1.10/panel",
            "https://localhost/secret",
            "https://bgm.tv/subject/1\nfoo",
        ] {
            assert!(
                validate_external_browser_url(bad_url).is_err(),
                "expected bad external url {bad_url:?} to be rejected"
            );
        }
    }
}
