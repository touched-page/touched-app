use std::fmt;

pub mod image_bridge;
pub mod navigation;
pub mod notification;
pub mod poster_save;
pub mod ssrf;
pub mod text_bridge;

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

        // Disallow touched.page and its proxy endpoints as bridge destinations
        for disallowed in [
            "https://touched.page/api/proxy/image?url=https%3A%2F%2F127.0.0.1%2Fa.png",
            "https://touched.page/favicon-32.png",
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
        assert!(is_trusted_touched_origin("https://touched.page"));
        assert!(is_trusted_touched_origin("https://touched.page/@lin/poster"));
        assert!(is_trusted_touched_origin("https://touched.page:443/settings"));

        assert!(!is_trusted_touched_origin("http://touched.page"));
        assert!(!is_trusted_touched_origin("https://touched.page:8443/"));
        assert!(!is_trusted_touched_origin("https://touched.page.evil.com/"));
        assert!(!is_trusted_touched_origin("https://sub.touched.page/"));
        assert!(!is_trusted_touched_origin("https://touched.page@evil.com/"));
        assert!(!is_trusted_touched_origin("tauri://localhost"));
        assert!(!is_trusted_touched_origin("http://tauri.localhost"));
        assert!(!is_trusted_touched_origin("https://evil.example"));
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

        // Default minimize_to_tray is true when file is missing or corrupt
        assert_eq!(DesktopPrefs::default().minimize_to_tray, true);
        assert_eq!(parse_desktop_prefs_json("not json").minimize_to_tray, true);
        assert_eq!(parse_desktop_prefs_json("{}").minimize_to_tray, true);

        let prefs_false = DesktopPrefs {
            minimize_to_tray: false,
            theme: Some(NativeTheme::Light),
        };
        let serialized = serialize_desktop_prefs_json(&prefs_false);
        assert_eq!(parse_desktop_prefs_json(&serialized), prefs_false);

        let prefs_path = std::env::temp_dir()
            .join(format!("touched_desktop_prefs_test_{}", std::process::id()))
            .join("desktop-prefs.json");
        assert_eq!(read_desktop_prefs(&prefs_path), DesktopPrefs::default());

        write_desktop_prefs(&prefs_path, &prefs_false).unwrap();
        assert_eq!(read_desktop_prefs(&prefs_path), prefs_false);

        let prefs_true_dark = DesktopPrefs {
            minimize_to_tray: true,
            theme: Some(NativeTheme::Dark),
        };
        write_desktop_prefs(&prefs_path, &prefs_true_dark).unwrap();
        assert_eq!(read_desktop_prefs(&prefs_path), prefs_true_dark);

        let _ = std::fs::remove_dir_all(prefs_path.parent().unwrap());
    }
}
