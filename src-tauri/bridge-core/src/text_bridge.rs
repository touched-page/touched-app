use std::time::Duration;

use futures_util::StreamExt;

use crate::{
    ssrf::{resolve_public_socket_addrs, resolve_redirect_target, validate_bridge_text_url},
    BridgeError,
};

pub const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TEXT_REDIRECTS: usize = 5;
pub const TEXT_FETCH_TIMEOUT_SECS: u64 = 10;

pub const DEFAULT_ACCEPT_HEADER: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.9,*/*;q=0.5";
pub const DEFAULT_TEXT_USER_AGENT: &str = "touched-app/0.1 (+https://touched.page)";
pub const MOBILE_TEXT_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1";
pub const BROWSER_TEXT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

const MAX_ACCEPT_LEN: usize = 160;
const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = TEXT_FETCH_TIMEOUT_SECS * 1_000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicTextOptions {
    pub accept: Option<String>,
    pub timeout_ms: Option<u64>,
    pub user_agent_profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicTextResponse {
    pub status: u16,
    pub final_url: String,
    pub content_type: String,
    pub body: String,
}

fn is_valid_mime_token(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'/' | b';'
                        | b'('
                        | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                )
        })
}

pub fn validate_text_content_type(raw_header: Option<&str>) -> Result<String, BridgeError> {
    let Some(raw) = raw_header else {
        return Err(BridgeError::UnsupportedMediaType);
    };
    let essence = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if essence.is_empty() {
        return Err(BridgeError::UnsupportedMediaType);
    }

    let allowed = if let Some(subtype) = essence.strip_prefix("text/") {
        is_valid_mime_token(subtype)
    } else if matches!(
        essence.as_str(),
        "application/json"
            | "application/xml"
            | "application/rss+xml"
            | "application/atom+xml"
            | "application/xhtml+xml"
    ) {
        true
    } else if let Some(subtype) = essence.strip_prefix("application/") {
        if let Some(prefix) = subtype.strip_suffix("+json") {
            is_valid_mime_token(prefix)
        } else if let Some(prefix) = subtype.strip_suffix("+xml") {
            is_valid_mime_token(prefix)
        } else {
            false
        }
    } else {
        false
    };

    if allowed {
        Ok(essence)
    } else {
        Err(BridgeError::UnsupportedMediaType)
    }
}

pub fn sanitize_accept_header(raw: Option<&str>) -> String {
    if let Some(val) = raw {
        if !val.bytes().any(|b| b < 0x20 || b >= 0x7F) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed.len() <= MAX_ACCEPT_LEN {
                return trimmed.to_string();
            }
        }
    }
    DEFAULT_ACCEPT_HEADER.to_string()
}

pub fn resolve_user_agent(profile: Option<&str>) -> &'static str {
    match profile
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("mobile") => MOBILE_TEXT_USER_AGENT,
        Some("browser") => BROWSER_TEXT_USER_AGENT,
        _ => DEFAULT_TEXT_USER_AGENT,
    }
}

pub fn clamp_text_timeout_ms(timeout_ms: Option<u64>) -> u64 {
    timeout_ms
        .unwrap_or(MAX_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
}

pub fn decode_text_body(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

async fn read_limited_text_response(
    response: reqwest::Response,
    final_url: String,
) -> Result<PublicTextResponse, BridgeError> {
    let status = response.status().as_u16();
    let raw_content_type = match response.headers().get(reqwest::header::CONTENT_TYPE) {
        Some(header_val) => Some(
            header_val
                .to_str()
                .map_err(|_| BridgeError::UnsupportedMediaType)?,
        ),
        None => None,
    };
    let content_type = validate_text_content_type(raw_content_type)?;

    if let Some(len) = response.content_length() {
        if len > MAX_TEXT_BYTES as u64 {
            return Err(BridgeError::PayloadTooLarge);
        }
    }

    let mut buf = Vec::with_capacity(
        response
            .content_length()
            .map(|len| len.min(MAX_TEXT_BYTES as u64) as usize)
            .unwrap_or(16 * 1024),
    );

    let mut stream = response.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;
        if buf.len().saturating_add(chunk.len()) > MAX_TEXT_BYTES {
            return Err(BridgeError::PayloadTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(PublicTextResponse {
        status,
        final_url,
        content_type,
        body: decode_text_body(buf),
    })
}

pub async fn fetch_public_text(
    raw_url: &str,
    opts: PublicTextOptions,
) -> Result<PublicTextResponse, BridgeError> {
    let mut current = validate_bridge_text_url(raw_url)?;
    let accept_header = sanitize_accept_header(opts.accept.as_deref());
    let user_agent = resolve_user_agent(opts.user_agent_profile.as_deref());
    let timeout_ms = clamp_text_timeout_ms(opts.timeout_ms);

    for hop in 0..=MAX_TEXT_REDIRECTS {
        let host = current
            .host_str()
            .ok_or(BridgeError::InvalidUrl("url host is required"))?
            .to_string();
        let port = current.port_or_known_default().unwrap_or(443);
        let pinned_addrs = resolve_public_socket_addrs(&host, port).await?;
        let resolve_host = host.trim_start_matches('[').trim_end_matches(']');

        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_millis(timeout_ms))
            .resolve_to_addrs(resolve_host, &pinned_addrs)
            .user_agent(user_agent)
            .build()
            .map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;

        let response = client
            .get(current.clone())
            .header(reqwest::header::ACCEPT, accept_header.as_str())
            .send()
            .await
            .map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;

        if response.status().is_redirection() {
            if hop >= MAX_TEXT_REDIRECTS {
                return Err(BridgeError::TooManyRedirects);
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|val| val.to_str().ok())
                .ok_or(BridgeError::InvalidUrl("redirect missing location header"))?;
            current = resolve_redirect_target(&current, location)?;
            continue;
        }

        return read_limited_text_response(response, current.to_string()).await;
    }

    Err(BridgeError::TooManyRedirects)
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::ssrf::resolve_redirect_target;

    async fn spawn_mock_http_server(raw_response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = socket.read(&mut req_buf).await;
                let _ = socket.write_all(&raw_response).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{addr}/mock")
    }

    #[tokio::test]
    async fn blocks_ssrf_and_touched_page_before_network() {
        let blocked = [
            "https://touched.page/",
            "https://touched.page/api/proxy/image?url=https://a.example",
            "https://sub.touched.page/book",
            "https://127.0.0.1/book",
            "https://0x7f000001/book",
            "https://10.0.0.1/book",
            "https://172.16.0.1/book",
            "https://192.168.1.1/book",
            "https://100.64.0.1/book",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/book",
            "https://[fc00::1]/book",
            "https://[fe80::1]/book",
            "https://[::ffff:127.0.0.1]/book",
            "https://localhost/book",
            "https://service.internal/book",
            "https://nas.local/book",
            "https://intranet/book",
        ];

        for url in blocked {
            let err = fetch_public_text(url, PublicTextOptions::default())
                .await
                .unwrap_err();
            assert!(
                matches!(err, BridgeError::BlockedDestination(_)),
                "expected {url} to be blocked as destination, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_non_https_schemes_and_credentials_before_network() {
        let invalid = [
            "http://example.com/book",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "https://user:pass@example.com/book",
            "",
        ];

        for url in invalid {
            let err = fetch_public_text(url, PublicTextOptions::default())
                .await
                .unwrap_err();
            assert!(
                matches!(err, BridgeError::InvalidUrl(_)),
                "expected {url} to be rejected as invalid url, got {err:?}"
            );
        }
    }

    #[test]
    fn redirect_validation_blocks_private_downgrades_and_touched_page() {
        let base = validate_bridge_text_url("https://book.example.com/item/1").unwrap();

        assert!(resolve_redirect_target(&base, "https://127.0.0.1/secret").is_err());
        assert!(resolve_redirect_target(&base, "//169.254.169.254/latest/meta-data/").is_err());
        assert!(resolve_redirect_target(&base, "https://[::1]/secret").is_err());
        assert!(resolve_redirect_target(&base, "http://book.example.com/item/1").is_err());
        assert!(resolve_redirect_target(&base, "https://touched.page/@lin").is_err());
        assert!(resolve_redirect_target(&base, "https://sub.touched.page/x").is_err());

        let next = resolve_redirect_target(&base, "/item/2?ref=1").unwrap();
        assert_eq!(next.as_str(), "https://book.example.com/item/2?ref=1");
    }

    #[test]
    fn validates_text_content_types_strictly() {
        let allowed = [
            ("text/html", "text/html"),
            ("text/html; charset=utf-8", "text/html"),
            ("TEXT/PLAIN; charset=Shift_JIS", "text/plain"),
            ("text/markdown", "text/markdown"),
            ("application/json", "application/json"),
            ("application/json; charset=utf-8", "application/json"),
            ("application/ld+json", "application/ld+json"),
            ("application/xml", "application/xml"),
            ("application/rss+xml; charset=utf-8", "application/rss+xml"),
            ("application/atom+xml", "application/atom+xml"),
            ("application/xhtml+xml", "application/xhtml+xml"),
            ("application/problem+json", "application/problem+json"),
        ];
        for (raw, expected) in allowed {
            assert_eq!(
                validate_text_content_type(Some(raw)),
                Ok(expected.to_string()),
                "expected {raw} to be allowed"
            );
        }

        let rejected = [
            None,
            Some(""),
            Some("   "),
            Some("; charset=utf-8"),
            Some("image/png"),
            Some("image/svg+xml"),
            Some("application/octet-stream"),
            Some("application/pdf"),
            Some("video/mp4"),
            Some("audio/mpeg"),
            Some("application/javascript"),
            Some("application/+json"),
            Some("text/"),
        ];
        for raw in rejected {
            assert_eq!(
                validate_text_content_type(raw),
                Err(BridgeError::UnsupportedMediaType),
                "expected {raw:?} to be rejected"
            );
        }
    }

    #[test]
    fn sanitizes_accept_user_agent_and_clamps_timeout() {
        assert_eq!(
            sanitize_accept_header(Some("  application/json, text/html  ")),
            "application/json, text/html"
        );
        assert_eq!(
            sanitize_accept_header(Some("text/html\r\nX-Evil: 1")),
            DEFAULT_ACCEPT_HEADER
        );
        assert_eq!(
            sanitize_accept_header(Some("text/html\n")),
            DEFAULT_ACCEPT_HEADER
        );
        assert_eq!(
            sanitize_accept_header(Some("text/html\0")),
            DEFAULT_ACCEPT_HEADER
        );
        assert_eq!(
            sanitize_accept_header(Some(&"a".repeat(161))),
            DEFAULT_ACCEPT_HEADER
        );
        assert_eq!(sanitize_accept_header(Some("   ")), DEFAULT_ACCEPT_HEADER);

        assert_eq!(resolve_user_agent(None), DEFAULT_TEXT_USER_AGENT);
        assert_eq!(resolve_user_agent(Some("unknown")), DEFAULT_TEXT_USER_AGENT);
        assert_eq!(resolve_user_agent(Some("mobile")), MOBILE_TEXT_USER_AGENT);
        assert_eq!(resolve_user_agent(Some("browser")), BROWSER_TEXT_USER_AGENT);

        assert_eq!(clamp_text_timeout_ms(None), 10_000);
        assert_eq!(clamp_text_timeout_ms(Some(50)), 1_000);
        assert_eq!(clamp_text_timeout_ms(Some(5_500)), 5_500);
        assert_eq!(clamp_text_timeout_ms(Some(90_000)), 10_000);
    }

    #[tokio::test]
    async fn reads_valid_text_json_and_lossy_responses_from_mock_server() {
        let html_url = spawn_mock_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 21\r\nConnection: close\r\n\r\n<h1>touched.page</h1>"
                .to_vec(),
        )
        .await;
        let client = reqwest::Client::new();
        let resp = client.get(&html_url).send().await.unwrap();
        let parsed = read_limited_text_response(resp, "https://book.example/1".to_string())
            .await
            .unwrap();
        assert_eq!(
            parsed,
            PublicTextResponse {
                status: 200,
                final_url: "https://book.example/1".to_string(),
                content_type: "text/html".to_string(),
                body: "<h1>touched.page</h1>".to_string(),
            }
        );

        let json_url = spawn_mock_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                .to_vec(),
        )
        .await;
        let resp = client.get(&json_url).send().await.unwrap();
        let parsed = read_limited_text_response(resp, "https://api.example/v1".to_string())
            .await
            .unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.content_type, "application/json");
        assert_eq!(parsed.body, "{\"ok\":true}");

        let not_found_url = spawn_mock_http_server(
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                .to_vec(),
        )
        .await;
        let resp = client.get(&not_found_url).send().await.unwrap();
        let parsed_404 =
            read_limited_text_response(resp, "https://book.example/missing".to_string())
                .await
                .unwrap();
        assert_eq!(parsed_404.status, 404);
        assert_eq!(parsed_404.content_type, "text/html");
        assert_eq!(parsed_404.body, "not found");

        // Legacy non-UTF-8 bytes fall back cleanly via from_utf8_lossy
        let mut raw_lossy =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=gbk\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhi-"
                .to_vec();
        raw_lossy.extend_from_slice(&[0xB9, 0xFA, 0xBC, 0xD2, b'!']);
        let lossy_url = spawn_mock_http_server(raw_lossy).await;
        let resp = client.get(&lossy_url).send().await.unwrap();
        let parsed = read_limited_text_response(resp, "https://legacy.example/".to_string())
            .await
            .unwrap();
        assert!(parsed.body.starts_with("hi-"));
        assert!(parsed.body.ends_with('!'));
        assert!(parsed.body.contains('\u{FFFD}'));
    }

    #[tokio::test]
    async fn enforces_size_limits_and_mime_rejection_on_mock_server() {
        let client = reqwest::Client::new();

        // 1. Oversized Content-Length header rejected immediately
        let over_len = MAX_TEXT_BYTES + 1;
        let header_over_url = spawn_mock_http_server(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {over_len}\r\nConnection: close\r\n\r\nhi"
            )
            .into_bytes(),
        )
        .await;
        let resp = client.get(&header_over_url).send().await.unwrap();
        assert_eq!(
            read_limited_text_response(resp, "https://example.com/big".to_string()).await,
            Err(BridgeError::PayloadTooLarge)
        );

        // 2. Oversized chunked stream (no Content-Length) rejected during streaming
        let payload = "a".repeat(MAX_TEXT_BYTES + 1);
        let chunk_len_hex = format!("{:x}", payload.len());
        let chunked_raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk_len_hex}\r\n{payload}\r\n0\r\n\r\n"
        )
        .into_bytes();
        let stream_over_url = spawn_mock_http_server(chunked_raw).await;
        let resp = client.get(&stream_over_url).send().await.unwrap();
        assert_eq!(
            read_limited_text_response(resp, "https://example.com/stream".to_string()).await,
            Err(BridgeError::PayloadTooLarge)
        );

        // 3. Exact MAX_TEXT_BYTES allowed
        let exact_payload = "x".repeat(MAX_TEXT_BYTES);
        let exact_raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {MAX_TEXT_BYTES}\r\nConnection: close\r\n\r\n{exact_payload}"
        )
        .into_bytes();
        let exact_url = spawn_mock_http_server(exact_raw).await;
        let resp = client.get(&exact_url).send().await.unwrap();
        let exact_res =
            read_limited_text_response(resp, "https://example.com/exact".to_string())
                .await
                .unwrap();
        assert_eq!(exact_res.body.len(), MAX_TEXT_BYTES);

        // 4. Disallowed MIME types and missing Content-Type rejected
        for hdr in [
            "Content-Type: image/png\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Type: application/pdf\r\n",
            "",
        ] {
            let bad_url = spawn_mock_http_server(
                format!("HTTP/1.1 200 OK\r\n{hdr}Content-Length: 4\r\nConnection: close\r\n\r\ndata")
                    .into_bytes(),
            )
            .await;
            let resp = client.get(&bad_url).send().await.unwrap();
            assert_eq!(
                read_limited_text_response(resp, "https://example.com/bin".to_string()).await,
                Err(BridgeError::UnsupportedMediaType),
                "expected header {hdr:?} to fail closed"
            );
        }
    }
}
