use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::{form_urlencoded, Url};

use crate::node_config::{is_same_node_origin, validate_node_origin};
use crate::ssrf::trusted_touched_origin;
use crate::BridgeError;

pub const LOOPBACK_OAUTH_TIMEOUT_SECS: u64 = 120;
pub const MIN_OAUTH_CODE_LEN: usize = 32;
pub const MAX_OAUTH_CODE_LEN: usize = 128;

const MAX_RETURN_TO_LEN: usize = 512;
const MAX_INVITE_LEN: usize = 64;
const MAX_CALLBACK_HTTP_BYTES: usize = 8192;
const CALLBACK_READ_TIMEOUT_SECS: u64 = 5;

const SUCCESS_HTML: &str = concat!(
    "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
    "<title>touched.page</title>",
    "<style>body{margin:0;min-height:100vh;display:grid;place-items:center;",
    "font-family:system-ui,-apple-system,sans-serif;background:#0b0f17;color:#f8fafc;",
    "text-align:center;padding:24px}@media(prefers-color-scheme:light){",
    "body{background:#f8fafc;color:#0f172a}}h1{margin:0;font-size:18px;font-weight:600}",
    "p{margin:8px 0 0;opacity:.75;font-size:14px}</style>",
    "</head><body><main><h1>授权完成，可以关闭此页面返回 touched</h1>",
    "<p>Sign-in complete — you can close this tab and return to touched.</p>",
    "</main></body></html>"
);

pub fn validate_oauth_provider(raw: &str) -> Result<&'static str, BridgeError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(BridgeError::InvalidNavigation("unsupported oauth provider"));
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "google" => Ok("google"),
        "github" => Ok("github"),
        "linuxdo" => Ok("linuxdo"),
        _ => Err(BridgeError::InvalidNavigation("unsupported oauth provider")),
    }
}

pub fn validate_app_oauth_code(raw: &str) -> Result<String, BridgeError> {
    if raw.len() < MIN_OAUTH_CODE_LEN
        || raw.len() > MAX_OAUTH_CODE_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(BridgeError::InvalidNavigation("invalid app oauth code"));
    }
    Ok(raw.to_string())
}

pub fn resolve_trusted_oauth_origin(webview_url: &str) -> Result<&'static str, BridgeError> {
    trusted_touched_origin(webview_url)
        .ok_or(BridgeError::InvalidNavigation("untrusted oauth origin"))
}

pub fn sanitize_oauth_return_to(raw: Option<&str>) -> Result<Option<String>, BridgeError> {
    let Some(raw_str) = raw else {
        return Ok(None);
    };
    if raw_str.chars().any(|c| c.is_control()) {
        return Err(BridgeError::InvalidNavigation("invalid returnTo"));
    }
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_RETURN_TO_LEN
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
    {
        return Err(BridgeError::InvalidNavigation("invalid returnTo"));
    }
    let base = Url::parse("https://touched.page")
        .map_err(|_| BridgeError::InvalidNavigation("invalid returnTo"))?;
    let joined = base
        .join(trimmed)
        .map_err(|_| BridgeError::InvalidNavigation("invalid returnTo"))?;
    if !is_same_node_origin(&joined, "https://touched.page") {
        return Err(BridgeError::InvalidNavigation("invalid returnTo"));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn sanitize_oauth_invite(raw: Option<&str>) -> Result<Option<String>, BridgeError> {
    let Some(raw_str) = raw else {
        return Ok(None);
    };
    if raw_str.chars().any(|c| c.is_control()) {
        return Err(BridgeError::InvalidNavigation("invalid invite"));
    }
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_INVITE_LEN
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(BridgeError::InvalidNavigation("invalid invite"));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn build_app_oauth_start_url(
    active_node_origin: &str,
    provider: &str,
    return_to: Option<&str>,
    invite: Option<&str>,
    loopback_port: Option<u16>,
) -> Result<String, BridgeError> {
    let canonical_origin = validate_node_origin(active_node_origin)
        .map_err(|_| BridgeError::InvalidNavigation("invalid active node origin"))?;
    let canonical_provider = validate_oauth_provider(provider)?;
    let clean_return_to = sanitize_oauth_return_to(return_to)?;
    let clean_invite = sanitize_oauth_invite(invite)?;

    if let Some(port) = loopback_port {
        if port < 1024 {
            return Err(BridgeError::InvalidNavigation("invalid loopback port"));
        }
    }

    let mut parsed = Url::parse(&canonical_origin)
        .map_err(|_| BridgeError::InvalidNavigation("invalid active node origin"))?;
    parsed.set_path(&format!("/auth/{canonical_provider}"));
    {
        let mut qp = parsed.query_pairs_mut();
        qp.append_pair("app_login", "1");
        if let Some(port) = loopback_port {
            qp.append_pair("app_port", &port.to_string());
        }
        if let Some(rt) = clean_return_to.as_deref() {
            qp.append_pair("returnTo", rt);
        }
        if let Some(inv) = clean_invite.as_deref() {
            qp.append_pair("invite", inv);
        }
    }
    if !is_same_node_origin(&parsed, &canonical_origin) {
        return Err(BridgeError::InvalidNavigation("target origin mismatch"));
    }
    Ok(parsed.to_string())
}

pub fn build_app_oauth_exchange_url(
    active_node_origin: &str,
    code: &str,
) -> Result<String, BridgeError> {
    let canonical_origin = validate_node_origin(active_node_origin)
        .map_err(|_| BridgeError::InvalidNavigation("invalid active node origin"))?;
    let clean_code = validate_app_oauth_code(code)?;
    let mut parsed = Url::parse(&canonical_origin)
        .map_err(|_| BridgeError::InvalidNavigation("invalid active node origin"))?;
    parsed.set_path("/auth/app-exchange");
    parsed
        .query_pairs_mut()
        .append_pair("code", &clean_code);
    if !is_same_node_origin(&parsed, &canonical_origin) {
        return Err(BridgeError::InvalidNavigation("target origin mismatch"));
    }
    Ok(parsed.to_string())
}

pub fn parse_loopback_callback_request_line(request_line: &str) -> Result<String, BridgeError> {
    let line = request_line.trim_end_matches(&['\r', '\n'][..]);
    if line.is_empty() || line.chars().any(|c| c.is_control()) {
        return Err(BridgeError::InvalidNavigation(
            "invalid oauth callback request line",
        ));
    }

    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(BridgeError::InvalidNavigation(
            "invalid oauth callback request line",
        ));
    }

    if method != "GET" {
        return Err(BridgeError::InvalidNavigation(
            "invalid oauth callback method",
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(BridgeError::InvalidNavigation(
            "invalid oauth callback version",
        ));
    }
    if !target.starts_with('/')
        || target.starts_with("//")
        || target.contains('\\')
        || target.contains('#')
        || target.chars().any(|c| c.is_whitespace())
    {
        return Err(BridgeError::InvalidNavigation(
            "invalid oauth callback target",
        ));
    }

    let (raw_path, raw_query) = target
        .split_once('?')
        .ok_or(BridgeError::InvalidNavigation("missing oauth callback query"))?;

    let path_lower = raw_path.to_ascii_lowercase();
    if raw_path.contains("..")
        || path_lower.contains("%2e")
        || path_lower.contains("%2f")
        || path_lower.contains("%5c")
        || path_lower.contains("%00")
    {
        return Err(BridgeError::InvalidNavigation(
            "oauth callback path traversal rejected",
        ));
    }
    if raw_path != "/auth/callback" {
        return Err(BridgeError::InvalidNavigation(
            "unexpected oauth callback path",
        ));
    }
    if raw_query.is_empty() {
        return Err(BridgeError::InvalidNavigation("missing oauth callback code"));
    }

    let mut code_param: Option<String> = None;
    for (k, v) in form_urlencoded::parse(raw_query.as_bytes()) {
        if k != "code" {
            return Err(BridgeError::InvalidNavigation(
                "unexpected oauth callback query param",
            ));
        }
        if code_param.is_some() {
            return Err(BridgeError::InvalidNavigation(
                "duplicate oauth callback code",
            ));
        }
        code_param = Some(validate_app_oauth_code(&v)?);
    }

    code_param.ok_or(BridgeError::InvalidNavigation("missing oauth callback code"))
}

fn is_unknown_non_callback_get_path(request_line: &str) -> bool {
    let line = request_line.trim_end_matches(&['\r', '\n'][..]);
    let mut parts = line.split(' ');
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(target) = parts.next() else {
        return false;
    };
    let Some(version) = parts.next() else {
        return false;
    };
    if parts.next().is_some()
        || (method != "GET" && method != "HEAD")
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return false;
    }
    let path = target.split_once('?').map(|(p, _)| p).unwrap_or(target);
    path != "/auth/callback"
}

async fn write_close_response(
    stream: &mut tokio::net::TcpStream,
    status_line: &str,
    content_type: Option<&str>,
    body: &str,
) {
    let ct_header = match content_type {
        Some(ct) => format!("Content-Type: {ct}\r\n"),
        None => String::new(),
    };
    let response = format!(
        "HTTP/1.1 {status_line}\r\n{ct_header}Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

pub async fn bind_loopback_oauth_listener() -> Result<(TcpListener, u16), BridgeError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|err| BridgeError::IoFailed(format!("loopback bind failed: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| BridgeError::IoFailed(format!("loopback local_addr failed: {err}")))?
        .port();
    if port < 1024 {
        return Err(BridgeError::InvalidNavigation("loopback port below 1024"));
    }
    Ok((listener, port))
}

pub async fn await_loopback_oauth_code(
    listener: TcpListener,
    mut cancel_rx: oneshot::Receiver<()>,
    timeout_secs: u64,
) -> Result<String, BridgeError> {
    let deadline = tokio::time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(deadline);

    loop {
        let accept_res = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                return Err(BridgeError::InvalidNavigation("oauth loopback cancelled"));
            }
            _ = &mut deadline => {
                return Err(BridgeError::HttpRequestFailed("oauth loopback timed out".to_string()));
            }
            res = listener.accept() => res,
        };

        let (mut stream, _) = match accept_res {
            Ok(pair) => pair,
            Err(err) => {
                return Err(BridgeError::IoFailed(format!(
                    "loopback accept failed: {err}"
                )));
            }
        };

        let mut buf = Vec::with_capacity(1024);
        let read_fut = tokio::time::timeout(
            Duration::from_secs(CALLBACK_READ_TIMEOUT_SECS),
            async {
                let mut chunk = [0u8; 1024];
                loop {
                    let remaining = MAX_CALLBACK_HTTP_BYTES.saturating_sub(buf.len());
                    if remaining == 0 {
                        return Err("request_too_large");
                    }
                    let to_read = remaining.min(chunk.len());
                    match stream.read(&mut chunk[..to_read]).await {
                        Ok(0) => return Ok(()),
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n")
                                || buf.windows(2).any(|w| w == b"\n\n")
                            {
                                return Ok(());
                            }
                        }
                        Err(_) => return Err("read_failed"),
                    }
                }
            },
        );

        let read_outcome = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                return Err(BridgeError::InvalidNavigation("oauth loopback cancelled"));
            }
            _ = &mut deadline => {
                return Err(BridgeError::HttpRequestFailed("oauth loopback timed out".to_string()));
            }
            res = read_fut => res,
        };

        match read_outcome {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => {
                write_close_response(&mut stream, "400 Bad Request", None, "").await;
                continue;
            }
        }

        if buf.is_empty() {
            let _ = stream.shutdown().await;
            continue;
        }

        let raw_text = String::from_utf8_lossy(&buf);
        let first_line = raw_text.lines().next().unwrap_or("");

        if is_unknown_non_callback_get_path(first_line) {
            write_close_response(&mut stream, "404 Not Found", None, "").await;
            continue;
        }

        match parse_loopback_callback_request_line(first_line) {
            Ok(code) => {
                write_close_response(
                    &mut stream,
                    "200 OK",
                    Some("text/html; charset=utf-8"),
                    SUCCESS_HTML,
                )
                .await;
                return Ok(code);
            }
            Err(_) => {
                write_close_response(&mut stream, "400 Bad Request", None, "").await;
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CODE: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz012345_6789-ab";

    #[test]
    fn validates_oauth_providers_strictly() {
        assert_eq!(validate_oauth_provider("google").unwrap(), "google");
        assert_eq!(validate_oauth_provider("GitHub").unwrap(), "github");
        assert_eq!(validate_oauth_provider("  LINUXDO ").unwrap(), "linuxdo");

        for bad in ["", "   ", "apple", "discord", "google\n", "git hub", "x"] {
            assert!(
                matches!(
                    validate_oauth_provider(bad),
                    Err(BridgeError::InvalidNavigation(_))
                ),
                "expected provider {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validates_app_oauth_code_strictly() {
        let min_code = "a".repeat(MIN_OAUTH_CODE_LEN);
        let max_code = "Z_9-".repeat(MAX_OAUTH_CODE_LEN / 4);
        assert_eq!(validate_app_oauth_code(&min_code).unwrap(), min_code);
        assert_eq!(validate_app_oauth_code(&max_code).unwrap(), max_code);
        assert_eq!(validate_app_oauth_code(SAMPLE_CODE).unwrap(), SAMPLE_CODE);

        let too_short = "a".repeat(MIN_OAUTH_CODE_LEN - 1);
        let too_long = "a".repeat(MAX_OAUTH_CODE_LEN + 1);
        let with_space = format!("{} {}", "a".repeat(16), "b".repeat(16));
        let with_slash = format!("{}/{}", "a".repeat(16), "b".repeat(16));
        let with_dot = format!("{}.{}", "a".repeat(16), "b".repeat(16));
        let with_pct = format!("{}%20{}", "a".repeat(16), "b".repeat(16));
        for bad in [
            "",
            too_short.as_str(),
            too_long.as_str(),
            with_space.as_str(),
            with_slash.as_str(),
            with_dot.as_str(),
            with_pct.as_str(),
            "abCdEfGhIjKlMnOpQrStUvWxYz012345\n",
        ] {
            assert!(
                validate_app_oauth_code(bad).is_err(),
                "expected code {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn sanitizes_oauth_return_to_and_invite_strictly() {
        assert_eq!(sanitize_oauth_return_to(None).unwrap(), None);
        assert_eq!(sanitize_oauth_return_to(Some("")).unwrap(), None);
        assert_eq!(sanitize_oauth_return_to(Some("   ")).unwrap(), None);
        assert_eq!(
            sanitize_oauth_return_to(Some("/@lin?tab=library")).unwrap(),
            Some("/@lin?tab=library".to_string())
        );
        assert_eq!(
            sanitize_oauth_return_to(Some("  /settings#settings-account  ")).unwrap(),
            Some("/settings#settings-account".to_string())
        );

        let overlong_rt = format!("/{}", "a".repeat(MAX_RETURN_TO_LEN));
        for bad_rt in [
            "//evil.example/phish",
            "/\\evil.example/phish",
            "https://evil.example/",
            "https://touched.page/settings",
            "javascript:alert(1)",
            "settings",
            "/settings\n",
            "/settings\0",
            "\n",
            overlong_rt.as_str(),
        ] {
            assert!(
                sanitize_oauth_return_to(Some(bad_rt)).is_err(),
                "expected returnTo {bad_rt:?} to be rejected"
            );
        }

        assert_eq!(sanitize_oauth_invite(None).unwrap(), None);
        assert_eq!(sanitize_oauth_invite(Some("  ")).unwrap(), None);
        assert_eq!(
            sanitize_oauth_invite(Some(" INV_2026-alpha ")).unwrap(),
            Some("INV_2026-alpha".to_string())
        );
        let overlong_inv = "a".repeat(MAX_INVITE_LEN + 1);
        for bad_inv in [
            "bad space",
            "bad/slash",
            "bad?query",
            "bad\nline",
            overlong_inv.as_str(),
        ] {
            assert!(
                sanitize_oauth_invite(Some(bad_inv)).is_err(),
                "expected invite {bad_inv:?} to be rejected"
            );
        }
    }

    #[test]
    fn builds_app_oauth_start_and_exchange_urls_safely() {
        let desktop_start = build_app_oauth_start_url(
            "https://touched.page/",
            "GitHub",
            Some("/@lin?tab=library"),
            Some("INV-01"),
            Some(49152),
        )
        .unwrap();
        assert_eq!(
            desktop_start,
            "https://touched.page/auth/github?app_login=1&app_port=49152&returnTo=%2F%40lin%3Ftab%3Dlibrary&invite=INV-01"
        );

        let mobile_start =
            build_app_oauth_start_url("https://my-node.example:8443", "linuxdo", None, None, None)
                .unwrap();
        assert_eq!(
            mobile_start,
            "https://my-node.example:8443/auth/linuxdo?app_login=1"
        );

        let local_start =
            build_app_oauth_start_url("http://127.0.0.1:4411", "google", Some("/write"), None, Some(1024))
                .unwrap();
        assert_eq!(
            local_start,
            "http://127.0.0.1:4411/auth/google?app_login=1&app_port=1024&returnTo=%2Fwrite"
        );

        assert!(build_app_oauth_start_url("https://touched.page", "github", None, None, Some(80)).is_err());
        assert!(build_app_oauth_start_url("https://touched.page", "github", None, None, Some(1023)).is_err());
        assert!(build_app_oauth_start_url("https://touched.page", "evil", None, None, Some(49152)).is_err());
        assert!(build_app_oauth_start_url("http://evil.example", "github", None, None, Some(49152)).is_err());
        assert!(build_app_oauth_start_url("https://touched.page", "github", Some("//evil.com"), None, None).is_err());

        let dev_origin = resolve_trusted_oauth_origin("https://dev.touched.page/login").unwrap();
        assert_eq!(dev_origin, "https://dev.touched.page");
        assert_eq!(
            resolve_trusted_oauth_origin("https://touched.page/login").unwrap(),
            "https://touched.page"
        );
        for untrusted in [
            "http://dev.touched.page/login",
            "https://dev.touched.page:8443/login",
            "https://evil.touched.page/login",
            "https://dev.touched.page.evil.com/login",
            "https://attacker.example/login",
            "https://my-node.example/login",
        ] {
            assert!(
                resolve_trusted_oauth_origin(untrusted).is_err(),
                "expected untrusted oauth origin {untrusted:?} to be rejected"
            );
        }

        let dev_start = build_app_oauth_start_url(
            dev_origin,
            "linuxdo",
            Some("/settings"),
            None,
            Some(51234),
        )
        .unwrap();
        assert_eq!(
            dev_start,
            "https://dev.touched.page/auth/linuxdo?app_login=1&app_port=51234&returnTo=%2Fsettings"
        );
        let dev_exchange = build_app_oauth_exchange_url(dev_origin, SAMPLE_CODE).unwrap();
        assert_eq!(
            dev_exchange,
            format!("https://dev.touched.page/auth/app-exchange?code={SAMPLE_CODE}")
        );
        assert!(build_app_oauth_start_url("https://dev.touched.page:8443", "github", None, None, Some(49152)).is_err());
        assert!(build_app_oauth_exchange_url("http://dev.touched.page", SAMPLE_CODE).is_err());

        let exchange = build_app_oauth_exchange_url("https://touched.page/", SAMPLE_CODE).unwrap();
        assert_eq!(
            exchange,
            format!("https://touched.page/auth/app-exchange?code={SAMPLE_CODE}")
        );
        assert!(build_app_oauth_exchange_url("https://touched.page", "short").is_err());
        assert!(build_app_oauth_exchange_url("http://evil.example", SAMPLE_CODE).is_err());
    }

    #[test]
    fn parses_loopback_callback_request_line_strictly() {
        let valid_11 = format!("GET /auth/callback?code={SAMPLE_CODE} HTTP/1.1\r\n");
        assert_eq!(
            parse_loopback_callback_request_line(&valid_11).unwrap(),
            SAMPLE_CODE
        );

        let valid_10 = format!("GET /auth/callback?code={SAMPLE_CODE} HTTP/1.0");
        assert_eq!(
            parse_loopback_callback_request_line(&valid_10).unwrap(),
            SAMPLE_CODE
        );

        for bad in [
            "",
            &format!("POST /auth/callback?code={SAMPLE_CODE} HTTP/1.1"),
            &format!("HEAD /auth/callback?code={SAMPLE_CODE} HTTP/1.1"),
            "GET /favicon.ico HTTP/1.1",
            &format!("GET /auth/callback/?code={SAMPLE_CODE} HTTP/1.1"),
            &format!("GET /auth/../auth/callback?code={SAMPLE_CODE} HTTP/1.1"),
            &format!("GET /auth/%2e%2e/auth/callback?code={SAMPLE_CODE} HTTP/1.1"),
            &format!("GET //evil.example/auth/callback?code={SAMPLE_CODE} HTTP/1.1"),
            "GET /auth/callback HTTP/1.1",
            "GET /auth/callback? HTTP/1.1",
            "GET /auth/callback?code=too_short HTTP/1.1",
            &format!("GET /auth/callback?code={SAMPLE_CODE}&code={SAMPLE_CODE} HTTP/1.1"),
            &format!("GET /auth/callback?code={SAMPLE_CODE}&extra=1 HTTP/1.1"),
            &format!("GET /auth/callback?code={SAMPLE_CODE}#frag HTTP/1.1"),
            &format!("GET /auth/callback?code={SAMPLE_CODE} HTTP/2.0"),
            &format!("GET /auth/callback?code={SAMPLE_CODE}"),
        ] {
            assert!(
                parse_loopback_callback_request_line(bad).is_err(),
                "expected request line {bad:?} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn loopback_server_handles_favicon_invalid_and_valid_callback() {
        let (listener, port) = bind_loopback_oauth_listener().await.unwrap();
        assert!(port >= 1024);

        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            await_loopback_oauth_code(listener, cancel_rx, 10).await
        });

        let addr = format!("127.0.0.1:{port}");

        // 1. Browser /favicon.ico request gets 404 and does NOT abort the listener
        {
            let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
            sock.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            sock.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(resp_str.starts_with("HTTP/1.1 404 Not Found\r\n"));
            assert!(resp_str.contains("Connection: close\r\n"));
        }

        // 2. Invalid callback request gets 400 and does NOT abort the listener
        {
            let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
            sock.write_all(b"GET /auth/callback?code=too_short HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            sock.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(resp_str.starts_with("HTTP/1.1 400 Bad Request\r\n"));
            assert!(resp_str.contains("Connection: close\r\n"));
        }

        // 3. Valid callback receives 200 HTML and resolves with code
        {
            let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
            let req = format!(
                "GET /auth/callback?code={SAMPLE_CODE} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            );
            sock.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            sock.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(resp_str.contains("Content-Type: text/html; charset=utf-8\r\n"));
            assert!(resp_str.contains("Cache-Control: no-store\r\n"));
            assert!(resp_str.contains("Connection: close\r\n"));
            assert!(resp_str.contains("授权完成，可以关闭此页面返回 touched"));
            assert!(resp_str.contains("Sign-in complete"));
        }

        let got_code = server_task.await.unwrap().unwrap();
        assert_eq!(got_code, SAMPLE_CODE);
    }

    #[tokio::test]
    async fn loopback_server_handles_cancellation_and_timeout() {
        let (listener_cancel, _) = bind_loopback_oauth_listener().await.unwrap();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let cancel_task = tokio::spawn(async move {
            await_loopback_oauth_code(listener_cancel, cancel_rx, 30).await
        });
        let _ = cancel_tx.send(());
        let cancel_res = cancel_task.await.unwrap();
        assert!(matches!(cancel_res, Err(BridgeError::InvalidNavigation(_))));

        let (listener_timeout, _) = bind_loopback_oauth_listener().await.unwrap();
        let (_hold_tx, timeout_rx) = oneshot::channel();
        let timeout_res = await_loopback_oauth_code(listener_timeout, timeout_rx, 0).await;
        assert!(matches!(timeout_res, Err(BridgeError::HttpRequestFailed(_))));
    }
}
