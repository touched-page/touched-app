use url::{form_urlencoded, Url};

use crate::app_oauth::validate_app_oauth_code;
use crate::node_config::{is_same_node_origin, validate_node_origin};

pub const MAX_DEEP_LINK_LEN: usize = 2048;
const MAX_WORK_ID_LEN: usize = 64;
const MAX_HANDLE_LEN: usize = 40;
const MAX_SEARCH_QUERY_CHARS: usize = 200;
const MAX_SHARE_TITLE_CHARS: usize = 300;
const MAX_SHARE_TEXT_CHARS: usize = 2048;

fn is_valid_work_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_WORK_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_handle(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_HANDLE_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn sanitize_query_value(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn validate_share_url_param(raw: &str) -> Option<String> {
    let cleaned = sanitize_query_value(raw, MAX_DEEP_LINK_LEN)?;
    let parsed = Url::parse(&cleaned).ok()?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(parsed.to_string())
}

fn finalize_target(canonical_origin: &str, relative: &str) -> Result<String, String> {
    let base = Url::parse(canonical_origin)
        .map_err(|_| "invalid_deep_link: invalid active origin".to_string())?;
    let joined = base
        .join(relative)
        .map_err(|_| "invalid_deep_link: failed to construct target url".to_string())?;
    if !is_same_node_origin(&joined, canonical_origin) {
        return Err("invalid_deep_link: target origin mismatch".to_string());
    }
    Ok(joined.to_string())
}

/// Strictly maps allowlisted `touched://` deep links onto `active_node_origin`.
///
/// Allowlist:
/// - `touched://` or `touched://discover` -> `<origin>/`
/// - `touched://works/<publicId>` or `touched://work/<publicId>` -> `<origin>/works/<publicId>`
/// - `touched://u/<handle>` or `touched://@<handle>` -> `<origin>/@<handle>`
/// - `touched://search?q=...` -> `<origin>/works/search?q=...`
/// - `touched://share?url=...&text=...&title=...` -> `<origin>/share?...`
/// - `touched://write` -> `<origin>/write`
/// - `touched://notifications` -> `<origin>/notifications`
/// - `touched://settings` -> `<origin>/settings`
/// - `touched://auth/callback?code=<code>` -> `<origin>/auth/app-exchange?code=<code>`
///
/// Rejects unknown hosts/paths, `..` traversal, backslashes, control characters,
/// non-`touched://` schemes, fragments, userinfo, and oversized inputs (> 2048 chars).
pub fn resolve_deep_link_url(raw_link: &str, active_node_origin: &str) -> Result<String, String> {
    let canonical_origin = validate_node_origin(active_node_origin)?;

    if raw_link.is_empty() || raw_link.len() > MAX_DEEP_LINK_LEN {
        return Err("invalid_deep_link: empty or exceeds max length".to_string());
    }
    if raw_link.chars().any(|c| c.is_control()) {
        return Err("invalid_deep_link: control characters not allowed".to_string());
    }

    let trimmed = raw_link.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DEEP_LINK_LEN {
        return Err("invalid_deep_link: empty or exceeds max length".to_string());
    }
    if trimmed.contains('\\') || trimmed.contains('#') {
        return Err("invalid_deep_link: disallowed characters".to_string());
    }

    const SCHEME_PREFIX: &str = "touched://";
    if trimmed.len() < SCHEME_PREFIX.len()
        || !trimmed[..SCHEME_PREFIX.len()].eq_ignore_ascii_case(SCHEME_PREFIX)
    {
        return Err("invalid_deep_link: unsupported scheme".to_string());
    }

    let rest = &trimmed[SCHEME_PREFIX.len()..];
    let (route_raw, query_raw) = match rest.split_once('?') {
        Some((route, q)) => (route, Some(q)),
        None => (rest, None),
    };

    if route_raw.chars().any(|c| c.is_whitespace()) {
        return Err("invalid_deep_link: whitespace in route".to_string());
    }
    let route_lower_encoded = route_raw.to_ascii_lowercase();
    if route_raw.contains("..")
        || route_lower_encoded.contains("%2e")
        || route_lower_encoded.contains("%2f")
        || route_lower_encoded.contains("%5c")
        || route_lower_encoded.contains("%00")
    {
        return Err("invalid_deep_link: path traversal rejected".to_string());
    }

    let route = route_raw.strip_suffix('/').unwrap_or(route_raw);

    // `touched://` or `touched://discover`
    if route.is_empty() || route.eq_ignore_ascii_case("discover") {
        if query_raw.is_some() {
            return Err("invalid_deep_link: unexpected query on discover".to_string());
        }
        return finalize_target(&canonical_origin, "/");
    }

    // `touched://@<handle>`
    if let Some(handle) = route.strip_prefix('@') {
        if query_raw.is_some() || !is_valid_handle(handle) {
            return Err("invalid_deep_link: invalid handle".to_string());
        }
        return finalize_target(&canonical_origin, &format!("/@{handle}"));
    }

    // Reject credentials/userinfo (e.g. `touched://user:pass@works/abc`) or port in host
    if route.contains('@') || route.contains(':') {
        return Err("invalid_deep_link: credentials or port not allowed".to_string());
    }

    let mut segments = route.split('/');
    let host = segments
        .next()
        .ok_or_else(|| "invalid_deep_link: missing route".to_string())?
        .to_ascii_lowercase();
    let seg1 = segments.next();
    let seg2 = segments.next();
    if seg2.is_some() {
        return Err("invalid_deep_link: too many path segments".to_string());
    }

    match host.as_str() {
        "works" | "work" => {
            if query_raw.is_some() {
                return Err("invalid_deep_link: unexpected query on work route".to_string());
            }
            let id = seg1.ok_or_else(|| "invalid_deep_link: missing work id".to_string())?;
            if !is_valid_work_id(id) {
                return Err("invalid_deep_link: invalid work id".to_string());
            }
            finalize_target(&canonical_origin, &format!("/works/{id}"))
        }
        "u" => {
            if query_raw.is_some() {
                return Err("invalid_deep_link: unexpected query on user route".to_string());
            }
            let handle = seg1.ok_or_else(|| "invalid_deep_link: missing handle".to_string())?;
            if !is_valid_handle(handle) {
                return Err("invalid_deep_link: invalid handle".to_string());
            }
            finalize_target(&canonical_origin, &format!("/@{handle}"))
        }
        "search" => {
            if seg1.is_some() {
                return Err("invalid_deep_link: unexpected path on search".to_string());
            }
            let mut q_val: Option<String> = None;
            if let Some(q_str) = query_raw {
                for (k, v) in form_urlencoded::parse(q_str.as_bytes()) {
                    if k == "q" && q_val.is_none() {
                        q_val = sanitize_query_value(&v, MAX_SEARCH_QUERY_CHARS);
                    }
                }
            }
            let relative = match q_val {
                Some(q) => {
                    let encoded = form_urlencoded::Serializer::new(String::new())
                        .append_pair("q", &q)
                        .finish();
                    format!("/works/search?{encoded}")
                }
                None => "/works/search".to_string(),
            };
            finalize_target(&canonical_origin, &relative)
        }
        "share" => {
            if seg1.is_some() {
                return Err("invalid_deep_link: unexpected path on share".to_string());
            }
            let mut url_param: Option<String> = None;
            let mut text_param: Option<String> = None;
            let mut title_param: Option<String> = None;
            if let Some(q_str) = query_raw {
                for (k, v) in form_urlencoded::parse(q_str.as_bytes()) {
                    match k.as_ref() {
                        "url" if url_param.is_none() => {
                            url_param = validate_share_url_param(&v);
                        }
                        "text" if text_param.is_none() => {
                            text_param = sanitize_query_value(&v, MAX_SHARE_TEXT_CHARS);
                        }
                        "title" if title_param.is_none() => {
                            title_param = sanitize_query_value(&v, MAX_SHARE_TITLE_CHARS);
                        }
                        _ => {}
                    }
                }
            }
            let mut serializer = form_urlencoded::Serializer::new(String::new());
            if let Some(u) = url_param.as_deref() {
                serializer.append_pair("url", u);
            }
            if let Some(t) = text_param.as_deref() {
                serializer.append_pair("text", t);
            }
            if let Some(ti) = title_param.as_deref() {
                serializer.append_pair("title", ti);
            }
            let encoded = serializer.finish();
            let relative = if encoded.is_empty() {
                "/share".to_string()
            } else {
                format!("/share?{encoded}")
            };
            finalize_target(&canonical_origin, &relative)
        }
        "write" => {
            if seg1.is_some() || query_raw.is_some() {
                return Err("invalid_deep_link: unexpected path or query on write".to_string());
            }
            finalize_target(&canonical_origin, "/write")
        }
        "notifications" => {
            if seg1.is_some() || query_raw.is_some() {
                return Err(
                    "invalid_deep_link: unexpected path or query on notifications".to_string(),
                );
            }
            finalize_target(&canonical_origin, "/notifications")
        }
        "settings" => {
            if seg1.is_some() || query_raw.is_some() {
                return Err("invalid_deep_link: unexpected path or query on settings".to_string());
            }
            finalize_target(&canonical_origin, "/settings")
        }
        "auth" => {
            if !matches!(seg1, Some(s) if s.eq_ignore_ascii_case("callback")) {
                return Err("invalid_deep_link: invalid auth callback path".to_string());
            }
            let q_str = query_raw
                .filter(|q| !q.is_empty())
                .ok_or_else(|| "invalid_deep_link: missing auth callback query".to_string())?;
            let mut code_param: Option<String> = None;
            for (k, v) in form_urlencoded::parse(q_str.as_bytes()) {
                if k != "code" {
                    return Err(
                        "invalid_deep_link: unexpected query param on auth callback".to_string(),
                    );
                }
                if code_param.is_some() {
                    return Err(
                        "invalid_deep_link: duplicate code param on auth callback".to_string(),
                    );
                }
                let validated = validate_app_oauth_code(&v)
                    .map_err(|_| "invalid_deep_link: invalid oauth code".to_string())?;
                code_param = Some(validated);
            }
            let code = code_param
                .ok_or_else(|| "invalid_deep_link: missing oauth code".to_string())?;
            finalize_target(&canonical_origin, &format!("/auth/app-exchange?code={code}"))
        }
        _ => Err("invalid_deep_link: route not allowed".to_string()),
    }
}

/// Scans an argument slice (e.g. CLI startup args or single-instance callback args)
/// and returns the first argument that looks like a `touched://` deep link.
pub fn extract_first_deep_link_arg<'a, I, S>(args: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a S>,
    S: AsRef<str> + 'a + ?Sized,
{
    for arg in args {
        let s = arg.as_ref().trim();
        if s.len() >= 10 && s[..10].eq_ignore_ascii_case("touched://") {
            return Some(s);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::resolve_deep_link_url;

    const VALID_CODE: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz012345_6789-ab";

    #[test]
    fn resolves_valid_oauth_callback_deep_link() {
        assert_eq!(
            resolve_deep_link_url(
                &format!("touched://auth/callback?code={VALID_CODE}"),
                "https://touched.page"
            )
            .unwrap(),
            format!("https://touched.page/auth/app-exchange?code={VALID_CODE}")
        );
        assert_eq!(
            resolve_deep_link_url(
                &format!("TOUCHED://AUTH/CallBack?code={VALID_CODE}"),
                "https://my-node.example:8443"
            )
            .unwrap(),
            format!("https://my-node.example:8443/auth/app-exchange?code={VALID_CODE}")
        );
        assert_eq!(
            resolve_deep_link_url(
                &format!("touched://auth/callback/?code={VALID_CODE}"),
                "http://127.0.0.1:4411"
            )
            .unwrap(),
            format!("http://127.0.0.1:4411/auth/app-exchange?code={VALID_CODE}")
        );
    }

    #[test]
    fn rejects_invalid_oauth_callback_deep_links() {
        let origin = "https://touched.page";
        let too_short = "a".repeat(31);
        let too_long = "a".repeat(129);
        let bad_char = format!("{}!{}", "a".repeat(16), "b".repeat(16));
        let bad_pct_slash = format!("{}%2F{}", "a".repeat(16), "b".repeat(16));

        for bad in [
            "touched://auth",
            "touched://auth/",
            "touched://auth/login",
            "touched://auth/other?code=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "touched://auth/callback",
            "touched://auth/callback?",
            "touched://auth/callback?code=",
            &format!("touched://auth/callback?code={too_short}"),
            &format!("touched://auth/callback?code={too_long}"),
            &format!("touched://auth/callback?code={bad_char}"),
            &format!("touched://auth/callback?code={bad_pct_slash}"),
            &format!("touched://auth/callback?code={VALID_CODE}&extra=1"),
            &format!("touched://auth/callback?code={VALID_CODE}&code={VALID_CODE}"),
            &format!("touched://auth/callback/extra?code={VALID_CODE}"),
            &format!("touched://auth/../auth/callback?code={VALID_CODE}"),
            &format!("touched://auth/callback?code={VALID_CODE}#frag"),
            &format!("touched://auth/callback?code={VALID_CODE}\n"),
        ] {
            assert!(
                resolve_deep_link_url(bad, origin).is_err(),
                "expected auth deep link {bad:?} to be rejected"
            );
        }
    }
}
