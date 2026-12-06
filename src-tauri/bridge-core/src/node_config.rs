use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::ssrf::is_trusted_touched_hostname;

pub const DEFAULT_NODE_ORIGIN: &str = "https://touched.page";
pub const NODE_HEALTH_TIMEOUT_SECS: u64 = 5;
pub const MAX_NODE_HEALTH_BYTES: usize = 64 * 1024;
pub const MAX_NODE_HEALTH_REDIRECTS: usize = 3;
const MAX_ORIGIN_LENGTH: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeHealthResult {
    pub ok: bool,
    pub origin: String,
    pub mode: Option<String>,
    pub storage: Option<String>,
}

pub fn is_local_tauri_origin(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.port().is_some() {
        return false;
    }
    match parsed.scheme() {
        "tauri" => matches!(parsed.host_str(), Some(h) if h.eq_ignore_ascii_case("localhost")),
        "http" | "https" => {
            matches!(parsed.host_str(), Some(h) if h.eq_ignore_ascii_case("tauri.localhost"))
        }
        _ => false,
    }
}

fn has_explicit_port(trimmed_origin: &str) -> bool {
    let Some((_, after_scheme)) = trimmed_origin.split_once("://") else {
        return false;
    };
    let authority = after_scheme
        .split(&['/', '?', '#'][..])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        host_port
            .split_once("]:")
            .map(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
    } else {
        host_port
            .rsplit_once(':')
            .map(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
    }
}

/// Validates and canonicalizes a self-hosted or official `touched.page` node origin.
///
/// Accepts ONLY:
/// - `https://<public-or-lan-host>[:<port>]` (no non-443 port on `touched.page` itself)
/// - `http://127.0.0.1:<port>` or `http://localhost:<port>`
///
/// Strictly rejects paths, query strings, fragments, userinfo credentials, public `http://`,
/// `file://`, `javascript:`, and malformed URLs.
pub fn validate_node_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ORIGIN_LENGTH {
        return Err("invalid_node_origin: origin must be 1..=2048 characters".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "invalid_node_origin: origin must not contain whitespace or control characters"
                .to_string(),
        );
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err("invalid_node_origin: query and hash are not allowed".to_string());
    }

    let parsed =
        Url::parse(trimmed).map_err(|_| "invalid_node_origin: malformed url".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("invalid_node_origin: credentials are not allowed".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("invalid_node_origin: query and hash are not allowed".to_string());
    }
    if parsed.path() != "/" {
        return Err("invalid_node_origin: path is not allowed".to_string());
    }

    match parsed.scheme() {
        "https" => {
            let host_str = match parsed.host() {
                Some(Host::Domain(domain)) => {
                    let clean = domain.trim_end_matches('.').to_ascii_lowercase();
                    if clean.is_empty() || clean.split('.').any(|label| label.is_empty()) {
                        return Err("invalid_node_origin: invalid hostname".to_string());
                    }
                    if is_trusted_touched_hostname(&clean) && parsed.port().is_some() {
                        return Err(
                            "invalid_node_origin: non-standard port is not allowed for official touched.page origins"
                                .to_string(),
                        );
                    }
                    clean
                }
                Some(Host::Ipv4(v4)) => v4.to_string(),
                Some(Host::Ipv6(v6)) => format!("[{v6}]"),
                None => return Err("invalid_node_origin: host is required".to_string()),
            };

            match parsed.port() {
                Some(0) => Err("invalid_node_origin: port 0 is invalid".to_string()),
                Some(port) => Ok(format!("https://{host_str}:{port}")),
                None => Ok(format!("https://{host_str}")),
            }
        }
        "http" => {
            let is_loopback_host = match parsed.host() {
                Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
                Some(Host::Ipv4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST,
                _ => false,
            };
            if !is_loopback_host {
                return Err(
                    "invalid_node_origin: http is only allowed for 127.0.0.1:<port> or localhost:<port>"
                        .to_string(),
                );
            }
            if !has_explicit_port(trimmed) {
                return Err(
                    "invalid_node_origin: loopback http origin requires an explicit port"
                        .to_string(),
                );
            }
            let port = parsed
                .port_or_known_default()
                .ok_or_else(|| "invalid_node_origin: port is required".to_string())?;
            if port == 0 {
                return Err("invalid_node_origin: port 0 is invalid".to_string());
            }
            let host_norm = match parsed.host() {
                Some(Host::Domain(_)) => "localhost",
                Some(Host::Ipv4(_)) => "127.0.0.1",
                _ => unreachable!(),
            };
            Ok(format!("http://{host_norm}:{port}"))
        }
        _ => Err("invalid_node_origin: only https or loopback http is allowed".to_string()),
    }
}

pub fn is_same_node_origin(url: &Url, canonical_origin: &str) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Ok(origin_url) = Url::parse(canonical_origin) else {
        return false;
    };
    if url.scheme() != origin_url.scheme() {
        return false;
    }
    if url.port_or_known_default() != origin_url.port_or_known_default() {
        return false;
    }
    match (url.host_str(), origin_url.host_str()) {
        (Some(a), Some(b)) => a
            .trim_end_matches('.')
            .eq_ignore_ascii_case(b.trim_end_matches('.')),
        _ => false,
    }
}

pub fn is_same_node_host_only(url: &Url, canonical_origin: &str) -> bool {
    let Ok(origin_url) = Url::parse(canonical_origin) else {
        return false;
    };
    match (url.host_str(), origin_url.host_str()) {
        (Some(a), Some(b)) => a
            .trim_end_matches('.')
            .eq_ignore_ascii_case(b.trim_end_matches('.')),
        _ => false,
    }
}

fn validate_health_redirect_url(current: &Url, location: &str) -> Result<Url, String> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ORIGIN_LENGTH {
        return Err("node_health_redirect_invalid".to_string());
    }
    let next = current
        .join(trimmed)
        .map_err(|_| "node_health_redirect_invalid".to_string())?;
    if !next.username().is_empty() || next.password().is_some() {
        return Err("node_health_redirect_credentials_blocked".to_string());
    }
    // Never allow scheme downgrade (https -> http) or non-http(s) schemes.
    if current.scheme() == "https" && next.scheme() != "https" {
        return Err("node_health_redirect_scheme_blocked".to_string());
    }
    let next_origin_raw = match next.port() {
        Some(port) => format!(
            "{}://{}:{}",
            next.scheme(),
            next.host_str().unwrap_or(""),
            port
        ),
        None => {
            if next.scheme() == "http" {
                format!(
                    "{}://{}:{}",
                    next.scheme(),
                    next.host_str().unwrap_or(""),
                    next.port_or_known_default().unwrap_or(80)
                )
            } else {
                format!("{}://{}", next.scheme(), next.host_str().unwrap_or(""))
            }
        }
    };
    validate_node_origin(&next_origin_raw)?;
    Ok(next)
}

fn clamp_short_label(val: Option<&str>) -> Option<String> {
    let raw = val?.trim();
    if raw.is_empty() {
        return None;
    }
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Probes `<origin>/healthz` with a 5s timeout, zero cookies, safe redirect checks,
/// and confirms HTTP 200 with JSON `{ "ok": true }`.
pub async fn probe_node_health(raw_origin: &str) -> Result<NodeHealthResult, String> {
    let origin = validate_node_origin(raw_origin)?;
    let mut current_url = Url::parse(&format!("{origin}/healthz"))
        .map_err(|_| "invalid_node_origin: malformed healthz url".to_string())?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(NODE_HEALTH_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(NODE_HEALTH_TIMEOUT_SECS))
        .user_agent("touched-app/0.1 (+https://touched.page)")
        .build()
        .map_err(|err| format!("node_health_client_error: {err}"))?;

    for hop in 0..=MAX_NODE_HEALTH_REDIRECTS {
        let response = client
            .get(current_url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| format!("node_health_request_failed: {err}"))?;

        if response.status().is_redirection() {
            if hop == MAX_NODE_HEALTH_REDIRECTS {
                return Err("node_health_too_many_redirects".to_string());
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "node_health_redirect_missing_location".to_string())?;
            current_url = validate_health_redirect_url(&current_url, location)?;
            continue;
        }

        if response.status() != reqwest::StatusCode::OK {
            return Err(format!(
                "node_health_http_status: {}",
                response.status().as_u16()
            ));
        }

        if let Some(len) = response.content_length() {
            if len as usize > MAX_NODE_HEALTH_BYTES {
                return Err("node_health_payload_too_large".to_string());
            }
        }

        let mut bytes = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|err| format!("node_health_read_failed: {err}"))?;
            if bytes.len().saturating_add(chunk.len()) > MAX_NODE_HEALTH_BYTES {
                return Err("node_health_payload_too_large".to_string());
            }
            bytes.extend_from_slice(&chunk);
        }

        let parsed: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| "node_health_invalid_json".to_string())?;
        if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err("node_health_not_ok".to_string());
        }

        let mode = clamp_short_label(parsed.get("mode").and_then(|v| v.as_str()));
        let storage = clamp_short_label(parsed.get("storage").and_then(|v| v.as_str()));

        return Ok(NodeHealthResult {
            ok: true,
            origin,
            mode,
            storage,
        });
    }

    Err("node_health_too_many_redirects".to_string())
}
