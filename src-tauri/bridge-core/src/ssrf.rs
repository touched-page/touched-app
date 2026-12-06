use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::{Host, Url};

use crate::BridgeError;

const MAX_URL_LENGTH: usize = 2048;

const BLOCKED_EXACT_HOSTS: &[&str] = &["localhost", "localhost.localdomain"];

const BLOCKED_HOST_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".arpa",
    ".lan",
    ".home",
];

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [b0, b1, b2, _] = ip.octets();
    if b0 == 0 {
        return false; // 0.0.0.0/8 ("this network" / unspecified)
    }
    if b0 == 10 {
        return false; // 10.0.0.0/8 (RFC 1918)
    }
    if b0 == 100 && (b1 & 0xC0) == 64 {
        return false; // 100.64.0.0/10 (RFC 6598 CGNAT)
    }
    if b0 == 127 {
        return false; // 127.0.0.0/8 (loopback)
    }
    if b0 == 169 && b1 == 254 {
        return false; // 169.254.0.0/16 (link-local / cloud metadata)
    }
    if b0 == 172 && (16..=31).contains(&b1) {
        return false; // 172.16.0.0/12 (RFC 1918)
    }
    if b0 == 192 && b1 == 0 && b2 == 0 {
        return false; // 192.0.0.0/24 (IETF protocol assignments)
    }
    if b0 == 192 && b1 == 0 && b2 == 2 {
        return false; // 192.0.2.0/24 (TEST-NET-1)
    }
    if b0 == 192 && b1 == 88 && b2 == 99 {
        return false; // 192.88.99.0/24 (deprecated 6to4 relay)
    }
    if b0 == 192 && b1 == 168 {
        return false; // 192.168.0.0/16 (RFC 1918)
    }
    if b0 == 198 && (b1 == 18 || b1 == 19) {
        return false; // 198.18.0.0/15 (benchmarking)
    }
    if b0 == 198 && b1 == 51 && b2 == 100 {
        return false; // 198.51.100.0/24 (TEST-NET-2)
    }
    if b0 == 203 && b1 == 0 && b2 == 113 {
        return false; // 203.0.113.0/24 (TEST-NET-3)
    }
    if b0 >= 224 {
        return false; // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved & broadcast
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }

    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }

    let segs = ip.segments();

    // IPv4-mapped (::ffff:0:0/96) fallback check
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_public_ipv4(embedded);
    }

    // Deprecated IPv4-compatible (::/96)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_public_ipv4(embedded);
    }

    // NAT64 well-known prefix (64:ff9b::/96)
    if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_public_ipv4(embedded);
    }

    // NAT64 local-use (64:ff9b:1::/48)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }

    // 6to4 (2002::/16)
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        return is_public_ipv4(embedded);
    }

    // Unique local addresses (fc00::/7)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }

    // Link-local unicast (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }

    // Deprecated site-local (fec0::/10)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }

    // Discard-only (100::/64)
    if segs[0..4] == [0x0100, 0, 0, 0] {
        return false;
    }

    // Teredo (2001::/32)
    if segs[0] == 0x2001 && segs[1] == 0 {
        return false;
    }

    // Benchmarking (2001:2::/48)
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0 {
        return false;
    }

    // Documentation (2001:db8::/32)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }

    true
}

pub fn is_allowed_webview_navigation(url: &Url) -> bool {
    matches!(
        crate::navigation::classify_webview_navigation(url),
        crate::navigation::NavigationDecision::InApp
    )
}

pub const TRUSTED_TOUCHED_ORIGINS: &[&str] = &[
    "https://touched.page",
    "https://dev.touched.page",
];

pub fn is_trusted_touched_hostname(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.');
    clean.eq_ignore_ascii_case("touched.page") || clean.eq_ignore_ascii_case("dev.touched.page")
}

pub fn trusted_touched_origin(raw_url: &str) -> Option<&'static str> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.port().is_some() {
        return None;
    }
    match parsed.host_str() {
        Some(host) if host.eq_ignore_ascii_case("touched.page") => Some(TRUSTED_TOUCHED_ORIGINS[0]),
        Some(host) if host.eq_ignore_ascii_case("dev.touched.page") => {
            Some(TRUSTED_TOUCHED_ORIGINS[1])
        }
        _ => None,
    }
}

pub fn is_trusted_touched_origin(raw_url: &str) -> bool {
    trusted_touched_origin(raw_url).is_some()
}

pub fn is_disallowed_bridge_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    clean == "touched.page" || clean.ends_with(".touched.page")
}

pub fn validate_https_public_url(raw: &str) -> Result<Url, BridgeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LENGTH {
        return Err(BridgeError::InvalidUrl("url must be 1..=2048 characters"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(BridgeError::InvalidUrl(
            "url must not contain whitespace or control characters",
        ));
    }

    let url = Url::parse(trimmed).map_err(|_| BridgeError::InvalidUrl("malformed url"))?;
    if url.scheme() != "https" {
        return Err(BridgeError::InvalidUrl("only https urls are allowed"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(BridgeError::InvalidUrl(
            "url credentials are not allowed",
        ));
    }

    match url.host() {
        Some(Host::Ipv4(v4)) => {
            if !is_public_ipv4(v4) {
                return Err(BridgeError::BlockedDestination(
                    "non-public ipv4 host is blocked",
                ));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if !is_public_ipv6(v6) {
                return Err(BridgeError::BlockedDestination(
                    "non-public ipv6 host is blocked",
                ));
            }
        }
        Some(Host::Domain(domain)) => {
            let clean = domain.trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty() || !clean.contains('.') {
                return Err(BridgeError::BlockedDestination(
                    "single-label host is blocked",
                ));
            }
            if BLOCKED_EXACT_HOSTS.contains(&clean.as_str())
                || BLOCKED_HOST_SUFFIXES
                    .iter()
                    .any(|suffix| clean.ends_with(suffix))
            {
                return Err(BridgeError::BlockedDestination(
                    "local or internal hostname is blocked",
                ));
            }
            if clean.split('.').any(|label| label.is_empty()) {
                return Err(BridgeError::InvalidUrl("empty dns label in hostname"));
            }
        }
        None => return Err(BridgeError::InvalidUrl("url host is required")),
    }

    Ok(url)
}

pub fn validate_bridge_image_url(raw: &str) -> Result<Url, BridgeError> {
    let url = validate_https_public_url(raw)?;
    if let Some(host) = url.host_str() {
        if is_disallowed_bridge_host(host) {
            return Err(BridgeError::BlockedDestination(
                "touched.page is not allowed as a bridge destination",
            ));
        }
    }
    Ok(url)
}

pub fn validate_bridge_text_url(raw: &str) -> Result<Url, BridgeError> {
    validate_bridge_image_url(raw)
}

pub fn resolve_redirect_target(base: &Url, location: &str) -> Result<Url, BridgeError> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::InvalidUrl("empty redirect location"));
    }
    let next = base
        .join(trimmed)
        .map_err(|_| BridgeError::InvalidUrl("invalid redirect location"))?;
    validate_bridge_image_url(next.as_str())
}

pub async fn resolve_public_socket_addrs(
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, BridgeError> {
    let clean_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean_host.is_empty() {
        return Err(BridgeError::InvalidUrl("host is required"));
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(BridgeError::BlockedDestination(
                "non-public ip address is blocked",
            ));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host, port))
        .await
        .map_err(|err| BridgeError::DnsResolutionFailed(err.to_string()))?
        .collect();

    if addrs.is_empty() {
        return Err(BridgeError::DnsResolutionFailed(
            "dns resolution returned no addresses".to_string(),
        ));
    }

    if addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
        return Err(BridgeError::BlockedDestination(
            "dns resolved to non-public ip address",
        ));
    }

    Ok(addrs)
}
