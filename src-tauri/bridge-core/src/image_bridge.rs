use std::time::Duration;

use base64::Engine as _;
use futures_util::StreamExt;

use crate::{
    ssrf::{resolve_public_socket_addrs, resolve_redirect_target, validate_bridge_image_url},
    BridgeError,
};

pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_REDIRECTS: usize = 3;
pub const FETCH_TIMEOUT_SECS: u64 = 10;

pub fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

fn normalize_declared_content_type(raw_header: Option<&str>) -> Result<Option<&'static str>, BridgeError> {
    let Some(raw) = raw_header else {
        return Ok(None);
    };
    let essence = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if essence.is_empty() {
        return Ok(None);
    }
    match essence.as_str() {
        "image/png" => Ok(Some("image/png")),
        "image/jpeg" | "image/jpg" => Ok(Some("image/jpeg")),
        "image/webp" => Ok(Some("image/webp")),
        "image/gif" => Ok(Some("image/gif")),
        "application/octet-stream" | "binary/octet-stream" => Ok(None),
        _ => Err(BridgeError::UnsupportedMediaType),
    }
}

pub fn validate_declared_content_type(raw_header: Option<&str>) -> Result<(), BridgeError> {
    normalize_declared_content_type(raw_header).map(|_| ())
}

pub fn encode_image_data_url_with_header(
    bytes: &[u8],
    declared_content_type: Option<&str>,
) -> Result<String, BridgeError> {
    let expected_image_mime = normalize_declared_content_type(declared_content_type)?;
    if bytes.is_empty() {
        return Err(BridgeError::EmptyPayload);
    }
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(BridgeError::PayloadTooLarge);
    }
    let sniffed_mime = sniff_image_mime(bytes).ok_or(BridgeError::UnsupportedMediaType)?;
    if let Some(declared) = expected_image_mime {
        if declared != sniffed_mime {
            return Err(BridgeError::UnsupportedMediaType);
        }
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    Ok(format!("data:{sniffed_mime};base64,{encoded}"))
}

pub fn encode_image_data_url(bytes: &[u8]) -> Result<String, BridgeError> {
    encode_image_data_url_with_header(bytes, None)
}

pub async fn fetch_image_data_url(raw_url: &str) -> Result<String, BridgeError> {
    let mut current = validate_bridge_image_url(raw_url)?;

    for hop in 0..=MAX_REDIRECTS {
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
            .timeout(Duration::from_secs(FETCH_TIMEOUT_SECS))
            .resolve_to_addrs(resolve_host, &pinned_addrs)
            .user_agent("touched-app/0.1")
            .build()
            .map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;

        let response = client
            .get(current.clone())
            .header("Accept", "image/webp,image/png,image/jpeg,image/gif,*/*;q=0.5")
            .send()
            .await
            .map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;

        if response.status().is_redirection() {
            if hop >= MAX_REDIRECTS {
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

        if !response.status().is_success() {
            return Err(BridgeError::HttpRequestFailed(format!(
                "http status {}",
                response.status().as_u16()
            )));
        }

        let declared_content_type = match response.headers().get(reqwest::header::CONTENT_TYPE) {
            Some(header_val) => {
                let s = header_val
                    .to_str()
                    .map_err(|_| BridgeError::UnsupportedMediaType)?;
                Some(s.to_string())
            }
            None => None,
        };
        validate_declared_content_type(declared_content_type.as_deref())?;

        if let Some(len) = response.content_length() {
            if len > MAX_IMAGE_BYTES as u64 {
                return Err(BridgeError::PayloadTooLarge);
            }
        }

        let mut buf = Vec::with_capacity(
            response
                .content_length()
                .map(|len| len.min(MAX_IMAGE_BYTES as u64) as usize)
                .unwrap_or(16 * 1024),
        );

        let mut stream = response.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| BridgeError::HttpRequestFailed(err.to_string()))?;
            if buf.len().saturating_add(chunk.len()) > MAX_IMAGE_BYTES {
                return Err(BridgeError::PayloadTooLarge);
            }
            buf.extend_from_slice(&chunk);
        }

        return encode_image_data_url_with_header(&buf, declared_content_type.as_deref());
    }

    Err(BridgeError::TooManyRedirects)
}
