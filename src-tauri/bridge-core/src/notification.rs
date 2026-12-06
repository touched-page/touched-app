use url::Url;

use crate::{
    ssrf::{is_trusted_touched_origin, trusted_touched_origin},
    BridgeError,
};

pub const MAX_NOTIFICATION_TITLE_CHARS: usize = 120;
pub const MAX_NOTIFICATION_BODY_CHARS: usize = 300;
pub const MAX_NOTIFICATION_URL_LEN: usize = 2048;

const TRUSTED_ORIGIN_BASE: &str = "https://touched.page";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedNotification {
    pub title: String,
    pub body: String,
    pub url: Option<String>,
    pub id: Option<i32>,
}

pub fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut cleaned = String::with_capacity(raw.len().min(max_chars * 4));
    let mut prev_space = true;
    for ch in raw.chars() {
        let normalized = if matches!(ch, '\r' | '\n' | '\t') {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if normalized.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(normalized);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect::<String>().trim_end().to_string()
    }
}

pub fn validate_notification_url_for_origin(
    raw: &str,
    base_origin: &str,
) -> Result<String, BridgeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::InvalidNotificationPayload("empty_url"));
    }
    if trimmed.len() > MAX_NOTIFICATION_URL_LEN {
        return Err(BridgeError::InvalidNotificationPayload("url_too_long"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(BridgeError::InvalidNotificationPayload("invalid_url_chars"));
    }

    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") {
            return Err(BridgeError::InvalidNotificationPayload(
                "untrusted_url_origin",
            ));
        }
        let trusted_base = trusted_touched_origin(base_origin)
            .ok_or(BridgeError::InvalidNotificationPayload("invalid_base_url"))?;
        let base = Url::parse(trusted_base)
            .map_err(|_| BridgeError::InvalidNotificationPayload("invalid_base_url"))?;
        let joined = base
            .join(trimmed)
            .map_err(|_| BridgeError::InvalidNotificationPayload("malformed_url"))?;
        if trusted_touched_origin(joined.as_str()) != Some(trusted_base) {
            return Err(BridgeError::InvalidNotificationPayload(
                "untrusted_url_origin",
            ));
        }
        return Ok(joined.to_string());
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| BridgeError::InvalidNotificationPayload("malformed_url"))?;
    if !is_trusted_touched_origin(parsed.as_str()) {
        return Err(BridgeError::InvalidNotificationPayload(
            "untrusted_url_origin",
        ));
    }
    Ok(parsed.to_string())
}

pub fn validate_notification_url(raw: &str) -> Result<String, BridgeError> {
    validate_notification_url_for_origin(raw, TRUSTED_ORIGIN_BASE)
}

pub fn derive_notification_id(raw: &str) -> Option<i32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = trimmed.parse::<i32>() {
        if parsed > 0 {
            return Some(parsed);
        }
    }
    // Stable FNV-1a 32-bit hash mapped into positive non-zero i32 range (1..=i32::MAX).
    let mut hash: u32 = 0x811c_9dc5;
    for byte in trimmed.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let positive = (hash & 0x7fff_ffff) as i32;
    Some(if positive == 0 { 1 } else { positive })
}

pub fn validate_notification_payload_for_origin(
    title: &str,
    body: &str,
    url: Option<&str>,
    id: Option<&str>,
    base_origin: &str,
) -> Result<ValidatedNotification, BridgeError> {
    let clean_title = sanitize_notification_text(title, MAX_NOTIFICATION_TITLE_CHARS);
    if clean_title.is_empty() {
        return Err(BridgeError::InvalidNotificationPayload("title_required"));
    }

    let clean_body = sanitize_notification_text(body, MAX_NOTIFICATION_BODY_CHARS);
    if clean_body.is_empty() {
        return Err(BridgeError::InvalidNotificationPayload("body_required"));
    }

    let validated_url = match url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_url) => Some(validate_notification_url_for_origin(raw_url, base_origin)?),
        None => None,
    };

    let derived_id = id.and_then(derive_notification_id);

    Ok(ValidatedNotification {
        title: clean_title,
        body: clean_body,
        url: validated_url,
        id: derived_id,
    })
}

pub fn validate_notification_payload(
    title: &str,
    body: &str,
    url: Option<&str>,
    id: Option<&str>,
) -> Result<ValidatedNotification, BridgeError> {
    validate_notification_payload_for_origin(title, body, url, id, TRUSTED_ORIGIN_BASE)
}
