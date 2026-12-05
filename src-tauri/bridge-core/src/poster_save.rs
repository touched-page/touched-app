use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use base64::Engine as _;

use crate::BridgeError;

pub const MAX_POSTER_PNG_BYTES: usize = 25 * 1024 * 1024;
pub const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const DEFAULT_POSTER_FILENAME: &str = "touched-page-poster";
const MAX_STEM_CHARS: usize = 96;
static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct ScratchPosterFile {
    pub file_name: String,
    pub path: PathBuf,
}

impl Drop for ScratchPosterFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn sanitize_poster_filename(raw: &str) -> String {
    let last_segment = raw
        .trim()
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or("");

    let cleaned = last_segment.replace("..", "");
    let mut stem: String = cleaned
        .chars()
        .filter(|ch| {
            !ch.is_control() && !matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .collect();

    stem = stem.trim().trim_start_matches('.').to_string();
    if stem.to_ascii_lowercase().ends_with(".png") {
        let end = stem.len() - 4;
        stem.truncate(end);
    }
    stem = stem.trim().trim_end_matches('.').to_string();

    if stem.chars().count() > MAX_STEM_CHARS {
        stem = stem.chars().take(MAX_STEM_CHARS).collect();
    }

    if stem.is_empty() {
        stem = DEFAULT_POSTER_FILENAME.to_string();
    }

    format!("{stem}.png")
}

pub fn decode_and_validate_poster_png(data_base64: &str) -> Result<Vec<u8>, BridgeError> {
    let trimmed = data_base64.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::EmptyPayload);
    }

    let b64_body = if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("data:") {
        let Some((header, payload)) = trimmed.split_once(',') else {
            return Err(BridgeError::InvalidBase64);
        };
        if !header.eq_ignore_ascii_case("data:image/png;base64") {
            return Err(BridgeError::InvalidPngSignature);
        }
        payload.trim()
    } else {
        trimmed
    };

    if b64_body.is_empty() {
        return Err(BridgeError::EmptyPayload);
    }

    let max_b64_len = (MAX_POSTER_PNG_BYTES / 3 + 2) * 4;
    if b64_body.len() > max_b64_len {
        return Err(BridgeError::PayloadTooLarge);
    }

    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64_body)
        .map_err(|_| BridgeError::InvalidBase64)?;

    validate_png_bytes(&bytes)?;
    Ok(bytes)
}

fn validate_png_bytes(bytes: &[u8]) -> Result<(), BridgeError> {
    if bytes.is_empty() {
        return Err(BridgeError::EmptyPayload);
    }
    if bytes.len() > MAX_POSTER_PNG_BYTES {
        return Err(BridgeError::PayloadTooLarge);
    }
    if !bytes.starts_with(PNG_SIGNATURE) {
        return Err(BridgeError::InvalidPngSignature);
    }
    Ok(())
}

pub fn write_poster_png_to_path(path: &Path, bytes: &[u8]) -> Result<PathBuf, BridgeError> {
    validate_png_bytes(bytes)?;
    std::fs::write(path, bytes).map_err(|err| BridgeError::IoFailed(err.to_string()))?;
    Ok(path.to_path_buf())
}

/// Allocates a collision-free scratch PNG file in `dir` using atomic `create_new(true)` so
/// concurrent saves never race and pre-existing user files are never overwritten or deleted.
/// Dropping the returned `ScratchPosterFile` removes only the newly created scratch file.
pub fn create_unique_scratch_poster_file(
    dir: &Path,
    preferred_filename: &str,
    bytes: &[u8],
) -> Result<ScratchPosterFile, BridgeError> {
    validate_png_bytes(bytes)?;
    let safe_name = sanitize_poster_filename(preferred_filename);
    let stem = safe_name.strip_suffix(".png").unwrap_or(&safe_name);
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();

    for attempt in 0..64u32 {
        let candidate_name = if attempt == 0 {
            format!("{stem}-{pid}-{seq}.png")
        } else {
            format!("{stem}-{pid}-{seq}-{attempt}.png")
        };
        let candidate_path = dir.join(&candidate_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate_path)
        {
            Ok(mut file) => {
                if let Err(err) = file
                    .write_all(bytes)
                    .and_then(|()| file.flush())
                    .and_then(|()| file.sync_all())
                {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate_path);
                    return Err(BridgeError::IoFailed(err.to_string()));
                }
                return Ok(ScratchPosterFile {
                    file_name: candidate_name,
                    path: candidate_path,
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(BridgeError::IoFailed(err.to_string())),
        }
    }

    Err(BridgeError::IoFailed(
        "unable to allocate unique scratch poster file".to_string(),
    ))
}
