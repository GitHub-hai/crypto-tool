use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;

use crate::error::{CryptoError, Result};

/// Encode bytes as a lowercase hex string.
pub fn to_hex(data: &[u8]) -> String {
    hex::encode(data)
}

/// Decode a hex string (whitespace-tolerant, case-insensitive) into bytes.
pub fn from_hex(encoded: &str) -> Result<Vec<u8>> {
    let cleaned: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    hex::decode(&cleaned).map_err(|e| CryptoError::EncodingError(format!("Invalid hex: {e}")))
}

/// Encode bytes as a URL-safe Base64 string with padding (matching Python `urlsafe_b64encode`).
pub fn to_base64(data: &[u8]) -> String {
    URL_SAFE.encode(data)
}

/// Decode a Base64 string (accepts URL-safe or standard, padded or unpadded).
pub fn from_base64(encoded: &str) -> Result<Vec<u8>> {
    let cleaned: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    URL_SAFE
        .decode(&cleaned)
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .or_else(|_| STANDARD.decode(&cleaned))
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .map_err(|e| CryptoError::EncodingError(format!("Invalid base64: {e}")))
}
