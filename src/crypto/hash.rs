use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use sm3::Sm3;
use subtle::ConstantTimeEq;

use crate::crypto::encoding::to_hex;
use crate::error::{CryptoError, Result};

/// Compute the lowercase hex digest of `data` using the given algorithm.
/// Supported: `sm3`, `md5`, `sha1`, `sha256`, `sha384`, `sha512`.
pub fn hash_data(data: &[u8], algorithm: &str) -> Result<String> {
    match algorithm.to_ascii_lowercase().as_str() {
        "sm3" => Ok(sm3_hash(data)),
        "md5" => Ok(to_hex(&Md5::digest(data))),
        "sha1" => Ok(to_hex(&Sha1::digest(data))),
        "sha256" => Ok(to_hex(&Sha256::digest(data))),
        "sha384" => Ok(to_hex(&Sha384::digest(data))),
        "sha512" => Ok(to_hex(&Sha512::digest(data))),
        other => Err(CryptoError::UnsupportedAlgorithm(format!(
            "Unsupported hash algorithm: {other}"
        ))),
    }
}

/// Compute SM3 hash of `data` (256-bit, 64-character lowercase hex).
pub fn sm3_hash(data: &[u8]) -> String {
    to_hex(&Sm3::digest(data))
}

/// Compute SM3 hash with salt prepended (`SM3(salt || data)`).
/// If `salt` is empty, returns `SM3(data)`, matching Java `NationalSecret3` behavior.
pub fn sm3_salted_hash(data: &[u8], salt: &[u8]) -> String {
    if salt.is_empty() {
        return sm3_hash(data);
    }
    let mut hasher = Sm3::new();
    hasher.update(salt);
    hasher.update(data);
    to_hex(&hasher.finalize())
}

/// Compute HMAC hex string for `data` and `key`.
/// Supported algorithms: `sm3`, `sha256`, `sha384`, `sha512`.
pub fn hmac_sign(data: &[u8], key: &[u8], algorithm: &str) -> Result<String> {
    match algorithm.to_ascii_lowercase().as_str() {
        "sm3" => {
            let mut mac = <Hmac<Sm3> as Mac>::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            mac.update(data);
            Ok(to_hex(&mac.finalize().into_bytes()))
        }
        "sha256" => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            mac.update(data);
            Ok(to_hex(&mac.finalize().into_bytes()))
        }
        "sha384" => {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            mac.update(data);
            Ok(to_hex(&mac.finalize().into_bytes()))
        }
        "sha512" => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            mac.update(data);
            Ok(to_hex(&mac.finalize().into_bytes()))
        }
        other => Err(CryptoError::UnsupportedAlgorithm(format!(
            "Unsupported HMAC algorithm: {other}"
        ))),
    }
}

/// Verify an HMAC hex digest using constant-time comparison.
pub fn hmac_verify(data: &[u8], key: &[u8], expected: &str, algorithm: &str) -> Result<bool> {
    let computed = hmac_sign(data, key, algorithm)?;
    let expected_norm = expected.trim().to_ascii_lowercase();
    if computed.len() != expected_norm.len() {
        return Ok(false);
    }
    Ok(bool::from(
        computed.as_bytes().ct_eq(expected_norm.as_bytes()),
    ))
}

/// Derive a key from a password using PBKDF2-HMAC-SHA256.
pub fn derive_key(password: &str, salt: &[u8], length: usize, iterations: u32) -> Vec<u8> {
    let mut out = vec![0u8; length];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut out);
    out
}
