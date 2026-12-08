use sm2::dsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use sm2::dsa::signature::{Signer, Verifier};
use sm2::dsa::{Signature, SigningKey, VerifyingKey};
use sm2::elliptic_curve::common::getrandom::SysRng;
use sm2::elliptic_curve::Generate;
use sm2::pke::{DecryptingKey, EncryptingKey, Mode};
use sm2::{PublicKey, SecretKey};

use crate::crypto::encoding::{from_hex, to_hex};
use crate::error::{CryptoError, Result};

/// Standard GM/T 0009-2012 default distinguishing identifier used by gmssl and SM2 specs.
pub const DEFAULT_DIST_ID: &str = "1234567812345678";

/// SM2 ciphertext layout mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sm2Mode {
    C1C2C3,
    C1C3C2,
}

impl From<Sm2Mode> for Mode {
    fn from(m: Sm2Mode) -> Self {
        match m {
            Sm2Mode::C1C2C3 => Mode::C1C2C3,
            Sm2Mode::C1C3C2 => Mode::C1C3C2,
        }
    }
}

fn parse_secret_key(private_hex: &str) -> Result<SecretKey> {
    let bytes = from_hex(private_hex)?;
    SecretKey::from_slice(&bytes)
        .map_err(|e| CryptoError::KeyError(format!("Invalid SM2 private key: {e}")))
}

fn parse_public_key_sec1(public_hex: &str) -> Result<Vec<u8>> {
    let cleaned: String = public_hex
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let raw = from_hex(&cleaned)?;
    if raw.len() == 64 {
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&raw);
        Ok(sec1)
    } else if raw.len() == 65 && raw[0] == 0x04 {
        Ok(raw)
    } else {
        Err(CryptoError::KeyError(format!(
            "SM2 public key must be 64 bytes (128 hex) or 65 bytes (04+128 hex), got {} bytes",
            raw.len()
        )))
    }
}

fn parse_public_key(public_hex: &str) -> Result<PublicKey> {
    let sec1 = parse_public_key_sec1(public_hex)?;
    PublicKey::from_sec1_bytes(&sec1)
        .map_err(|e| CryptoError::KeyError(format!("Invalid SM2 public key: {e}")))
}

/// Generate an SM2 key pair.
/// Returns `(private_key_hex, public_key_hex)` where:
/// - `private_key_hex` is 64 hex chars (32 bytes)
/// - `public_key_hex` is 128 hex chars (64 bytes `x||y`, without `04` prefix)
pub fn generate_sm2_keypair() -> (String, String) {
    let secret = SecretKey::generate();
    let public = secret.public_key();
    let priv_hex = to_hex(&secret.to_bytes());
    let sec1 = public.to_sec1_bytes();
    // sec1 is uncompressed 0x04 || x(32) || y(32)
    let pub_hex = to_hex(&sec1[1..]);
    (priv_hex, pub_hex)
}

/// Encrypt data using SM2 public key.
pub fn sm2_encrypt(plaintext: &[u8], public_key_hex: &str, mode: Sm2Mode) -> Result<Vec<u8>> {
    let pub_key = parse_public_key(public_key_hex)?;
    let enc_key = EncryptingKey::new_with_mode(pub_key, mode.into());
    enc_key
        .encrypt(&mut SysRng, plaintext)
        .map_err(|e| CryptoError::EncryptionFailed(format!("SM2 encrypt failed: {e}")))
}

/// Decrypt data using SM2 private key.
pub fn sm2_decrypt(ciphertext: &[u8], private_key_hex: &str, mode: Sm2Mode) -> Result<Vec<u8>> {
    let secret = parse_secret_key(private_key_hex)?;
    let dec_key = DecryptingKey::new_with_mode(secret.to_nonzero_scalar(), mode.into());
    dec_key
        .decrypt(ciphertext)
        .map_err(|e| CryptoError::DecryptionFailed(format!("SM2 decrypt failed: {e}")))
}

/// Sign data using SM2 with SM3 (`SM2withSM3`). Returns 128-char hex signature (`r||s`).
pub fn sm2_sign(data: &[u8], private_key_hex: &str) -> Result<String> {
    let secret = parse_secret_key(private_key_hex)?;
    let signing_key = SigningKey::new(DEFAULT_DIST_ID, &secret)
        .map_err(|e| CryptoError::SignatureError(format!("SM2 signing key init failed: {e}")))?;
    let sig: Signature = signing_key.sign(data);
    Ok(to_hex(&sig.to_bytes()))
}

/// Verify an SM2 signature (`SM2withSM3`).
pub fn sm2_verify(data: &[u8], signature_hex: &str, public_key_hex: &str) -> Result<bool> {
    let sec1 = parse_public_key_sec1(public_key_hex)?;
    let verifying_key = VerifyingKey::from_sec1_bytes(DEFAULT_DIST_ID, &sec1)
        .map_err(|e| CryptoError::KeyError(format!("Invalid SM2 public key: {e}")))?;
    let sig_bytes = from_hex(signature_hex)?;
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return Ok(false);
    };
    Ok(verifying_key.verify(data, &sig).is_ok())
}

/// Sign a pre-computed 32-byte hash digest directly without SM3/Z hashing.
pub fn sm2_sign_raw(digest: &[u8], private_key_hex: &str) -> Result<String> {
    let secret = parse_secret_key(private_key_hex)?;
    let signing_key = SigningKey::new(DEFAULT_DIST_ID, &secret)
        .map_err(|e| CryptoError::SignatureError(format!("SM2 signing key init failed: {e}")))?;
    let sig: Signature = signing_key
        .sign_prehash(digest)
        .map_err(|e| CryptoError::SignatureError(format!("SM2 raw sign failed: {e}")))?;
    Ok(to_hex(&sig.to_bytes()))
}

/// Verify a signature against a pre-computed 32-byte hash digest.
pub fn sm2_verify_raw(digest: &[u8], signature_hex: &str, public_key_hex: &str) -> Result<bool> {
    let sec1 = parse_public_key_sec1(public_key_hex)?;
    let verifying_key = VerifyingKey::from_sec1_bytes(DEFAULT_DIST_ID, &sec1)
        .map_err(|e| CryptoError::KeyError(format!("Invalid SM2 public key: {e}")))?;
    let sig_bytes = from_hex(signature_hex)?;
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return Ok(false);
    };
    Ok(verifying_key.verify_prehash(digest, &sig).is_ok())
}

/// Convert SM2 key pair to armored PEM-style format strings.
pub fn sm2_keypair_to_pem(private_hex: &str, public_hex: &str) -> (String, String) {
    let priv_pem =
        format!("-----BEGIN SM2 PRIVATE KEY-----\n{private_hex}\n-----END SM2 PRIVATE KEY-----");
    let pub_body = if public_hex.starts_with("04") && public_hex.len() == 130 {
        public_hex.to_string()
    } else {
        format!("04{public_hex}")
    };
    let pub_pem =
        format!("-----BEGIN SM2 PUBLIC KEY-----\n{pub_body}\n-----END SM2 PUBLIC KEY-----");
    (priv_pem, pub_pem)
}

/// Extract 128-char SM2 public key hex (without `04` prefix) from armored PEM format.
pub fn load_sm2_public_key_from_pem(pem_str: &str) -> Result<String> {
    let mut key_data: String = pem_str
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    if key_data.starts_with("04") && key_data.len() == 130 {
        key_data = key_data[2..].to_string();
    }
    if key_data.len() != 128 {
        return Err(CryptoError::KeyError(format!(
            "Expected 128-char SM2 public key hex, got {} chars",
            key_data.len()
        )));
    }
    Ok(key_data)
}

/// Extract 64-char SM2 private key hex from armored PEM format.
pub fn load_sm2_private_key_from_pem(pem_str: &str) -> Result<String> {
    let key_data: String = pem_str
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    if key_data.len() != 64 {
        return Err(CryptoError::KeyError(format!(
            "Expected 64-char SM2 private key hex, got {} chars",
            key_data.len()
        )));
    }
    Ok(key_data)
}
