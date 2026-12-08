use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use rand::RngCore;
use sm4::Sm4;

use crate::error::{CryptoError, Result};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes192CbcEnc = cbc::Encryptor<Aes192>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes192CbcDec = cbc::Decryptor<Aes192>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

type Sm4CbcEnc = cbc::Encryptor<Sm4>;
type Sm4CbcDec = cbc::Decryptor<Sm4>;
type Sm4EcbEnc = ecb::Encryptor<Sm4>;
type Sm4EcbDec = ecb::Decryptor<Sm4>;

pub const SM4_KEY_SIZE: usize = 16;

/// Supported symmetric encryption algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymmetricAlgo {
    AesGcm,
    AesCbc,
    Sm4Cbc,
    Sm4Ecb,
    ChaCha20,
}

impl SymmetricAlgo {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AesGcm => "AES-GCM",
            Self::AesCbc => "AES-CBC",
            Self::Sm4Cbc => "SM4-CBC",
            Self::Sm4Ecb => "SM4-ECB",
            Self::ChaCha20 => "ChaCha20",
        }
    }

    pub fn is_sm4(&self) -> bool {
        matches!(self, Self::Sm4Cbc | Self::Sm4Ecb)
    }
}

/// Generate a random AES key of 128, 192, or 256 bits.
pub fn generate_aes_key(key_size_bits: usize) -> Result<Vec<u8>> {
    match key_size_bits {
        128 | 192 | 256 => {
            let mut key = vec![0u8; key_size_bits / 8];
            rand::thread_rng().fill_bytes(&mut key);
            Ok(key)
        }
        other => Err(CryptoError::InvalidKeySize(format!(
            "key_size must be 128, 192, or 256, got {other}"
        ))),
    }
}

/// Encrypt data using AES-CBC with PKCS7 padding. Returns `(iv, ciphertext)`.
pub fn aes_encrypt_cbc(plaintext: &[u8], key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    let mut buf = vec![0u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(plaintext);

    let ct = match key.len() {
        16 => Aes128CbcEnc::new_from_slices(key, &iv)
            .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?,
        24 => Aes192CbcEnc::new_from_slices(key, &iv)
            .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?,
        32 => Aes256CbcEnc::new_from_slices(key, &iv)
            .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?,
        n => {
            return Err(CryptoError::InvalidKeySize(format!(
                "AES key must be 16, 24, or 32 bytes, got {n}"
            )))
        }
    };

    Ok((iv.to_vec(), ct.to_vec()))
}

/// Decrypt data using AES-CBC with PKCS7 padding.
pub fn aes_decrypt_cbc(iv: &[u8], ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 16 {
        return Err(CryptoError::InvalidInput(format!(
            "AES-CBC IV must be 16 bytes, got {}",
            iv.len()
        )));
    }
    let mut buf = ciphertext.to_vec();
    let pt = match key.len() {
        16 => Aes128CbcDec::new_from_slices(key, iv)
            .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|e| CryptoError::DecryptionFailed(format!("Invalid padding: {e}")))?,
        24 => Aes192CbcDec::new_from_slices(key, iv)
            .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|e| CryptoError::DecryptionFailed(format!("Invalid padding: {e}")))?,
        32 => Aes256CbcDec::new_from_slices(key, iv)
            .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|e| CryptoError::DecryptionFailed(format!("Invalid padding: {e}")))?,
        n => {
            return Err(CryptoError::InvalidKeySize(format!(
                "AES key must be 16, 24, or 32 bytes, got {n}"
            )))
        }
    };
    Ok(pt.to_vec())
}

/// Encrypt data using AES-GCM. Returns `(iv, ciphertext, tag)`.
/// Supports 128-bit (16B) and 256-bit (32B) keys.
pub fn aes_encrypt_gcm(
    plaintext: &[u8],
    key: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let nonce = Nonce::from_slice(&iv);
    let payload = Payload {
        msg: plaintext,
        aad,
    };

    let combined = match key.len() {
        16 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            cipher
                .encrypt(nonce, payload)
                .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?
        }
        32 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            cipher
                .encrypt(nonce, payload)
                .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?
        }
        n => {
            return Err(CryptoError::InvalidKeySize(format!(
                "AES-GCM key must be 16 or 32 bytes, got {n}"
            )))
        }
    };

    let split = combined.len() - 16;
    let ciphertext = combined[..split].to_vec();
    let tag = combined[split..].to_vec();
    Ok((iv.to_vec(), ciphertext, tag))
}

/// Decrypt data using AES-GCM. Returns `Ok(None)` if authentication fails.
pub fn aes_decrypt_gcm(
    iv: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    key: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    if iv.len() != 12 {
        return Err(CryptoError::InvalidInput(format!(
            "AES-GCM IV must be 12 bytes, got {}",
            iv.len()
        )));
    }
    if tag.len() != 16 {
        return Err(CryptoError::InvalidInput(format!(
            "AES-GCM tag must be 16 bytes, got {}",
            tag.len()
        )));
    }

    let nonce = Nonce::from_slice(iv);
    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag);
    let payload = Payload {
        msg: &combined,
        aad,
    };

    let res = match key.len() {
        16 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            cipher.decrypt(nonce, payload)
        }
        32 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
            cipher.decrypt(nonce, payload)
        }
        n => {
            return Err(CryptoError::InvalidKeySize(format!(
                "AES-GCM key must be 16 or 32 bytes, got {n}"
            )))
        }
    };

    Ok(res.ok())
}

// ── SM4 Symmetric Encryption (Chinese National Standard) ────────────────

/// Generate a random 128-bit (16-byte) SM4 key.
pub fn generate_sm4_key() -> Vec<u8> {
    let mut key = vec![0u8; SM4_KEY_SIZE];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

fn check_sm4_key(key: &[u8]) -> Result<()> {
    if key.len() != SM4_KEY_SIZE {
        return Err(CryptoError::InvalidKeySize(format!(
            "SM4 key must be {SM4_KEY_SIZE} bytes, got {}",
            key.len()
        )));
    }
    Ok(())
}

/// Encrypt data using SM4-CBC with PKCS7 padding. Returns `(iv, ciphertext)`.
pub fn sm4_encrypt_cbc(plaintext: &[u8], key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    check_sm4_key(key)?;
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    let mut buf = vec![0u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(plaintext);

    let ct = Sm4CbcEnc::new_from_slices(key, &iv)
        .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;

    Ok((iv.to_vec(), ct.to_vec()))
}

/// Decrypt data using SM4-CBC with PKCS7 padding.
pub fn sm4_decrypt_cbc(iv: &[u8], ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    check_sm4_key(key)?;
    if iv.len() != 16 {
        return Err(CryptoError::InvalidInput(format!(
            "SM4-CBC IV must be 16 bytes, got {}",
            iv.len()
        )));
    }
    let mut buf = ciphertext.to_vec();
    let pt = Sm4CbcDec::new_from_slices(key, iv)
        .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|e| CryptoError::DecryptionFailed(format!("Invalid padding: {e}")))?;
    Ok(pt.to_vec())
}

/// Encrypt data using SM4-ECB with PKCS7 padding.
pub fn sm4_encrypt_ecb(plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    check_sm4_key(key)?;
    let mut buf = vec![0u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(plaintext);

    let ct = Sm4EcbEnc::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
    Ok(ct.to_vec())
}

/// Decrypt data using SM4-ECB with PKCS7 padding.
pub fn sm4_decrypt_ecb(ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    check_sm4_key(key)?;
    let mut buf = ciphertext.to_vec();
    let pt = Sm4EcbDec::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|e| CryptoError::DecryptionFailed(format!("Invalid padding: {e}")))?;
    Ok(pt.to_vec())
}

// ── ChaCha20-Poly1305 ───────────────────────────────────────────────────

/// Encrypt data using ChaCha20-Poly1305 (IETF). Returns `(nonce, ciphertext, tag)`.
pub fn chacha20_encrypt(
    plaintext: &[u8],
    key: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKeySize(format!(
            "ChaCha20-Poly1305 key must be 32 bytes, got {}",
            key.len()
        )));
    }
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = ChaChaNonce::from_slice(&nonce_bytes);
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;

    let combined = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;

    let split = combined.len() - 16;
    Ok((
        nonce_bytes.to_vec(),
        combined[..split].to_vec(),
        combined[split..].to_vec(),
    ))
}

/// Decrypt data using ChaCha20-Poly1305. Returns `Ok(None)` if authentication fails.
pub fn chacha20_decrypt(
    nonce_bytes: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    key: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKeySize(format!(
            "ChaCha20-Poly1305 key must be 32 bytes, got {}",
            key.len()
        )));
    }
    if nonce_bytes.len() != 12 {
        return Err(CryptoError::InvalidInput(format!(
            "ChaCha20 nonce must be 12 bytes, got {}",
            nonce_bytes.len()
        )));
    }
    if tag.len() != 16 {
        return Err(CryptoError::InvalidInput(format!(
            "ChaCha20 tag must be 16 bytes, got {}",
            tag.len()
        )));
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKeySize(e.to_string()))?;
    let nonce = ChaChaNonce::from_slice(nonce_bytes);

    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag);

    Ok(cipher
        .decrypt(
            nonce,
            Payload {
                msg: &combined,
                aad,
            },
        )
        .ok())
}

// ── Wire Packaging Helpers ──────────────────────────────────────────────

/// Encrypt and package into wire format matching the CLI/GUI specification:
/// - `AES-GCM`: `iv(12) || tag(16) || ct`
/// - `AES-CBC`: `iv(16) || ct`
/// - `ChaCha20`: `nonce(12) || tag(16) || ct`
/// - `SM4-CBC`: `iv(16) || ct`
/// - `SM4-ECB`: `ct`
pub fn encrypt_packaged(algo: SymmetricAlgo, plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    match algo {
        SymmetricAlgo::AesGcm => {
            let (iv, ct, tag) = aes_encrypt_gcm(plaintext, key, b"")?;
            let mut out = Vec::with_capacity(iv.len() + tag.len() + ct.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&tag);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        SymmetricAlgo::AesCbc => {
            let (iv, ct) = aes_encrypt_cbc(plaintext, key)?;
            let mut out = Vec::with_capacity(iv.len() + ct.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        SymmetricAlgo::ChaCha20 => {
            let (nonce, ct, tag) = chacha20_encrypt(plaintext, key, b"")?;
            let mut out = Vec::with_capacity(nonce.len() + tag.len() + ct.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&tag);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        SymmetricAlgo::Sm4Cbc => {
            let (iv, ct) = sm4_encrypt_cbc(plaintext, key)?;
            let mut out = Vec::with_capacity(iv.len() + ct.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        SymmetricAlgo::Sm4Ecb => sm4_encrypt_ecb(plaintext, key),
    }
}

/// Decrypt wire-packaged ciphertext. Returns `Err(CryptoError::AuthenticationFailed)`
/// for AEAD tag failures.
pub fn decrypt_packaged(algo: SymmetricAlgo, data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    match algo {
        SymmetricAlgo::AesGcm => {
            if data.len() < 28 {
                return Err(CryptoError::InvalidInput(
                    "Ciphertext too short for AES-GCM".to_string(),
                ));
            }
            let (iv, tag, ct) = (&data[..12], &data[12..28], &data[28..]);
            aes_decrypt_gcm(iv, ct, tag, key, b"")?.ok_or(CryptoError::AuthenticationFailed)
        }
        SymmetricAlgo::AesCbc => {
            if data.len() < 16 {
                return Err(CryptoError::InvalidInput(
                    "Ciphertext too short for AES-CBC".to_string(),
                ));
            }
            aes_decrypt_cbc(&data[..16], &data[16..], key)
        }
        SymmetricAlgo::ChaCha20 => {
            if data.len() < 28 {
                return Err(CryptoError::InvalidInput(
                    "Ciphertext too short for ChaCha20".to_string(),
                ));
            }
            let (nonce, tag, ct) = (&data[..12], &data[12..28], &data[28..]);
            chacha20_decrypt(nonce, ct, tag, key, b"")?.ok_or(CryptoError::AuthenticationFailed)
        }
        SymmetricAlgo::Sm4Cbc => {
            if data.len() < 16 {
                return Err(CryptoError::InvalidInput(
                    "Ciphertext too short for SM4-CBC".to_string(),
                ));
            }
            sm4_decrypt_cbc(&data[..16], &data[16..], key)
        }
        SymmetricAlgo::Sm4Ecb => sm4_decrypt_ecb(data, key),
    }
}
