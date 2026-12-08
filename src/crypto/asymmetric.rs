use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rsa::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use rsa::pss::{
    Signature as PssSignature, SigningKey as PssSigningKey, VerifyingKey as PssVerifyingKey,
};
use rsa::sha2::Sha256;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};

use crate::error::{CryptoError, Result};

// ── RSA Asymmetric Encryption & Signing ─────────────────────────────────

/// Generate an RSA key pair (`bits` >= 2048 recommended).
pub fn generate_rsa_keypair(bits: usize) -> Result<(RsaPrivateKey, RsaPublicKey)> {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, bits)
        .map_err(|e| CryptoError::KeyError(format!("RSA keygen failed: {e}")))?;
    let pub_key = RsaPublicKey::from(&priv_key);
    Ok((priv_key, pub_key))
}

/// Encrypt data using RSA-OAEP with SHA-256.
pub fn rsa_encrypt(plaintext: &[u8], public_key: &RsaPublicKey) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let padding = Oaep::new::<Sha256>();
    public_key
        .encrypt(&mut rng, padding, plaintext)
        .map_err(|e| CryptoError::EncryptionFailed(format!("RSA encrypt failed: {e}")))
}

/// Decrypt data using RSA-OAEP with SHA-256.
pub fn rsa_decrypt(ciphertext: &[u8], private_key: &RsaPrivateKey) -> Result<Vec<u8>> {
    let padding = Oaep::new::<Sha256>();
    private_key
        .decrypt(padding, ciphertext)
        .map_err(|e| CryptoError::DecryptionFailed(format!("RSA decrypt failed: {e}")))
}

/// Sign data using RSA-PSS with SHA-256.
pub fn rsa_sign(data: &[u8], private_key: &RsaPrivateKey) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let signing_key = PssSigningKey::<Sha256>::new(private_key.clone());
    let sig = signing_key.sign_with_rng(&mut rng, data);
    Ok(sig.to_bytes().to_vec())
}

/// Verify an RSA-PSS signature with SHA-256.
pub fn rsa_verify(data: &[u8], signature: &[u8], public_key: &RsaPublicKey) -> bool {
    let verifying_key = PssVerifyingKey::<Sha256>::new(public_key.clone());
    let Ok(sig) = PssSignature::try_from(signature) else {
        return false;
    };
    verifying_key.verify(data, &sig).is_ok()
}

/// Serialize RSA private key to PKCS#8 PEM bytes.
pub fn serialize_rsa_private_key(key: &RsaPrivateKey) -> Result<Vec<u8>> {
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| CryptoError::KeyError(format!("RSA private PEM encode failed: {e}")))?;
    Ok(pem.as_bytes().to_vec())
}

/// Serialize RSA public key to SPKI PEM bytes.
pub fn serialize_rsa_public_key(key: &RsaPublicKey) -> Result<Vec<u8>> {
    let pem = key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| CryptoError::KeyError(format!("RSA public PEM encode failed: {e}")))?;
    Ok(pem.as_bytes().to_vec())
}

/// Load RSA private key from PKCS#8 PEM bytes.
pub fn load_rsa_private_key_from_pem(pem_data: &[u8]) -> Result<RsaPrivateKey> {
    let pem_str = std::str::from_utf8(pem_data)
        .map_err(|e| CryptoError::KeyError(format!("Invalid UTF-8 in PEM: {e}")))?;
    RsaPrivateKey::from_pkcs8_pem(pem_str)
        .map_err(|e| CryptoError::KeyError(format!("Invalid RSA private PEM: {e}")))
}

/// Load RSA public key from SPKI PEM bytes.
pub fn load_rsa_public_key_from_pem(pem_data: &[u8]) -> Result<RsaPublicKey> {
    let pem_str = std::str::from_utf8(pem_data)
        .map_err(|e| CryptoError::KeyError(format!("Invalid UTF-8 in PEM: {e}")))?;
    RsaPublicKey::from_public_key_pem(pem_str)
        .map_err(|e| CryptoError::KeyError(format!("Invalid RSA public PEM: {e}")))
}

// ── Ed25519 Signatures ──────────────────────────────────────────────────

/// Generate an Ed25519 key pair.
pub fn generate_ed25519_keypair() -> (SigningKey, VerifyingKey) {
    let mut rng = rand::thread_rng();
    let signing = SigningKey::generate(&mut rng);
    let verifying = signing.verifying_key();
    (signing, verifying)
}

/// Sign data using Ed25519.
pub fn ed25519_sign(data: &[u8], private_key: &SigningKey) -> Vec<u8> {
    private_key.sign(data).to_bytes().to_vec()
}

/// Verify an Ed25519 signature.
pub fn ed25519_verify(data: &[u8], signature: &[u8], public_key: &VerifyingKey) -> bool {
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    public_key.verify(data, &sig).is_ok()
}

/// Serialize Ed25519 private key to PKCS#8 PEM bytes.
pub fn serialize_ed25519_private_key(key: &SigningKey) -> Result<Vec<u8>> {
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| CryptoError::KeyError(format!("Ed25519 private PEM encode failed: {e}")))?;
    Ok(pem.as_bytes().to_vec())
}

/// Serialize Ed25519 public key to SPKI PEM bytes.
pub fn serialize_ed25519_public_key(key: &VerifyingKey) -> Result<Vec<u8>> {
    let pem = key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| CryptoError::KeyError(format!("Ed25519 public PEM encode failed: {e}")))?;
    Ok(pem.as_bytes().to_vec())
}

/// Load Ed25519 private key from PKCS#8 PEM bytes.
pub fn load_ed25519_private_key_from_pem(pem_data: &[u8]) -> Result<SigningKey> {
    let pem_str = std::str::from_utf8(pem_data)
        .map_err(|e| CryptoError::KeyError(format!("Invalid UTF-8 in PEM: {e}")))?;
    SigningKey::from_pkcs8_pem(pem_str)
        .map_err(|e| CryptoError::KeyError(format!("Invalid Ed25519 private PEM: {e}")))
}

/// Load Ed25519 public key from SPKI PEM bytes.
pub fn load_ed25519_public_key_from_pem(pem_data: &[u8]) -> Result<VerifyingKey> {
    let pem_str = std::str::from_utf8(pem_data)
        .map_err(|e| CryptoError::KeyError(format!("Invalid UTF-8 in PEM: {e}")))?;
    VerifyingKey::from_public_key_pem(pem_str)
        .map_err(|e| CryptoError::KeyError(format!("Invalid Ed25519 public PEM: {e}")))
}
