use thiserror::Error;

/// Unified error type for all cryptographic, encoding, and I/O operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Invalid key size: {0}")]
    InvalidKeySize(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("Decryption failed (wrong key, corrupted data, or padding error): {0}")]
    DecryptionFailed(String),

    #[error("Authentication failed: wrong key or tampered data")]
    AuthenticationFailed,

    #[error("Key parsing or serialization error: {0}")]
    KeyError(String),

    #[error("Signature error: {0}")]
    SignatureError(String),

    #[error("Encoding error: {0}")]
    EncodingError(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
