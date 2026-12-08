use std::io::{self, Write};
use std::process;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rand::RngCore;

use crate::crypto::asymmetric::{
    ed25519_sign, ed25519_verify, generate_ed25519_keypair, generate_rsa_keypair,
    load_ed25519_private_key_from_pem, load_ed25519_public_key_from_pem,
    load_rsa_private_key_from_pem, load_rsa_public_key_from_pem, rsa_decrypt, rsa_encrypt,
    rsa_sign, rsa_verify, serialize_ed25519_private_key, serialize_ed25519_public_key,
    serialize_rsa_private_key, serialize_rsa_public_key,
};
use crate::crypto::encoding::{from_base64, from_hex, to_base64, to_hex};
use crate::crypto::hash::{derive_key, hash_data, hmac_sign, sm3_salted_hash};
use crate::crypto::sm2::{
    generate_sm2_keypair, load_sm2_private_key_from_pem, load_sm2_public_key_from_pem, sm2_decrypt,
    sm2_encrypt, sm2_keypair_to_pem, sm2_sign, sm2_verify, Sm2Mode,
};
use crate::crypto::symmetric::{
    decrypt_packaged, encrypt_packaged, generate_aes_key, generate_sm4_key, SymmetricAlgo,
};
use crate::error::{CryptoError, Result};
use crate::utils::{
    format_bytes, prompt_password, read_file, read_text_file, resolve_input, write_file,
};

const VERSION_INFO: &str = concat!(
    "Crypto Tool ",
    env!("CARGO_PKG_VERSION"),
    "\nAuthor:   WU GUOHAI\n",
    "License:  MIT\n",
    "GitHub:   https://github.com/GitHub-hai/crypto-tool"
);

#[derive(Parser, Debug)]
#[command(
    name = "crypto-tool",
    version = VERSION_INFO,
    about = "Crypto Tool — Encrypt, decrypt, hash, and sign data (AES, SM2, SM3, SM4, RSA, Ed25519, ChaCha20)."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate and manage cryptographic keys
    Key {
        #[command(subcommand)]
        action: KeyCmd,
    },
    /// AES symmetric encryption operations
    Aes {
        #[command(subcommand)]
        action: AesCmd,
    },
    /// SM4 symmetric encryption (Chinese National Standard)
    Sm4 {
        #[command(subcommand)]
        action: Sm4Cmd,
    },
    /// ChaCha20-Poly1305 authenticated encryption
    Chacha20 {
        #[command(subcommand)]
        action: Chacha20Cmd,
    },
    /// Ed25519 digital signatures
    Ed25519 {
        #[command(subcommand)]
        action: Ed25519Cmd,
    },
    /// RSA asymmetric encryption and signatures
    Rsa {
        #[command(subcommand)]
        action: RsaCmd,
    },
    /// SM2 asymmetric encryption and signatures (Chinese National Standard)
    Sm2 {
        #[command(subcommand)]
        action: Sm2Cmd,
    },
    /// Hash and HMAC operations
    Hash {
        #[command(subcommand)]
        action: HashCmd,
    },
    /// Base64 and Hex encoding utilities
    Encode {
        #[command(subcommand)]
        action: EncodeCmd,
    },
}

#[derive(Args, Debug)]
struct InputOpts {
    /// Input file (use '-' for stdin)
    #[arg(short = 'i', long = "input")]
    input_file: Option<String>,
    /// Input text string directly
    #[arg(short = 't', long = "text")]
    text: Option<String>,
    /// Read input from stdin (also auto-detected for pipes)
    #[arg(short = 'I', long = "stdin")]
    use_stdin: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum IoFormat {
    Base64,
    Hex,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum AesModeArg {
    Cbc,
    Gcm,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum Sm4ModeArg {
    Cbc,
    Ecb,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum Sm2ModeArg {
    #[value(name = "C1C2C3", alias = "c1c2c3")]
    C1C2C3,
    #[value(name = "C1C3C2", alias = "c1c3c2")]
    C1C3C2,
}

impl From<Sm2ModeArg> for Sm2Mode {
    fn from(m: Sm2ModeArg) -> Self {
        match m {
            Sm2ModeArg::C1C2C3 => Sm2Mode::C1C2C3,
            Sm2ModeArg::C1C3C2 => Sm2Mode::C1C3C2,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum HashAlgoArg {
    Sm3,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgoArg {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Sm3 => "sm3",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum HmacAlgoArg {
    Sm3,
    Sha256,
    Sha384,
    Sha512,
}

impl HmacAlgoArg {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Sm3 => "sm3",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

#[derive(Subcommand, Debug)]
enum KeyCmd {
    /// Generate a random AES key
    GenAes {
        #[arg(short = 's', long = "size", default_value = "256")]
        size: usize,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
    },
    /// Generate an RSA key pair
    GenRsa {
        #[arg(short = 's', long = "size", default_value = "2048")]
        size: usize,
        #[arg(long = "private-out", default_value = "private.pem")]
        private_out: String,
        #[arg(long = "public-out", default_value = "public.pem")]
        public_out: String,
    },
}

#[derive(Subcommand, Debug)]
enum AesCmd {
    /// Encrypt data using AES
    Encrypt {
        #[arg(short = 'm', long = "mode", value_enum, default_value = "gcm")]
        mode: AesModeArg,
        #[arg(short = 'k', long = "key-file")]
        key_file: Option<String>,
        #[arg(long = "password")]
        password: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "format", value_enum, default_value = "base64")]
        out_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Decrypt data using AES
    Decrypt {
        #[arg(short = 'm', long = "mode", value_enum, default_value = "gcm")]
        mode: AesModeArg,
        #[arg(short = 'k', long = "key-file")]
        key_file: Option<String>,
        #[arg(long = "password")]
        password: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "input-format", value_enum, default_value = "base64")]
        in_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
}

#[derive(Subcommand, Debug)]
enum Sm4Cmd {
    /// Generate a random SM4 key (128-bit)
    GenKey {
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
    },
    /// Encrypt data using SM4
    Encrypt {
        #[arg(short = 'm', long = "mode", value_enum, default_value = "cbc")]
        mode: Sm4ModeArg,
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "format", value_enum, default_value = "base64")]
        out_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Decrypt data using SM4
    Decrypt {
        #[arg(short = 'm', long = "mode", value_enum, default_value = "cbc")]
        mode: Sm4ModeArg,
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "input-format", value_enum, default_value = "base64")]
        in_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
}

#[derive(Subcommand, Debug)]
enum Chacha20Cmd {
    /// Encrypt data using ChaCha20-Poly1305
    Encrypt {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "format", value_enum, default_value = "base64")]
        out_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Decrypt data using ChaCha20-Poly1305
    Decrypt {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "input-format", value_enum, default_value = "base64")]
        in_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
}

#[derive(Subcommand, Debug)]
enum Ed25519Cmd {
    /// Generate an Ed25519 key pair
    GenKey {
        #[arg(long = "private-out", default_value = "ed25519_private.pem")]
        private_out: String,
        #[arg(long = "public-out", default_value = "ed25519_public.pem")]
        public_out: String,
    },
    /// Sign data using Ed25519
    Sign {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Verify an Ed25519 signature
    Verify {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 's', long = "signature")]
        sig_file: String,
        #[command(flatten)]
        input: InputOpts,
    },
}

#[derive(Subcommand, Debug)]
enum RsaCmd {
    /// Encrypt data using RSA-OAEP
    Encrypt {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "format", value_enum, default_value = "base64")]
        out_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Decrypt data using RSA-OAEP
    Decrypt {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "input-format", value_enum, default_value = "base64")]
        in_fmt: IoFormat,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Sign data using RSA-PSS
    Sign {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Verify an RSA-PSS signature
    Verify {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 's', long = "signature")]
        sig_file: String,
        #[command(flatten)]
        input: InputOpts,
    },
}

#[derive(Subcommand, Debug)]
enum Sm2Cmd {
    /// Generate an SM2 key pair
    GenKey {
        #[arg(long = "private-out", default_value = "sm2_private.key")]
        private_out: String,
        #[arg(long = "public-out", default_value = "sm2_public.key")]
        public_out: String,
    },
    /// Encrypt data using SM2 public key
    Encrypt {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "format", value_enum, default_value = "base64")]
        out_fmt: IoFormat,
        #[arg(long = "cipher-mode", value_enum, default_value = "C1C2C3")]
        cipher_mode: Sm2ModeArg,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Decrypt data using SM2 private key
    Decrypt {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[arg(long = "input-format", value_enum, default_value = "base64")]
        in_fmt: IoFormat,
        #[arg(long = "cipher-mode", value_enum, default_value = "C1C2C3")]
        cipher_mode: Sm2ModeArg,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Sign data using SM2 (SM2withSM3)
    Sign {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(long = "public-key")]
        _public_key: Option<String>,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Verify an SM2 signature
    Verify {
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 's', long = "signature")]
        sig_file: String,
        #[command(flatten)]
        input: InputOpts,
    },
}

#[derive(Subcommand, Debug)]
enum HashCmd {
    /// Compute the hash digest of input data
    Digest {
        #[arg(short = 'a', long = "algorithm", value_enum, default_value = "sha256")]
        algorithm: HashAlgoArg,
        #[arg(short = 's', long = "salt")]
        salt: Option<String>,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Compute HMAC of input data
    Hmac {
        #[arg(short = 'a', long = "algorithm", value_enum, default_value = "sha256")]
        algorithm: HmacAlgoArg,
        #[arg(short = 'k', long = "key-file")]
        key_file: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
}

#[derive(Subcommand, Debug)]
enum EncodeCmd {
    /// Base64-encode input data
    B64 {
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Base64-decode input data
    B64d {
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Hex-encode input data
    Hex {
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
    /// Hex-decode input data
    Unhex {
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        #[command(flatten)]
        input: InputOpts,
    },
}

fn require_input(opts: &InputOpts) -> Result<Vec<u8>> {
    resolve_input(
        opts.input_file.as_deref(),
        opts.text.as_deref(),
        opts.use_stdin,
    )?
    .ok_or_else(|| {
        CryptoError::InvalidInput("No input provided. Use -i, -t, --stdin, or pipe data.".into())
    })
}

fn write_output(output_file: Option<&str>, data: &[u8]) -> Result<()> {
    if let Some(path) = output_file {
        write_file(path, data)?;
        println!("Output written to: {path} ({})", format_bytes(data.len()));
    } else {
        let mut stdout = io::stdout().lock();
        stdout.write_all(data)?;
        stdout.flush()?;
    }
    Ok(())
}

fn encode_fmt(data: &[u8], fmt: IoFormat) -> Vec<u8> {
    match fmt {
        IoFormat::Hex => to_hex(data).into_bytes(),
        IoFormat::Base64 => to_base64(data).into_bytes(),
    }
}

fn decode_fmt(data: &[u8], fmt: IoFormat) -> Result<Vec<u8>> {
    let s = std::str::from_utf8(data)
        .map_err(|e| CryptoError::EncodingError(format!("Input is not valid ASCII/UTF-8: {e}")))?;
    match fmt {
        IoFormat::Hex => from_hex(s),
        IoFormat::Base64 => from_base64(s),
    }
}

/// Parse CLI arguments and execute the requested subcommand.
pub fn run() {
    let cli = Cli::parse();
    if let Err(err) = dispatch(cli) {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Key { action } => match action {
            KeyCmd::GenAes { size, output } => {
                let key = generate_aes_key(size)?;
                if let Some(path) = output {
                    write_file(&path, &key)?;
                    println!("AES-{size} key written to: {path}");
                } else {
                    println!("AES-{size} key (base64): {}", to_base64(&key));
                }
            }
            KeyCmd::GenRsa {
                size,
                private_out,
                public_out,
            } => {
                let (priv_k, pub_k) = generate_rsa_keypair(size)?;
                write_file(&private_out, &serialize_rsa_private_key(&priv_k)?)?;
                write_file(&public_out, &serialize_rsa_public_key(&pub_k)?)?;
                println!("RSA-{size} key pair generated:");
                println!("  Private key: {private_out}");
                println!("  Public key:  {public_out}");
            }
        },
        Commands::Aes { action } => match action {
            AesCmd::Encrypt {
                mode,
                key_file,
                password,
                output,
                out_fmt,
                input,
            } => {
                let plaintext = require_input(&input)?;
                let (key, salt) = if password {
                    let pwd = prompt_password(true)?;
                    let mut s = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut s);
                    (derive_key(&pwd, &s, 32, 600_000), Some(s))
                } else {
                    let kf = key_file.ok_or_else(|| {
                        CryptoError::InvalidInput(
                            "Either -k/--key-file or --password is required.".into(),
                        )
                    })?;
                    (read_file(kf)?, None)
                };
                let algo = match mode {
                    AesModeArg::Gcm => SymmetricAlgo::AesGcm,
                    AesModeArg::Cbc => SymmetricAlgo::AesCbc,
                };
                let body = encrypt_packaged(algo, &plaintext, &key)?;
                let mut packaged = Vec::with_capacity(salt.map_or(0, |_| 16) + body.len());
                if let Some(s) = salt {
                    packaged.extend_from_slice(&s);
                }
                packaged.extend_from_slice(&body);
                let encoded = encode_fmt(&packaged, out_fmt);
                write_output(output.as_deref(), &encoded)?;
                if output.is_some() {
                    println!(
                        "Encrypted ({} -> {}) using {}",
                        format_bytes(plaintext.len()),
                        format_bytes(packaged.len()),
                        algo.as_str()
                    );
                }
            }
            AesCmd::Decrypt {
                mode,
                key_file,
                password,
                output,
                in_fmt,
                input,
            } => {
                let raw = require_input(&input)?;
                let data = decode_fmt(&raw, in_fmt)?;
                let (key, payload) = if password {
                    if data.len() < 16 {
                        return Err(CryptoError::InvalidInput(
                            "Ciphertext too short for password salt.".into(),
                        ));
                    }
                    let pwd = prompt_password(false)?;
                    (derive_key(&pwd, &data[..16], 32, 600_000), &data[16..])
                } else {
                    let kf = key_file.ok_or_else(|| {
                        CryptoError::InvalidInput(
                            "Either -k/--key-file or --password is required.".into(),
                        )
                    })?;
                    (read_file(kf)?, data.as_slice())
                };
                let algo = match mode {
                    AesModeArg::Gcm => SymmetricAlgo::AesGcm,
                    AesModeArg::Cbc => SymmetricAlgo::AesCbc,
                };
                let plaintext = decrypt_packaged(algo, payload, &key)?;
                write_output(output.as_deref(), &plaintext)?;
                if output.is_some() {
                    println!(
                        "Decrypted ({} -> {})",
                        format_bytes(data.len()),
                        format_bytes(plaintext.len())
                    );
                }
            }
        },
        Commands::Sm4 { action } => match action {
            Sm4Cmd::GenKey { output } => {
                let key = generate_sm4_key();
                if let Some(path) = output {
                    write_file(&path, &key)?;
                    println!("SM4 key written to: {path}");
                } else {
                    println!("SM4 key (hex): {}", to_hex(&key));
                }
            }
            Sm4Cmd::Encrypt {
                mode,
                key_file,
                output,
                out_fmt,
                input,
            } => {
                let plaintext = require_input(&input)?;
                let key = read_file(key_file)?;
                let algo = match mode {
                    Sm4ModeArg::Cbc => SymmetricAlgo::Sm4Cbc,
                    Sm4ModeArg::Ecb => SymmetricAlgo::Sm4Ecb,
                };
                let packaged = encrypt_packaged(algo, &plaintext, &key)?;
                let encoded = encode_fmt(&packaged, out_fmt);
                write_output(output.as_deref(), &encoded)?;
                if output.is_some() {
                    println!(
                        "Encrypted ({} -> {}) using {}",
                        format_bytes(plaintext.len()),
                        format_bytes(packaged.len()),
                        algo.as_str()
                    );
                }
            }
            Sm4Cmd::Decrypt {
                mode,
                key_file,
                output,
                in_fmt,
                input,
            } => {
                let raw = require_input(&input)?;
                let data = decode_fmt(&raw, in_fmt)?;
                let key = read_file(key_file)?;
                let algo = match mode {
                    Sm4ModeArg::Cbc => SymmetricAlgo::Sm4Cbc,
                    Sm4ModeArg::Ecb => SymmetricAlgo::Sm4Ecb,
                };
                let plaintext = decrypt_packaged(algo, &data, &key)?;
                write_output(output.as_deref(), &plaintext)?;
                if output.is_some() {
                    println!(
                        "Decrypted ({} -> {})",
                        format_bytes(data.len()),
                        format_bytes(plaintext.len())
                    );
                }
            }
        },
        Commands::Chacha20 { action } => match action {
            Chacha20Cmd::Encrypt {
                key_file,
                output,
                out_fmt,
                input,
            } => {
                let plaintext = require_input(&input)?;
                let key = read_file(key_file)?;
                let packaged = encrypt_packaged(SymmetricAlgo::ChaCha20, &plaintext, &key)?;
                let encoded = encode_fmt(&packaged, out_fmt);
                write_output(output.as_deref(), &encoded)?;
                if output.is_some() {
                    println!(
                        "Encrypted ({} -> {}) using ChaCha20-Poly1305",
                        format_bytes(plaintext.len()),
                        format_bytes(packaged.len())
                    );
                }
            }
            Chacha20Cmd::Decrypt {
                key_file,
                output,
                in_fmt,
                input,
            } => {
                let raw = require_input(&input)?;
                let data = decode_fmt(&raw, in_fmt)?;
                let key = read_file(key_file)?;
                let plaintext = decrypt_packaged(SymmetricAlgo::ChaCha20, &data, &key)?;
                write_output(output.as_deref(), &plaintext)?;
                if output.is_some() {
                    println!(
                        "Decrypted ({} -> {})",
                        format_bytes(data.len()),
                        format_bytes(plaintext.len())
                    );
                }
            }
        },
        Commands::Ed25519 { action } => match action {
            Ed25519Cmd::GenKey {
                private_out,
                public_out,
            } => {
                let (priv_k, pub_k) = generate_ed25519_keypair();
                write_file(&private_out, &serialize_ed25519_private_key(&priv_k)?)?;
                write_file(&public_out, &serialize_ed25519_public_key(&pub_k)?)?;
                println!("Ed25519 key pair generated:\n  Private: {private_out}\n  Public:  {public_out}");
            }
            Ed25519Cmd::Sign {
                key_file,
                output,
                input,
            } => {
                let data = require_input(&input)?;
                let sk = load_ed25519_private_key_from_pem(&read_file(key_file)?)?;
                let sig = ed25519_sign(&data, &sk);
                let out = to_base64(&sig).into_bytes();
                write_output(output.as_deref(), &out)?;
                if output.is_some() {
                    println!("Signed. Signature: {}", format_bytes(sig.len()));
                }
            }
            Ed25519Cmd::Verify {
                key_file,
                sig_file,
                input,
            } => {
                let data = require_input(&input)?;
                let pk = load_ed25519_public_key_from_pem(&read_file(key_file)?)?;
                let sig = from_base64(read_text_file(sig_file)?.trim())?;
                if ed25519_verify(&data, &sig, &pk) {
                    println!("Signature is valid.");
                } else {
                    eprintln!("Signature is INVALID.");
                    process::exit(1);
                }
            }
        },
        Commands::Rsa { action } => match action {
            RsaCmd::Encrypt {
                key_file,
                output,
                out_fmt,
                input,
            } => {
                let plaintext = require_input(&input)?;
                let pk = load_rsa_public_key_from_pem(&read_file(key_file)?)?;
                let ct = rsa_encrypt(&plaintext, &pk)?;
                let encoded = encode_fmt(&ct, out_fmt);
                write_output(output.as_deref(), &encoded)?;
                if output.is_some() {
                    println!(
                        "Encrypted ({} -> {})",
                        format_bytes(plaintext.len()),
                        format_bytes(ct.len())
                    );
                }
            }
            RsaCmd::Decrypt {
                key_file,
                output,
                in_fmt,
                input,
            } => {
                let raw = require_input(&input)?;
                let ct = decode_fmt(&raw, in_fmt)?;
                let sk = load_rsa_private_key_from_pem(&read_file(key_file)?)?;
                let pt = rsa_decrypt(&ct, &sk)?;
                write_output(output.as_deref(), &pt)?;
                if output.is_some() {
                    println!(
                        "Decrypted ({} -> {})",
                        format_bytes(ct.len()),
                        format_bytes(pt.len())
                    );
                }
            }
            RsaCmd::Sign {
                key_file,
                output,
                input,
            } => {
                let data = require_input(&input)?;
                let sk = load_rsa_private_key_from_pem(&read_file(key_file)?)?;
                let sig = rsa_sign(&data, &sk)?;
                let out = to_base64(&sig).into_bytes();
                write_output(output.as_deref(), &out)?;
                if output.is_some() {
                    println!("Signed. Signature size: {}", format_bytes(sig.len()));
                }
            }
            RsaCmd::Verify {
                key_file,
                sig_file,
                input,
            } => {
                let data = require_input(&input)?;
                let pk = load_rsa_public_key_from_pem(&read_file(key_file)?)?;
                let sig = from_base64(read_text_file(sig_file)?.trim())?;
                if rsa_verify(&data, &sig, &pk) {
                    println!("Signature is valid.");
                } else {
                    eprintln!("Signature is INVALID.");
                    process::exit(1);
                }
            }
        },
        Commands::Sm2 { action } => match action {
            Sm2Cmd::GenKey {
                private_out,
                public_out,
            } => {
                let (priv_hex, pub_hex) = generate_sm2_keypair();
                let (priv_pem, pub_pem) = sm2_keypair_to_pem(&priv_hex, &pub_hex);
                write_file(&private_out, priv_pem.as_bytes())?;
                write_file(&public_out, pub_pem.as_bytes())?;
                println!("SM2 key pair generated:\n  Private key: {private_out}\n  Public key:  {public_out}");
            }
            Sm2Cmd::Encrypt {
                key_file,
                output,
                out_fmt,
                cipher_mode,
                input,
            } => {
                let plaintext = require_input(&input)?;
                let pub_hex = load_sm2_public_key_from_pem(&read_text_file(key_file)?)?;
                let ct = sm2_encrypt(&plaintext, &pub_hex, cipher_mode.into())?;
                let encoded = encode_fmt(&ct, out_fmt);
                write_output(output.as_deref(), &encoded)?;
                if output.is_some() {
                    println!(
                        "Encrypted ({} -> {})",
                        format_bytes(plaintext.len()),
                        format_bytes(ct.len())
                    );
                }
            }
            Sm2Cmd::Decrypt {
                key_file,
                output,
                in_fmt,
                cipher_mode,
                input,
            } => {
                let raw = require_input(&input)?;
                let ct = decode_fmt(&raw, in_fmt)?;
                let priv_hex = load_sm2_private_key_from_pem(&read_text_file(key_file)?)?;
                let pt = sm2_decrypt(&ct, &priv_hex, cipher_mode.into())?;
                write_output(output.as_deref(), &pt)?;
                if output.is_some() {
                    println!(
                        "Decrypted ({} -> {})",
                        format_bytes(ct.len()),
                        format_bytes(pt.len())
                    );
                }
            }
            Sm2Cmd::Sign {
                key_file,
                _public_key: _,
                output,
                input,
            } => {
                let data = require_input(&input)?;
                let priv_hex = load_sm2_private_key_from_pem(&read_text_file(key_file)?)?;
                let sig = sm2_sign(&data, &priv_hex)?;
                write_output(output.as_deref(), sig.as_bytes())?;
                if output.is_some() {
                    println!("Signed. Signature: {} hex chars", sig.len());
                }
            }
            Sm2Cmd::Verify {
                key_file,
                sig_file,
                input,
            } => {
                let data = require_input(&input)?;
                let pub_hex = load_sm2_public_key_from_pem(&read_text_file(key_file)?)?;
                let sig = read_text_file(sig_file)?;
                if sm2_verify(&data, sig.trim(), &pub_hex)? {
                    println!("Signature is valid.");
                } else {
                    eprintln!("Signature is INVALID.");
                    process::exit(1);
                }
            }
        },
        Commands::Hash { action } => match action {
            HashCmd::Digest {
                algorithm,
                salt,
                output,
                input,
            } => {
                let data = require_input(&input)?;
                let (digest, label) = match (algorithm, salt) {
                    (HashAlgoArg::Sm3, Some(s)) => {
                        (sm3_salted_hash(&data, s.as_bytes()), "SM3+SALT".to_string())
                    }
                    (algo, _) => (
                        hash_data(&data, algo.as_str())?,
                        algo.as_str().to_ascii_uppercase(),
                    ),
                };
                if let Some(path) = output {
                    write_file(&path, digest.as_bytes())?;
                    println!("Digest written to: {path}");
                }
                println!("{label}: {digest}");
            }
            HashCmd::Hmac {
                algorithm,
                key_file,
                output,
                input,
            } => {
                let data = require_input(&input)?;
                let key = read_file(key_file)?;
                let mac = hmac_sign(&data, &key, algorithm.as_str())?;
                if let Some(path) = output {
                    write_file(&path, mac.as_bytes())?;
                    println!("HMAC written to: {path}");
                }
                println!("HMAC-{}: {mac}", algorithm.as_str().to_ascii_uppercase());
            }
        },
        Commands::Encode { action } => match action {
            EncodeCmd::B64 { output, input } => {
                let data = require_input(&input)?;
                let encoded = to_base64(&data);
                if let Some(path) = output {
                    write_file(&path, encoded.as_bytes())?;
                    println!("Encoded -> {path}");
                } else {
                    println!("{encoded}");
                }
            }
            EncodeCmd::B64d { output, input } => {
                let raw = require_input(&input)?;
                let s = std::str::from_utf8(&raw)
                    .map_err(|e| CryptoError::EncodingError(e.to_string()))?;
                let decoded = from_base64(s)?;
                write_output(output.as_deref(), &decoded)?;
            }
            EncodeCmd::Hex { output, input } => {
                let data = require_input(&input)?;
                let encoded = to_hex(&data);
                if let Some(path) = output {
                    write_file(&path, encoded.as_bytes())?;
                    println!("Hex encoded -> {path}");
                } else {
                    println!("{encoded}");
                }
            }
            EncodeCmd::Unhex { output, input } => {
                let raw = require_input(&input)?;
                let s = std::str::from_utf8(&raw)
                    .map_err(|e| CryptoError::EncodingError(e.to_string()))?;
                let decoded = from_hex(s)?;
                write_output(output.as_deref(), &decoded)?;
            }
        },
    }
    Ok(())
}
