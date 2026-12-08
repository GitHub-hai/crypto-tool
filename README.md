# Crypto Tool — 加解密工具箱 (Rust)

A fast, pure-Rust desktop GUI & CLI cryptography utility supporting **AES**, **SM2**, **SM3**, **SM4**, **RSA**, **Ed25519**, **ChaCha20-Poly1305**, **SHA**, **MD5**, **HMAC**, **PBKDF2**, and **Base64/Hex** encoding.

## Features

- **Single Native Binary**: Launches the desktop GUI when run without arguments; executes CLI subcommands when arguments are provided.
- **Pure-Rust Cryptography**: Zero OpenSSL / C runtime dependencies.
  - **Symmetric**: `AES-GCM` (128/256), `AES-CBC` (128/192/256), `SM4-CBC`, `SM4-ECB`, `ChaCha20-Poly1305`, plus PBKDF2-HMAC-SHA256 password mode and line-by-line encryption/decryption.
  - **Asymmetric & Signatures**: `RSA-2048` (OAEP-SHA256 / PSS-SHA256), `SM2` (`C1C2C3` & `C1C3C2`, `SM2withSM3` signatures, armored PEM), `Ed25519`.
  - **Hash & HMAC**: `SM3`, `SM3+SALT` (`SM3(salt + data)`), `SHA-1/256/384/512`, `MD5`, `HMAC-SM3`, `HMAC-SHA256/384/512`.
  - **Encoding**: URL-safe Base64 and lowercase Hex.
- **Modern UI (UI/UX Pro Max)**: Built with `eframe`/`egui` using a Dark Mode (OLED) palette with Light Mode toggle, vector icons, CJK font support, byte/line counters, and inline status feedback.

## Build & Install

```bash
# Build release binary
cargo build --release

# Install locally
cargo install --path .
```

## Usage

### Desktop GUI

Run without arguments:

```bash
crypto-tool
```

### CLI Examples

```bash
# Compute SM3 / SM3+SALT digest
crypto-tool hash digest -a sm3 -t "abc"
crypto-tool hash digest -a sm3 -s "mysalt" -t "mydata"

# Generate SM4 key and encrypt/decrypt
crypto-tool sm4 gen-key -o sm4.key
crypto-tool sm4 encrypt -m cbc -k sm4.key -t "Hello SM4"

# Generate SM2 keypair, encrypt, and sign
crypto-tool sm2 gen-key
crypto-tool sm2 encrypt -k sm2_public.key --cipher-mode C1C2C3 -t "Hello SM2"
crypto-tool sm2 sign -k sm2_private.key -t "Message" -o sig.txt
crypto-tool sm2 verify -k sm2_public.key -s sig.txt -t "Message"

# Base64 / Hex encoding
crypto-tool encode b64 -t "hello"
crypto-tool encode hex -t "hello"
```

## License

MIT — see [LICENSE](LICENSE).
