# AGENTS.md — `crypto-tool` Development & Agent Guide

This file provides repository context, architectural invariants, and build/test workflows for human contributors and AI coding agents working on `crypto-tool`.

## 1. Project Overview & Entrypoint

- **Language & Stack**: 100% pure Rust (Edition 2021), zero OpenSSL / C runtime dependencies.
- **Unified Single Binary** (`crypto-tool`):
  - **No arguments** (`args.len() <= 1`): launches the `eframe`/`egui` desktop GUI.
  - **With subcommands**: runs the `clap` CLI.
  - **Windows subsystem behavior** (`src/main.rs`): Release builds use `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` so double-clicking the `.exe` opens the GUI directly without a console window; CLI mode calls `AttachConsole(ATTACH_PARENT_PROCESS)` on Windows to attach to the parent terminal.

## 2. Repository Layout

```text
crypto-tool/
├── Cargo.toml                  # Package manifest (v0.4.0), pure-Rust dependencies
├── Cargo.lock                  # Locked dependency graph
├── src/
│   ├── main.rs                 # Unified GUI/CLI dispatcher + Windows AttachConsole
│   ├── lib.rs                  # Public crate root & VERSION
│   ├── error.rs                # CryptoError enum (thiserror)
│   ├── utils.rs                # File I/O, stdin/pipe resolution, clipboard, password prompt
│   ├── cli.rs                  # clap subcommands (key, aes, sm4, chacha20, ed25519, rsa, sm2, hash, encode)
│   ├── crypto/
│   │   ├── mod.rs
│   │   ├── encoding.rs         # URL-safe Base64 & lowercase Hex helpers
│   │   ├── hash.rs             # SM3, SM3+SALT, MD5, SHA-1/256/384/512, HMAC, PBKDF2
│   │   ├── symmetric.rs        # AES-GCM/CBC, SM4-CBC/ECB, ChaCha20-Poly1305 & wire packaging
│   │   ├── asymmetric.rs       # RSA-2048 (OAEP/PSS) & Ed25519 + PKCS#8/SPKI PEM
│   │   └── sm2.rs              # SM2 (C1C2C3/C1C3C2), SM2withSM3 sign/verify, armored PEM
│   └── gui/
│       ├── mod.rs              # CryptoApp (Symmetric, Asymmetric, Hash & HMAC, Encode tabs)
│       ├── theme.rs            # UI/UX Pro Max Dark Mode (OLED) & Light Mode palettes
│       └── icons.rs            # Pure vector icons drawn via egui::Painter
├── tests/
│   └── crypto_tests.rs         # Integration tests (crypto vectors, roundtrips, PEM, tampering)
└── .github/workflows/
    ├── test.yml                # CI: rustfmt, clippy (-D warnings), cargo test (Win/Linux/macOS)
    └── release.yml             # Release: cargo build --release on v* tags
```

## 3. Cryptographic & Wire-Format Invariants

Do **not** break backward compatibility with existing ciphertexts, keys, or digests:

- **Symmetric wire packaging** (`src/crypto/symmetric.rs`):
  - `AES-GCM`: `iv(12) || tag(16) || ciphertext`
  - `AES-CBC`: `iv(16) || ciphertext` (PKCS#7)
  - `ChaCha20-Poly1305`: `nonce(12) || tag(16) || ciphertext`
  - `SM4-CBC`: `iv(16) || ciphertext` (PKCS#7)
  - `SM4-ECB`: `ciphertext` (PKCS#7)
  - **Password mode**: prepends `salt(16)` and derives a 32-byte key via PBKDF2-HMAC-SHA256 (`600_000` iterations).
- **SM3 & SM3+SALT** (`src/crypto/hash.rs`):
  - `sm3_salted_hash(data, salt)` computes `SM3(salt || data)` (or `SM3(data)` when `salt` is empty), matching Java `NationalSecret3`.
- **SM2** (`src/crypto/sm2.rs`):
  - Supports both `C1C2C3` and `C1C3C2`.
  - Uses `DEFAULT_DIST_ID = "1234567812345678"` for `SM2withSM3` signatures (`128`-char lowercase hex `r||s`).
  - Armored PEM uses `-----BEGIN SM2 PRIVATE KEY-----` (64-char hex) and `-----BEGIN SM2 PUBLIC KEY-----` (`04` + 128-char hex).
- **Encoding** (`src/crypto/encoding.rs`):
  - `to_base64` outputs URL-safe Base64 with padding (`URL_SAFE`); `from_base64` accepts URL-safe or standard Base64, padded or unpadded.
  - `to_hex` outputs lowercase hex; `from_hex` ignores ASCII whitespace and is case-insensitive.
- **Dependency Alignment**: Keep `rand = "0.8"` aligned with `rsa 0.9` and `ed25519-dalek 2` (`rand_core 0.6`). Do not introduce OpenSSL or C/C++ build dependencies.

## 4. UI / UX Conventions (`src/gui/`)

- Follow the **UI/UX Pro Max** Dark Mode (OLED) design system (`#0F172A` canvas, `#1B2336` cards, `#22C55E` accent CTA, `#F8FAFC` foreground, `#94A3B8` muted text) with the Light Mode toggle.
- Draw all UI icons as crisp vectors in `src/gui/icons.rs` (`egui::Painter`); **never** use emojis as structural UI icons.
- Preserve system CJK font loading (`setup_fonts` in `src/gui/mod.rs`) so Chinese labels and text render cleanly across Windows, macOS, and Linux.
- Report errors and verification results inline in the bottom status bar rather than spawning blocking popups.

## 5. Build, Test & Release Commands

```bash
# Format & lint (must pass with zero warnings)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Run all tests
cargo test

# Build release binary
cargo build --release
```

### Releasing a New Version
CI (`.github/workflows/release.yml`) automatically builds Windows, Linux, and macOS binaries and publishes a GitHub Release when a `v*` tag (e.g., `v0.4.0`) is pushed. Ensure `Cargo.toml` `version` matches the tag before tagging.

## 6. Security Guardrails

- Never commit real keys, ciphertexts, signatures, or credentials (`*.key`, `*.pem`, `*.enc`, `*.sig`, `secrets/`, `.env*` are gitignored).
- Always use constant-time comparison (`subtle::ConstantTimeEq`) for MAC/HMAC verification.
- Never silently swallow cryptographic or I/O errors; propagate via `CryptoError` and surface clear messages to the CLI stderr or GUI status bar.
