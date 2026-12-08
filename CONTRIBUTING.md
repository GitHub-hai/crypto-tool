# Contributing to Crypto Tool

Thank you for considering contributing! Here's how to get started.

## Getting Started

1. **Fork** the repository
2. **Clone** your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/crypto-tool.git
   cd crypto-tool
   ```
3. **Verify your Rust toolchain** (Edition 2021, stable):
   ```bash
   cargo build
   cargo test
   ```
4. **Create a branch** for your changes from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```

## Development

### Code Style

- Follow idiomatic Rust conventions and propagate errors via `CryptoError` (`src/error.rs`)
- Keep all cryptographic dependencies pure Rust (no OpenSSL or C/C++ build dependencies)
- Format with `rustfmt` and lint with `clippy` (zero warnings):

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
```

### Running Tests

```bash
cargo test --verbose
```

Tests are required for all new features and bug fixes.

### Commit Messages

Use conventional commits:
- `feat:` — new feature
- `fix:` — bug fix
- `docs:` — documentation
- `test:` — adding/updating tests
- `refactor:` — code restructuring
- `chore:` — maintenance

## Adding New Algorithms

1. Implement the algorithm in the appropriate module under `src/crypto/`:
   - `symmetric.rs` for symmetric ciphers (AES, SM4, ChaCha20)
   - `asymmetric.rs` for RSA / Ed25519
   - `sm2.rs` for SM2 operations
   - `hash.rs` for hash / HMAC / KDF algorithms
   - `encoding.rs` for encoding helpers
2. Add CLI subcommands in `src/cli.rs`
3. Add GUI controls in `src/gui/mod.rs` (using vector icons from `src/gui/icons.rs`)
4. Write integration tests in `tests/crypto_tests.rs`
5. Update `README.md`

## Pull Requests

1. Ensure `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` all pass
2. Update documentation if needed
3. Describe what your change does and why
4. Reference any related issues

## Security

- **Never commit real cryptographic keys or secrets**
- Use standard test vectors for algorithm tests
- Use constant-time comparison (`subtle::ConstantTimeEq`) for MAC/HMAC verification
- Report security issues privately
