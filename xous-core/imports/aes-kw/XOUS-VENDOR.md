# Vendored aes-kw crate

- Source: crates.io `aes-kw 0.2.1`
- Repository: `https://github.com/RustCrypto/key-wraps/`
- Upstream licenses: `LICENSE-APACHE`, `LICENSE-MIT`

Local changes are limited to feature-gated zeroization:

- optional `zeroize` dependency and Cargo feature
- internal AES-KW/KWP block temporaries are wiped on normal and error returns
- temporary output buffers produced during unwrap errors are wiped
- `unwrap_vec` / `unwrap_with_padding_vec` wipe partial plaintext on error

Key-wrap and key-unwrap outputs are unchanged.
