# Vendored block-buffer crate

- Source: crates.io `block-buffer 0.10.4`
- Repository: `https://github.com/RustCrypto/utils`
- Upstream licenses: `LICENSE-APACHE`, `LICENSE-MIT`

Local changes are limited to feature-gated zeroization:

- optional `zeroize` dependency and Cargo feature
- `BlockBuffer` implements `Zeroize`, `ZeroizeOnDrop`, and `Drop`

Block-splitting and buffering behavior is unchanged.
