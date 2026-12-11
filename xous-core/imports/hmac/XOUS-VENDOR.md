# Vendored HMAC crate

- Source: crates.io `hmac 0.12.1`
- Repository: `https://github.com/RustCrypto/MACs`
- Upstream licenses: `LICENSE-APACHE`, `LICENSE-MIT`

Local changes are limited to feature-gated zeroization:

- optional `zeroize` dependency and Cargo feature
- temporary normalized-key and hashed-key buffers are wiped
- the inner digest output buffer is wiped after use
- `SimpleHmac` wipes its padded key blocks

MAC computation and output bytes are unchanged.
