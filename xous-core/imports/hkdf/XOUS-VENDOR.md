# Vendored HKDF crate

- Source: crates.io `hkdf 0.12.4`
- Repository: `https://github.com/RustCrypto/KDFs/`
- Upstream licenses: `LICENSE-APACHE`, `LICENSE-MIT`

Local changes are limited to feature-gated zeroization:

- optional `zeroize` dependency and Cargo feature
- HMAC zeroization is enabled independently by consumers that need it
- `Hkdf::new` wipes the PRK that it does not return
- `expand_multi_info` wipes each `prev` block before replacement and the final
  `prev` block before returning

APIs that explicitly return the PRK keep their existing semantics. Derived
output bytes are unchanged.
