# Vendored digest crate

- Source: crates.io `digest 0.10.7`
- Repository: `https://github.com/RustCrypto/traits`
- Upstream licenses: `LICENSE-APACHE`, `LICENSE-MIT`

Local changes are limited to feature-gated zeroization:

- optional `zeroize` dependency and Cargo feature
- the `zeroize` feature forwards to `block-buffer/zeroize`
- `CtVariableCoreWrapper::finalize_fixed_core` wipes its full-size temporary
  output after truncation

Digest trait behavior and output bytes are unchanged.
