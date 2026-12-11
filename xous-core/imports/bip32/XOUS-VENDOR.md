# Vendored bip32 crate

- Source: crates.io `bip32 0.5.3`
- Repository: `https://github.com/iqlusioninc/crates/`
- Upstream licenses: `LICENSE-APACHE`, `LICENSE-MIT`

Local changes are limited to feature-gated zeroization of BIP32 secret
intermediates:

- HMAC-SHA512 output buffers in root initialization and child tweak derivation
- child tweak bytes after use
- extended private-key chain codes on drop
- extended-key chain codes on drop

The `zeroize` feature is included in default features so consumers using the
normal default feature set get the hardening. Derivation output and BIP32
vectors are unchanged.
