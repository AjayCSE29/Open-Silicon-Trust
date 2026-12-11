# Vendored SHA-2 crate

This directory is a tracked copy of the Xous SHA-2 fork used by Keystore.

- Source: `https://github.com/betrusted-io/hashes.git`
- Branch: `sha2-v0.10.8-xous`
- Commit: `8e7051db0af8625f74e209732cb9f07436d77bf8`
- Crate version: `sha2 0.10.8`
- Upstream licenses: `LICENSE-APACHE`, `LICENSE-MIT`

The cryptographic implementation is unchanged except for feature-gated
zeroization support:

- optional `zeroize` dependency and Cargo feature
- `Sha256VarCore` implements `Zeroize`, `ZeroizeOnDrop`, and `Drop`
- the SHA-256 software compression function wipes its block/state temporaries
  when the feature is enabled

No changes are made to hash output behavior, SHA-512, or the Xous hardware
backend.

The vendored package sets `autobins = false` so standalone library tests do not
build the unrelated Xous SHA-2 service binary in `src/main.rs`.
