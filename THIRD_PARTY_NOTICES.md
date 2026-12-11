# Third-Party Notices and Upstream Attribution

This public-release candidate preserves upstream license files and vendored
dependency provenance. Nothing in this file changes the upstream licenses.

## Primary upstream repositories

| Component | Upstream | License |
|---|---|---|
| Xous core, boot chain, HAL, services | `https://github.com/btchip/xous-core.git` | Apache-2.0 (`xous-core/LICENSE`) |
| Ethereum app, common signer, Burner | `https://github.com/btchip/ethereum-app.git` | Apache-2.0 (`ethereum-app/LICENSE`) |

These upstream projects provide the vast majority of the platform code. See
`HACKATHON_DELTA.md` for the precise hackathon delta.

## Vendored Rust dependencies

The following vendored crates retain their upstream license files and
`XOUS-VENDOR.md` provenance records:

- `xous-core/imports/aes-kw/`
- `xous-core/imports/bip32/`
- `xous-core/imports/block-buffer/`
- `xous-core/imports/crypto-zeroize-tests/`
- `xous-core/imports/digest/`
- `xous-core/imports/getrandom/`
- `xous-core/imports/hkdf/`
- `xous-core/imports/hmac/`
- `xous-core/imports/riscv-0.5.6/`
- `xous-core/imports/sha2/`

Most vendored cryptographic crates are dual-licensed Apache-2.0/MIT. Consult
each crate's `LICENSE-*`, `Cargo.toml.orig`, `README.md`, and `XOUS-VENDOR.md`
for exact terms and provenance.

## Boot/verification components

License files are preserved for:

- `xous-core/bao1x-boot/curve25519-dalek-bao1x/LICENSE`
- `xous-core/bao1x-boot/ed25519-dalek-bao1x/LICENSE`
- `xous-core/bao1x-boot/ed25519-dalek-compat/LICENSE`
- `xous-core/bao1x-boot/slh-dsa-bao1x/LICENSE-APACHE`
- `xous-core/bao1x-boot/slh-dsa-bao1x/LICENSE-MIT`
- `xous-core/loader/curve25519-dalek-loader/LICENSE`
- `xous-core/loader/ed25519-dalek-loader/LICENSE`

## Emulation and other components

- `xous-core/emulation/LICENSE`
- `xous-core/tools/updater/LICENSE`
- `xous-core/loader/LICENSE`

## Public test/emulator key material

The repository preserves upstream public developer/test and emulator key
fixtures for build/test fidelity. These are not production secrets:

- `xous-core/devkey/`
- `xous-core/signing/*_ed25519_sk`
- `xous-core/emulation/renode.key`
- `xous-core/emulation/renode-keybox.bin`

Do not use these keys to protect real funds or deploy production firmware.

## Project documentation

The hackathon documentation added in this candidate is provided under the same
Apache-2.0 terms as the underlying project, unless a file states otherwise.

## BIO RTL simulator and OST BIO component

The cross-layer demonstration uses the official upstream simulator:

| Component | Upstream | Revision | License |
|---|---|---|---|
| Baochip BIO RTL simulator | `https://github.com/baochip/bio-sim.git` | `7e9c9615e1c900c7ddae1c4645a87078b217abc3` | Apache-2.0 |

The simulator repository and RTL are **not vendored** in this candidate. The
demonstration builds a pinned container image from an official checkout and
checks the image's `org.opencontainers.image.revision` label before running it.

The following files are included:

- `demo/bio/include/bio.h` — upstream `bio-sim` helper header, copied with
  attribution; upstream Apache-2.0 terms apply.
- `demo/bio/LICENSE.bio-sim` — upstream `bio-sim` license text.
- `demo/bio/ost_event_fifo0/main.c` — Open Silicon Trust FIFO0 diagnostic source.
- `demo/bio/include/ost_events.h` — Open Silicon Trust event mapping and timing.
- `demo/src/main.rs`, `demo/run_demo.py`, and supporting demo scripts — Open
  Silicon Trust release-integration work.

These Open Silicon Trust demo/BIO additions are provided under the repository's
root Apache-2.0 `LICENSE`, unless a file states otherwise. No new vendored Rust
dependencies are introduced by the demo; it uses the existing signer workspace
and crates.io dependencies already represented in the Rust lockfile.
