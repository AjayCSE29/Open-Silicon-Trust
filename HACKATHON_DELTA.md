# Hackathon Delta and Upstream Attribution

This document separates pre-existing upstream infrastructure from Open Silicon
Trust work performed during the hackathon. It is derived from the current
working-tree diffs and untracked files in the two source repositories, relative
to their documented base commits.

## Base commits

| Repository | Baseline commit | Baseline date | Upstream remote |
|---|---|---|---|
| `xous-core` | `d1d4b9bca6300468f9c1392ec8696820c2778da8` | 2026-11-03 | `https://github.com/btchip/xous-core.git` |
| `ethereum-app` | `9a9795e3b0904d1cfceb7b0b50b982ec540d7807` | 2026-11-03 | `https://github.com/btchip/ethereum-app.git` |

Both upstream repositories are Apache-2.0 licensed. This project is a fork
candidate built on top of them; it does **not** claim authorship of the Xous
kernel, boot chain, HAL, Baochip platform, or the pre-existing Ethereum signer
infrastructure.

## What is pre-existing upstream code

### Xous / Baochip infrastructure

The following are upstream components, not hackathon work:

- the Xous kernel, scheduler, IPC, memory system, and service model;
- the Baochip boot0/boot1 chain, loader framework, and signed-image mechanisms;
- the existing HAL, SVD/utralib generation, USB stack, PDDB, GAM, and general
  Xous services;
- the existing `keystore` service and its AES/keywrap functionality;
- the existing hardware/emulator targets and Renode/BIO infrastructure;
- the existing `bao1x`/Dabao board support.

### Ethereum signer baseline

The Ethereum signer already existed upstream with:

- `common-eth-signer` core request types and ERC-8213 digests;
- ERC-4527 CBOR decoding and `eth-signature` encoding;
- BIP-39/BIP-32 derivation and signing-hash implementation;
- basic display/view-model and host device flow;
- the `dabao-app-eth-burner` baseline, including its host emulator path.

The discipline of separating host, Burner, and signer code also predates the
hackathon.

## Hackathon changes

The hackathon work is the uncommitted delta on top of the two base commits.

### `xous-core` delta

Current working-tree delta relative to the base commit:

- **43 modified tracked files** (`5900 insertions`, `453 deletions` in
  `git diff --stat` at the time of preparation);
- **161 untracked files**, including required source, tests, vendored
  dependencies, and generated ignored source files that were intentionally
  preserved for build completeness.

Primary areas changed or added:

- **Loader/capability security**
  - `loader/src/capability.rs` — capability generation, role/identity checks,
    eligibility, and delivery-selection logic.
  - `loader/capability-tests/` — host conformance tests for PIdn/PNam and
    capability eligibility.
  - `loader/src/phase2.rs`, `loader/src/main.rs`, `loader/src/bootconfig.rs`,
    `loader/src/env.rs` — capability provisioning and identity gates.
  - `tools/src/tags/pidn.rs`, `tools/src/pidn_image_layout_tests.rs` — PIdn
    image tooling and layout tests.

- **Keystore/replay/approval**
  - `services/keystore/src/platform/baosec/replay.rs` — canonical approval
    binding, challenge/expiry/replay state, approval digest, ledger.
  - `services/keystore/src/platform/baosec/entropy.rs` — security entropy
    batching.
  - `services/keystore/src/platform/baosec/ipc_guard.rs` — page release guard.
  - `services/keystore/src/platform/baosec/server.rs` — capability/challenge
    flow, signing-disabled gate, bounded envelope handling.
  - `services/keystore/src/platform/baosec/store.rs` — Keystore-owned Ethereum
    account derivation.
  - `services/keystore/replay-tests/` — host replay/approval conformance tests.

- **Keystore API**
  - `libs/keystore-api/src/gen2_api.rs` — bounded sign envelope, capability
    comparison, payload extraction, status/response validation.

- **Kernel / entropy / HAL**
  - `kernel/src/platform/bao1x/rand.rs` — TRNG ownership handoff, security
    entropy path, quarantine.
  - `kernel/src/services.rs` — PID reservation correction.
  - `kernel/src/mem.rs`, `kernel/src/syscall.rs`, `kernel/src/server.rs` —
    memory ownership, TRNG mapping denial, server teardown/cancellation.
  - `libs/bao1x-hal/src/sce/{trng,trng_owner,trng_poll,csprng}.rs` — TRNG
    ownership/polling/CSPRNG helpers.
  - `libs/bao1x-hal-tests/` — host tests for ownership/quarantine/CSPRNG.

- **Vendored dependencies**
  - `imports/{aes-kw,bip32,block-buffer,crypto-zeroize-tests,digest,hkdf,hmac,sha2}/`
  - These are vendored third-party sources with license/provenance files, not
    original hackathon cryptographic implementations. See each
    `XOUS-VENDOR.md` and license files.

### `ethereum-app` delta

Current working-tree delta relative to the base commit:

- **26 modified tracked files** (`1857 insertions`, `155 deletions` in
  `git diff --stat` at the time of preparation);
- **3 untracked files**:
  - `common-eth-signer/crates/core/tests/summary.rs`
  - `common-eth-signer/crates/policy/Cargo.toml`
  - `common-eth-signer/crates/policy/src/lib.rs`

Primary areas changed or added:

- **Strict decoding and transaction summaries**
  - `common-eth-signer/crates/decoding/src/request.rs` — closed CBOR schema,
    duplicate/unknown/trailing rejection, bounded input.
  - `.../decoding/src/value.rs` — strict closed-map helper.
  - `.../decoding/src/keypath.rs` — keypath schema and optional metadata
    validation.
  - `.../decoding/src/tx.rs` — canonical RLP round-trip enforcement.
  - `.../decoding/tests/roundtrip.rs` — adversarial decoding tests.
  - `.../core/src/request.rs` — lossless `TxSummary` model and checked fee
    arithmetic.
  - `.../core/tests/summary.rs` — summary tests.

- **Signing-hash and display evidence**
  - `.../signing/tests/signing.rs` — per-field signing-hash tests for legacy,
    EIP-1559, EIP-7702, and maximum integers.
  - `.../displaying/src/view_model.rs`, `backends.rs`, and tests — full
    transaction-field rendering and exact wei formatting.

- **Fail-closed policy**
  - `common-eth-signer/crates/policy/` — new trusted policy crate with an empty
    allowlist, no aggregate budget, Sepolia-only native-transfer rules, fixed
    path, exact 21,000 gas, no calldata/access list/EIP-7702.

- **Burner**
  - `dabao-app-eth-burner/src/main.rs` — Keystore challenge/sign client,
    address query, host-emulator seed path.
  - `.../src/protocol.rs` — strict custom CBOR frames and closed request
    schema.
  - `.../protocol.cddl`, README, and host client updates.

## Test infrastructure added during the hackathon

- `xous-core/loader/capability-tests/`
- `xous-core/services/keystore/replay-tests/`
- `xous-core/libs/bao1x-hal-tests/`
- `xous-core/tools/src/pidn_image_layout_tests.rs`
- `ethereum-app/common-eth-signer/crates/core/tests/summary.rs`
- expanded adversarial CBOR/RLP tests in `decoding/tests/roundtrip.rs`
- expanded signing-hash tests in `signing/tests/signing.rs`
- expanded view-model tests in `displaying/tests/view_model.rs`
- expanded burner protocol tests
- kernel reservation/raw-TRNG/mmio/memory-ownership tests

These are host-testable harnesses for logic that would otherwise require
hardware. They do not prove hardware runtime behaviour.

## Phase 2G.6 competition demonstration

The `demo/` directory is hackathon release-integration work:

- `demo/src/main.rs` and `demo/Cargo.toml` — host adapter using the real signer
  crates, real Keystore replay source, and Keystore API helpers;
- `demo/run_demo.py` — single evidence runner for official BIO RTL simulation;
- `demo/bio/ost_event_fifo0/main.c` and `demo/bio/include/ost_events.h` —
  Open Silicon Trust BIO FIFO0 diagnostic source and event map;
- `demo/bio/include/bio.h` — upstream `baochip/bio-sim` helper header copied
  with attribution;
- `demo/bio-sim/` — pinned-revision image build helper; the simulator source is
  not vendored;
- `demo/evidence/`, `demo/artifacts/`, and `demo/bio-run/` — freshly generated
  live BIO RTL logs, FSTs, correlation, and SHA-256 manifest;
- `COMPETITION_VIDEO_SCRIPT.md` and `PROVENANCE.md` — release documentation.

The upstream BIO RTL simulator is `baochip/bio-sim` at
`7e9c9615e1c900c7ddae1c4645a87078b217abc3`, Apache-2.0. It is not claimed as
hackathon work and is not vendored in this candidate.

## Features not implemented during the hackathon

The following are explicitly not implemented or not integrated:

- trusted display/UI and trusted human confirmation;
- authenticated approval-token generation/verification;
- approval-ID uniqueness and production ledger reservation;
- production aggregate-budget configuration;
- on-device transaction signing;
- physical hardware validation;
- current-tree firmware/UF2 reproduction;
- a supported simulator for the real Keystore OSS server path.

## Attribution rules used

- Anything already present at the base commit is upstream work.
- Modified tracked files are hackathon changes layered on upstream code; the
  base implementation remains upstream work.
- Untracked required source/tests are hackathon additions unless they are
  vendored dependencies.
- Vendored dependencies are third-party code with their own licenses and
  provenance; they are not claimed as hackathon-authored cryptography.
- The four submission documents and the public README/delta/submission draft are
  hackathon documentation.

**The entire Xous kernel, boot chain, HAL, and Baochip platform were not
developed during this hackathon.** They are the foundation this project builds
on.
