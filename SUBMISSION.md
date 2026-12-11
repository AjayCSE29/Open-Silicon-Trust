# Open Silicon Trust — Technical Submission

Status: Phase 2G.6 competition-release candidate; feature freeze.

This document describes the current working tree. It is deliberately explicit
about what is implemented, what is host-tested, what is only target-compiled,
and what remains future work. Signing is intentionally disabled and no physical
hardware validation has been performed.

## 1. Problem statement

Open Silicon Trust is an Ethereum burner signer for a bare Dabao
(Baochip-1x / Xous) with no display, no PIN, no recovery phrase, and no trusted
transaction-confirmation path. The host and the USB-facing Burner must not be
trusted with the Ethereum key.

The problem addressed by this work is therefore not "make a normal wallet UI."
It is:

- keep Ethereum key derivation and key material inside Keystore PID 3;
- bind authorization to this boot, this session, this challenge, this account,
  and this exact decoded transaction;
- reject ambiguous or non-canonical host input before it can influence policy
  or signing;
- make the authorization path fail closed while trusted confirmation does not
  exist;
- provide testable evidence for the security boundary before enabling signing.

The current submission is a security-hardening and verification submission. It
does not claim a working on-device transaction-signing product.

## 2. Proposed architecture

```text
AI agent / untrusted host
  -> ERC-4527 CBOR sign request
  -> USB HID vendor interface (or TCP in the emulator)
  -> Burner process
       - opaque request transport
       - internal challenge request
       - no hardware seed or private key
  -> Keystore PID 3
       - capability authentication
       - session/challenge/counter validation
       - replay state
       - signing-enabled gate
       - [future] CBOR decode -> policy -> approval -> signing
  -> Kernel security entropy path + RTL RO TRNG
```

Key architectural properties:

- The loader provisions a per-boot 256-bit capability to Keystore and the
  detached Burner through private pages.
- Keystore owns the Keystore master key and derives the fixed Ethereum account
  at `m/44'/60'/0'/0/0`.
- The Burner receives only public address information and forwards signing
  requests over Keystore IPC.
- The signing path is deliberately gated by a compile-time false constant.
- Strict transaction and CBOR parsing are implemented in the shared signer
  crates and used by the Keystore path when the gate is eventually opened.
- Approval-binding scaffolding exists but authentication-token issuance and
  trusted-UI interaction are not implemented.

## 3. Security model and trust boundaries

### Untrusted

- AI agent / host application.
- USB HID or emulator TCP transport.
- ERC-4527 CBOR envelope and all host-supplied transaction metadata.
- The Burner process on hardware.
- The emulator host seed and emulator native signing path.

### Trusted

- Keystore PID 3 for key ownership and derivation.
- The Keystore-owned master key and the fixed derivation path.
- The loader-provisioned, per-boot capability.
- Signed program identity checks (`PNam` / `PIdn`) that gate capability
  provisioning.
- The compiler-enforced signing-disabled gate.

### Shared or hardware-dependent

- The physical TRNG is shared with boot-time/non-security RNG use; after the
  ownership handoff the global RNG is CSPRNG-only.
- Capability-page delivery, PIdn boot binding, TRNG health/quarantine, HID
  transport, and PID-3 runtime behaviour are hardware-dependent and have not
  been validated on a physical board.

### Absent

- Trusted display and trusted human confirmation.
- Authenticated approval-token generation/verification.
- Production recipient allowlist and aggregate-budget configuration.
- Production approval-ID uniqueness and ledger integration.

## 4. Implemented mechanisms

| Mechanism | Source evidence | Test/compile evidence | Status |
|---|---|---|---|
| Keystore-owned derivation | `xous-core/services/keystore/src/platform/baosec/store.rs::ethereum_account_public`; `ethereum-app/common-eth-signer/crates/signing/src/seed.rs::{ethereum_seed_from_master_key, ethereum_account_from_master_key, ethereum_derivation_path}` | Derivation tests in `signing/tests/signing.rs`; Keystore target check | Implemented; host-tested; target-compiled |
| Per-boot capability generation | `xous-core/loader/src/capability.rs::{generate_capability, condition_capability_with_sha256}`; `loader/src/phase2.rs` | Loader capability unit tests and `loader/capability-tests` | Implemented; host-tested; target-compiled |
| Capability delivery | `loader/src/phase2.rs` private-page mapping; `bao1x-api` capability constants; `keystore-api` capability-page consumption | `loader/capability-tests`; `keystore-api` capability tests | Implemented; host-tested; target-compiled; hardware runtime unvalidated |
| Signed program identity | `loader/src/main.rs::{pidn_entries, program_identity_matches}`; `loader/src/capability.rs` identity parsers; `tools/src/tags/pidn.rs` | `loader/capability-tests`; `tools/src/pidn_image_layout_tests.rs` | Implemented; host-tested; hardware boot unvalidated |
| Capability authentication | `keystore-api/src/gen2_api.rs::open_silicon_sign_capability_matches`; Keystore server call site | `authorization_capability_comparison`, capability-page tests | Implemented; host-tested; constant-time comparison |
| Challenge lifecycle | `keystore/.../replay.rs::{generate_session, issue_challenge, consume_challenge}` | `challenge_is_issued_with_session_and_monotonic_counter`, `challenge_is_one_time_and_expires`, `clock_regression_fails_closed_without_invalidating_pending` | Implemented; host-tested |
| Replay rejection | One-time challenge consumption; `ApprovalLedger::reserve` duplicate rejection | `wrong_session_counter_and_challenge_fail_without_consuming`, `ledger_rejects_duplicates_and_never_evicts` | Implemented; host-tested; production ledger integration disabled |
| TRNG ownership/quarantine | `kernel/src/platform/bao1x/rand.rs`; `bao1x-hal/src/sce/{trng_owner,trng_poll,csprng}.rs`; `keystore/.../entropy.rs` | HAL/kernel helper tests; raw-TRNG reservation tests | Implemented; host-tested; physical TRNG unvalidated |
| Canonical RLP | `decoding/src/tx.rs::ensure_canonical` | `reject_trailing_bytes_*`, `reject_extra_*`, `reject_non_minimal_integer_encoding` | Implemented; host-tested |
| Strict CBOR | `decoding/src/value.rs::as_closed_map`; `decoding/src/request.rs`; `decoding/src/keypath.rs`; burner `protocol.rs` | `reject_duplicate_top_level_keys`, `reject_unknown_and_non_integer_top_level_keys`, `reject_trailing_bytes_after_sign_request`, `reject_ambiguous_data_type_maps`, burner `rejects_ambiguous_custom_cbor` | Implemented; host-tested |
| Signing-hash binding | `signing/src/hashing.rs::signing_hash`; alloy canonical encoding | `signing_hash_binds_every_legacy_field`, `..._eip1559_field`, `..._eip7702_field`, `signing_hash_handles_maximum_integer_values` | Implemented; hash-tested; no signing demo |
| Fail-closed policy | `common-eth-signer/crates/policy/src/lib.rs::{TRUSTED_POLICY_CONFIG, Policy::validate}` | `trusted_policy_profile_is_fail_closed`, recipient/chain/calldata/gas/fee/access-list tests | Implemented; host-tested; production policy not configured |
| Approval-binding digest | `keystore/.../replay.rs::{encode_approval_binding, approval_binding_digest, validate_approval_binding}` | Known-answer, domain, substitution, expiry, typed-transaction tests | Implemented; host-tested; token authentication and ledger integration missing |
| Signing-disabled gate | `keystore/.../server.rs:20-21,515-516` | Keystore target check | Implemented; source-inspected; target-compiled; not runtime-tested on hardware |

## 5. Testing and verification evidence

Fresh Phase 2G.6 competition-release results:

| Suite | Result |
|---|---|
| `cargo +stable test --workspace` in `common-eth-signer` | 103 passed, 0 failed |
| `cargo +stable test -p dabao-eth-burner` | 7 passed, 0 failed |
| `cargo +stable test -p keystore-replay-tests` | 39 passed, 0 failed |
| `cargo +stable test -p keystore-api --features open-silicon-trust` | 33 passed, 0 failed |
| Keystore Dabao RISC-V target check | passed |
| Burner Dabao RISC-V target check | passed |
| `python3 demo/run_demo.py` cross-layer demo | 8/8 checks passed |
| `git diff --check` in both repositories | rc=0 |

These results establish host behaviour and target configuration. They do not
establish physical hardware behaviour, end-to-end on-device signing, or trusted
human approval.

The verified source snapshot archive is:

- the preserved verified source archive outside this candidate
- SHA-256 `c1354a83975e82d7d312fc71db52473fc483653dbcb26139da23b01ee3607f9f`

The historical archive remains external; this competition candidate includes its own release documentation and evidence.

## 6. Known limitations

See `KNOWN_LIMITATIONS.md` for the full list. The most important are:

- trusted UI and human confirmation are not implemented;
- approval-token authentication is not implemented;
- on-device signing is disabled;
- no physical hardware validation has been performed;
- the emulator native signer is outside the `OPEN_SILICON_SIGNING_ENABLED`
  gate and is currently fail-closed only by the empty policy allowlist;
- current-tree firmware/UF2 builds have not been reproduced;
- production allowlist/budget/ledger integration is not configured.

## 7. Future development roadmap

1. Build a trusted display/confirmation boundary on hardware that can support
   one.
2. Implement authenticated approval-token generation/verification and
   approval-ID uniqueness.
3. Integrate the digest ledger and aggregate-budget reservations into the
   production signing path.
4. Physically validate PIdn boot binding, capability-page delivery, TRNG
   health/quarantine, and Keystore IPC.
5. Configure a production policy from a signed, versioned, anti-rollback source.
6. Enable signing only after trusted approval, policy, ledger, budget, and
   hardware validation are complete.
7. Produce reproducible current-tree firmware and UF2 artifacts.

## 8. Claim classification

- **Implemented and host-tested:** parsing, canonical RLP, strict CBOR,
  signing-hash binding, policy, replay/challenge, capability envelope handling,
  approval-binding digest/expiry.
- **Implemented and target-compiled only:** Keystore signing-disabled gate,
  loader capability page delivery, hardware TRNG handoff, PIdn boot binding.
- **Source-inspected but not runtime-tested:** physical Keystore request flow,
  hardware capability-page consumption, HID transport, hardware TRNG health.
- **Not implemented:** trusted UI, approval-token authentication, approval-ID
  uniqueness, production ledger/budget integration, on-device signing.
- **Not claimed:** physical hardware validation, end-to-end signing success,
  production readiness.
- **Host-orchestrated demonstration:** actual signer/replay/Keystore API logic
  driving official BIO RTL; not Xous/Keystore IPC and not physical hardware.

## 9. Cross-layer competition demonstration (Phase 2G.6)

The `demo/` directory integrates a host-only cross-layer demonstration:

```text
actual signer decode/policy/replay/Keystore API helpers
  -> OST event code
  -> official Baochip BIO RTL simulator
  -> PC0/BIO16 pulses and PC2/BIO18 gate
  -> live logs, FST waveforms, correlation, SHA-256 manifest
```

The adapter executes real `signer-decoding`, `signer-core`, `signer-policy`,
`signer-signing::signing_hash`, the actual Keystore replay source, and Keystore
API envelope/capability helpers. It does not call `sign_request`, derive keys,
produce ECDSA signatures, contact Xous, use Keystore IPC, or access hardware.

The demonstration covers:

- valid structured request -> `REQUEST_RECEIVED`;
- malformed CBOR -> `VALIDATION_REJECTED`;
- non-canonical transaction -> `VALIDATION_REJECTED`;
- production fail-closed policy rejection -> `VALIDATION_REJECTED`;
- challenge/replay rejection -> `CHALLENGE_ISSUED`, `REPLAY_REJECTED`;
- signing blocked -> `SIGNING_BLOCKED` (source-inspection only);
- invalid event code -> no pulse/gate;
- FIFO0 sequence `1,2,3,4,5,9` -> ordered bursts and final idle.

The valid-request scenario uses a host test allowlist via `Policy::new`; the
production `TRUSTED_POLICY_CONFIG` remains empty and fail-closed. The
challenge/replay scenario uses a deterministic host entropy source with the real
`ReplayState` implementation. The signing-blocked gate is a private compile-time
constant in the Xous Keystore server and is not host-callable.

Evidence is under `demo/evidence/`, `demo/artifacts/`, and `demo/bio-run/`.
BIO-sim models BIO RTL, not the complete Xous system. No physical Dabao
execution, hardware TRNG operation, Keystore IPC, trusted approval, or
on-device signing is claimed.

