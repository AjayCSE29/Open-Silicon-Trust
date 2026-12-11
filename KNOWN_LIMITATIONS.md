# Open Silicon Trust — Known Limitations

Status: Phase 2G.6 competition-release candidate, feature freeze. This list is intentionally conservative.
It distinguishes missing functionality from implemented-but-unvalidated
behaviour.

## Trust and product limitations

### 1. Trusted UI is not implemented

Bare Dabao has no display, no trusted input path, no GAM/modals/graphics
services in the standard image, and only PROG/RESET buttons. There is no
Keystore-owned approval UI.

Impact: no trusted human transaction confirmation exists. The current approval
binding and display models are scaffolding for future hardware.

### 2. Approval-token authentication is not implemented

`ApprovalToken` carries a 32-byte authentication tag, but generation and
verification are not implemented. `validate_approval_binding()` validates
binding fields and expiry only.

Impact: the approval digest is not proof of human approval and cannot
authenticate a trusted UI response.

### 3. Approval-ID uniqueness and production ledger integration are missing

`ApprovalLedger` exists and rejects duplicates in host tests, but it is not
integrated into production approval reservations. Approval-ID uniqueness is not
enforced end to end.

Impact: replay protection for approvals is not complete beyond the current
challenge/session/counter and transaction-digest scaffolding.

### 4. On-device transaction signing is disabled

`OPEN_SILICON_SIGNING_ENABLED` is `false` in
`xous-core/services/keystore/src/platform/baosec/server.rs`.

A valid capability and valid challenge still return `NOT_READY` before payload
extraction, CBOR decoding, policy evaluation, or key derivation.

Impact: there is no on-device transaction-signing demonstration. The submission
is a security-hardening and verification submission, not a signing-enabled
product.

## Validation limitations

### 5. No physical hardware validation has been performed

The following are source-inspected and/or target-compiled only:

- PIdn boot-time identity binding;
- capability-page mapping and consumption on hardware;
- TRNG health, ownership handoff, and quarantine;
- HID transport;
- Keystore PID-3 runtime behaviour;
- kernel `SECURITY_ENTROPY` path.

Target compilation does not prove runtime security or hardware correctness.

### 6. The Keystore fail-closed gate is not runtime-tested

The gate is established by source inspection and target compilation:

- `server.rs:20-21` sets the compile-time false constant;
- `server.rs:515-516` returns `NOT_READY`.

There is no automated runtime test of the Keystore service gate because the
signing path is intentionally disabled.

### 7. No current-tree firmware or UF2 reproduction

`build-records/` predates the Phase 2A/2B working tree and is copied only into a
clearly marked `historical-build-records/` directory with a stale-evidence
warning. The current tree has not been rebuilt or re-hashed.

Impact: do not claim reproducible current firmware or matching UF2 hashes.

## Trust-boundary and emulator limitations

### 8. Emulator native signing is outside the Keystore gate

The emulator/non-Xous Burner path in
`ethereum-app/dabao-app-eth-burner/src/main.rs` contains a direct
`signer_signing::sign_request` path. It is not governed by
`OPEN_SILICON_SIGNING_ENABLED`.

It is currently fail-closed because `Policy::new(&[])` has an empty allowlist,
which rejects every recipient and contract creation. This is not equivalent to
a universal signing-disabled property for the whole repository.

Other signer applications in `ethereum-app` (`dc34-app-eth-signer`,
`keyos-app-eth-signer`) also contain independent signing code and are outside
the Dabao Keystore trust path.

### 9. No production policy configuration

The trusted policy profile has:

- an empty recipient allowlist;
- no aggregate budget;
- Sepolia only;
- exactly 21,000 gas;
- no calldata;
- no non-empty access list;
- no EIP-7702.

Production allowlist and budget values are a product decision and are not
configured. The empty allowlist is fail-closed but means no recipient is
currently authorized.

### 10. Shared physical TRNG and hardware-dependent entropy assumptions

Boot-time global RNG and security entropy still share the physical TRNG, raw
buffer, and health counters. After handoff the global RNG is CSPRNG-only, but
boot-time access and shared health counters remain.

The security-entropy poll budget is a structural ceiling, not a
hardware-calibrated production budget. The health threshold is a repetition
detector, not an entropy estimator.

### 11. Kernel PID-3 check is numeric, not signed-role based

The kernel `SECURITY_ENTROPY` dispatch checks numeric PID 3. The loader PNam/PIdn
check gates capability provisioning, not kernel entropy access.

Impact: the signed-role invariant is partly a loader/image invariant, not a
kernel-enforced role-name check.

## Parser and protocol limitations

### 12. CBOR schemas are closed and not canonical-CBOR-required

Duplicate keys, unknown keys, wrong types, trailing bytes, and oversized inputs
are rejected. Valid non-minimal integer encodings and valid indefinite-length
CBOR are not required to be re-encoded canonically.

The shared sign-request decoder has a 64 KiB defensive bound; Keystore's IPC
envelope is stricter at 2048 bytes.

Impact: future ERC-4527 extensions may require schema updates. Strict
re-encoding is not currently enforced for CBOR.

### 13. Some protocol and policy paths remain unimplemented

- EIP-7702 is decoded but policy-rejected.
- Calldata, non-empty access lists, contract creation, and non-21,000 gas are
  policy-rejected.
- EIP-191/EIP-712 message signing is not enabled through the Keystore path.
- The production signing path does not exist.

## Submission and packaging limitations

### 14. The source submission is a working-tree snapshot, not a Git-HEAD archive

Both repositories remain at their base commits with extensive modified and
untracked files. A tracked-files-only or Git-HEAD archive would omit the
implementation.

The verified source archive is:

- the preserved verified source archive outside this candidate
- SHA-256 `c1354a83975e82d7d312fc71db52473fc483653dbcb26139da23b01ee3607f9f`

The historical archive remains external; this competition candidate includes
its own release documentation and evidence.

### 15. Local emulator seed must never be packaged

`ethereum-app/dabao-app-eth-burner/target/eth-burner-seed.bin` and
`$ETH_BURNER_SEED` are local emulator secrets. They are excluded from the
submission archive.

### 16. Cross-layer demonstration is host-orchestrated and BIO-RTL only

The `demo/` competition demonstration executes actual signer validation code,
the actual Keystore replay source, and Keystore API envelope helpers on the
host. It then drives the standalone OST event monitor through the official
Baochip BIO RTL simulator.

It does not demonstrate:

- Xous or Keystore runtime execution;
- Keystore IPC;
- the complete Xous system;
- hardware TRNG operation;
- physical Dabao boot or execution;
- physical approval or transaction signing.

The `signing_blocked` scenario is source-inspection-only: the Keystore gate is a
private compile-time constant and is not host-callable. The valid-request
scenario uses a host test allowlist; the production trusted policy remains empty
and fail-closed. The challenge/replay scenario uses a deterministic host entropy
source with the real replay state machine.

BIO-sim logs and FST waveforms are host-generated evidence for the BIO RTL, not
physical-pad measurements. The pinned official BIO-sim image must carry the
matching revision label; an unlabeled or different image is rejected.

## Summary classification

- **Implemented and host-tested:** strict CBOR/RLP decoding, signing-hash
  binding, policy, challenge/replay, capability-envelope checks, approval
  binding digest/expiry.
- **Implemented, target-compiled, not hardware-validated:** loader capability
  pages, PIdn boot binding, TRNG handoff/quarantine, Keystore disabled gate,
  HID path.
- **Not implemented:** trusted UI, approval-token authentication, production
  ledger/budget integration, on-device signing.
- **Host-orchestrated demonstration:** actual signer/replay/Keystore API logic
  driving official BIO RTL; not Xous/Keystore IPC and not physical hardware.
- **Not claimed:** physical hardware validation, end-to-end on-device signing,
  production readiness.
