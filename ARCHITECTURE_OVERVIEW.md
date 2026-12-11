# Open Silicon Trust — Architecture Overview

Status: Phase 2G.6 competition-release candidate, feature freeze. Signing is disabled.
No physical hardware validation has been performed.

This overview is a navigation aid. The authoritative design reference is
`ARCHITECTURE.md`; current phase status and findings are in `CONTEXT.md`.

## 1. End-to-end flow

```text
AI agent / untrusted host
  |
  | ERC-4527 CBOR: eth-sign-request
  v
USB HID vendor interface
(or TCP in the emulator)
  |
  v
Burner process
  - framing: length (u32 BE) || type (u8) || CBOR
  - requests challenge from Keystore internally
  - forwards opaque CBOR with capability/session/challenge/counter
  - never receives hardware seed/private key
  |
  | Keystore IPC: OpenSiliconSign / OpenSiliconGetAddress / OpenSiliconGetChallenge
  v
Keystore PID 3
  - hardware-derived master key
  - fixed BIP32 path m/44'/60'/0'/0/0
  - constant-time capability authentication
  - session/challenge/counter verification
  - replay state
  - signing-enabled gate
  - [future] CBOR decode -> account check -> policy -> approval -> signing
  |
  v
Kernel security entropy path
  - PID-3-only SECURITY_ENTROPY
  - RTL on-chip RO TRNG
```

Current stop point: after a valid capability and challenge, Keystore returns
`NOT_READY` because `OPEN_SILICON_SIGNING_ENABLED` is `false`. CBOR decoding,
policy evaluation, and key derivation are not reached on that disabled path.

## 2. AI agent / untrusted host

The host or AI agent is not trusted for key handling, policy, or transaction
interpretation. It supplies:

- an ERC-4527 CBOR request;
- optionally, envelope `chain-id`, derivation path, expected address, request
  id, and origin;
- transaction bytes in `sign-data`.

The host cannot select the signing key on hardware. The fixed path is enforced
inside the signer/Keystore boundary.

## 3. USB HID transport

- Device transport: vendor-defined USB HID interface.
- Emulator transport: TCP socket.
- Framing: `length (u32 BE) || type (u8) || CBOR`.
- The transport is not a trust boundary that can authorize signing.
- HID/USB behaviour is not hardware-validated in this submission.

## 4. Burner

The Burner is the USB-facing application.

On hardware:

- holds no seed, private key, extended private key, or chain code;
- requests public address information from Keystore;
- requests a one-time challenge from Keystore;
- sends the opaque CBOR request with capability/session/challenge/counter;
- reports generic signing-unavailable statuses.

In the emulator:

- uses a host seed file (`target/eth-burner-seed.bin` or `$ETH_BURNER_SEED`);
- contains a separate native signing path that is **not** the hardware security
  path and is **not** governed by `OPEN_SILICON_SIGNING_ENABLED`;
- that native path is currently fail-closed only because the policy allowlist is
  empty.

The Burner has no screen and cannot provide trusted human confirmation.

## 5. Keystore

Keystore PID 3 is the trusted key owner.

Implemented responsibilities:

- derive the fixed Ethereum account from the hardware-derived Keystore master
  key;
- authenticate the per-boot capability with constant-time comparison;
- validate and consume Keystore-owned challenges;
- maintain RAM-only replay/session state;
- enforce the compile-time signing-disabled gate;
- validate bounded IPC envelopes before materializing CBOR;
- keep capability/challenge material out of logs and environment variables.

Not implemented in Keystore:

- approval-token authentication;
- trusted UI interaction;
- production approval-ID uniqueness and ledger reservation;
- ECDSA transaction signing.

## 6. Boot, PIdn and capability protocol

The loader is the provisioning authority.

1. The boot chain verifies the next stage.
2. The loader verifies signed kernel/detached-app images.
3. The loader parses signed `PNam` roles and `PIdn` program identities.
4. Capability provisioning requires:
   - Keystore role at PID 3;
   - exactly one detached Burner/signer role;
   - non-swap initial-program targets;
   - actual program bytes at PID 3 matching the `PIdn` Keystore identity;
   - detached signer bytes matching their `PIdn` identity.
5. The loader generates a 256-bit capability from health-checked raw TRNG words,
   conditions it with SHA-256, and rejects all-zero/repeated/failed samples.
6. Separate private pages are mapped into Keystore PID 3 and the Burner.
7. Applications consume and zero the capability page at startup.

The capability never enters environment variables or host-visible data. The
kernel `SECURITY_ENTROPY` call checks numeric PID 3, not the signed role name;
the loader PNam/PIdn check gates provisioning, not the kernel entropy syscall.

## 7. Challenge and replay protocol

- Session ID: 128 bits, generated once per Keystore startup.
- Challenge: 256 bits from the kernel security entropy path.
- Counter: monotonically increasing `u64`, no wrap.
- Expiry: 30 seconds using Keystore monotonic milliseconds.
- Only one challenge is outstanding.
- A new challenge invalidates the pending one.
- Rate limiting applies to new challenge generation.
- Clock regression or unavailability fails closed.
- Replay state is RAM-only and lost on restart.
- ApprovalLedger exists with fixed capacity and duplicate rejection, but is not
  integrated into production reservations while signing is disabled.

## 8. Transaction validation and policy

The shared `common-eth-signer` crates implement:

- strict ERC-4527 CBOR maps: duplicate, unknown, non-integer, wrong-type and
  trailing-byte inputs rejected;
- strict `crypto-keypath` schema;
- canonical RLP decoding for legacy, EIP-1559 and EIP-7702 transactions;
- signing-hash binding across all signing-relevant fields;
- a lossless `TxSummary` model for future trusted display;
- fixed-path and derived-account checks;
- Sepolia-only, native-transfer policy with an empty allowlist and no aggregate
  budget;
- exact 21,000 gas, no calldata, no non-empty access list, no EIP-7702.

Policy is intentionally fail-closed. Production allowlist and budget values are
not configured.

## 9. Approval-binding scaffold

`ApprovalBinding` and `ApprovalToken` define the fields a future trusted UI must
authenticate. The canonical 185-byte encoding binds:

- domain `OpenSiliconTrust/ApprovalToken/v1`;
- session ID, challenge, counter;
- transaction digest;
- derived account;
- policy version;
- expiry;
- unique approval ID.

`approval_binding_digest()` is SHA-256 over that exact encoding.
`validate_approval_binding()` checks fields and exclusive expiry. The token's
authentication tag is carried but not generated or verified. Approval-ID
uniqueness and ledger production integration are not implemented.

## 10. Planned trusted UI boundary (not implemented)

A future trusted UI would need:

- a dedicated signed trusted-UI service;
- a Keystore-only authenticated approval channel;
- a lossless transaction summary derived from the same decoded object as the
  signing hash;
- exact approval-digest binding and policy-version binding;
- physical confirmation input;
- a one-time approval token with expiry/cancellation;
- resistance to overlays, focus stealing, and malicious application input.

Bare Dabao has no display and only PROG/RESET buttons. Trusted human
confirmation is therefore impossible on this hardware without additional
trusted display/input capability.

## 11. What the current submission actually demonstrates

- Host-tested parsing, canonical RLP, strict CBOR, signing-hash binding, policy,
  challenge/replay, capability-envelope handling, and approval-binding digests.
- Target compilation of Keystore and Burner for the Dabao configuration.
- A host-orchestrated cross-layer demonstration using actual signer libraries
  and official BIO RTL, with live logs, FST waveforms, and SHA-256 manifest.
- Source-visible fail-closed signing gate.

It does not demonstrate on-device signing, trusted approval, physical TRNG
behaviour, PIdn boot binding, capability-page delivery, or HID transport on real
hardware.

## 12. Cross-layer competition demonstration (host-only)

`demo/` connects host-side validation to the standalone OST BIO event monitor
running against official Baochip BIO RTL:

```text
host-generated ERC-4527 request
  -> real signer decode/policy/signing-hash or replay/Keystore API helper
  -> actual result
  -> OST event code
  -> FIFO0 event input
  -> official BIO RTL simulation
  -> PC0/BIO16 pulse count + PC2/BIO18 gate
  -> live log, FST waveform, correlation, SHA-256 manifest
```

The adapter executes real shared signer code and the actual Keystore replay
source. It does not mock those checks. The valid-request scenario uses a host
test allowlist; the production policy remains empty and fail-closed. The
challenge/replay scenario uses a deterministic host entropy source with the real
`ReplayState` implementation.

Evidence distinction:

- **Live host API results:** valid request, malformed CBOR, non-canonical
  transaction, policy rejection, challenge/replay rejection.
- **Source inspection only:** Keystore signing-disabled gate.
- **Live BIO RTL checks:** event-code pulse/gate counts, invalid-code silence,
  event sequence, and final idle state.

Boundaries:

- BIO-sim models BIO RTL, not the complete Xous system.
- The adapter is host-orchestrated.
- Keystore IPC is not demonstrated.
- `signing_blocked` is source-inspection-only.
- No physical Dabao execution, hardware TRNG operation, trusted approval, or
  transaction signing is claimed.
- Ethereum signing remains disabled in the source tree.
