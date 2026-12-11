# Open Silicon Trust

**Hardware-isolated Ethereum authorization research for bare Baochip/Dabao —
implemented as a fail-closed system with transaction signing deliberately
disabled.**

This is the Phase 2G.6 competition public-release candidate. It is not a
production wallet and it has not been validated on physical hardware.

## One-line pitch

A fail-closed Ethereum authorization architecture that keeps keys inside a
Baochip Keystore and rejects unsafe host requests.

## Problem

A bare Dabao (Baochip-1x / Xous) has no display, no PIN, no recovery phrase, and
no trusted transaction-confirmation path. A USB host can send requests to the
device, but the host and the USB-facing Burner must not be trusted with the
Ethereum key.

Open Silicon Trust explores how far a hardware-isolated authorization boundary
can be built before trusted human confirmation exists:

- keep Ethereum key derivation inside Keystore PID 3;
- bind authorization to a per-boot capability, session, challenge, counter,
  derived account, policy version, and exact decoded transaction;
- reject ambiguous CBOR and non-canonical RLP before policy or signing;
- fail closed when no trusted approval path exists.

## Architecture

```text
AI agent / untrusted host
  -> ERC-4527 CBOR
  -> USB HID (or TCP in the emulator)
  -> Burner process
       - requests a one-time challenge from Keystore
       - forwards opaque CBOR with capability/session/challenge/counter
       - never receives the hardware seed or private key
  -> Keystore PID 3
       - capability authentication
       - challenge/replay validation
       - fixed Ethereum derivation m/44'/60'/0'/0/0
       - signing-enabled gate: currently NOT_READY
       - [future] CBOR decode -> policy -> approval -> signing
  -> Kernel security entropy path + on-chip RO TRNG
```

## Security boundaries

- **Untrusted:** host, AI agent, USB transport, ERC-4527 CBOR, transaction
  metadata, Burner process on hardware.
- **Trusted:** Keystore PID 3, the hardware-derived Keystore master key, the
  loader-provisioned per-boot capability, and signed program-identity checks.
- **Hardware-dependent:** PIdn boot binding, capability-page delivery, TRNG
  ownership/quarantine, HID transport, and PID-3 runtime behaviour. These are
  not physically validated in this candidate.
- **Absent:** trusted display/input, authenticated approval token, on-device
  signing, and production policy/budget/ledger integration.

## Implemented capabilities

- Keystore-owned derivation at the fixed path `m/44'/60'/0'/0/0`.
- Per-boot 256-bit capability generation, private-page delivery, page
  consumption, and constant-time authentication.
- Signed `PNam`/`PIdn` role and program-identity checks for capability
  eligibility.
- Keystore-owned session/challenge/counter state with 30-second expiry,
  one-time consumption, rate limiting, and clock-regression fail-closed
  behaviour.
- Strict ERC-4527 CBOR: duplicate keys, unknown keys, wrong types, ambiguous
  `data-type` maps, oversized inputs, and trailing bytes are rejected.
- Canonical RLP decoding for legacy, EIP-1559, and EIP-7702 transactions.
- Signing-hash binding across every signing-relevant transaction field.
- Fail-closed policy: Sepolia only, fixed path, empty recipient allowlist, no
  aggregate budget, exactly 21,000 gas, no calldata/access list/EIP-7702.
- Canonical approval-binding digest and exclusive-expiry validation.
- Compile-time signing-disabled gate returning `NOT_READY`.

## Verification evidence

Fresh host-side results from the verified candidate snapshot:

| Suite | Result |
|---|---|
| `cargo +stable test --workspace` in `common-eth-signer` | 103 passed |
| `cargo +stable test -p dabao-eth-burner` | 7 passed |
| `cargo +stable test -p keystore-replay-tests` | 39 passed |
| `cargo +stable test -p keystore-api --features open-silicon-trust` | 33 passed |
| Keystore Dabao RISC-V target check | passed |
| Burner Dabao RISC-V target check | passed |
| `python3 demo/run_demo.py` cross-layer demo | 8/8 checks passed |

This evidence covers host implementation behaviour and target configuration. It
does **not** prove physical hardware behaviour, end-to-end on-device signing, or
trusted human approval.

## Cross-layer signer → BIO RTL demonstration

`demo/` connects actual signer validation code to the standalone OST BIO event
monitor running against the official Baochip BIO RTL simulator. The adapter uses
the real `signer-decoding`, `signer-core`, `signer-policy`,
`signer-signing::signing_hash`, Keystore replay source, and Keystore API
envelope helpers. It translates actual validation results into OST event codes
and verifies PC0/BIO16 pulse counts and PC2/BIO18 gate bursts.

Quick start:

```sh
# One-time: build the pinned official bio-sim image
git clone https://github.com/baochip/bio-sim.git /tmp/bio-sim
git -C /tmp/bio-sim checkout 7e9c9615e1c900c7ddae1c4645a87078b217abc3
BIO_SIM_SRC=/tmp/bio-sim demo/bio-sim/build-image.sh

# Run the demonstration
python3 demo/run_demo.py
```

It covers valid request, malformed CBOR, non-canonical transaction, policy
rejection, challenge/replay rejection, signing blocked, invalid event code, and
FIFO0 event sequence. `signing_blocked` is explicitly source-inspection-only.
BIO-sim models BIO RTL, not the complete Xous system; the adapter is
host-orchestrated; Keystore IPC and physical hardware are not demonstrated.

See [demo/README.md](demo/README.md) and
[demo/artifacts/correlation.md](demo/artifacts/correlation.md).

## Build and test

Prerequisites:

- Rust/Cargo 1.99.1 or compatible.
- Sibling layout:
  - `xous-core/`
  - `ethereum-app/`
- For target checks:
  - `riscv32imac-unknown-xous-elf`
  - `riscv32imac-unknown-none-elf`
- For full firmware builds: the Xous toolchain
  (`cargo xtask install-toolkit` in `xous-core`).

Host tests:

```sh
cd ethereum-app/common-eth-signer
cargo +stable test --workspace

cd ../dabao-app-eth-burner
cargo +stable test -p dabao-eth-burner

cd ../../xous-core
cargo +stable test -p keystore-replay-tests
cargo +stable test -p keystore-api --features open-silicon-trust
```

Target checks:

```sh
cd xous-core
cargo +stable check -p keystore \
  --target riscv32imac-unknown-xous-elf \
  --features board-dabao,open-silicon-trust

cd ../ethereum-app/dabao-app-eth-burner
cargo +stable check -p dabao-eth-burner \
  --target riscv32imac-unknown-xous-elf --features board-dabao
```

## Current hardware deployment status

- **On-device signing is disabled.** Keystore returns `NOT_READY` after a valid
  capability and challenge, before CBOR decoding, policy evaluation, or key
  derivation.
- No trusted display or trusted human confirmation exists on bare Dabao.
- No physical hardware validation has been performed for this candidate.
- The `demo/` cross-layer result is host-orchestrated BIO RTL evidence, not a
  physical Dabao or full-Xous demonstration.
- No current-tree firmware or UF2 reproduction has been completed.
- The hardware deployment path is blocked on an authorised beta/deployment
  signing token, a known-good recovery image set, and a validated recovery
  procedure.

The optional `dabao-emu` Burner path is a host-emulator path using a host seed
and a direct host signing path. It is not evidence of Keystore or hardware
behaviour.

## Known limitations

See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for the full list. Major items:

- trusted UI is not implemented;
- approval-token authentication is not implemented;
- approval-ID uniqueness and production ledger/budget integration are not
  implemented;
- on-device signing is intentionally disabled;
- no physical hardware validation;
- emulator signing is outside the Keystore gate and fail-closed only by the
  empty policy allowlist;
- no current firmware/UF2 reproduction.

## Documentation

- [demo/README.md](demo/README.md) — reproducible cross-layer signer/BIO RTL demo.
- [COMPETITION_VIDEO_SCRIPT.md](COMPETITION_VIDEO_SCRIPT.md) — 2–3 minute video script.
- [PROVENANCE.md](PROVENANCE.md) — release and evidence provenance.
- [SUBMISSION.md](SUBMISSION.md) — technical submission narrative.
- [DEMO_SCRIPT.md](DEMO_SCRIPT.md) — host-only demonstration.
- [ARCHITECTURE_OVERVIEW.md](ARCHITECTURE_OVERVIEW.md) — architecture and trust
  boundaries.
- [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) — complete limitations.
- [ARCHITECTURE.md](ARCHITECTURE.md) — detailed design reference.
- [CONTEXT.md](CONTEXT.md) — current phase status and findings.
- [HACKATHON_DELTA.md](HACKATHON_DELTA.md) — upstream versus hackathon changes.
- [HACKATHON_SUBMISSION_DRAFT.md](HACKATHON_SUBMISSION_DRAFT.md) — draft
  submission-form answers.

Repository-relative commands assume the candidate root unless a section says otherwise.

## License and upstream attribution

The Xous core and Ethereum app repositories are Apache-2.0 licensed. Vendored
dependencies retain their upstream Apache-2.0/MIT licenses and provenance files
under `xous-core/imports/*/XOUS-VENDOR.md`.

This project builds on the existing Xous/Baochip platform and the existing
Ethereum signer implementation. The Xous kernel, boot chain, HAL, and Baochip
platform were not developed during this hackathon. See
[HACKATHON_DELTA.md](HACKATHON_DELTA.md) for the precise split.

## Public-release key notice

This repository preserves upstream developer/test and emulator key material for
build and test fidelity. These keys are **public test material**, not
production secrets, and must never be used to protect real funds:

- `xous-core/devkey/`
- `xous-core/signing/*_ed25519_sk`
- `xous-core/emulation/renode.key`
- `xous-core/emulation/renode-keybox.bin`

The Keystore's hardware-derived Ethereum key is not present in this repository
and is never generated by these tests.

---

**Status:** Public hackathon release, feature freeze. Ethereum signing remains disabled. Trusted human approval and physical hardware validation remain outstanding.
