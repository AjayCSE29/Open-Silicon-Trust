# Hackathon Submission Draft

## Project name

Open Silicon Trust

## One-line pitch

A fail-closed Ethereum authorization architecture that keeps keys inside a Baochip Keystore and rejects unsafe host requests.

*(122 characters)*

## Project explanation

Open Silicon Trust explores a hardware-isolated authorization architecture for
an Ethereum signer running on a bare Baochip-1x / Dabao board. The board has no
display, no PIN, no recovery phrase, and no trusted transaction-confirmation
path. A host can send ERC-4527 requests over USB, but neither the host nor the
USB-facing Burner can be trusted with the Ethereum key.

The project keeps key ownership and fixed-path derivation
(`m/44'/60'/0'/0/0`) inside Keystore PID 3. A loader-provisioned, per-boot
capability is delivered in private pages to Keystore and the Burner. Signing
requests must present that capability, a Keystore-owned session, a one-time
challenge, and a counter. Keystore validates capability, challenge, expiry, and
replay state before any signing-related processing.

The implementation adds strict host-input defenses: closed ERC-4527 CBOR
schemas, duplicate/unknown/trailing-field rejection, canonical RLP transaction
decoding, and signing-hash binding across every signing-relevant transaction
field. Policy is deliberately fail-closed: Sepolia only, fixed path, empty
recipient allowlist, no aggregate budget, exactly 21,000 gas, and no calldata,
non-empty access lists, or EIP-7702.

A canonical approval-binding digest and exclusive-expiry validation are
provided for a future trusted UI, but no trusted display or authenticated
approval token exists. On-device signing is intentionally disabled:
`OPEN_SILICON_SIGNING_ENABLED` is `false`, and valid requests return `NOT_READY`
before CBOR decoding, policy evaluation, or key derivation.

The result is a careful, testable security-boundary foundation for a
hardware-isolated Ethereum signer, not a finished wallet. It makes the missing
trusted-confirmation requirement explicit instead of hiding it behind an
unsafe UI.

The competition release adds a host-only cross-layer demonstration. It executes
real signer decoding/policy/replay/Keystore API logic, converts actual results
into OST event codes, and runs the standalone event monitor against official
Baochip BIO RTL. It verifies PC0/BIO16 pulse counts and PC2/BIO18 gate bursts
and publishes logs, FST waveforms, and a SHA-256 manifest. It does not
demonstrate Keystore IPC, full Xous execution, physical hardware, or signing.

## Relevant hackathon tracks

- Embedded and hardware security.
- Hardware root of trust / secure boot.
- Ethereum wallet and transaction security.
- Open-source silicon and bare-metal systems.
- Fail-closed system design and secure input parsing.

## Baochip silicon features genuinely used

- Baochip-1x SoC and Xous operating environment.
- Hardware-derived Keystore master key and fixed BIP-32 derivation.
- Loader-provisioned per-boot capability pages.
- Signed `PNam`/`PIdn` program-identity checks.
- On-chip RO TRNG through the kernel security-entropy path.
- USB HID transport on hardware; TCP in the host emulator.
- PID-based service isolation with Keystore PID 3.

## Built during the hackathon versus pre-existing code

**Pre-existing upstream:** the Xous kernel, boot chain, HAL, Baochip platform,
USB stack, general services, and the baseline Ethereum signer/burner code.
These were not developed during the hackathon.

**Hackathon work:** capability provisioning and identity checks, Keystore
replay/challenge/approval-boundary code, Keystore API hardening, TRNG
ownership/quarantine helpers, strict CBOR/RLP decoding, lossless transaction
summaries, signing-hash coverage, the fail-closed policy crate, Burner protocol
hardening, and the host test infrastructure.

See `HACKATHON_DELTA.md` for the file-level split.

## Proposed demonstration video outline

1. Problem: AI agents need transaction authority without private-key ownership.
2. Architecture: host → Burner → Keystore PID 3 capability/challenge boundary.
3. Live validation scenarios: valid request, malformed CBOR, non-canonical RLP,
   policy rejection, challenge/replay, signing-disabled source gate.
4. BIO RTL: event-code mapping, PC0 pulse counts, PC2 gate bursts, invalid-code
   silence, sequence order, FST/log evidence.
5. Boundaries: host-orchestrated demo, BIO RTL only, no Keystore IPC, no
   physical hardware, no signing or key generation.

See `COMPETITION_VIDEO_SCRIPT.md` for the 2–3 minute timed script.

## Build and run instructions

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

## Current testing environment and hardware status

- Host tests: 103 common-signer tests, 7 Burner tests, 39 replay tests, and 33
  Keystore API tests pass.
- Keystore and Burner Dabao RISC-V target checks pass.
- The cross-layer competition demo passes 8/8 live checks against official BIO
  RTL with the pinned `bio-sim` revision.
- These are host tests, target compilation, and BIO RTL simulation — not
  physical hardware validation.
- No on-device signing has been performed; signing is intentionally disabled.
- No trusted UI or trusted human approval exists.
- No current-tree firmware/UF2 reproduction has been completed.
- The physical board was identified only through read-only discovery/audit in a
  related phase; no new firmware was flashed.

## Follow-up live demonstration availability

A host-only live demonstration is available immediately using
`python3 demo/run_demo.py`, including official BIO RTL output. A physical Dabao
demonstration is **not** available until an authorised beta/deployment signing
token, a known-good recovery image set, and a validated recovery procedure are
available. Any future hardware demonstration will be
non-signing and limited to boot, service startup, capability/challenge behaviour,
malformed-request rejection, and the `NOT_READY` fail-closed boundary.
