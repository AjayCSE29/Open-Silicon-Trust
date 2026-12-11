# Open Silicon Trust — 2–3 minute competition video script

Format: screen recording with terminal, repository tree, and evidence files.
Total target: 2:40. Do not claim physical hardware, Keystore IPC, or signing.

---

## 0:00–0:25 — Problem

**On screen:** Open Silicon Trust README, then a short text card.

**Narration:**

“Autonomous AI agents increasingly need to request transactions, but giving them
private keys is unacceptable. Open Silicon Trust asks a narrower question: can a
bare Baochip/Dabao device keep the Ethereum key inside a hardware Keystore,
validate an untrusted request, and fail closed when trusted human approval does
not exist?”

**Text card:**

- AI agent / untrusted host
- No private-key ownership
- Hardware-isolated authorization boundary
- Signing deliberately disabled

---

## 0:25–0:50 — Architecture

**On screen:** `ARCHITECTURE_OVERVIEW.md`, architecture diagram.

**Narration:**

“The host sends an ERC-4527 CBOR request through a USB-facing Burner. The Burner
holds no seed or private key. Keystore PID 3 owns the hardware-derived key,
authenticates a per-boot capability, and validates session, challenge, counter,
expiry, and replay state. The signing gate is currently false, so valid requests
return `NOT_READY` before CBOR decoding, policy, or signing.”

**On screen highlight:**

- Keystore PID 3 owns key material
- Capability + challenge + replay state
- Strict CBOR and canonical RLP
- Signing remains disabled

---

## 0:50–1:35 — Live transaction-validation scenarios

**On screen:** repository root, then run:

```sh
python3 demo/run_demo.py
```

**Narration:**

“This is the live host adapter. It uses the actual signer libraries, the real
Keystore replay source, and real Keystore API envelope helpers. It does not mock
those checks.”

Show the runner table. Highlight:

- valid request → `REQUEST_RECEIVED`
- malformed CBOR → `VALIDATION_REJECTED`
- non-canonical RLP → `VALIDATION_REJECTED`
- policy rejection → `VALIDATION_REJECTED`
- challenge/replay → `CHALLENGE_ISSUED`, then `REPLAY_REJECTED`
- signing blocked → `SIGNING_BLOCKED`

**Narration:**

“The valid request is accepted by a host test allowlist; the production policy
remains empty and fail-closed. The signing-blocked case is source inspection
only: the Keystore gate is a private compile-time constant, not a host-callable
runtime API.”

---

## 1:35–2:15 — BIO-sim output patterns and waveform verification

**On screen:** `demo/EXPECTED_EVENTS.md`, then `demo/artifacts/correlation.md`,
then a live bio-sim log and an FST waveform.

**Narration:**

“Each validation result becomes an OST event code. The official BIO RTL
simulator runs the existing FIFO0 event monitor. PC0/BIO16 emits one pulse per
event-code count; PC2/BIO18 gates the burst. We verify the exact pulse count,
gate count, invalid-code silence, event order, and final idle state.”

Show:

```text
1 → 1 pulse
2 → 2 pulses
3 → 3 pulses
4 → 4 pulses
5 → 5 pulses
9 → no pulses
```

Show the sequence check:

```text
1, 2, 3, 4, 5, 9 → 15 pulses, 5 gates, final idle
```

**Narration:**

“The runner also checks that the simulator image is the pinned official revision
`7e9c961…`; a wrong or unlabeled image fails clearly. BIO-sim models the BIO RTL,
not the complete Xous system.”

---

## 2:15–2:40 — Security boundaries and remaining limitations

**On screen:** `KNOWN_LIMITATIONS.md` and `PROVENANCE.md`.

**Narration:**

“What this proves is host-orchestrated validation using actual signer code and
official BIO RTL. What it does not prove is Keystore IPC, full Xous execution,
hardware TRNG behavior, physical Dabao boot, trusted human approval, or
transaction signing. Ethereum signing remains disabled. The next step is
authorized hardware bring-up and a trusted confirmation path — not turning on
signing prematurely.”

**Final card:**

- Real signer validation
- Real Keystore replay state
- Official BIO RTL
- Host-only demonstration
- Signing disabled
- No physical hardware claimed

---

## Pre-recording checklist

```sh
# One-time: build the pinned official BIO-sim image
git clone https://github.com/baochip/bio-sim.git /tmp/bio-sim
git -C /tmp/bio-sim checkout 7e9c9615e1c900c7ddae1c4645a87078b217abc3
BIO_SIM_SRC=/tmp/bio-sim demo/bio-sim/build-image.sh

# Warm the Rust build
cargo build --release --manifest-path demo/Cargo.toml

# Rehearse
python3 demo/run_demo.py
```

Do not show or claim physical hardware, serial commands, firmware updates,
Keystore IPC, key generation, or ECDSA signing.
