# Open Silicon Trust — Demonstration Script

Target duration: 2–3 minutes for the competition cross-layer demo; 5–7 minutes
for the extended host-only suite.

This demonstration is host-only. It does not access hardware, flash firmware,
generate keys, or produce a transaction signature. It demonstrates parsing,
policy, replay/challenge, capability-envelope, and hash-binding behaviour. The
Keystore fail-closed gate is shown by source inspection, not by an on-device
runtime test.

## Competition cross-layer demo (2–3 minutes)

For the timed competition video, use
[COMPETITION_VIDEO_SCRIPT.md](COMPETITION_VIDEO_SCRIPT.md). The central live
command is:

```sh
# One-time: build the pinned official bio-sim image
git clone https://github.com/baochip/bio-sim.git /tmp/bio-sim
git -C /tmp/bio-sim checkout 7e9c9615e1c900c7ddae1c4645a87078b217abc3
BIO_SIM_SRC=/tmp/bio-sim demo/bio-sim/build-image.sh

python3 demo/run_demo.py
```

Expected: the runner prints the actual host validation result for each scenario,
the OST event code, PC0 pulse count, PC2 gate count, and FST filename. It writes
fresh evidence under `demo/evidence/` and `demo/artifacts/`.

Say explicitly: this is host-orchestrated validation using actual signer
libraries and official BIO RTL. It is not Xous/Keystore IPC, not physical
hardware, and not signing. `signing_blocked` is source-inspection-only.

The sections below are the extended host-only walkthrough.

## Prerequisites

- Workspace layout:
  - `xous-core`
  - `ethereum-app`
- Rust/Cargo 1.99.1 or compatible.
- For optional target checks:
  - `riscv32imac-unknown-xous-elf`
  - `riscv32imac-unknown-none-elf`
- Warm the build cache once before the timed demo, for example:

```sh
cd ethereum-app/common-eth-signer
cargo +stable test --workspace --no-run

cd xous-core
cargo +stable test -p keystore-replay-tests --no-run
cargo +stable test -p keystore-api --features open-silicon-trust --no-run
```

Do not run emulator or on-device `sign-*` commands. They are not working signing
demos for this submission.

---

## 1. Structured sign-request generation (about 30 seconds)

```sh
cd ethereum-app/common-eth-signer
cargo +stable run -q --example make_request -p device
```

Expected:

- A hex-encoded ERC-4527 CBOR request is printed.
- No signature is produced.

Talking point: the host produces an untrusted request; the Keystore is the
future device-side authority for decoding and policy.

---

## 2. Malformed CBOR and non-canonical transaction rejection (about 60 seconds)

```sh
cd ethereum-app/common-eth-signer
cargo +stable test -p signer-decoding
```

Expected:

- 4 unit tests and 26 roundtrip tests pass.
- `test result: ok` for each test binary.

Highlighted runtime-tested cases:

- `reject_duplicate_top_level_keys`
- `reject_unknown_and_non_integer_top_level_keys`
- `reject_trailing_bytes_after_sign_request`
- `reject_ambiguous_data_type_maps`
- `reject_invalid_keypath_schemas`
- `reject_invalid_top_level_field_types`
- `reject_trailing_bytes_after_legacy_tx`
- `reject_trailing_bytes_after_eip1559_tx`
- `reject_extra_legacy_rlp_field`
- `reject_extra_eip1559_rlp_field`
- `reject_non_minimal_integer_encoding`

Talking point: duplicate keys, unknown keys, wrong types, trailing bytes,
ambiguous `data-type` maps, and non-canonical RLP are rejected before they can
influence authorization.

---

## 3. Signing-hash binding without producing a signature (about 45 seconds)

```sh
cd ethereum-app/common-eth-signer
cargo +stable test -p signer-signing signing_hash_binds
cargo +stable test -p signer-signing signing_hash_handles_maximum_integer_values
```

Expected:

- Three `signing_hash_binds_*` tests pass.
- The maximum-integer hash test passes.

Runtime-tested cases:

- `signing_hash_binds_every_legacy_field`
- `signing_hash_binds_every_eip1559_field`
- `signing_hash_binds_every_eip7702_field`
- `signing_hash_handles_maximum_integer_values`

Talking point: changing nonce, chain id, recipient, value, gas, fee parameters,
calldata, access-list entries, or authorization-list fields changes the signing
hash. No signature is requested or created by these tests.

---

## 4. Policy rejection (about 45 seconds)

```sh
cd ethereum-app/common-eth-signer
cargo +stable test -p signer-policy
```

Expected:

- 23 tests pass.

Runtime-tested cases include:

- wrong chain;
- recipient not allowlisted;
- contract creation;
- calldata;
- transfer and fee limits;
- unapproved derivation path;
- nonstandard gas limit;
- non-empty access list;
- priority fee above max fee;
- fail-closed trusted policy and unconfigured aggregate budget.

Talking point: the production policy is intentionally empty and fail-closed.
No recipient is currently authorized.

---

## 5. Challenge lifecycle, expiry and replay rejection (about 60 seconds)

```sh
cd xous-core
cargo +stable test -p keystore-replay-tests
```

Expected:

- 39 tests pass.

Runtime-tested cases include:

- `challenge_is_issued_with_session_and_monotonic_counter`
- `challenge_is_one_time_and_expires`
- `clock_regression_fails_closed_without_invalidating_pending`
- `wrong_session_counter_and_challenge_fail_without_consuming`
- `restart_drops_challenge_state`
- `rate_limits_new_generation_without_entropy_or_counter_change`
- `ledger_rejects_duplicates_and_never_evicts`
- approval-binding canonical encoding, domain separation, substitution and
  exclusive-expiry tests.

Talking point: the challenge is Keystore-owned, one at a time, one-time,
session/counter-bound, and expires after 30 seconds. A restart drops replay
state. Duplicate approval digests are rejected by the test ledger.

---

## 6. Capability and sign-envelope validation (about 45 seconds)

```sh
cd xous-core
cargo +stable test -p keystore-api --features open-silicon-trust
```

Expected:

- 33 tests pass.

Runtime-tested cases include:

- `authorization_capability_comparison`
- `extracts_authorization_capability`
- `capability_page_read_clears_slot`
- `all_zero_capability_page_is_rejected`
- `request_debug_redacts_capability`
- `rejects_oversized_declared_request`
- `rejects_wrong_request_version`
- `checked_envelope_separates_metadata_from_payload`

Talking point: the signing envelope is bounded and validated; capability
material is redacted from Debug output and consumed from its page.

---

## 7. Burner protocol strictness (about 30 seconds)

```sh
cd ethereum-app/dabao-app-eth-burner
cargo +stable test -p dabao-eth-burner
```

Expected:

- 7 tests pass.

Runtime-tested cases include:

- `frames_round_trip`
- `decodes_requests`
- `rejects_ambiguous_custom_cbor`
- HID report reassembly tests;
- emulator seed lifecycle test;
- fixed-path rejection test.

Talking point: the custom burner CBOR request is a closed schema and rejects
duplicate, unknown, non-integer and trailing-field inputs.

---

## 8. Fail-closed Keystore gate — source-inspected (about 30 seconds)

```sh
cd xous-core
sed -n '20,21p;515,516p' services/keystore/src/platform/baosec/server.rs
```

Expected output includes:

```rust
const OPEN_SILICON_SIGNING_ENABLED: bool = false;
const _: () = assert!(!OPEN_SILICON_SIGNING_ENABLED);
```

and the gate:

```rust
Ok(()) if !OPEN_SILICON_SIGNING_ENABLED => {
    Some(open_silicon_sign_status::NOT_READY)
}
```

Talking point — clearly distinguish:

- **Runtime-tested:** the host suites above.
- **Source-inspected:** the Keystore gate and hardware request lifecycle.
- **Target-compiled:** optional Keystore/Burner RISC-V checks.
- **Not demonstrated:** on-device signing, trusted human approval, or physical
  hardware validation.

The Keystore returns `NOT_READY` after a valid capability and challenge, before
payload extraction, CBOR decoding, policy evaluation, or key derivation. No
signature is produced.

---

## 9. Optional target checks (about 60–90 seconds warm)

```sh
cd xous-core
cargo +stable check -p keystore --target riscv32imac-unknown-xous-elf \
  --features board-dabao,open-silicon-trust

cd ethereum-app/dabao-app-eth-burner
cargo +stable check -p dabao-eth-burner \
  --target riscv32imac-unknown-xous-elf --features board-dabao
```

Expected: both commands finish successfully.

Say explicitly: target compilation and typing do not prove runtime security or
hardware behaviour.

---

## Demo closing statement

This demonstration shows:

- strict host-request rejection;
- deterministic transaction and signing-hash binding;
- fail-closed policy;
- Keystore challenge/replay and approval-binding behaviour;
- capability-envelope validation;
- a deliberate, source-visible signing-disabled gate.

It does not show hardware signing, trusted UI confirmation, or an end-to-end
on-device transaction signature, because those are not implemented or not
validated in this submission.
