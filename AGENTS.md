# AGENTS — Open Silicon Trust / Dabao operating instructions

Last updated: 2026-12-11
Read `CONTEXT.md` first, then `ARCHITECTURE.md`, then the relevant source.

---

## 1. Mission and current state

Project: Open Silicon Trust, an Ethereum burner signer on a bare Dabao
(Baochip-1x / Xous). Keystore PID 3 owns the hardware-derived Ethereum key.

Current point: **Phase 2G.6 competition-release candidate (feature freeze)**.
Signing remains disabled; no physical hardware validation has been performed.
A host-only cross-layer signer/BIO RTL demonstration is integrated under
`demo/`; it is not Keystore IPC, full Xous execution, or physical hardware.

Hard rules:

- **Signing remains disabled.** `OPEN_SILICON_SIGNING_ENABLED` must remain
  `false` in `xous-core/services/keystore/src/platform/baosec/server.rs`.
- Do not implement or enable ECDSA transaction signing.
- Authorized signing requests must continue returning `NOT_READY`.
- Do not add a fallback RNG.
- Do not enable developer mode, change efuses, flash firmware, or interact with
  physical hardware.
- Do not commit, amend, reset, revert, or discard existing changes unless the
  user explicitly asks.
- Both repositories contain substantial uncommitted and untracked work. Preserve
  all of it.

---

## 2. Repository layout

Workspace root: `.` (this candidate; not a single Git repository at this level).

```text
xous-core/      branch devcon8-workshop
ethereum-app/   branch hackathon/open-silicon-trust
```

Base commits:

- xous-core: `d1d4b9bca6300468f9c1392ec8696820c2778da8`
- ethereum-app: `9a9795e3b0904d1cfceb7b0b50b982ec540d7807`

The repos must remain siblings because xous-core's Keystore uses path
dependencies into `../../../ethereum-app/common-eth-signer/...`.

Before editing, inspect:

```sh
git -C xous-core status --short --branch
git -C ethereum-app status --short --branch
git -C xous-core diff --check
git -C ethereum-app diff --check
```

Do not use `git clean`, `git reset --hard`, `git checkout -- .`, or any command
that could discard uncommitted/untracked work.

---

## 3. Security invariants to preserve

- Capability is 256-bit, per-boot, one-time, constant-time compared.
- Capability is delivered only to Keystore PID 3 and the verified detached
  Burner, in separate private pages.
- Capability pages are consumed and zeroed at startup.
- Authorization occurs before untrusted CBOR decoding.
- Challenge is Keystore-owned, one at a time, one-time, session/counter bound,
  30-second expiry, u64 overflow fail-closed.
- Replay state is RAM-only and invalidated on restart/reboot.
- Digest ledger is fixed capacity 32 with no eviction.
- Fixed derivation path: `m/44'/60'/0'/0/0`; derivation only inside Keystore.
- Recipient allowlist remains empty and fail-closed.
- No host- or Burner-controlled policy or allowlist.
- No arbitrary message/digest/path signing.
- No EIP-191, EIP-712, contract creation, EIP-7702, calldata, or unknown
  transaction formats.
- Public address lookup remains public-only.
- No secret bytes in logs; use redacted `Debug` and zeroization.
- No trusted human approval exists on bare Dabao.

---

## 4. Resolved critical blocker — PID reservation (Phase 2B.3.2)

`xous-core/kernel/src/services.rs::create_process` originally compared the
zero-based process-table index against PID values, although the assigned PID is
`idx + 1`. This left PID 3 reusable on Dabao and PID 2 (swapper) reusable on
BaoSec, while incorrectly reserving PID 4 on Bao1x.

Phase 2B.3.2 corrected the reservation to compare the actual candidate PID via
`is_reserved_pid_for(candidate_pid, bao1x, swap)`:

- PID 3 is reserved on all `bao1x` configurations (Keystore).
- `SWAPPER_PID` (2) is reserved whenever `swap` is enabled.
- PID 4 is no longer reserved.

Regression coverage: `cargo test -p xous-kernel reservation_tests` (covers both
Dabao and BaoSec feature combinations). The PID 2/PID 3 reuse paths are now
fail-closed. Do not reintroduce index-based reservation checks.

Do not claim the security entropy interface is isolated from the global TRNG:
they share the physical TRNG, `TRNG_KERNEL`, raw buffer, and health counters.
See `CONTEXT.md` section 5/6 and `ARCHITECTURE.md` section 4/11.

---

## 5. Read-first file map

Kernel/TRNG:

- `xous-core/kernel/src/platform/bao1x/rand.rs`
- `xous-core/kernel/src/syscall.rs`
- `xous-core/kernel/src/platform/bao1x/mod.rs`
- `xous-core/kernel/src/services.rs`
- `xous-core/libs/bao1x-hal/src/sce/trng.rs`
- `xous-core/libs/bao1x-hal/src/sce/trng_poll.rs`
- `xous-core/libs/bao1x-hal/src/sce/trng_owner.rs`
- `xous-core/libs/bao1x-hal/src/sce/csprng.rs`
- `xous-core/libs/bao1x-hal-tests/`
- `xous-core/libs/bao1x-api/src/lib.rs`

Loader/capability:

- `xous-core/loader/src/capability.rs`
- `xous-core/loader/src/phase2.rs`
- `xous-core/tools/src/tags/pidn.rs`
- `xous-core/loader/src/env.rs`
- `xous-core/loader/src/main.rs`
- `xous-core/loader/src/bootconfig.rs`
- `xous-core/loader/capability-tests/`

Keystore/API:

- `xous-core/libs/keystore-api/src/gen2_api.rs`
- `xous-core/services/keystore/src/platform/baosec/server.rs`
- `xous-core/services/keystore/src/platform/baosec/replay.rs`
- `xous-core/services/keystore/src/platform/baosec/entropy.rs`
- `xous-core/services/keystore/replay-tests/`

Ethereum:

- `ethereum-app/common-eth-signer/crates/policy/src/lib.rs`
- `ethereum-app/common-eth-signer/crates/core/src/request.rs`
- `ethereum-app/common-eth-signer/crates/decoding/src/`
- `ethereum-app/common-eth-signer/crates/signing/src/`
- `ethereum-app/dabao-app-eth-burner/src/main.rs`
- `ethereum-app/dabao-app-eth-burner/src/protocol.rs`
- `ethereum-app/dabao-app-eth-burner/protocol.cddl`

Top-level artifacts:

- `build-records/`
- `docs/hardware-audit/`
- `docs/source-audit/`
- `baobit.scm`

---

## 6. Validation commands

Run from the stated directory.

### xous-core

```sh
cd xous-core

cargo test -p keystore-replay-tests
cargo test -p keystore-api --features open-silicon-trust
cargo test -p loader-capability-tests
cargo test -p bao1x-hal-tests
cargo test -p xous-kernel reservation_tests
cargo test -p xous-kernel raw_trng_reservation_tests
cargo test -p xous-kernel mmio_policy_tests
cargo test -p xous-kernel memory_ownership_tests

RUSTFLAGS='-C panic=abort' cargo check -p xous-kernel \
  --target riscv32imac-unknown-none-elf --features bao1x,board-dabao

cargo check -p bao1x-hal --target riscv32imac-unknown-none-elf \
  --features kernel-dabao

cargo check -p keystore --target riscv32imac-unknown-xous-elf \
  --features board-dabao,open-silicon-trust

cargo check -p keystore --target riscv32imac-unknown-xous-elf \
  --features board-dabao,open-silicon-trust,hazardous-debug

RUSTFLAGS='-C panic=abort' cargo check -p loader \
  --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x
```

`cargo test -p loader` does not work on the host because
`xous-core/loader/build.rs` rejects non-RISC-V host targets. Use
`loader-capability-tests` for the host-testable loader logic.

### ethereum-app

```sh
cd ethereum-app/common-eth-signer
cargo test -p signer-core -p signer-policy -p signer-signing

cd ethereum-app/dabao-app-eth-burner
cargo check -p dabao-eth-burner --target riscv32imac-unknown-xous-elf \
  --features board-dabao
cargo test -p dabao-eth-burner
```

### Both repositories

```sh
git -C xous-core diff --check
git -C xous-core status --short
git -C ethereum-app diff --check
git -C ethereum-app status --short
```

No hardware tests are currently possible/authorized. Do not flash or interact
with the board.

---

## 7. Coding conventions

- Match existing crate style and module organization.
- Use `Zeroizing` or explicit volatile zeroization for secret-bearing data.
- Never log capability, session, challenge, seed, private key, or approval
  material.
- Keep redacted `Debug` implementations for capability/challenge-bearing types.
- Keep fixed-size buffers for host/untrusted input; do not allocate based on
  host-controlled lengths beyond existing bounds.
- Use existing HAL/Keystore abstractions rather than duplicating hardware
  drivers.
- Do not add new dependencies without checking `Cargo.toml`/`Cargo.lock` and the
  patch configuration.
- Do not change global kernel RNG semantics without auditing every caller.
- Keep policy fail-closed: empty allowlist, no host/Burner policy source, no
  invented spending limits/rate limits.
- Do not silently reinterpret ERC-4527 fields. `address` is the expected
  signing-key address, verified against the derived account.
- Update `CONTEXT.md` when phase status/findings change.
- Update `ARCHITECTURE.md` when design/protocol/data flow changes.
- Update `AGENTS.md` when commands or invariants change.

### Current build/format environment

- rustc/cargo: `1.99.1` (baseline build records).
- Xous app target: `riscv32imac-unknown-xous-elf`.
- Kernel target: `riscv32imac-unknown-none-elf`.
- Xous toolchain is installed separately; `cargo xtask install-toolkit` exists in
  xous-core.
- Top-level `build-records/` predates current working-tree changes.

### Known pitfalls

- Top-level workspace is not a git repo; docs there are not versioned.
- xous-core and ethereum-app must remain sibling directories.
- The response path is currently intentionally disabled; do not test “signing
  works” as a success criterion.
- The `RawTrng` kernel handler is compiled out of production kernels. ABI
  number 45 remains reserved behind the opt-in `xous-rs` `raw-trng` client
  feature; do not re-enable raw sampling for Keystore security entropy.
- After the Phase 2B.3.6 handoff, only the PID-3 security path touches the
  physical TRNG; global RNG is CSPRNG-only. Boot-time loader/global seeding and
  shared health counters remain.
- Global RNG output after handoff is pseudorandom, not fresh physical entropy.
- Late security entropy hardware failures quarantine the physical TRNG.
  Global CSPRNG availability is preserved. Raw TRNG access is runtime-checked in
  release builds; do not weaken this back to `debug_assert!`.
- Bao1x `MapMemory` explicitly denies userspace mappings overlapping the
  kernel-owned TRNG page. Do not remove that check. Temporary CSPRNG seed/next
  buffers and `SecurityWorkingState` are volatile-wiped; the internal ChaCha8Rng
  state is not fully zeroizable with the current dependency.
- Keystore/signer capability provisioning requires the signed `PIdn` name→SHA-256
  identity to match the actual tagged program at the assigned PID. Do not
  authorize on PNam names, tag order, or PID alone.
- Security entropy has a shared total `PollBudget` per request plus the existing
  per-wait cap. The current 36,000,000-read total is a structural ceiling only,
  not a hardware-calibrated production budget. Security initialization uses a
  72,000,000-read aggregate boot-only ceiling.
- Target checks require a toolchain with the RISC-V targets. If the default
  toolchain lacks them, use the baseline stable toolchain (for example
  `cargo +stable check ...`).
- Bare Dabao cannot provide trusted user confirmation.
