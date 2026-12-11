# ARCHITECTURE — Open Silicon Trust / Dabao

Last updated: 2026-12-11
See `CONTEXT.md` for current phase status and findings. See `AGENTS.md` for
operating rules and validation commands.

---

## 1. System overview

Open Silicon Trust is an Ethereum burner signer for a bare Dabao
(Baochip-1x SoC, Xous). The design goal is that the Ethereum key never enters the
Burner process or the host: Keystore derives and owns the key material.

```text
Host / AI agent
   |
   | USB HID vendor interface (or TCP in the emulator)
   v
Burner process (dabao-app-eth-burner)
   |
   | Keystore IPC; capability authenticated; challenge/replay state in Keystore
   v
Keystore PID 3
   |-- hardware-derived master key
   |-- fixed Ethereum BIP32 derivation m/44'/60'/0'/0/0
   |-- policy validation (empty allowlist, Sepolia only)
   |-- replay state, challenge state, digest ledger
   |-- signing gate: currently disabled, returns NOT_READY
   v
Kernel security entropy path (PID 3 only) + RTL RO TRNG
```

Bare Dabao has no display and no trusted input. The only buttons are PROG and
RESET. Trusted human transaction confirmation is not possible on this hardware.

---

## 2. Boot chain and signed-role trust

1. boot0 verifies boot1; boot1 verifies the loader/baremetal or updater stage.
2. The loader verifies the kernel image and detached-app image using the Bao1x
   signature blocks.
3. The loader parses the signed `PNam` role table and the signed `PIdn`
   program-identity table.
4. Capability provisioning requires:
   - exactly one `keystore` role at PID 3;
   - exactly one `eth-burner` / `dabao-eth-burner` detached-app role;
   - the Keystore and signer to be non-swap initial programs;
   - the actual tagged program at PID 3 to match the `PIdn` `keystore`
     name→length/SHA-256 identity;
   - the detached signer program to match its `PIdn` identity.
5. The loader generates a 256-bit capability using the health-checked raw TRNG
   and maps separate one-time capability pages into Keystore PID 3 and the
   Burner.
6. Applications consume and zero their capability pages at startup. The
   capability never enters environment variables or host-visible data.

`PIdn` v1 payload layout: `u32 version` followed by repeated records of
`{u32 name_len, UTF-8 name, zero pad to 4 bytes, u32 length, sha256[32]}`. The
image tools hash the unpadded MiniELF program stream and record its exact
length; the loader reads exactly that many bytes at
`base_addr + MiniElf.load_offset` and hashes them with SHA-256. Generator load
offsets use the same alignment sequence as the data writer, including main
images without `MREx` and detached-app images.

Challenge issuance coalesces an unexpired outstanding challenge and enforces a
1-second minimum interval for new challenge generation. Rate-limit rejection
does not consume security entropy, advance the challenge counter, or replace a
valid pending challenge. Keystore clock failures or regressions fail closed.
Rate-limited challenge responses use `RATE_LIMITED` with `retry_after_ms`.

Keystore releases pages transferred by `Message::Move` through a release-on-drop
guard; the release runs once on normal scope exit and future early returns.
Borrowed and mutable-borrowed pages continue to be returned by the kernel reply
path. Signing requests are parsed in two stages so capability authentication
precedes CBOR payload allocation; the payload is only materialized on the
signing-enabled path. Kernel server queues are bounded at 128 entries but have
no per-process quota or fairness. Ticktimer IPC remains blocking with no timeout;
bounded timing is blocked on kernel IPC-timeout or monotonic-time support.

Process termination now invokes `Server::destroy_for_termination` for servers
owned by the exiting process. This handles queued messages and already-delivered
`WaitingReturn*` records, returns live senders' borrowed pages, wakes live
blocked senders with `ServerNotFound`, and releases or forgets terminated
senders' mappings before process memory is released. Shutdown uses the same
termination-safe teardown.

Sender termination also cancels its still-queued or delivered messages:
queued messages become typed `Cancelled` queue entries that the kernel skips
internally, memory-bearing entries are unmapped/forgotten first, and delivered
waiting records become `WaitingCancelled`. Cancellation is never delivered to
application servers as a synthetic scalar request. The server consumes
cancellation records without replying or waking the terminated sender.

`release_all_memory_for_process` converts physical addresses to the terminating
process's virtual mapping before calling `page_is_lent`; `page_is_lent` operates
on virtual addresses. Mapping ambiguity or conversion failure is treated as
lent (fail closed) so an aliased page is not freed. Missing mappings are treated
as not lent. ARM baremetal still uses its direct lent check because only the
RISC-V mapping exposes `phys_to_virt`; an arch-specific reverse mapping remains
future work.

Cancelled queue entries retain their queue slot until the server skips them or
the server is destroyed. This bounds metadata retention by the existing queue
capacity and avoids unsafe ring-buffer compaction that could invalidate
waiting-return indices.

Important: the kernel `SECURITY_ENTROPY` dispatch checks numeric PID 3 only. It
does not verify the signed Keystore role name. The loader PNam validation gates
capability provisioning, not kernel entropy access.

---

## 3. Capability provisioning

- Capability length: 32 bytes (256 bits).
- Generation: raw TRNG words, coarse health/repetition checks, SHA-256
  conditioning, all-zero rejection, fresh per boot.
- Delivery: one private physical page per target process, mapped at a fixed
  user VA; a non-secret env marker tells the app a page is present.
- Consumption: the app reads 32 bytes, immediately volatile-zeroes the page,
  and retains only `Zeroizing<[u8; 32]>`.
- Comparison: constant-time in Keystore.
- Persistence: none; RAM only; invalidated by reboot.

Capability ordering in the Keystore sign path:

1. validate checked IPC bounds/envelope;
2. authenticate capability constant-time;
3. validate and consume the one-time challenge;
4. check the compile-time signing-enabled constant;
5. if disabled, return `NOT_READY` before CBOR decode/policy/key derivation.

---

## 4. TRNG architecture

### 4.1 Hardware/HAL

`xous-core/libs/bao1x-hal/src/sce/trng.rs`:

- `setup_raw_generation()` configures raw mode:
  - `SFR_CRSRC`, `SFR_CRANA`, `SFR_PP = PARITY_FILTER_EN`, `SFR_OPT`;
  - writing `SFR_PP` clears any prior health-test enablement.
- RTL health test:
  - `SFR_PP` bit 2 = health-test enable;
  - `SFR_PP[11:6]` = repetition threshold;
  - error occurs after `threshold + 1` consecutive identical digitalized bits;
  - `SFR_SR[27:16]` = cumulative error count;
  - `SFR_FR` bit 2 = sticky overflow/error flag.
- The health test observes the stream; it does not gate/alter data.
- `get_raw()` uses an unbounded `BUFREADY` busy-wait.
- `get_raw_bounded(max_polls)` uses the same raw buffer but a bounded wait.
- `discard_raw_buffer()` clears the HAL raw buffer.

### 4.2 Loader capability path

- The loader enables the RTL health test after `setup_raw_generation`.
- It collects bounded raw words and applies:
  - bounded polling;
  - all-zero rejection;
  - repeated-word rejection;
  - SHA-256 conditioning with a domain separator;
  - raw/intermediate wiping.
- Loader health-test state is not automatically inherited by later processes.

### 4.3 Kernel global RNG

`xous-core/kernel/src/platform/bao1x/rand.rs`:

- `TRNG_KERNEL: Option<Trng>` is the single kernel-owned hardware TRNG object.
- `LOCAL_RNG_STATE: [AtomicU32; 8]` is the global ChaCha-derived state.
- `get_u32()` dispatches on the kernel-owned `TRNG_OWNER` state:
  - `KernelSeed`: mixes eight raw words per output via the private
    `get_raw_u32()` bootstrap mixer; errors panic via `expect`; no health-test
    check in this bootstrap path.
  - `SecurityInit`/`SecurityOnly`/`Quarantined`: expands `LOCAL_RNG_STATE`
    through ChaCha8 only and does not touch hardware.
- `create_server_id()` in the kernel uses four `get_u32()` calls.
- After the Phase 2B.3.6 handoff, `CreateServerId` advances only the global
  CSPRNG. Boot-time global/loader access can still consume raw TRNG and advance
  shared health counters. `RawTrng` is compiled out of production kernels
  (Phase 2B.3.4).

### 4.4 Kernel security entropy path

`kernel/src/platform/bao1x/rand.rs`:

- `SECURITY_RNG_STATE: [AtomicU32; 8]` — separate ChaCha state.
- `SECURITY_RNG_READY: AtomicBool` — set only by initialization.
- `TRNG_OWNER` — `KernelSeed` -> `SecurityInit` -> `SecurityOnly` or
  `Quarantined`; irreversible per boot.
- `SECURITY_LAST_OUTPUT` — consecutive-output repetition check.
- `SECURITY_HEALTHTEST_LEN = 31`.
- `SECURITY_MAX_POLLS = 1_000_000` per raw-word wait.

Initialization sequence:

1. `setup_raw_generation(256)` (health disabled).
2. Seed global kernel state and run the existing 64 global mixing calls.
3. `discard_raw_buffer()`.
4. Enable RTL health test and verify readback.
5. Require sticky error clear and error count zero.
6. Seed the separate security state with eight `security_next_word()` calls.
7. Set security-ready only if all steps succeed.

Each security output:

- checks health test enabled;
- checks sticky flag clear;
- requires baseline error count zero;
- reads eight raw words with bounded polling;
- checks health after each raw word;
- rejects all-zero or duplicate raw words;
- mixes with the separate ChaCha state;
- rejects zero or repeated output;
- rechecks health;
- wipes temporary seed/raw buffers.

Polling and state:
- One `PollBudget` is created per `security_entropy_words()` request and passed
  through every raw-word retrieval, refill wait, and guardband wait.
- Security initialization uses one aggregate boot-only `PollBudget` of
  72,000,000 status reads, with the existing 1,000,000-per-wait cap.
- The existing 1,000,000-per-wait cap remains at runtime; the current total
  structural ceiling is 36,000,000 status reads. These are explicit accounting
  bounds, not hardware-calibrated production budgets.
- Late security operation failures after the `SecurityOnly` precondition
  transition irreversibly to `Quarantined`: readiness is cleared, committed
  security state is zeroed, the security-owned software raw buffer is cleared,
  and the global CSPRNG is left untouched.
- `get_raw_u32()` runtime-checks `KernelSeed` ownership in release builds;
  security bounded raw access runtime-checks `SecurityInit`/`SecurityOnly` at
  the lowest practical kernel boundary. Authorization/precondition rejections
  do not quarantine the hardware.
- Bao1x `MapMemory` explicitly rejects any userspace mapping range overlapping
  the kernel-owned TRNG page, independent of page-ownership bookkeeping.
- The TRNG range policy and memory-ownership transitions have pure host tests;
  physical MMIO isolation still requires target and hardware validation.
- Temporary CSPRNG seed/next buffers and `SecurityWorkingState` are
  volatile-wiped. The temporary `ChaCha8Rng` internal state is not fully
  zeroizable with the current dependency.
- `SECURITY_RNG_STATE` and `SECURITY_LAST_OUTPUT` are read into a temporary
  working state and committed only after the whole request succeeds. A failed
  request discards the working state and does not clear the shared
  `TRNG_KERNEL.raw` buffer.

Kernel exposure:

- `PlatformCallAbi::SecurityEntropy = 4`;
- available through `SysCall::PlatformSpecific`;
- kernel dispatch requires the current PID to be 3 and `TRNG_OWNER` to be
  `SecurityOnly`;
- returns four conditioned 32-bit words via `Scalar5`;
- no user pointer/output buffer;
- error mapping:
  - not ready -> `UseBeforeInit`;
  - timeout -> `Timeout`;
  - health/sticky -> `HardwareError`;
  - repeated output -> `SecurityError`;
  - non-PID-3 -> `AccessDenied`.

### 4.5 Shared-hardware reality

```text
Physical RO TRNG / FIFO
   -> kernel TRNG_KERNEL { raw[16], health regs }
        +--> KernelSeed: global get_u32 / create_server_id
        |      -> raw mixing -> LOCAL_RNG_STATE
        +--> SecurityInit/SecurityOnly/Quarantined:
        |      global get_u32 / create_server_id
        |      -> ChaCha8 expansion of LOCAL_RNG_STATE (no hardware)
        +--> SecurityOnly: security_entropy_words (PID 3)
               -> bounded raw reads -> SECURITY_RNG_STATE
```

Phase 2B.3.6 transfers post-boot ownership: after handoff only the PID-3
security path accesses hardware, and global `get_u32` is CSPRNG-only. Boot-time
loader/global seeding and security initialization still share the raw buffer and
health counters before the handoff. Serialization relies on the kernel
single-core/interrupt-disabled execution model; no explicit TRNG lock exists.
See `CONTEXT.md` and Phase 2B.3.1 findings for remaining boot-time risks.

On BaoSec, this security path uses the kernel on-chip RO TRNG only and does not
use the supplemental external avalanche TRNG from
`services/bao1x-hal-service/src/trng/baosec.rs`.

---

## 5. Keystore replay/challenge protocol

### 5.1 Opcodes

- `OpenSiliconSign = 2048`
- `OpenSiliconGetAddress = 2049`
- `OpenSiliconGetChallenge = 2050`
- Kernel platform call: `SECURITY_ENTROPY = 4`

### 5.2 Challenge flow

1. Burner calls `OpenSiliconGetChallenge` with its capability.
2. Keystore verifies the capability constant-time.
3. Keystore issues:
   - 128-bit session ID (generated once at Keystore startup);
   - 256-bit challenge from the kernel security entropy path;
   - monotonically increasing `u64` counter;
   - 30-second expiry using the Keystore ticktimer.
4. Only one challenge is outstanding. A successful new challenge invalidates
   and zeroizes the previous one.
5. Counter exhaustion fails closed at `u64::MAX`; no wrap.
6. Replay state is RAM-only and per boot.

### 5.3 Signing envelope v2

`OpenSiliconSignRequest` contains:

- version;
- request length;
- 32-byte capability;
- 16-byte session ID;
- 32-byte challenge;
- `u64` counter;
- bounded CBOR payload (max 2048 bytes).

Keystore validates capability -> challenge/session/counter/expiry -> consumes
challenge -> checks signing-enabled gate. While disabled, no CBOR decode, no
policy, no key derivation, no signature.

Status values include `NOT_AUTHORIZED`, `CHALLENGE_REQUIRED`,
`CHALLENGE_EXPIRED`, `REPLAY_REJECTED`, `NOT_READY`, `POLICY_REJECTED`,
`ADDRESS_MISMATCH`, `USER_REJECTED`, `APPROVAL_TIMEOUT`,
`APPROVAL_UNAVAILABLE`, `BUDGET_EXCEEDED`, `SIGNING_FAILED`, `INTERNAL_ERROR`.

---

## 6. Approval digest and replay ledger

`services/keystore/src/platform/baosec/replay.rs`:

- `ApprovalLedger`:
  - fixed 32 entries;
  - no eviction;
  - duplicate rejection;
  - capacity exhaustion rejection;
  - digest storage zeroized on drop.
- Ledger is instantiated in `ReplayContext` but **unused for production
  reservations** while signing is disabled.
- Intended future rule: reserve only after policy, address binding, and trusted
  approval succeed, immediately before signing. A later signing failure keeps
  the digest consumed for the boot.

`approval_digest()` binds:

- domain `OpenSiliconTrust/TxApproval/v1`;
- Keystore session ID;
- transaction type;
- chain ID/presence;
- fixed derivation path;
- actual derived account address;
- canonical signing hash (`signer_signing::signing_hash`);
- policy version.

`ApprovalBinding`/`ApprovalToken` scaffolding additionally binds the challenge,
counter, transaction digest, account, policy version, expiry, and unique ID
through `approval_binding_digest()`. The digest is SHA-256 over the exact
185-byte canonical preimage produced by `encode_approval_binding()`:

| Offset | Length | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 33 | domain | `OpenSiliconTrust/ApprovalToken/v1` |
| 33 | 16 | session ID | bytes |
| 49 | 32 | challenge | bytes |
| 81 | 8 | counter | `u64` little-endian |
| 89 | 32 | transaction digest | bytes |
| 121 | 20 | account | bytes |
| 141 | 4 | policy version | `u32` little-endian |
| 145 | 8 | expiry | `u64` little-endian |
| 153 | 32 | unique approval ID | bytes |

The encoding uses fixed widths and explicit field order, so it is unambiguous
and independent of struct layout, padding, and host architecture. The domain is
a fixed protocol constant and is never host-supplied.

`validate_approval_binding()` checks those fields against the current Keystore
context, but it does not authenticate the token or consume an approval ID.
Approval expiry is exclusive: a binding is invalid once
`now_ms >= expires_at_ms`. The caller must use Keystore monotonic time, reject
clock regression, and recheck expiry immediately before any future signing
operation after trusted UI interaction. The token carries an authentication
tag, but trusted-UI tag generation and verification are not implemented.

`approval_digest()` rejects any derivation path other than the fixed Ethereum
path before hashing, eliminating variable-path ambiguity from the canonical
approval digest.

`request_matches_account()` requires the fixed path and compares the optional
ERC-4527 `address` field against the derived account address.

Transaction decoders now require the supplied `sign-data` to be the canonical
re-encoding of the decoded object. Trailing bytes, extra RLP fields and
non-minimal integer encodings are rejected, so the decoded transaction is the
only interpretation of the input.

The CBOR `eth-sign-request` layer uses closed schemas: top-level keys 1-7 and
`crypto-keypath` keys 1-3. Duplicate keys, unknown or non-integer keys, and
trailing bytes after the top-level CBOR value are rejected. The `data-type`
map form must have exactly one integer-valued entry keyed by integer `1` or text
`"type"`. The shared decoder rejects inputs above 64 KiB before parsing;
Keystore's existing 2048-byte IPC envelope bound remains stricter. The custom
burner request also uses a closed two-key schema and rejects trailing bytes.

`TxSummary` is the future trusted-display data model. Unlike the older
`TxDisplay` projection, it retains every signing-relevant field: transaction
type, chain-id presence, nonce, recipient/contract creation, value, gas limit,
legacy gas price, EIP-1559/7702 fee caps, checked maximum total fee, full access
list, full calldata with ERC-8213 digest, and full EIP-7702 authorization list.
The host-side view model now renders these fields, but no trusted UI exists yet.

---

## 7. Transaction policy

`ethereum-app/common-eth-signer/crates/policy/src/lib.rs` enforces:

- Sepolia chain ID `11155111`;
- native ETH transfer only;
- fixed derivation path `m/44'/60'/0'/0/0`;
- recipient allowlist required;
- value cap 0.01 ETH;
- maximum total fee cap 0.001 ETH;
- exactly 21,000 gas;
- legacy requires EIP-155 replay protection;
- EIP-1559 requires empty access list and priority fee <= max fee;
- calldata rejected;
- contract creation rejected;
- EIP-7702 rejected;
- EIP-191 / EIP-712 / arbitrary messages and unknown formats rejected.

Current trust state:

- Keystore uses `Policy::from_config(TRUSTED_POLICY_CONFIG)`; the trusted profile
  has an empty allowlist. The emulator burner uses `Policy::new(&[])`.
- Empty allowlist is fail-closed: every recipient is rejected.
- `PolicyConfig` default is empty allowlist, no aggregate budget.
- `TRUSTED_POLICY_CONFIG` is a compile-time fail-closed profile with the empty
  allowlist, no aggregate budget, and `POLICY_VERSION`.
- `Policy::from_config` exposes the configured allowlist and version; Keystore's
  disabled signing branch references the trusted profile rather than an ad-hoc
  empty list.
- `AggregateBudget` and `BudgetLimits` are implemented and tested but not
  configured in production.
- No host- or Burner-controlled policy exists.
- A static allowlist compiled into signed firmware is the recommended initial
  trusted policy source. Any dynamic policy must be independently
  authenticated, versioned, and anti-rollback protected.

Wire decoding is in `common-eth-signer/crates/decoding`; typed request types and
signing hashes are in `common-eth-signer/crates/core` and `.../signing`.

---

## 8. Burner

`ethereum-app/dabao-app-eth-burner`:

- Device transport: USB HID vendor interface (`usb-bao1x/generic-hid`) or TCP in
  the emulator.
- Framing: `length (u32 BE) || type (u8) || CBOR`; max 65536.
- Host protocol: see `protocol.cddl`.
- Device Burner:
  - treats the host request as opaque;
  - requests a challenge from Keystore internally;
  - sends `OpenSiliconSignRequest` v2 with capability/session/challenge/counter;
  - never exposes session/challenge/capability to the host or logs them;
  - currently receives `NOT_READY` and reports generic signing-unavailable;
  - has no local signing fallback.
- Emulator:
  - uses a host seed file `target/eth-burner-seed.bin` or `$ETH_BURNER_SEED`;
  - test-only native signing path exists; it is not the hardware security path;
  - that native path is not governed by `OPEN_SILICON_SIGNING_ENABLED` and is
    currently fail-closed only because the policy allowlist is empty. Do not
    cite it as evidence of hardware signing.

The Burner has no screen and cannot provide trusted approval. Its local policy
use in the emulator is not authoritative for hardware.

---

## 9. Trusted confirmation

Current bare Dabao:

- no display;
- no trusted input path;
- no GAM/modals/graphics services in the standard Dabao image;
- no Keystore-owned UI;
- only PROG/RESET buttons.

Therefore trusted human confirmation cannot be implemented on this hardware.
Burner UI/confirmation, host display, GAM/modals tokens, and ordinary
application modals are not authenticated transaction-approval mechanisms.

Future display-capable design requirements:

- dedicated signed trusted UI service;
- Keystore-only authenticated approval channel;
- exact transaction digest binding;
- display of recipient, amount, chain, maximum fee, account;
- trusted physical confirmation input;
- one-time approval token;
- timeout/cancellation;
- resistance to UI overlays, focus stealing, and malicious application input.

Until then, signing must remain disabled.

---

## 10. Failure/restart semantics

- Capability missing/wrong -> `NOT_AUTHORIZED`.
- Challenge missing/wrong/expired/consumed -> challenge/replay status; no
  signing.
- Keystore restart -> capability page consumed/zeroed; no new capability; no
  signing until reboot.
- Burner restart -> its capability page is zeroed; no new capability until
  reboot.
- Replay state is RAM-only and lost on restart; old session/challenge counters
  are invalid.
- Session entropy failure -> `ReplayContext` is not created; challenge issuance
  fails closed.
- No fallback RNG.
- Failed challenge issuance does not return old challenge bytes; a previously
  pending challenge may remain valid until expiry (documented nuance).
- `NOT_READY` is returned before CBOR decode/policy/key derivation while
  signing is disabled.

---

## 11. Known weaknesses / audit status

See `CONTEXT.md` section 5 and 6 for the full current findings. Highest priority:

1. PID reservation off-by-one in `kernel/src/services.rs::create_process` is
   resolved in Phase 2B.3.2: reservations now compare the actual assigned PID
   (PID 3 on `bao1x`, swapper PID when `swap` is enabled), and PID 4 is no
   longer reserved.
2. Boot-time loader/global and security still share physical TRNG/buffer/health
   counters. Phase 2B.3.6 makes global RNG CSPRNG-only after handoff, but
   boot-time global seeding remains unbounded and shared health errors can still
   fail security initialization.
3. Security entropy now has an explicit total `PollBudget` per request in
   addition to the per-wait cap. The temporary 36,000,000-read ceiling makes
   accounting explicit but does not reduce the worst case; kernel interrupts
   remain disabled during the operation, and hardware calibration is required.
4. BaoSec security path bypasses the supplemental external TRNG.
5. Kernel PID-3 check is numeric, not signed-role based.
6. Security ChaCha state has no explicit zeroization API and no output/request
   limit.
7. No trusted confirmation on bare Dabao.
8. No physical hardware validation has been performed.

### Submission readiness

- Both repositories remain at their documented base commits; the Phase 2A/2B
  implementation is uncommitted or untracked. A Git-HEAD-only submission would
  omit it. Preserve or snapshot the full working tree, including the untracked
  Keystore replay/entropy/IPC modules, loader capability module/tests, replay
  tests, PIdn tooling, HAL TRNG helpers/tests, signer-policy crate and summary
  tests.
- Evidence available for submission: source inspection, host unit/integration
  tests, and target compilation. Physical hardware remains unvalidated.
- On-device signing is deliberately disabled: Keystore returns `NOT_READY`
  before CBOR decode/policy/key derivation. The emulator-only burner and other
  signer applications contain independent signing code; the emulator path is
  currently fail-closed by the empty policy allowlist, not by the Keystore flag.
- Build records predate the current tree. Do not claim reproducible current
  firmware or UF2 hashes without a fresh build.
- Recommended demonstration scope: structured CBOR generation, CBOR/RLP
  rejection, signing-hash binding, policy rejection, challenge/replay,
  capability/envelope validation, and source walkthrough of the Keystore gate.
  Do not demonstrate hardware signing or trusted confirmation.

---

## 12. Validation

Use the exact commands in `AGENTS.md` and `CONTEXT.md`. At minimum:

```sh
# xous-core
cargo test -p keystore-replay-tests
cargo test -p keystore-api --features open-silicon-trust
cargo test -p loader-capability-tests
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

# ethereum-app/common-eth-signer
cargo test -p signer-core -p signer-policy -p signer-signing

# ethereum-app/dabao-app-eth-burner
cargo check -p dabao-eth-burner --target riscv32imac-unknown-xous-elf \
  --features board-dabao
cargo test -p dabao-eth-burner

# both repos
git diff --check
git status --short
```

No firmware flashing, hardware interaction, efuse changes, developer-mode
changes, or commits are part of normal validation.
