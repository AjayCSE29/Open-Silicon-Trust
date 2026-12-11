# CONTEXT — Open Silicon Trust / Dabao

Last updated: 2026-12-11
Workspace: repository root

This file is the fast-restart context for the project. Read it before opening the
source. See `ARCHITECTURE.md` for the design/data-flow reference and `AGENTS.md`
for operating rules and validation commands.

---

## 1. Project

Open Silicon Trust: an Ethereum burner signer running on a bare Dabao
(Baochip-1x / Xous), with the Ethereum key isolated inside Keystore PID 3.
The host talks to the device Burner over USB HID or, in the emulator, TCP.

Hardware reality: bare Dabao has **no display**, **no trusted graphical
environment**, and **no trusted physical transaction-confirmation path**.
Only PROG and RESET buttons exist. Trusted human confirmation is therefore not
currently possible.

Signing is intentionally disabled.

---

## 2. Repositories

The workspace root is **not** a git repository. It contains two independent
repos plus audit/build artifacts.

| Path | Repo | Branch | Base commit |
|---|---|---|---|
| `xous-core/` | `btchip/xous-core` fork | `devcon8-workshop` | `d1d4b9bca6300468f9c1392ec8696820c2778da8` |
| `ethereum-app/` | `btchip/ethereum-app` fork | `hackathon/open-silicon-trust` | `9a9795e3b0904d1cfceb7b0b50b982ec540d7807` |

The build expects these to remain siblings under the project root because
xous-core's Keystore uses path dependencies into
`../../../ethereum-app/common-eth-signer/...`.

**Both repositories have substantial uncommitted and untracked work.** Do not
reset, revert, discard, or `git clean` anything.

Useful state commands:

```sh
git -C xous-core status --short --branch
git -C ethereum-app status --short --branch
```

Top-level artifacts:

- `build-records/firmware-baseline.txt` — earlier reproducible build snapshot
  (xous `d1d4b9b...`, ethereum-app `9a9795e...`, rustc/cargo 1.99.1, UF2 hashes).
- `build-records/boot-stage-uf2-sha256.txt` — boot0/boot1 UF2 hashes.
- `docs/hardware-audit/2026-11-10-dabao-audit.md` — physical board audit and
  reproducible boot0/boot1 measurement comparison.
- `docs/source-audit/ethereum-burner-source-audit.md` — earlier source audit
  (describes the pre-Phase-2A design; do not treat as current architecture).
- `baobit.scm` — Guix channel pin for boot0/boot1 reproduction.
- `boot0`, `boot1` — symlinks into `/gnu/store` for the matching boot build.

Build records are older than the current working tree. New firmware has not been
rebuilt or re-hashed after the Phase 2A/2B work.

---

## 3. Current phase status

Current point: **Phase 2G.6 competition-release candidate (feature freeze)**. Signing is disabled; no physical hardware validation has been performed.

The competition candidate integrates a host-only cross-layer signer/BIO RTL
demonstration under `demo/`. It uses actual signer validation code, the real
Keystore replay source, Keystore API envelope helpers, and the official BIO RTL
simulator. It does not demonstrate Keystore IPC, full Xous execution, physical
hardware, or signing.

Completed work:

- Phase 2A — capability security remediation.
  - H1 TRNG health hardening for loader capability generation.
  - H2 per-process one-time capability pages; capability removed from env.
  - M1 strict signed PNam role validation.
  - L1 redacted capability Debug.
- Phase 2A.1 — final TRNG/page hardening.
  - RTL repetition-count health test enabled in the loader path.
  - Capability-page failure cleanup and one-time consumption.
- Phase 2B — transaction-authorization architecture investigation.
- Phase 2B.1 — replay protection and authorization infrastructure.
  - Keystore-owned session/challenge/counter.
  - `OpenSiliconGetChallenge`.
  - v2 signing envelope with session/challenge/counter.
  - Explicit signing-disabled gate returning `NOT_READY`.
  - 32-entry non-evicting approval digest ledger infrastructure.
  - Policy config/budget scaffolding; empty allowlist preserved.
  - Address-binding helper.
  - Burner internal challenge flow.
- Phase 2B.2 — pre-signing audit and memory-lifecycle hardening.
  - Zeroizing/checked request structures; IPC buffer zeroization.
  - TRNG provenance documented.
  - ERC-4527 `address` semantics confirmed.
  - DoS and signing-boundary audit.
- Phase 2B.3 — security-grade kernel entropy interface.
  - Dedicated kernel security ChaCha state.
  - Health-checked/bounded raw TRNG path.
  - PID-3-only `SECURITY_ENTROPY` platform call.
  - Keystore switched to this path; no fallback RNG.
- Phase 2B.3.1 — read-only kernel isolation/lifecycle audit.
  - Found a critical PID reservation off-by-one (see below).
  - No source changes made in that audit.
- Phase 2B.3.2 — critical PID reservation correction.
  - `create_process` now compares candidate PIDs, not table indices.
  - Reserves PID 3 on `bao1x` and `SWAPPER_PID` when `swap` is enabled.
  - PID 4 is no longer reserved.
  - Regression tests cover Dabao (no swap) and BaoSec (swap).
- Phase 2B.3.4 — RawTrng production containment.
  - `bao1x` no longer enables the kernel `raw-trng` feature.
  - The kernel `RawTrng` handler was removed; forged syscall 45 is rejected as
    an unsupported syscall and performs no hardware read.
  - ABI number 45 remains reserved behind the opt-in `xous-rs` `raw-trng`
    client feature; no in-tree production service enables it.
  - The Bao1x HAL test helper no longer calls `RawTrng`.
  - Regression tests cover feature exclusion, syscall 45 rejection, and
    unrelated syscall decoding.
- Phase 2B.3.5 — total TRNG poll budget and failure handling.
  - One `PollBudget` covers all refill and guardband waits in a security
    entropy request.
  - Temporary structural ceiling: 36,000,000 status reads, with the existing
    1,000,000-per-wait cap preserved; not a calibrated production budget.
  - `SECURITY_RNG_STATE` and `SECURITY_LAST_OUTPUT` are committed
    transactionally after the whole request succeeds.
  - Partial failures wipe local buffers and propagate an error; shared
    `TRNG_KERNEL.raw` is not cleared.
  - Host tests live in `libs/bao1x-hal-tests/`.
- Phase 2B.3.6 — controlled TRNG ownership handoff.
  - Kernel-owned `TrngOwner` state: `KernelSeed` -> `SecurityInit` ->
    `SecurityOnly`/`Quarantined`.
  - Global RNG mixes raw hardware only during boot seeding. After handoff it
    expands the seeded CSPRNG and does not touch the physical TRNG.
  - Security initialization uses one aggregate boot-only 72,000,000-read
    `PollBudget`; failure enters `Quarantined`, disables security entropy, and
    leaves the seeded global CSPRNG available.
  - Failed security requests clear the security-owned software raw buffer;
    hardware FIFO/health registers are not reset.
- Phase 2B.3.6.1 — post-handoff quarantine and raw-access enforcement.
  - Security operation failures after the `SecurityOnly` precondition
    (health/sticky, timeout/PollBudget, repeated output, missing TRNG)
    transition irreversibly to `Quarantined`.
  - Quarantine clears `SECURITY_RNG_READY`, zeroes committed security state and
    `SECURITY_LAST_OUTPUT`, clears the security-owned software raw buffer, and
    leaves `LOCAL_RNG_STATE` untouched.
  - `get_raw_u32()` enforces `KernelSeed` ownership at runtime in release
    builds; security bounded raw access checks `SecurityInit`/`SecurityOnly` at
    the lowest practical kernel boundary.
  - Authorization/precondition rejections do not quarantine the hardware.
- Phase 2B.3.7B — RNG lifecycle and MMIO hardening.
  - `rand::init` is boot-only visible within the Bao1x platform module.
  - Temporary CSPRNG seed/next buffers are volatile-wiped; `SecurityWorkingState`
    now implements `Drop`; software raw-buffer invalidation uses volatile writes.
  - Bao1x `MapMemory` explicitly denies userspace mappings overlapping the
    kernel-owned TRNG page, independent of ownership bookkeeping.
  - `is_peripheral_ram` now receives the physical address rather than an
    allocation index.
  - Pure `trng_mapping_denied` MMIO policy tests cover exact, overlapping,
    adjacent, unrelated, zero-length, null, and overflowing ranges.
  - Pure memory-ownership helpers cover main RAM, peripheral RAM, extra
    regions, invalid addresses, same-PID aliasing, cross-PID claims, releases,
    and moves.
  - Host tests validate policy/ownership logic only; physical MMIO isolation
    still requires target and hardware validation.
- Phase 2B.3.7C — signed Keystore role-to-program identity binding.
  - New signed `PIdn` tag maps program/role name to program length and SHA-256.
  - Image tools emit `PIdn` entries for main and detached initial programs.
  - The loader verifies the `keystore` and signer identities against the actual
    tagged program bytes before capability generation.
  - Missing or mismatched `PIdn` identity leaves boot functional but disables
    signing capability provisioning.
  - Legacy images without `PIdn` remain bootable but cannot provision the
    capability.
  - Remaining deferred: hardware-calibrated boot budgets and warm-boot policy.
- Phase 2B.3.7D — PIdn generator/loader conformance.
  - PIdn v1 layout is `u32 version` followed by repeated records of
    `{u32 name_len, UTF-8 name, zero pad to 4 bytes, u32 length, sha256[32]}`.
  - Host conformance tests exercise the real image-tool serializer and the real
    loader parser/digest verifier together, including valid identities,
    modified bytes, length/offset/name mismatches, duplicate names, truncated
    entries, bad padding, zero length, unsupported versions, and detached
    signer identities.
  - The full capability-eligibility matrix is covered on the host, including
    missing/duplicate identities, wrong Keystore PID, signer PID 3, wrong tag
    type, and legacy images without PIdn. Invalid decisions do not provision
    the capability or panic.
  - Regression tests compare image-tool `IniF` load offsets with the actual
    written program range for main images (with and without `MREx`) and
    detached images. This reproduced a generator-only
    `XousArguments::finalize` offset divergence for first-data-argument
    alignment cases; the offset arithmetic was corrected without changing the
    on-disk layout.
  - Existing signed images and build records were not modified. Previously
    generated PIdn images were not re-tested; no compatibility claim is made.
    Legacy images without PIdn remain metadata/boot-path compatible by
    construction, but no hardware boot validation was performed.
- Phase 2B.4A — Keystore challenge DoS and availability audit.
  - Confirmed unlimited capability-holder GetChallenge requests, no documented
    rate limiter, 30-second challenge expiry, two `SECURITY_ENTROPY` calls per
    32-byte challenge, and a structural ceiling of 72,000,000 polls per
    challenge.
  - Confirmed serial Keystore processing, a 128-entry server queue, capability
    checks after envelope parsing, and that a valid challenge can delay other
    Keystore operations.
  - Flagged inferred IPC risks for follow-up: non-blocking `Move` memory
    messages may retain mapped pages, and non-OpenSilicon opcodes expose
    additional panic/availability paths on a permissively connected Dabao
    Keystore.
- Phase 2B.4B — challenge generation rate control.
  - `ReplayState` now coalesces an unexpired pending challenge and enforces a
    1-second minimum interval for new challenge generation.
  - Rate-limit rejection consumes no entropy, does not advance the counter, and
    does not replace a valid pending challenge.
  - Keystore clock acquisition is checked; unavailable or regressing ticktimer
    time fails closed instead of bypassing rate control.
  - Challenge responses add `RATE_LIMITED` and `retry_after_ms`; the Burner
    recognizes the new status.
  - Signing remains disabled; PIdn, PID reservation, TRNG ownership, and
    quarantine behavior are unchanged.
  - Deferred: longer-term burst/token-bucket policy and the inferred IPC
    `Move`-page retention issue.
- Phase 2B.4C remediation — Keystore IPC ownership and validation ordering.
  - Confirmed that `Message::Move` transfers page ownership to Keystore and that
    the previous handlers did not unmap moved pages.
  - Keystore now detects Move messages at the receive boundary and releases all
    transferred pages after dispatch, including early-error and unsupported-opcode
    paths. Borrow/MutableBorrow cleanup remains with the kernel return path.
  - Signing envelopes are now parsed in two stages: bounded metadata first, then
    capability authentication, then CBOR payload materialization only when the
    signing-enabled path is reached.
  - The one-second interval, coalescing, RATE_LIMITED status, retry_after_ms,
    PIdn binding, PID reservation, TRNG ownership, and quarantine behavior are
    unchanged.
  - Deferred: per-sender ingress limiting, kernel message quotas, and bounded
    ticktimer IPC. A stalled ticktimer can still block Keystore.
- Phase 2B.4D — IPC lifecycle verification and availability hardening.
  - Move-message release is wrapped in a host-tested RAII guard, guaranteeing a
    single `unmap_memory` release on normal scope exit and future early returns.
  - Kernel queue tests cover Move messages creating no waiting-return token and
    MutableBorrow messages retaining one.
  - Physical page ownership still requires baremetal validation; hosted
    `send_memory` is a no-op.
  - Normal process termination does not use the explicit `Server::destroy`
    sweep. Moved pages owned by the exiting process are released by
    `release_all_memory_for_process`, but queued/outstanding client-lent pages
    can remain stranded. Kernel termination cleanup is deferred to a dedicated
    kernel phase and documented as an open blocker.
  - Ticktimer IPC remains blocking with no timeout. No safe bounded IPC or
    kernel monotonic time facility exists in the inspected paths, so fail-closed
    behavior is preserved and bounded timing remains blocked on kernel work.
  - Kernel server queues remain bounded at 128 entries with no per-process
    quota or fairness. No numeric Keystore-side admission limit was introduced
    because no measured basis exists and a post-queue limiter cannot prevent
    queue saturation.
- Phase 2B.4F — termination-aware server cleanup.
  - Normal process termination now tears down servers owned by the exiting
    process with `Server::destroy_for_termination` before process memory release.
  - Termination cleanup handles queued Move/lend/scalar messages and
    already-delivered `WaitingReturnMemory`/`WaitingReturnScalar` records.
  - Live blocked senders are woken with `ServerNotFound`; terminated senders are
    not woken, and their server mappings are released or forgotten.
  - Shutdown uses the same termination-safe teardown instead of unwrapping the
    strict `Server::destroy`, avoiding a panic with outstanding waiting records.
  - Physical page ownership still requires baremetal validation; hosted
    `send_memory` is a no-op. Sender-side cancellation for messages still queued
    on a surviving server remains a separate lifecycle consideration.
- Phase 2B.4G — sender-side IPC cancellation.
  - On sender termination, queued messages from that sender are canceled in
    place: server-owned/borrowed ranges are unmapped or forgotten and the queue
    slot is converted to a cancellation marker (made typed in 2B.4I).
  - Already-delivered `WaitingReturnMemory`/`WaitingForget` records are converted
    to `WaitingCancelled`; the server consumes the cancellation without returning
    memory or waking the dead sender.
  - `WaitingReturnScalar` records from a terminated sender are likewise
    canceled without waking.
  - `reply_and_receive_next` handles cancellation without attempting a reply;
    direct `return_memory`/`return_scalar` paths treat a cancelled record as a
    no-op.
  - Old terminated variants remain for compatibility but are no longer
    constructed by sender termination.
  - Host tests cover queued Move/Borrow cancellation, delivered borrow
    cancellation, and isolation from other senders. Physical page reclamation
    still requires baremetal validation.
- Phase 2B.4I — cancellation marker and lent-page address correction.
  - Replaced the synthetic ID-0 scalar cancellation marker with a typed
    `QueuedMessage::Cancelled` entry that `take_next_message` skips internally.
    Cancellation is no longer delivered to application servers as a scalar.
  - `release_all_memory_for_process` now converts physical addresses to the
    terminating process's virtual mapping before calling `page_is_lent`, matching
    the function's virtual-address contract.
  - Old queued `*Terminated` variants remain for compatibility but are no longer
    constructed by sender termination.
  - Physical page ownership and stale-mapping behavior still require baremetal
    validation; hosted kernels do not exercise real page tables.
- Phase 2B.4J — fail-closed lent-page lookup and cancellation capacity tests.
  - `page_is_lent_phys` now treats mapping ambiguity/conversion failure as lent,
    preventing a page from being freed while an alias may still reference it.
    Missing mappings remain not-lent.
  - ARM baremetal retains its existing direct `page_is_lent` fallback because
    `phys_to_virt` is currently RISC-V-only; an architecture-specific reverse
    mapping remains required.
  - Cancelled queue entries intentionally retain queue capacity until the server
    skips them or the server is destroyed. Tests now cover a full cancelled
    queue, new-sender rejection while capacity is held, capacity reclamation
    after skipping, and FIFO preservation among live messages.
  - No queue compaction was introduced; lazy disposal remains the safe baseline.
- Phase 2B.4K — admission fairness and ticktimer availability review.
  - No per-sender quota or reserved-capacity split was introduced; there is no
    measured basis for a numeric limit.
  - Added a kernel regression test that pins the current global-capacity
    behavior: one sender can fill the 128-entry server queue.
  - Cancelled entries continue to retain capacity until skipped or server
    destruction.
  - Ticktimer IPC remains blocking with no timeout; the fail-closed clock path is
    unchanged because no bounded IPC or kernel monotonic-time facility exists.
  - RISC-V `page_is_lent_phys` is fail-closed on conversion ambiguity. ARM still
    lacks reverse physical-to-virtual conversion and remains an explicit
    portability gap.
- Phase 2B.5B — static trusted policy profile scaffolding.
  - Added `TRUSTED_POLICY_CONFIG`, a compile-time fail-closed profile with an
    empty recipient allowlist, no aggregate budget, and `POLICY_VERSION`.
  - `Policy::from_config` exposes the configured allowlist and version; the
    legacy `Policy::new` path remains for compatibility.
  - Keystore's disabled signing path now uses the trusted profile rather than an
    ad-hoc empty allowlist. Signing remains disabled before policy evaluation.
  - No policy values, recipient addresses, or budgets were invented. Production
    values remain a product decision.
  - Aggregate budget and ledger integration remain scaffolding only; no
    production reservation or signing path is enabled.
- Phase 2B.5C — host-only approval binding scaffold.
  - Added `ApprovalBinding` and `ApprovalToken` types in the Keystore replay
    module. They bind domain, session, challenge, counter, transaction digest,
    derived account, policy version, expiry, and a unique approval ID.
  - Added `approval_binding_digest()` and `ApprovalToken::binding_digest()`.
  - The token's authentication tag is carried but not generated or verified;
    trusted UI authentication remains future work.
  - Tests verify every context field changes the binding digest.
  - No UI, IPC protocol, hardware, budget, or signing path was enabled.
- Phase 2B.5D — approval binding conformance scaffolding.
  - Added `ExpectedApprovalContext` and `validate_approval_binding()` checking
    session, challenge, counter, transaction digest, account, policy version,
    and expiry.
  - Binding validation is pure, host-tested scaffolding; it does not authenticate
    the token or consume an approval ID.
  - `approval_digest()` now rejects non-fixed derivation paths before hashing,
    removing variable-path ambiguity from the canonical digest.
  - Tests cover context substitution, expiry boundaries, and non-fixed-path
    rejection.
  - No approval-token authentication, UI, budget reservation, or signing was
    enabled.
- Phase 2B.5C.1 — canonical approval binding encoding and expiry conformance.
  - Added `encode_approval_binding()` and `APPROVAL_BINDING_ENCODING_LEN`: a
    fixed 185-byte canonical preimage (33-byte domain, then session, challenge,
    little-endian `u64` counter, transaction digest, account, little-endian
    `u32` policy version, little-endian `u64` expiry, unique ID). The digest is
    now `SHA-256` over this exact encoding; the previous digest bytes are
    unchanged.
  - Encoding uses explicit field order and widths and does not depend on Rust
    struct layout or padding.
  - `validate_approval_binding()` now uses exclusive expiry:
    `now_ms >= expires_at_ms`. Callers must supply Keystore monotonic time,
    reject clock regression, and recheck expiry immediately before any future
    signing operation after trusted UI interaction.
  - Added known-answer tests for the encoding and digest, domain-separation
    tests, little-endian width tests, reproducibility tests, expanded expiry
    boundary tests, and multi-field substitution tests.
  - Authentication-tag generation/verification, approval-ID uniqueness, ledger
    production integration, trusted UI, and signing remain unimplemented.
- Phase 2B.5C.2 — transaction digest and display consistency hardening.
  - Added canonical round-trip enforcement to the legacy, EIP-1559 and
    EIP-7702 decoders: trailing bytes, extra RLP fields, non-minimal integer
    encodings and other non-canonical inputs are rejected.
  - Added `TxSummary`/`SummaryTxType` plus access-list and authorization-list
    entries: a lossless data model containing every signing-relevant
    transaction field, with checked maximum-total-fee arithmetic.
  - Extended the host-side transaction view to render nonce, gas limit, fee
    caps, exact wei, full access lists and full authorization lists; this is
    still not a trusted UI.
  - Added per-field signing-hash tests for legacy, EIP-1559 and EIP-7702,
    including access-list and authorization-list fields; added typed-transaction
    approval-digest tests and maximum-integer tests.
  - Added exact wei-to-ETH formatting tests and malformed/unknown-field decoding
    tests.
  - Signing, trusted UI, token authentication, approval-ID uniqueness, ledger
    production integration and budget reservations remain unimplemented.
- Phase 2B.5C.3 — sign-request CBOR strictness hardening.
  - Defined closed schemas for `eth-sign-request` (keys 1-7), `crypto-keypath`
    (keys 1-3) and the custom burner request (keys 1-2).
  - Duplicate keys, unknown or non-integer keys, and trailing bytes after the
    top-level CBOR value are now rejected.
  - The `data-type` map form must contain exactly one integer-valued entry with
    integer key 1 or text key "type".
  - Optional keypath `source-fingerprint` and `depth` metadata are now
    type/range validated; existing index/hardened-flag checks remain.
  - The shared sign-request decoder rejects inputs above 64 KiB before parsing;
    Keystore's existing 2048-byte envelope bound remains stricter.
  - Added adversarial CBOR tests for duplicates, unknown fields, wrong types,
    out-of-range metadata, trailing bytes, malformed input and custom burner
    requests.
  - No signing, policy, IPC, entropy, kernel, loader or hardware changes.
- Phase 2B.5C.4 — submission readiness audit (read-only; no source changes).
  - Both repositories remain at their documented base commits; all Phase 2A/2B
    work is uncommitted or untracked and must be preserved in any submission
    snapshot. Critical untracked files include the Keystore replay/entropy/IPC
    modules, loader capability module and tests, replay tests, PIdn tooling,
    HAL TRNG helpers/tests, the signer-policy crate, and core summary tests.
  - Evidence was classified as source implementation, host tests passed, target
    compilation passed, or not implemented. No physical hardware validation has
    been performed.
  - On-device Keystore signing remains gated: a valid capability and challenge
    still return `NOT_READY` before CBOR decode, policy evaluation, or key
    derivation.
  - The emulator-only burner and other signer apps contain independent signing
    code not governed by `OPEN_SILICON_SIGNING_ENABLED`; the emulator path is
    currently fail-closed only through the empty policy allowlist. Submission
    claims must be scoped to the Keystore path.
  - Build records predate the current tree; no current firmware has been
    rebuilt or re-hashed. Recommended submission scope is host-only tests,
    source walkthrough, and target compilation, not hardware or signing demos.

---

## 4. Non-negotiable security invariants

- `OPEN_SILICON_SIGNING_ENABLED` must remain `false`
  (`services/keystore/src/platform/baosec/server.rs`).
- Do not implement or enable ECDSA transaction signing.
- Authorized signing requests must continue returning `NOT_READY`.
- Keystore PID 3 owns the hardware-derived master key; the Burner never sees the
  seed or private key.
- Ethereum derivation is fixed to `m/44'/60'/0'/0/0` and occurs inside Keystore.
- Recipient allowlist is intentionally empty and fail-closed.
- No host- or Burner-supplied policy or allowlist.
- No arbitrary message/digest/path signing.
- No EIP-191, EIP-712, contract creation, EIP-7702, calldata, or unknown formats.
- Capability is 256-bit, per-boot, one-time, and compared in constant time.
- Authorization occurs before untrusted CBOR decoding.
- Replay state is Keystore-owned, RAM-only, and invalidated by restart/reboot.
- Challenge is one-time; only one outstanding challenge; new challenge
  invalidates the previous.
- Digest ledger is fixed capacity 32 with no eviction; it must remain unused for
  production reservations until policy, address binding, and trusted approval
  are all implemented.
- No fallback RNG and no silent entropy substitution.
- No firmware flashing, efuse changes, developer-mode changes, or physical
  hardware interaction as part of ordinary development.

---

## 5. Resolved critical finding — PID reservation off-by-one (Phase 2B.3.2)

**Status: FIXED in Phase 2B.3.2; source verification and host regression tests
pass. No hardware validation.**

File: `xous-core/kernel/src/services.rs`, `SystemServices::create_process`.

The process table is zero-indexed while PIDs are one-based. The original code
compared the index directly, which produced these consequences:

- On Dabao (no `swap` feature), PID 3 was not reserved. After Keystore crashed,
  `create_process` could allocate PID 3 to another process, which would then
  pass the `pid.get() == 3` check in the `SECURITY_ENTROPY` dispatch and could
  inherit assumptions about Keystore hardware/coreuser privileges.
- On swap-enabled systems, the swapper check accidentally reserved PID 3 and
  failed to reserve PID 2, so the swapper PID could be reused.
- PID 4 was incorrectly reserved on Bao1x configurations.

Correction: `create_process` now computes the candidate PID with
`pid_from_usize(idx + 1)` and skips it when
`is_reserved_pid_for(candidate_pid, bao1x, swap)` is true. PID 3 is reserved on
all `bao1x` targets; `SWAPPER_PID` (2) is reserved whenever `swap` is enabled;
PID 4 is not reserved.

Regression coverage: `cargo test -p xous-kernel reservation_tests` covers both
Dabao and BaoSec feature combinations, including reuse after a reserved slot
becomes free.

---

## 6. Other known findings (from Phase 2B.3.1)

High:

- Global kernel RNG and security RNG shared the same physical TRNG,
  `TRNG_KERNEL` object, raw buffer, and health counters. Phase 2B.3.6 now
  transfers post-boot ownership to the security path; global RNG is CSPRNG-only
  after handoff. Boot-time loader/global access and shared health counters
  remain.
- Any app can call `CreateServerId`, but after the Phase 2B.3.6 handoff it only
  advances the global CSPRNG. Boot-time global/loader raw access and shared
  health counters remain. (`RawTrng` remains absent from production kernels;
  see Phase 2B.3.4.)
- Security entropy now has a shared total `PollBudget` per request in addition
  to the 1,000,000-per-wait limit. The temporary structural ceiling is
  36,000,000 status reads; it makes accounting explicit but does not reduce the
  existing worst case. Hardware characterization is still required before
  selecting a production-safe budget. Security state is committed
  transactionally only after a whole request succeeds.
- On BaoSec, the new security path uses the on-chip RO TRNG only and bypasses
  the supplemental external avalanche TRNG used by
  `services/bao1x-hal-service/src/trng/baosec.rs`.
- The kernel `SECURITY_ENTROPY` call verifies only numeric PID 3, not the signed
  Keystore role. The loader PNam check gates the capability, not the kernel
  entropy syscall.

Medium/Low:

- `SECURITY_RNG_STATE` and internal ChaCha state are not explicitly zeroized;
  no output/request limit exists.
- Failed new-challenge issuance leaves a previously pending challenge valid
  until expiry (the response does not return old bytes).
- The `RawTrng` kernel handler is compiled out of production kernels. ABI
  number 45 remains reserved behind the opt-in `xous-rs` `raw-trng` client
  feature; the in-tree HAL helper no longer invokes it.
- Health threshold 31 is a coarse repetition-count detector; it is not an
  entropy estimator and has no physical validation.
- No trusted human confirmation exists on bare Dabao.

---

## 7. Current implemented components

Xous:

- Loader capability generation and signed PNam/PID validation.
- Per-process capability page mapping/cleanup.
- Keystore capability authentication, challenge/replay state, policy, disabled
  gate.
- Kernel security entropy path (`platform_call::SECURITY_ENTROPY = 4`).
- Keystore API: `OpenSiliconGetChallenge = 2050`, address opcode, v2 sign
  envelope, status validation.

Ethereum app:

- `common-eth-signer` crates: core, decoding, signing, displaying, policy.
- `common-eth-signer/crates/policy` — Sepolia/native-transfer policy plus
  `PolicyConfig` and aggregate-budget scaffolding (unconfigured production).
- `dabao-app-eth-burner` — device Burner challenge flow and test-only emulator
  signing path.
- `keyos-app-eth-signer`, `dc34-app-eth-signer` — other signer targets.

Policy remains: empty allowlist, no trusted dynamic policy, no aggregate budget
configured.

---

## 8. Validation snapshot

These commands were passing at the end of Phase 2B.3/2B.3.1 work:

From `xous-core/`:

```sh
cargo test -p keystore-replay-tests
cargo test -p keystore-api --features open-silicon-trust
cargo test -p loader-capability-tests
cargo test -p bao1x-hal-tests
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

From `ethereum-app/common-eth-signer/`:

```sh
cargo test -p signer-core -p signer-policy -p signer-signing
```

From `ethereum-app/dabao-app-eth-burner/`:

```sh
cargo check -p dabao-eth-burner --target riscv32imac-unknown-xous-elf \
  --features board-dabao
cargo test -p dabao-eth-burner
```

Both repos:

```sh
git diff --check
git status --short
```

`cargo test -p loader` is not usable on the host because `loader/build.rs`
rejects non-RISC-V host targets.

No physical hardware tests have been run.

---

## 9. Next likely work

1. (Completed in Phase 2B.3.2) PID reservation off-by-one corrected with
   regression tests.
2. Hardware-characterize and calibrate the explicit total security-entropy
   `PollBudget`; the current 36,000,000 ceiling is structural only.
3. Restrict or audit global players that can affect security entropy
   (`CreateServerId` and other global RNG callers; `RawTrng` is compiled out of
   production).
4. Decide BaoSec behavior (supplemental TRNG vs restrict the security syscall).
5. Add kernel PID-3 role verification or document the image invariant.
6. Continue toward trusted user confirmation; impossible on bare Dabao without
   new hardware/display/input.
7. Physical validation of TRNG health/polling, capability pages, and entropy
   behavior.
8. Keep signing disabled until all of the above are addressed.

---

## 10. Key file map

Start here:

- `xous-core/kernel/src/platform/bao1x/rand.rs` — global + security TRNG paths.
- `xous-core/kernel/src/syscall.rs` — `SECURITY_ENTROPY` dispatch.
- `xous-core/kernel/src/services.rs` — PID allocation / critical PID bug.
- `xous-core/libs/bao1x-hal/src/sce/trng.rs` — raw TRNG + health/bounded APIs.
- `xous-core/libs/bao1x-api/src/lib.rs` — platform ABI constants and capability
  page constants.
- `xous-core/loader/src/capability.rs` — loader capability entropy/role logic.
- `xous-core/loader/src/phase2.rs` — capability page allocation/mapping.
- `xous-core/libs/keystore-api/src/gen2_api.rs` — challenge/sign IPC envelopes.
- `xous-core/services/keystore/src/platform/baosec/server.rs` — Keystore handler,
  disabled gate, challenge flow.
- `xous-core/services/keystore/src/platform/baosec/replay.rs` — replay/digest
  ledger/address binding.
- `xous-core/services/keystore/src/platform/baosec/entropy.rs` — Keystore
  entropy fill/error layer.
- `xous-core/services/keystore/replay-tests/` — host tests.
- `ethereum-app/common-eth-signer/crates/policy/src/lib.rs` — policy/budget.
- `ethereum-app/dabao-app-eth-burner/src/main.rs` — device Burner and emulator.
- `ethereum-app/dabao-app-eth-burner/protocol.cddl` — host wire protocol.
