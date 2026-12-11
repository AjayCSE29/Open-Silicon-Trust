// SPDX-FileCopyrightText: 2020 Sean Cross <sean@xobs.io>
// SPDX-FileCopyrightText: 2022 Foundation Devices, Inc. <hello@foundationdevices.com>
// SPDX-FileCopyrightText: 2024 bunnie <bunnie@kosagi.com>
// SPDX-License-Identifier: Apache-2.0

use core::convert::TryInto;

use bao1x_hal::sce;
use bao1x_hal::sce::csprng;
use bao1x_hal::sce::trng::PollBudget;
use bao1x_hal::sce::trng_owner::TrngOwner;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::RngCore;
use rand_chacha::rand_core::SeedableRng;
use xous_kernel::{MemoryFlags, MemoryType, PID};

use crate::mem::MemoryManager;

/// The manually chosen virtual address has to be in the top 4MiB as it is the
/// only page shared among all processes.
///
/// See https://github.com/betrusted-io/xous-core/blob/master/docs/memory.md
pub const TRNG_KERNEL_ADDR: usize = 0xffce_0000;
static mut TRNG_KERNEL: Option<sce::trng::Trng> = None;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
// these values are overwritten on boot with something out of the TRNG.
static LOCAL_RNG_STATE: [AtomicU32; 8] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];

/// Separate CSPRNG state for the restricted Keystore security-entropy path.
/// This deliberately does not share state with the global kernel RNG.
static SECURITY_RNG_STATE: [AtomicU32; 8] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
static SECURITY_LAST_OUTPUT: AtomicU32 = AtomicU32::new(0);
static SECURITY_RNG_READY: AtomicBool = AtomicBool::new(false);
/// Per-boot physical TRNG ownership. Reset only by kernel boot initialization.
static TRNG_OWNER: AtomicU8 = AtomicU8::new(TrngOwner::KernelSeed as u8);

fn trng_owner() -> TrngOwner { TrngOwner::from_u8(TRNG_OWNER.load(Ordering::SeqCst)) }

fn set_trng_owner(next: TrngOwner) {
    let current = trng_owner();
    assert!(current.can_transition_to(next), "invalid TRNG ownership transition");
    TRNG_OWNER.store(next.as_u8(), Ordering::SeqCst);
}

/// Repetition-count threshold for the raw 1-bit TRNG stream. This is the same
/// coarse threshold used by the loader capability path: the RTL errors after
/// 32 consecutive identical bits. It is a failure detector, not an entropy
/// guarantee.
const SECURITY_HEALTHTEST_LEN: u8 = 31;
/// Bound on BUFREADY polls per raw word. This is a fail-closed busy-wait bound,
/// not a calibrated hardware timeout.
const SECURITY_MAX_POLLS: u32 = 1_000_000;
/// Refill plus guardband waits in one TRNG raw-buffer refill.
const SECURITY_REFILL_WAITS: u32 = 16 + 2;
/// Maximum refills required for one four-word security entropy request.
const SECURITY_MAX_REFILLS_PER_REQUEST: u32 = 2;
/// Temporary structural ceiling for the whole request. This preserves the
/// existing per-wait 1,000,000 limit and the existing 36-wait worst case; it
/// does not reduce the current worst-case workload and is not a calibrated
/// production-safe CPU budget. Hardware characterization is required before
/// selecting a smaller production value.
const SECURITY_TOTAL_MAX_POLLS: u32 =
    SECURITY_MAX_POLLS * SECURITY_REFILL_WAITS * SECURITY_MAX_REFILLS_PER_REQUEST;
const _: () = assert!(SECURITY_TOTAL_MAX_POLLS == 36_000_000);

/// Eight seed words consume 64 raw words from four 16-entry refills.
const SECURITY_INIT_MAX_REFILLS: u32 = 4;
/// Boot-only aggregate polling ceiling for security initialization.
const SECURITY_INIT_TOTAL_MAX_POLLS: u32 =
    SECURITY_MAX_POLLS * SECURITY_REFILL_WAITS * SECURITY_INIT_MAX_REFILLS;
const _: () = assert!(SECURITY_INIT_TOTAL_MAX_POLLS == 72_000_000);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SecurityEntropyError {
    NotReady,
    Timeout,
    HealthTestFailed,
    StickyHealthError,
    RepeatedOutput,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum RawAccessError {
    OwnershipDenied,
    Unavailable,
}

impl SecurityEntropyError {
    pub fn to_xous_error(self) -> xous_kernel::Error {
        match self {
            Self::NotReady => xous_kernel::Error::UseBeforeInit,
            Self::Timeout => xous_kernel::Error::Timeout,
            Self::HealthTestFailed | Self::StickyHealthError => {
                xous_kernel::Error::HardwareError
            }
            Self::RepeatedOutput => xous_kernel::Error::SecurityError,
        }
    }
}

struct SecurityBuffers {
    seed: [u8; 32],
    raw: [u32; 8],
}

impl SecurityBuffers {
    fn new() -> Self { Self { seed: [0u8; 32], raw: [0u32; 8] } }
}

impl Drop for SecurityBuffers {
    fn drop(&mut self) {
        wipe_bytes(&mut self.seed);
        wipe_words(&mut self.raw);
    }
}

/// Transactional working copy of the security CSPRNG state.
///
/// The global atomics are read once at request start and committed only after
/// the complete request succeeds. A failed request therefore cannot leave
/// partially advanced security state behind.
struct SecurityWorkingState {
    state: [u32; 8],
    last_output: u32,
}

impl SecurityWorkingState {
    fn load() -> Self {
        let mut state = [0u32; 8];
        for (dst, src) in state.iter_mut().zip(SECURITY_RNG_STATE.iter()) {
            *dst = src.load(Ordering::SeqCst);
        }
        Self { state, last_output: SECURITY_LAST_OUTPUT.load(Ordering::SeqCst) }
    }

    fn commit(&self) {
        for (dst, src) in SECURITY_RNG_STATE.iter().zip(self.state.iter()) {
            dst.store(*src, Ordering::SeqCst);
        }
        SECURITY_LAST_OUTPUT.store(self.last_output, Ordering::SeqCst);
    }

    fn wipe(&mut self) {
        wipe_words(&mut self.state);
        unsafe { core::ptr::write_volatile(&mut self.last_output, 0) };
    }
}

impl Drop for SecurityWorkingState {
    fn drop(&mut self) { self.wipe(); }
}

fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

pub(crate) fn wipe_words(words: &mut [u32]) {
    for word in words.iter_mut() {
        unsafe { core::ptr::write_volatile(word, 0) };
    }
}

/// Invalidate all committed security entropy state without touching the global
/// CSPRNG or the physical TRNG health/configuration state.
fn mark_security_unavailable() {
    SECURITY_RNG_READY.store(false, Ordering::SeqCst);
    for state in SECURITY_RNG_STATE.iter() {
        state.store(0, Ordering::SeqCst);
    }
    SECURITY_LAST_OUTPUT.store(0, Ordering::SeqCst);
}

fn transition_to_quarantine() {
    if trng_owner() != TrngOwner::Quarantined {
        set_trng_owner(TrngOwner::Quarantined);
    }
}

/// Permanently quarantine the physical TRNG after a security hardware failure.
///
/// Ownership is switched first so a concurrent/subsequent request cannot observe
/// `SecurityOnly` after quarantine has begun.
fn quarantine_security_entropy(
    trng: &mut sce::trng::Trng,
    working: &mut SecurityWorkingState,
    output: &mut [u32; 4],
) {
    transition_to_quarantine();
    mark_security_unavailable();
    // Security-owned software buffer only. Hardware FIFO, health counters, and
    // health-test config are intentionally untouched.
    trng.discard_raw_buffer();
    working.wipe();
    wipe_words(output);
}

fn quarantine_security_entropy_without_trng() {
    transition_to_quarantine();
    mark_security_unavailable();
}

fn security_health_ok(
    trng: &sce::trng::Trng,
    baseline: u16,
) -> Result<(), SecurityEntropyError> {
    if !trng.health_test_enabled() {
        return Err(SecurityEntropyError::NotReady);
    }
    if trng.health_test_overflowed() {
        return Err(SecurityEntropyError::StickyHealthError);
    }
    if trng.get_health_error_count() != baseline {
        return Err(SecurityEntropyError::HealthTestFailed);
    }
    Ok(())
}

/// Lowest practical kernel boundary for security raw access.
fn security_raw_word(
    trng: &mut sce::trng::Trng,
    budget: &mut PollBudget,
) -> Result<u32, SecurityEntropyError> {
    if !trng_owner().security_may_access_raw() {
        return Err(SecurityEntropyError::NotReady);
    }
    trng.get_raw_bounded_with_budget(budget, SECURITY_MAX_POLLS)
        .ok_or(SecurityEntropyError::Timeout)
}

/// Produce one conditioned word from the dedicated security state, using only
/// bounded raw TRNG reads and explicit health-test checks.
///
/// `budget` is shared across every raw-word retrieval in the enclosing
/// request. `working` is a transactional copy; it is never committed here.
fn security_next_word(
    trng: &mut sce::trng::Trng,
    budget: &mut PollBudget,
    working: &mut SecurityWorkingState,
) -> Result<u32, SecurityEntropyError> {
    if !trng.health_test_enabled() {
        return Err(SecurityEntropyError::NotReady);
    }
    if trng.health_test_overflowed() {
        return Err(SecurityEntropyError::StickyHealthError);
    }
    let baseline = trng.get_health_error_count();
    if baseline != 0 {
        return Err(SecurityEntropyError::HealthTestFailed);
    }

    let mut buffers = SecurityBuffers::new();

    for (index, state) in working.state.iter().enumerate() {
        let incoming = security_raw_word(trng, budget)?;
        buffers.raw[index] = incoming;
        security_health_ok(trng, baseline)?;

        let mixed = incoming ^ *state;
        buffers.seed[index * 4..index * 4 + 4].copy_from_slice(&mixed.to_le_bytes());
    }

    if buffers.raw.iter().all(|&word| word == 0) {
        return Err(SecurityEntropyError::RepeatedOutput);
    }
    for i in 0..buffers.raw.len() {
        for j in 0..i {
            if buffers.raw[i] == buffers.raw[j] {
                return Err(SecurityEntropyError::RepeatedOutput);
            }
        }
    }

    let mut cstrng = ChaCha8Rng::from_seed(buffers.seed);
    for chunk in buffers.seed.chunks_mut(8) {
        for (seed_byte, chacha_byte) in chunk.iter_mut().zip(cstrng.next_u64().to_le_bytes()) {
            *seed_byte ^= chacha_byte;
        }
    }
    let output = cstrng.next_u32();
    drop(cstrng);

    for (chunk, state) in buffers.seed.chunks(4).zip(working.state.iter_mut()) {
        *state = u32::from_le_bytes(chunk.try_into().unwrap());
    }

    let previous = working.last_output;
    if output == 0 || output == previous {
        return Err(SecurityEntropyError::RepeatedOutput);
    }
    working.last_output = output;

    security_health_ok(trng, baseline)?;
    Ok(output)
}

/// Fetch four conditioned words from the dedicated security-entropy path.
///
/// The caller must be the Keystore PID; the syscall dispatch enforces that.
pub fn security_entropy_words() -> Result<[u32; 4], SecurityEntropyError> {
    // Precondition/auth-style rejection: no hardware access, no quarantine.
    if !trng_owner().security_available() || !SECURITY_RNG_READY.load(Ordering::SeqCst) {
        return Err(SecurityEntropyError::NotReady);
    }

    let trng = unsafe {
        match (&mut *(&raw mut TRNG_KERNEL)).as_mut() {
            Some(trng) => trng,
            None => {
                // SecurityOnly without a TRNG driver is an unexpected hardware
                // state. Fail closed and quarantine.
                quarantine_security_entropy_without_trng();
                return Err(SecurityEntropyError::NotReady);
            }
        }
    };

    let mut budget = PollBudget::new(SECURITY_TOTAL_MAX_POLLS);
    let mut working = SecurityWorkingState::load();
    let mut output = [0u32; 4];
    for word in output.iter_mut() {
        match security_next_word(trng, &mut budget, &mut working) {
            Ok(value) => *word = value,
            Err(error) => {
                quarantine_security_entropy(trng, &mut working, &mut output);
                return Err(error);
            }
        }
    }

    if output.iter().all(|&word| word == 0) {
        quarantine_security_entropy(trng, &mut working, &mut output);
        return Err(SecurityEntropyError::RepeatedOutput);
    }
    for i in 0..output.len() {
        for j in 0..i {
            if output[i] == output[j] {
                quarantine_security_entropy(trng, &mut working, &mut output);
                return Err(SecurityEntropyError::RepeatedOutput);
            }
        }
    }

    working.commit();
    working.wipe();
    Ok(output)
}

/// Initialize TRNG driver.
///
/// Needed so that the kernel can allocate names.
/// This driver "owns" the hardware TRNG on the chip. Because there aren't two
/// TRNG ports on the bao1x implementation, it means that userspace applications
/// have to extract random numbers from the kernel through the SID request mechanism.
/// This is ostensibly harmless, if everything is implemented well, but if there is
/// a problem it does mean that the state of the kernel TRNG is disclosed to userspace.
/// What can you do though, this chip just has one TRNG.
///
/// The final implementation for user applications is recommended to have a supplementary
/// noise source in addition to the on-chip noise source, so that user applications
/// combine both the feed from the kernel and the supplementary source to seed a CSPRNG.
///
/// This particular application doesn't trust the on-chip TRNG so much: it takes
/// values from the TRNG and folds them into a seed pool that is then groomed by
/// a ChaCha8 RNG CSPRNG. Every request for a random number folds another 32 bits
/// from the TRNG into the CSPRNG pool, so even if the TRNG is fairly poor, quite
/// rapidly the pool of numbers should diverge. However, from the kernel's perspective,
/// it will function correctly even if the CSPRNG is fully deterministic, it just isn't
/// secure against attackers trying to guess a server address.

pub(super) fn init() {
    // Boot-only reset. A warm boot must not inherit a previous boot's
    // ownership or security state from SRAM.
    TRNG_OWNER.store(TrngOwner::KernelSeed.as_u8(), Ordering::SeqCst);
    mark_security_unavailable();

    // Map the TRNG so that we can allocate names
    MemoryManager::with_mut(|memory_manager| {
        memory_manager
            .map_range(
                utralib::generated::HW_TRNG_BASE as *mut u8,
                (TRNG_KERNEL_ADDR & !4095) as *mut u8,
                4096,
                PID::new(1).unwrap(),
                MemoryFlags::R | MemoryFlags::W,
                MemoryType::Default,
            )
            .expect("unable to map TRNG_KERNEL")
    });

    let mut trng_kernel = sce::trng::Trng::new(TRNG_KERNEL_ADDR);
    trng_kernel.setup_raw_generation(256);

    // Setup the initial seeds with raw data directly out of the TRNG. You'd think this
    // would give you 256 bits of entropy, but TRNGs can be imperfect so we assume it is
    // much less than this.
    for state in LOCAL_RNG_STATE.iter() {
        state.store(trng_kernel.get_u32().expect("TRNG error"), Ordering::SeqCst);
    }

    // move the trng_kernel object into the static mut state
    unsafe {
        TRNG_KERNEL = Some(trng_kernel);
    }

    // Accumulate more TRNG data, because I don't trust it.
    //
    // For the kernel, every 32 bits extracted is accompanied by a reseeding operation. Thus,
    // we can effectively improve the seed pool by just requesting u32's out of the pool and throwing
    // the result away.
    //
    // Each round pulls in 8*32 = 256 bits from HW TRNG 64 rounds of this would fold in 16,384 bits total.
    // Every subsequent call to get_u32() adds more entropy to the pool. This should give us about 100x safety
    // margin to a target of 128 bits of true entropy.
    //
    // The latest settings improvement on the TRNG makes me think this is extremely conservative, we
    // could probably do fine with a 10x margin; but, the operation is fast enough that this allows us
    // to be safe even if the TRNG is completely misconfigured.
    for _ in 0..64 {
        let _ = get_u32();
    }

    // Global seeding is complete. From here on, global callers must not touch
    // the physical TRNG: successful security initialization transfers hardware
    // ownership to the PID-3 security path, and failure quarantines the TRNG
    // for the rest of the boot.
    set_trng_owner(TrngOwner::SecurityInit);
    // The loader's raw health-test configuration is overwritten by the kernel's
    // setup_raw_generation() above. Discard any raw words buffered before the
    // health test is enabled, then re-enable and verify the validated RTL test.
    let security_ready = init_security_entropy();
    if security_ready {
        set_trng_owner(TrngOwner::SecurityOnly);
        SECURITY_RNG_READY.store(true, Ordering::SeqCst);
    } else {
        transition_to_quarantine();
        mark_security_unavailable();
    }
}

/// Initialize the restricted security-entropy path from the already-mapped
/// kernel TRNG driver. Any failure leaves security entropy disabled.
fn init_security_entropy() -> bool {
    let trng = unsafe {
        match (&mut *(&raw mut TRNG_KERNEL)).as_mut() {
            Some(trng) => trng,
            None => return false,
        }
    };

    let ok = init_security_entropy_inner(trng);
    if !ok {
        // Software-only cleanup. This intentionally does not reset the
        // hardware FIFO, health counters, or health-test configuration.
        trng.discard_raw_buffer();
    }
    ok
}

fn init_security_entropy_inner(trng: &mut sce::trng::Trng) -> bool {
    debug_assert_eq!(trng_owner(), TrngOwner::SecurityInit);

    trng.discard_raw_buffer();
    if !trng.enable_health_test(SECURITY_HEALTHTEST_LEN) {
        return false;
    }
    if trng.health_test_overflowed() || trng.get_health_error_count() != 0 {
        return false;
    }

    // Boot-only aggregate budget covering all eight seed words. The runtime
    // request path creates its own per-request budget.
    let mut budget = PollBudget::new(SECURITY_INIT_TOTAL_MAX_POLLS);
    let mut working = SecurityWorkingState { state: [0u32; 8], last_output: 0 };
    for _ in 0..8 {
        if security_next_word(trng, &mut budget, &mut working).is_err() {
            working.wipe();
            return false;
        }
    }
    working.commit();
    working.wipe();
    true
}

/// Retrieve a `u32` for kernel/server-ID use.
///
/// During kernel bootstrap this mixes fresh raw TRNG words into the global
/// CSPRNG. After the ownership handoff it expands the already-seeded global
/// CSPRNG without touching the physical TRNG.
pub fn get_u32() -> u32 {
    if trng_owner().may_access_raw() {
        get_u32_seeded_from_raw().expect("raw TRNG access violated KernelSeed ownership")
    } else {
        get_u32_from_csprng()
    }
}

/// Raw-mixing bootstrap path. Only valid while ownership is `KernelSeed`.
fn get_u32_seeded_from_raw() -> Result<u32, RawAccessError> {
    if !trng_owner().may_access_raw() {
        return Err(RawAccessError::OwnershipDenied);
    }

    // Local storage for the seed.
    let mut seed = [0u8; 32];

    // Pull our true seed data from the static AtomicU32 variables. We have to do this because
    // we're the kernel: any machine persistent state is by definition, global mutable state.
    //
    // Mix in more data from the TRNG while recovering the state from the kernel holding area.
    for (s, state) in seed.chunks_mut(4).zip(LOCAL_RNG_STATE.iter()) {
        let incoming = get_raw_u32()? ^ state.load(Ordering::SeqCst);
        for (s_byte, &incoming_byte) in s.iter_mut().zip(incoming.to_le_bytes().iter()) {
            *s_byte ^= incoming_byte;
        }
    }
    let mut cstrng = ChaCha8Rng::from_seed(seed);
    // Mix up the internal state with output from the CSPRNG. We do this because the TRNG bits
    // could be biased, and by running the CSPRNG forward based on the new seed, we have a chance to
    // diffuse any true entropy over all bits in the seed pool.
    for s in seed.chunks_mut(8) {
        for (s_byte, chacha_byte) in s.iter_mut().zip(cstrng.next_u64().to_le_bytes()) {
            *s_byte ^= chacha_byte;
        }
    }
    // Now extract one value from the CSPRNG: this is the number we reveal to the outside world.
    // It should not, in theory, be possible to deduce the seed from this value.
    let ret_val = cstrng.next_u32();

    // Save the mixed state into the kernel holding area
    for (s, state) in seed.chunks(4).zip(LOCAL_RNG_STATE.iter()) {
        state.store(u32::from_le_bytes(s.try_into().unwrap()), Ordering::SeqCst);
    }
    wipe_bytes(&mut seed);
    Ok(ret_val)
}

/// Post-handoff global CSPRNG path.
///
/// This provides pseudorandom output from the already-seeded state. It does not
/// add fresh physical entropy, and must not be described as hardware-backed.
fn get_u32_from_csprng() -> u32 {
    let mut state = [0u32; 8];
    for (dst, src) in state.iter_mut().zip(LOCAL_RNG_STATE.iter()) {
        *dst = src.load(Ordering::SeqCst);
    }

    let output = csprng::next_u32(&mut state);

    for (dst, src) in LOCAL_RNG_STATE.iter().zip(state.iter()) {
        dst.store(*src, Ordering::SeqCst);
    }
    wipe_words(&mut state);
    output
}

/// Raw, unwhitened TRNG value. Private to the bootstrap mixer.
fn get_raw_u32() -> Result<u32, RawAccessError> {
    if !trng_owner().may_access_raw() {
        return Err(RawAccessError::OwnershipDenied);
    }
    let trng = unsafe {
        (&mut *(&raw mut TRNG_KERNEL))
            .as_mut()
            .ok_or(RawAccessError::Unavailable)?
    };
    trng.get_u32().ok_or(RawAccessError::Unavailable)
}
