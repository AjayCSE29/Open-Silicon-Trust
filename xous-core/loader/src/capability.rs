//! Testable Open Silicon Trust capability generation and role selection.

extern crate alloc;

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::convert::{TryFrom, TryInto};
#[cfg(any(feature = "bao1x", test))]
use sha2::{Digest, Sha256};

/// 256-bit per-boot signing authorization capability.
pub(crate) const CAPABILITY_LEN: usize = 32;
const RAW_WORDS: usize = 16;
#[cfg(feature = "bao1x")]
const CAPABILITY_DOMAIN: &[u8] = b"OpenSiliconTrust/SignCap/v1";

/// RTL repetition-count threshold for the raw 1-bit TRNG stream.
///
/// The RTL errors on `HEALTHTEST_LEN + 1` consecutive identical bits. 31 is
/// chosen to detect long stuck runs while keeping the false-positive rate low;
/// it is deliberately conservative, not a formal entropy estimate.
#[cfg(feature = "bao1x")]
pub(crate) const HEALTHTEST_LEN: u8 = 31;

/// Upper bound on status-register polls for one raw TRNG word. This is a
/// fail-closed busy-wait bound, not a calibrated hardware timeout.
#[cfg(feature = "bao1x")]
const MAX_TRNG_POLLS: u32 = 1_000_000;

/// Abstract source of 32-bit entropy words. Production uses raw hardware TRNG
/// output; tests use deterministic fakes.
///
/// The uniqueness/all-zero checks in `generate_capability` are coarse failure
/// detectors, not proof of entropy quality. SHA-256 conditions the samples; it
/// does not amplify entropy.
pub(crate) trait WordSource {
    fn next_word(&mut self) -> Option<u32>;

    /// True if the hardware health test is enabled and has no prior errors.
    /// Defaults to true for deterministic tests.
    fn health_ready(&self) -> bool { true }

    /// Current cumulative hardware health-error count.
    fn health_error_count(&self) -> u16 { 0 }

    /// True if health testing is still active and its error count is unchanged.
    fn health_check_running(&self, before: u16) -> bool {
        self.health_error_count() == before
    }
}

#[cfg(feature = "bao1x")]
impl WordSource for bao1x_hal::sce::trng::Trng {
    fn next_word(&mut self) -> Option<u32> { self.get_raw_bounded(MAX_TRNG_POLLS) }

    fn health_ready(&self) -> bool {
        self.health_test_enabled()
            && !self.health_test_overflowed()
            && self.get_health_error_count() == 0
    }

    fn health_error_count(&self) -> u16 { self.get_health_error_count() }

    fn health_check_running(&self, before: u16) -> bool {
        self.health_test_enabled()
            && !self.health_test_overflowed()
            && self.get_health_error_count() == before
    }
}

fn wipe_words(words: &mut [u32]) {
    for word in words.iter_mut() {
        unsafe { core::ptr::write_volatile(word, 0) };
    }
}

fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

/// Condition raw capability words with SHA-256.
///
/// SHA-256 is a conditioner, not an entropy amplifier. This function is only
/// compiled on the Bao1x target where the loader enables `sha2`.
#[cfg(feature = "bao1x")]
pub(crate) fn condition_capability_with_sha256(words: &[u32]) -> [u8; CAPABILITY_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(CAPABILITY_DOMAIN);
    for word in words.iter() {
        hasher.update(word.to_le_bytes());
    }
    // `finalize` consumes the hasher; the patched sha2 zeroizes its state on drop.
    let digest = hasher.finalize();
    let mut capability = [0u8; CAPABILITY_LEN];
    capability.copy_from_slice(&digest[..CAPABILITY_LEN]);
    capability
}

/// Generate a capability from a source of raw entropy words.
///
/// Health checks:
/// - every word must be available;
/// - the source's optional health signal must be good;
/// - an all-zero raw sample fails closed;
/// - repeated raw words fail closed (stuck/repetitive source);
/// - an all-zero conditioned output fails closed.
///
/// These are coarse detectors only. The returned capability is independently
/// owned; temporary raw words are wiped before return. The caller owns and
/// must wipe the returned capability.
pub(crate) fn generate_capability<S, C>(source: &mut S, condition: C) -> Option<[u8; CAPABILITY_LEN]>
where
    S: WordSource,
    C: FnOnce(&[u32]) -> [u8; CAPABILITY_LEN],
{
    if !source.health_ready() {
        return None;
    }
    let health_before = source.health_error_count();

    let mut words = [0u32; RAW_WORDS];
    for word in words.iter_mut() {
        match source.next_word() {
            Some(value) => *word = value,
            None => {
                wipe_words(&mut words);
                return None;
            }
        }
        if !source.health_check_running(health_before) {
            wipe_words(&mut words);
            return None;
        }
    }

    if words.iter().all(|&word| word == 0) {
        wipe_words(&mut words);
        return None;
    }

    for i in 0..words.len() {
        for j in 0..i {
            if words[i] == words[j] {
                wipe_words(&mut words);
                return None;
            }
        }
    }

    let mut capability = condition(&words);
    wipe_words(&mut words);

    if capability.iter().all(|&byte| byte == 0) {
        wipe_bytes(&mut capability);
        None
    } else {
        Some(capability)
    }
}

const SIGNER_NAMES: &[&[u8]] = &[b"eth-burner", b"dabao-eth-burner"];

pub(crate) const PROGRAM_IDENTITY_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProgramIdentity {
    pub length: u32,
    pub digest: [u8; 32],
}

/// Find the signed identity for a UTF-8 program/role name.
pub(crate) fn identity_for_name<'a>(
    identities: &'a [(String, ProgramIdentity)],
    name: &[u8],
) -> Option<&'a ProgramIdentity> {
    let name = core::str::from_utf8(name).ok()?;
    identities.iter().find(|(entry_name, _)| entry_name.as_str() == name).map(|(_, identity)| identity)
}

/// Compute the checked byte range for a program identity.
///
/// Rejects zero lengths and any address arithmetic that would wrap.
pub(crate) fn checked_program_range(
    base_addr: usize,
    load_offset: u32,
    length: u32,
) -> Option<(usize, usize)> {
    if length == 0 {
        return None;
    }
    let start = base_addr.checked_add(load_offset as usize)?;
    let end = start.checked_add(length as usize)?;
    Some((start, end))
}

/// Compare an exact program byte range against a signed identity digest.
#[cfg(any(feature = "bao1x", test))]
pub(crate) fn program_bytes_match(bytes: &[u8], identity: &ProgramIdentity) -> bool {
    if identity.length == 0 || bytes.len() != identity.length as usize {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.as_slice() == identity.digest.as_slice()
}

/// Parse the `PIdn` program-identity table. Entries map a program/role name to
/// the expected program byte length and SHA-256 digest. Duplicate names,
/// malformed padding, zero lengths, and truncated entries fail closed.
pub(crate) fn parse_program_identities(data: &[u8]) -> Option<Vec<(String, ProgramIdentity)>> {
    if data.len() < 4 {
        return None;
    }
    let version = u32::from_le_bytes(data[..4].try_into().ok()?);
    if version != PROGRAM_IDENTITY_VERSION {
        return None;
    }

    let mut parsed = Vec::new();
    let mut offset = 4usize;
    while offset < data.len() {
        if offset.checked_add(4)? > data.len() {
            return None;
        }
        let name_len = u32::from_le_bytes(data[offset..offset + 4].try_into().ok()?) as usize;
        offset += 4;
        if name_len == 0 || offset.checked_add(name_len)? > data.len() {
            return None;
        }
        let name = core::str::from_utf8(&data[offset..offset + name_len]).ok()?.to_owned();
        offset += name_len;
        let padding = (4 - (name_len & 3)) & 3;
        if offset.checked_add(padding)? > data.len()
            || data[offset..offset + padding].iter().any(|&byte| byte != 0)
        {
            return None;
        }
        offset += padding;

        if offset.checked_add(4 + 32)? > data.len() {
            return None;
        }
        let length = u32::from_le_bytes(data[offset..offset + 4].try_into().ok()?);
        offset += 4;
        if length == 0 || parsed.iter().any(|(existing, _)| existing == &name) {
            return None;
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;
        parsed.push((name, ProgramIdentity { length, digest }));
    }
    Some(parsed)
}

/// Parse one serialized PNam payload.
///
/// Rejects empty names, truncated records, malformed padding, trailing bytes,
/// and duplicate PIDs. The PNam tag itself is covered by the signed image.
pub(crate) fn parse_pnam_entries(data: &[u8]) -> Option<Vec<(u32, &[u8])>> {
    let mut entries = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        if offset.checked_add(8)? > data.len() {
            return None;
        }
        let pid = u32::from_le_bytes(data[offset..offset + 4].try_into().ok()?);
        let len = u32::from_le_bytes(data[offset + 4..offset + 8].try_into().ok()?) as usize;
        offset += 8;

        if len == 0 || offset.checked_add(len)? > data.len() {
            return None;
        }
        let name = &data[offset..offset + len];
        if entries.iter().any(|(existing, _)| *existing == pid) {
            return None;
        }
        entries.push((pid, name));
        offset += len;

        let padding = (4 - (offset & 3)) & 3;
        if offset.checked_add(padding)? > data.len()
            || data[offset..offset + padding].iter().any(|&byte| byte != 0)
        {
            return None;
        }
        offset += padding;
    }

    Some(entries)
}

fn pids_are_unique(entries: &[(u32, &[u8])]) -> bool {
    for i in 0..entries.len() {
        for j in 0..i {
            if entries[i].0 == entries[j].0 {
                return false;
            }
        }
    }
    true
}

/// Select exactly one signer candidate from a PNam-style PID/name table.
/// Returns the relative PID (as encoded in the detached app image) or `None`
/// if the signer is missing or ambiguous.
pub(crate) fn select_signer_relative_pid(entries: &[(u32, &[u8])]) -> Option<u32> {
    if !pids_are_unique(entries) {
        return None;
    }

    let mut found = None;
    for (pid, name) in entries {
        if SIGNER_NAMES.iter().any(|candidate| candidate == name) {
            if found.is_some() {
                return None;
            }
            found = Some(*pid);
        }
    }
    found
}

/// Require exactly one PNam entry named `keystore`, and require it to be PID 3.
///
/// Duplicate PIDs or multiple `keystore` names fail closed.
pub(crate) fn keystore_role_valid(entries: &[(u32, &[u8])]) -> bool {
    if !pids_are_unique(entries) {
        return false;
    }

    let mut keystore_pid = None;
    for (pid, name) in entries {
        if *name == b"keystore" {
            if keystore_pid.is_some() {
                return false;
            }
            keystore_pid = Some(*pid);
        }
    }
    keystore_pid == Some(3)
}

/// Require detached-app PNam PIDs to cover exactly 1..=detached_count.
fn detached_roles_cover_all(entries: &[(u32, &[u8])], detached_count: usize) -> bool {
    if !pids_are_unique(entries) || entries.len() != detached_count {
        return false;
    }

    for expected in 1..=detached_count as u32 {
        if entries.iter().filter(|(pid, _)| *pid == expected).count() != 1 {
            return false;
        }
    }
    true
}

/// Resolve the absolute signer PID from a detached PNam table.
///
/// The returned PID must fall inside the detached range and must not collide
/// with Keystore PID 3.
pub(crate) fn resolve_signer_pid(
    main_process_count: usize,
    detached_count: usize,
    entries: &[(u32, &[u8])],
) -> Option<u32> {
    if !detached_roles_cover_all(entries, detached_count) {
        return None;
    }

    let relative_pid = select_signer_relative_pid(entries)?;
    let main_count = u32::try_from(main_process_count).ok()?;
    let detached_count = u32::try_from(detached_count).ok()?;
    let first = 2u32.checked_add(main_count)?;
    let last = first.checked_add(detached_count)?.checked_sub(1)?;
    let absolute = first.checked_add(relative_pid.checked_sub(1)?)?;

    if absolute < first || absolute > last || absolute == 3 {
        None
    } else {
        Some(absolute)
    }
}

/// Classify an initial-program tag for capability-page delivery.
///
/// IniE/IniF can receive the fixed user VA. IniS lives in swap and is excluded.
pub(crate) fn init_tag_is_page_deliverable(name: u32) -> Option<bool> {
    if name == u32::from_le_bytes(*b"IniE") || name == u32::from_le_bytes(*b"IniF") {
        Some(true)
    } else if name == u32::from_le_bytes(*b"IniS") {
        Some(false)
    } else {
        None
    }
}

/// Check that both authorized roles exist and are non-swap initial programs.
///
/// `tag_names` is the image tag sequence; PID assignment starts at 2 for the
/// first Init tag, matching phase 2.
pub(crate) fn secret_targets_are_deliverable<I: Iterator<Item = u32>>(
    tag_names: I,
    signer_pid: u32,
) -> bool {
    let targets = [3u32, signer_pid];
    let mut seen = [false; 2];
    let mut deliverable = [false; 2];
    let mut pid = 2u32;

    for name in tag_names {
        if let Some(page_deliverable) = init_tag_is_page_deliverable(name) {
            for index in 0..targets.len() {
                if pid == targets[index] {
                    seen[index] = true;
                    deliverable[index] = page_deliverable;
                }
            }
            pid += 1;
        }
    }

    seen[0] && seen[1] && deliverable[0] && deliverable[1]
}

/// Combine signed role and identity checks into the capability eligibility decision.
pub(crate) fn capability_targets_eligible<I: Iterator<Item = u32>>(
    keystore_valid: bool,
    keystore_identity_ok: bool,
    signer_pid: Option<u32>,
    signer_identity_ok: bool,
    tag_names: I,
) -> bool {
    keystore_valid
        && keystore_identity_ok
        && signer_identity_ok
        && signer_pid
            .map(|pid| pid != 3 && secret_targets_are_deliverable(tag_names, pid))
            .unwrap_or(false)
}

/// True only for the two processes authorized to receive the capability.
pub(crate) fn should_provision_capability(
    pid: u32,
    signer_pid: Option<u32>,
    capability_present: bool,
) -> bool {
    capability_present && (pid == 3 || signer_pid == Some(pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeSource {
        words: [Option<u32>; RAW_WORDS],
        index: usize,
        health_enabled: bool,
        health_error_before: u16,
        health_fail_during: bool,
    }

    impl FakeSource {
        fn new(words: [u32; RAW_WORDS]) -> Self {
            let mut values = [None; RAW_WORDS];
            for (slot, word) in values.iter_mut().zip(words.iter()) {
                *slot = Some(*word);
            }
            Self {
                words: values,
                index: 0,
                health_enabled: true,
                health_error_before: 0,
                health_fail_during: false,
            }
        }
    }

    impl WordSource for FakeSource {
        fn next_word(&mut self) -> Option<u32> {
            let word = self.words.get(self.index).copied().flatten();
            self.index += 1;
            word
        }

        fn health_ready(&self) -> bool {
            self.health_enabled && self.health_error_before == 0
        }

        fn health_error_count(&self) -> u16 {
            if self.health_fail_during && self.index > 0 {
                self.health_error_before.wrapping_add(1)
            } else {
                self.health_error_before
            }
        }
    }

    fn healthy_words() -> [u32; RAW_WORDS] {
        let mut words = [0u32; RAW_WORDS];
        for (index, word) in words.iter_mut().enumerate() {
            *word = 0x1020_3040 ^ ((index as u32 + 1) * 0x0101_0101);
        }
        words
    }

    fn test_condition(words: &[u32]) -> [u8; CAPABILITY_LEN] {
        let mut capability = [0u8; CAPABILITY_LEN];
        for (index, word) in words.iter().enumerate() {
            for byte in 0..4 {
                capability[(index * 4 + byte) % CAPABILITY_LEN] ^=
                    word.to_le_bytes()[byte];
            }
        }
        capability
    }

    fn zero_condition(_words: &[u32]) -> [u8; CAPABILITY_LEN] {
        [0u8; CAPABILITY_LEN]
    }

    #[test]
    fn generates_stable_length_from_healthy_entropy() {
        let mut source = FakeSource::new(healthy_words());
        let capability = generate_capability(&mut source, test_condition).expect("healthy entropy");
        assert_eq!(capability.len(), CAPABILITY_LEN);
        assert!(capability.iter().any(|&byte| byte != 0));
    }

    #[test]
    fn rejects_all_zero_output() {
        let mut source = FakeSource::new([0u32; RAW_WORDS]);
        assert!(generate_capability(&mut source, test_condition).is_none());
    }

    #[test]
    fn rejects_repeated_word() {
        let mut words = healthy_words();
        words[8] = words[0];
        let mut source = FakeSource::new(words);
        assert!(generate_capability(&mut source, test_condition).is_none());
    }

    #[test]
    fn rejects_stuck_repeating_source() {
        let mut words = [0u32; RAW_WORDS];
        for (index, word) in words.iter_mut().enumerate() {
            *word = if index & 1 == 0 { 0xaaaa_aaaa } else { 0x5555_5555 };
        }
        let mut source = FakeSource::new(words);
        assert!(generate_capability(&mut source, test_condition).is_none());
    }

    #[test]
    fn rejects_source_failure() {
        let mut source = FakeSource::new(healthy_words());
        source.words[5] = None;
        assert!(generate_capability(&mut source, test_condition).is_none());
    }

    #[test]
    fn accepts_enabled_and_healthy_hardware_health_test() {
        let mut source = FakeSource::new(healthy_words());
        assert!(generate_capability(&mut source, test_condition).is_some());
    }

    #[test]
    fn rejects_disabled_hardware_health_test() {
        let mut source = FakeSource::new(healthy_words());
        source.health_enabled = false;
        assert!(generate_capability(&mut source, test_condition).is_none());
    }

    #[test]
    fn rejects_unhealthy_hardware_health_test_before_collection() {
        let mut source = FakeSource::new(healthy_words());
        source.health_error_before = 1;
        assert!(generate_capability(&mut source, test_condition).is_none());
    }

    #[test]
    fn rejects_hardware_health_failure_during_collection() {
        let mut source = FakeSource::new(healthy_words());
        source.health_fail_during = true;
        assert!(generate_capability(&mut source, test_condition).is_none());
    }

    #[test]
    fn rejects_all_zero_conditioned_output() {
        let mut source = FakeSource::new(healthy_words());
        assert!(generate_capability(&mut source, zero_condition).is_none());
    }

    #[test]
    fn different_entropy_produces_different_capability() {
        let mut a = FakeSource::new(healthy_words());
        let mut words = healthy_words();
        words[0] ^= 1;
        let mut b = FakeSource::new(words);

        let capability_a = generate_capability(&mut a, test_condition).expect("healthy entropy");
        let capability_b = generate_capability(&mut b, test_condition).expect("healthy entropy");
        assert_ne!(capability_a, capability_b);
    }

    #[test]
    fn rejects_missing_signer_and_accepts_single_signer() {
        let entries: &[(u32, &[u8])] = &[(1, b"other"), (2, b"eth-burner")];
        assert_eq!(select_signer_relative_pid(entries), Some(2));
        assert_eq!(select_signer_relative_pid(&[(1, b"other")]), None);
    }

    #[test]
    fn rejects_duplicate_signer_entries() {
        let entries: &[(u32, &[u8])] = &[(1, b"eth-burner"), (2, b"dabao-eth-burner")];
        assert_eq!(select_signer_relative_pid(entries), None);
        let entries: &[(u32, &[u8])] = &[(1, b"eth-burner"), (2, b"eth-burner")];
        assert_eq!(select_signer_relative_pid(entries), None);
    }

    fn pnam_bytes(entries: &[(u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (pid, name) in entries {
            out.extend_from_slice(&pid.to_le_bytes());
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name);
            while out.len() & 3 != 0 {
                out.push(0);
            }
        }
        out
    }

    #[test]
    fn parses_well_formed_pnam() {
        let bytes = pnam_bytes(&[(1, b"signer"), (3, b"keystore")]);
        let entries = parse_pnam_entries(&bytes).expect("valid PNam");
        assert_eq!(entries, &[(1, b"signer".as_slice()), (3, b"keystore".as_slice())]);
    }

    #[test]
    fn rejects_malformed_pnam() {
        assert!(parse_pnam_entries(&[]).is_some());

        let mut truncated = pnam_bytes(&[(1, b"signer")]);
        truncated.pop();
        assert!(parse_pnam_entries(&truncated).is_none());

        let mut empty_name = Vec::new();
        empty_name.extend_from_slice(&1u32.to_le_bytes());
        empty_name.extend_from_slice(&0u32.to_le_bytes());
        assert!(parse_pnam_entries(&empty_name).is_none());

        let mut duplicate = pnam_bytes(&[(1, b"one")]);
        duplicate.extend_from_slice(&pnam_bytes(&[(1, b"two")]));
        assert!(parse_pnam_entries(&duplicate).is_none());

        let mut nonzero_padding = pnam_bytes(&[(1, b"abc")]);
        *nonzero_padding.last_mut().unwrap() = 1;
        assert!(parse_pnam_entries(&nonzero_padding).is_none());
    }

    #[test]
    fn keystore_role_requires_unique_pid_3() {
        assert!(keystore_role_valid(&[(2, b"ticktimer"), (3, b"keystore")]));
        assert!(!keystore_role_valid(&[(2, b"keystore"), (3, b"other")]));
        assert!(!keystore_role_valid(&[(2, b"ticktimer")]));
        assert!(!keystore_role_valid(&[(2, b"keystore"), (3, b"keystore")]));
        assert!(!keystore_role_valid(&[(3, b"keystore"), (3, b"other")]));
        assert!(!keystore_role_valid(&[(3, b"other"), (4, b"keystore")]));
    }

    #[test]
    fn signer_selection_rejects_ambiguous_tables() {
        assert_eq!(select_signer_relative_pid(&[(1, b"eth-burner")]), Some(1));
        assert_eq!(select_signer_relative_pid(&[(1, b"renamed")]), None);
        assert_eq!(
            select_signer_relative_pid(&[(1, b"eth-burner"), (2, b"dabao-eth-burner")]),
            None
        );
        assert_eq!(
            select_signer_relative_pid(&[(1, b"eth-burner"), (1, b"other")]),
            None
        );
    }

    #[test]
    fn resolves_only_exactly_covered_detached_tables() {
        let main_count = 6;
        assert_eq!(
            resolve_signer_pid(main_count, 2, &[(1, b"other"), (2, b"eth-burner")]),
            Some(2u32 + main_count as u32 + 1)
        );
        assert_eq!(
            resolve_signer_pid(main_count, 1, &[(1, b"other")]),
            None
        );
        assert_eq!(
            resolve_signer_pid(main_count, 2, &[(2, b"eth-burner")]),
            None
        );
        assert_eq!(
            resolve_signer_pid(main_count, 2, &[(1, b"eth-burner"), (1, b"other")]),
            None
        );
        assert_eq!(
            resolve_signer_pid(main_count, 2, &[(1, b"other"), (2, b"dabao-eth-burner"), (3, b"extra")]),
            None
        );
    }

    #[test]
    fn provision_only_keystore_and_resolved_signer() {
        assert!(should_provision_capability(3, Some(9), true));
        assert!(should_provision_capability(9, Some(9), true));
        assert!(!should_provision_capability(4, Some(9), true));
        assert!(!should_provision_capability(3, Some(9), false));
        assert!(!should_provision_capability(9, None, true));
    }

    #[test]
    fn capability_page_targets_must_be_flash_initial_programs() {
        let inie = u32::from_le_bytes(*b"IniE");
        let inif = u32::from_le_bytes(*b"IniF");
        let inis = u32::from_le_bytes(*b"IniS");
        let xkrn = u32::from_le_bytes(*b"XKrn");

        // PID 2 IniE, PID 3 Keystore IniF, PID 4 signer IniF.
        assert!(secret_targets_are_deliverable([inie, inif, inif, xkrn].into_iter(), 4));
        // Signer in swap fails closed.
        assert!(!secret_targets_are_deliverable([inif, inif, inis].into_iter(), 4));
        // Keystore in swap fails closed.
        assert!(!secret_targets_are_deliverable([inis, inis, inif].into_iter(), 4));
        // Missing signer fails closed.
        assert!(!secret_targets_are_deliverable([inif, inif].into_iter(), 5));
    }
}

#[cfg(test)]
mod program_identity_tests {
    use super::*;

    fn identity_bytes(entries: &[(&str, u32, [u8; 32])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&PROGRAM_IDENTITY_VERSION.to_le_bytes());
        for (name, length, digest) in entries {
            bytes.extend_from_slice(&(name.len() as u32).to_le_bytes());
            bytes.extend_from_slice(name.as_bytes());
            for _ in 0..((4 - (name.len() & 3)) & 3) {
                bytes.push(0);
            }
            bytes.extend_from_slice(&length.to_le_bytes());
            bytes.extend_from_slice(digest);
        }
        bytes
    }

    #[test]
    fn parses_valid_program_identities() {
        let entries = [("keystore", 1234u32, [7u8; 32]), ("other", 99u32, [8u8; 32])];
        let parsed = parse_program_identities(&identity_bytes(&entries)).expect("valid PIdn");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "keystore");
        assert_eq!(parsed[0].1.length, 1234);
        assert_eq!(parsed[0].1.digest, [7u8; 32]);
    }

    #[test]
    fn rejects_wrong_version() {
        let mut bytes = identity_bytes(&[("keystore", 1, [1u8; 32])]);
        bytes[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_program_identities(&bytes).is_none());
    }

    #[test]
    fn rejects_truncated_or_malformed_entries() {
        assert!(parse_program_identities(&[]).is_none());
        assert!(parse_program_identities(&[1, 0, 0, 0]).is_some());
        let mut bytes = identity_bytes(&[("keystore", 1, [1u8; 32])]);
        bytes.pop();
        assert!(parse_program_identities(&bytes).is_none());
    }

    #[test]
    fn looks_up_identity_by_role_name() {
        let entries = [("keystore", 1234u32, [7u8; 32]), ("other", 99u32, [8u8; 32])];
        let parsed = parse_program_identities(&identity_bytes(&entries)).expect("valid PIdn");
        let identity = identity_for_name(&parsed, b"keystore").expect("keystore identity");
        assert_eq!(identity.length, 1234);
        assert_eq!(identity.digest, [7u8; 32]);
        assert!(identity_for_name(&parsed, b"missing").is_none());
        assert!(identity_for_name(&parsed, &[0xff]).is_none());
    }

    #[test]
    fn rejects_duplicate_names_and_zero_length() {
        assert!(parse_program_identities(&identity_bytes(&[
            ("keystore", 1, [1u8; 32]),
            ("keystore", 2, [2u8; 32])
        ]))
        .is_none());
        assert!(parse_program_identities(&identity_bytes(&[("keystore", 0, [1u8; 32])]))
            .is_none());
    }
}
