use sha2::{Digest, Sha256};

use crate::capability::{
    PROGRAM_IDENTITY_VERSION, ProgramIdentity, capability_targets_eligible, checked_program_range,
    identity_for_name, keystore_role_valid, parse_pnam_entries, parse_program_identities,
    program_bytes_match, resolve_signer_pid, select_signer_relative_pid, should_provision_capability,
};
use crate::pidn::ProgramIdentities;
use crate::xous_arguments::XousArgument;

const INIE: u32 = u32::from_le_bytes(*b"IniE");
const INIF: u32 = u32::from_le_bytes(*b"IniF");
const INIS: u32 = u32::from_le_bytes(*b"IniS");
const XKRN: u32 = u32::from_le_bytes(*b"XKrn");

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn program(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|index| seed.wrapping_add((index as u8).wrapping_mul(37))).collect()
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

fn identity_bytes(entries: &[(&str, u32, [u8; 32])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PROGRAM_IDENTITY_VERSION.to_le_bytes());
    for (name, length, digest) in entries {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        for _ in 0..((4 - (name.len() & 3)) & 3) {
            out.push(0);
        }
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(digest);
    }
    out
}

fn generator_identity_bytes(entries: &[(&str, u32, [u8; 32])]) -> Vec<u8> {
    let mut identities = ProgramIdentities::new();
    for (name, length, digest) in entries {
        identities.set(name, *length, *digest);
    }
    let mut out = Vec::new();
    identities.serialize(&mut out).expect("serialize PIdn");
    out
}

fn keystore_identity_ok(pidn: Option<&[u8]>, bytes: &[u8]) -> bool {
    let Some(parsed) = pidn.and_then(parse_program_identities) else {
        return false;
    };
    let Some(identity) = identity_for_name(&parsed, b"keystore") else {
        return false;
    };
    program_bytes_match(bytes, identity)
}

fn detached_signer_identity_ok(pnam: &[u8], pidn: Option<&[u8]>, bytes: &[u8]) -> bool {
    let Some(roles) = parse_pnam_entries(pnam) else {
        return false;
    };
    let Some(relative_pid) = select_signer_relative_pid(&roles) else {
        return false;
    };
    let Some(name) = roles.iter().find(|(pid, _)| *pid == relative_pid).map(|(_, name)| *name) else {
        return false;
    };
    let Some(parsed) = pidn.and_then(parse_program_identities) else {
        return false;
    };
    let Some(identity) = identity_for_name(&parsed, name) else {
        return false;
    };
    program_bytes_match(bytes, identity)
}

#[derive(Clone, Copy)]
struct EligibilityInput<'a> {
    main_pnam: &'a [u8],
    main_pidn: Option<&'a [u8]>,
    main_tag_names: &'a [u32],
    main_process_count: usize,
    detached_pnam: &'a [u8],
    detached_pidn: Option<&'a [u8]>,
    detached_count: usize,
    keystore_program: &'a [u8],
    signer_program: &'a [u8],
}

fn evaluate(input: EligibilityInput<'_>) -> (bool, Option<u32>) {
    let main_roles = parse_pnam_entries(input.main_pnam);
    let keystore_valid = main_roles.as_ref().map(|roles| keystore_role_valid(roles)).unwrap_or(false);
    let keystore_ok = keystore_identity_ok(input.main_pidn, input.keystore_program);
    let detached_roles = parse_pnam_entries(input.detached_pnam);
    let signer_pid = detached_roles
        .as_ref()
        .and_then(|roles| resolve_signer_pid(input.main_process_count, input.detached_count, roles));
    let signer_ok =
        detached_signer_identity_ok(input.detached_pnam, input.detached_pidn, input.signer_program);
    let eligible = capability_targets_eligible(
        keystore_valid,
        keystore_ok,
        signer_pid,
        signer_ok,
        input.main_tag_names.iter().copied(),
    );
    (eligible, signer_pid)
}

fn valid_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let keystore_program = program(0x11, 777);
    let signer_program = program(0x22, 555);
    let main_pnam = pnam_bytes(&[(2, b"ticktimer"), (3, b"keystore"), (4, b"names")]);
    let main_pidn = generator_identity_bytes(&[
        ("keystore", keystore_program.len() as u32, sha256(&keystore_program)),
        ("ticktimer", 10, [3u8; 32]),
    ]);
    let detached_pnam = pnam_bytes(&[(1, b"eth-burner")]);
    let detached_pidn =
        generator_identity_bytes(&[("eth-burner", signer_program.len() as u32, sha256(&signer_program))]);
    (main_pnam, main_pidn, detached_pnam, detached_pidn, keystore_program, signer_program)
}

#[test]
fn generator_serialization_round_trips_through_loader_parser() {
    let bytes = program(0x5a, 1234);
    let serialized = generator_identity_bytes(&[
        ("keystore", bytes.len() as u32, sha256(&bytes)),
        ("other", 99, [8u8; 32]),
    ]);
    assert_eq!(u32::from_le_bytes(serialized[..4].try_into().unwrap()), PROGRAM_IDENTITY_VERSION);

    let parsed = parse_program_identities(&serialized).expect("valid generated PIdn");
    assert_eq!(parsed.len(), 2);
    let identity = identity_for_name(&parsed, b"keystore").expect("keystore identity");
    assert_eq!(identity.length, bytes.len() as u32);
    assert_eq!(identity.digest, sha256(&bytes));
    assert!(program_bytes_match(&bytes, identity));
    assert!(identity_for_name(&parsed, b"missing").is_none());
}

#[test]
fn modified_program_bytes_are_rejected() {
    let bytes = program(0x31, 512);
    let identity = ProgramIdentity { length: bytes.len() as u32, digest: sha256(&bytes) };
    assert!(program_bytes_match(&bytes, &identity));

    let mut modified = bytes.clone();
    modified[256] ^= 1;
    assert!(!program_bytes_match(&modified, &identity));
}

#[test]
fn length_and_range_mismatches_are_rejected() {
    let bytes = program(0x42, 512);
    let identity = ProgramIdentity { length: bytes.len() as u32, digest: sha256(&bytes) };
    assert!(!program_bytes_match(&bytes[..bytes.len() - 1], &identity));
    assert!(checked_program_range(0x1000, 0x200, 0).is_none());
    assert!(checked_program_range(usize::MAX, 2, 1).is_none());
    assert!(checked_program_range(usize::MAX, u32::MAX, u32::MAX).is_none());

    let (start, end) = checked_program_range(0x1000, 0x200, 0x40).expect("valid range");
    assert_eq!((start, end), (0x1200, 0x1240));
    assert!(!program_bytes_match(&bytes[1..=bytes.len() - 1], &identity));
}

#[test]
fn name_mismatch_does_not_resolve_to_another_identity() {
    let parsed = parse_program_identities(&generator_identity_bytes(&[("keystore", 1, [1u8; 32])]))
        .expect("valid PIdn");
    assert!(identity_for_name(&parsed, b"keystore").is_some());
    assert!(identity_for_name(&parsed, b"renamed-keystore").is_none());
    assert!(identity_for_name(&parsed, &[0xff]).is_none());
}

#[test]
#[should_panic(expected = "duplicate program identity name")]
fn duplicate_generator_name_is_a_clear_build_error() {
    let mut identities = ProgramIdentities::new();
    identities.set("keystore", 1, [1u8; 32]);
    identities.set("keystore", 2, [2u8; 32]);
}

#[test]
fn duplicate_loader_table_is_rejected() {
    let duplicate = identity_bytes(&[("keystore", 1, [1u8; 32]), ("keystore", 2, [2u8; 32])]);
    assert!(parse_program_identities(&duplicate).is_none());
}

#[test]
fn malformed_metadata_is_rejected() {
    assert!(parse_program_identities(&[]).is_none());
    assert!(parse_program_identities(&[1, 0, 0, 0]).is_some());

    let mut truncated = identity_bytes(&[("keystore", 1, [1u8; 32])]);
    truncated.pop();
    assert!(parse_program_identities(&truncated).is_none());

    let mut bad_padding = identity_bytes(&[("abc", 1, [1u8; 32])]);
    bad_padding[4 + 4 + 3] = 1;
    assert!(parse_program_identities(&bad_padding).is_none());

    assert!(parse_program_identities(&identity_bytes(&[("keystore", 0, [1u8; 32])])).is_none());

    let mut version_two = identity_bytes(&[("keystore", 1, [1u8; 32])]);
    version_two[..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(parse_program_identities(&version_two).is_none());

    let trailing = identity_bytes(&[("keystore", 1, [1u8; 32]), ("other", 2, [2u8; 32])]);
    assert!(parse_program_identities(&trailing).is_some());
    let mut trailing_partial = trailing.clone();
    trailing_partial.extend_from_slice(&[1, 2, 3]);
    assert!(parse_program_identities(&trailing_partial).is_none());
}

#[test]
fn detached_signer_identities_are_bound_to_the_selected_name() {
    let signer_program = program(0x66, 640);
    let pnam = pnam_bytes(&[(1, b"eth-burner")]);
    let pidn =
        generator_identity_bytes(&[("eth-burner", signer_program.len() as u32, sha256(&signer_program))]);

    assert!(detached_signer_identity_ok(&pnam, Some(&pidn), &signer_program));
    let mut modified = signer_program.clone();
    modified[0] ^= 0xff;
    assert!(!detached_signer_identity_ok(&pnam, Some(&pidn), &modified));

    let renamed = pnam_bytes(&[(1, b"renamed")]);
    assert!(!detached_signer_identity_ok(&renamed, Some(&pidn), &signer_program));

    let duplicate = identity_bytes(&[
        ("eth-burner", signer_program.len() as u32, sha256(&signer_program)),
        ("eth-burner", signer_program.len() as u32, sha256(&signer_program)),
    ]);
    assert!(!detached_signer_identity_ok(&pnam, Some(&duplicate), &signer_program));
}

#[test]
fn capability_eligibility_matrix() {
    let (main_pnam, main_pidn, detached_pnam, detached_pidn, keystore_program, signer_program) =
        valid_fixture();
    let tags = [INIE, INIF, INIF, INIF];
    let base = EligibilityInput {
        main_pnam: &main_pnam,
        main_pidn: Some(&main_pidn),
        main_tag_names: &tags,
        main_process_count: 3,
        detached_pnam: &detached_pnam,
        detached_pidn: Some(&detached_pidn),
        detached_count: 1,
        keystore_program: &keystore_program,
        signer_program: &signer_program,
    };
    let (eligible, signer_pid) = evaluate(base);
    assert!(eligible);
    assert_eq!(signer_pid, Some(5));
    assert!(should_provision_capability(3, signer_pid, eligible));
    assert!(should_provision_capability(5, signer_pid, eligible));
    assert!(!should_provision_capability(4, signer_pid, eligible));

    let missing_main_pidn = EligibilityInput { main_pidn: None, ..base };
    assert!(!evaluate(missing_main_pidn).0);

    let duplicate_main = identity_bytes(&[
        ("keystore", keystore_program.len() as u32, sha256(&keystore_program)),
        ("keystore", 1, [9u8; 32]),
    ]);
    let duplicate_main_pidn = EligibilityInput { main_pidn: Some(&duplicate_main), ..base };
    assert!(!evaluate(duplicate_main_pidn).0);

    let missing_detached_pidn = EligibilityInput { detached_pidn: None, ..base };
    assert!(!evaluate(missing_detached_pidn).0);

    let duplicate_detached = identity_bytes(&[
        ("eth-burner", signer_program.len() as u32, sha256(&signer_program)),
        ("eth-burner", 1, [7u8; 32]),
    ]);
    let duplicate_detached_pidn = EligibilityInput { detached_pidn: Some(&duplicate_detached), ..base };
    assert!(!evaluate(duplicate_detached_pidn).0);

    let mut bad_keystore = keystore_program.clone();
    bad_keystore[0] ^= 1;
    assert!(!evaluate(EligibilityInput { keystore_program: &bad_keystore, ..base }).0);

    let short_keystore =
        identity_bytes(&[("keystore", keystore_program.len() as u32 - 1, sha256(&keystore_program))]);
    assert!(!evaluate(EligibilityInput { main_pidn: Some(&short_keystore), ..base }).0);

    let mut bad_signer = signer_program.clone();
    bad_signer[0] ^= 1;
    assert!(!evaluate(EligibilityInput { signer_program: &bad_signer, ..base }).0);

    let short_signer =
        identity_bytes(&[("eth-burner", signer_program.len() as u32 - 1, sha256(&signer_program))]);
    assert!(!evaluate(EligibilityInput { detached_pidn: Some(&short_signer), ..base }).0);

    let wrong_keystore_pid = pnam_bytes(&[(2, b"keystore"), (3, b"other")]);
    assert!(!evaluate(EligibilityInput { main_pnam: &wrong_keystore_pid, ..base }).0);

    assert!(!capability_targets_eligible(true, true, Some(3), true, tags.iter().copied()));

    let wrong_tag_type = [INIE, INIS, INIF, INIF];
    assert!(!evaluate(EligibilityInput { main_tag_names: &wrong_tag_type, ..base }).0);
    let non_init_signer = [INIE, INIF, INIF, XKRN];
    assert!(!evaluate(EligibilityInput { main_tag_names: &non_init_signer, ..base }).0);
    let signer_in_swap = [INIE, INIF, INIF, INIS];
    assert!(!evaluate(EligibilityInput { main_tag_names: &signer_in_swap, ..base }).0);

    let missing_identity_entry = generator_identity_bytes(&[("other", 1, [1u8; 32])]);
    assert!(!evaluate(EligibilityInput { main_pidn: Some(&missing_identity_entry), ..base }).0);

    let legacy = EligibilityInput { main_pidn: None, detached_pidn: None, ..base };
    let (legacy_eligible, _) = evaluate(legacy);
    assert!(!legacy_eligible);
    assert!(!should_provision_capability(3, Some(5), legacy_eligible));
    assert!(keystore_role_valid(&parse_pnam_entries(&main_pnam).unwrap()));
}
