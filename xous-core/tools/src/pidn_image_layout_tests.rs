use std::convert::TryInto;
use std::io::Cursor;

use sha2::{Digest, Sha256};

use crate::elf::{MiniElfFlags, MiniElfSection};
use crate::tags::inif::IniF;
use crate::tags::inis::IniS;
use crate::tags::memory::{MemoryRegion, MemoryRegions};
use crate::tags::pidn::ProgramIdentities;
use crate::tags::pnam::ProcessNames;
use crate::xous_arguments::XousArguments;

const DETACHED_DIFF: u32 = 0x260000;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn program(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|index| seed.wrapping_add((index as u8).wrapping_mul(29))).collect()
}

fn tag_entries(image: &[u8]) -> Vec<(&[u8], &[u8])> {
    let total = u32::from_le_bytes(image[8..12].try_into().unwrap()) as usize * 4;
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset < total {
        let name = &image[offset..offset + 4];
        let size = u16::from_le_bytes(image[offset + 6..offset + 8].try_into().unwrap()) as usize * 4;
        let data = &image[offset + 8..offset + 8 + size];
        entries.push((name, data));
        offset += 8 + size;
    }
    entries
}

fn load_offset(image: &[u8], tag: &[u8]) -> u32 {
    let entry = tag_entries(image).into_iter().find(|(name, _)| *name == tag).expect("tag was not emitted");
    u32::from_le_bytes(entry.1[..4].try_into().unwrap())
}

fn build_image(detached: bool, with_mrex: bool, alignment: usize, bytes: &[u8]) -> Vec<u8> {
    let section = MiniElfSection {
        virt: 0x1_0000 + alignment as u32,
        size: bytes.len() as u32,
        flags: MiniElfFlags::NONE,
        name: ".text".to_string(),
    };
    let inif = IniF::new(0x1_0000 + alignment as u32, vec![section], bytes.to_vec(), alignment);

    let mut args = XousArguments::new(0, 0, 0);
    if detached {
        args.set_detached_offset(DETACHED_DIFF - 0x1000);
    }
    if with_mrex {
        let mut regions = MemoryRegions::new();
        regions.add(MemoryRegion::new(0x6000_0000, 0x1000, MemoryRegion::make_name("sram")));
        args.add(regions);
    }
    args.add(inif);

    let mut names = ProcessNames::new();
    names.set(1, "eth-burner");
    args.add(names);

    let mut identities = ProgramIdentities::new();
    identities.set("eth-burner", bytes.len() as u32, sha256(bytes));
    args.add(identities);

    let mut out = Cursor::new(Vec::new());
    args.write(&mut out).expect("write image");
    out.into_inner()
}

fn assert_program_layout(detached: bool, with_mrex: bool, alignment: usize, bytes: &[u8]) {
    let image = build_image(detached, with_mrex, alignment, bytes);
    let bias = if detached { DETACHED_DIFF as usize } else { 0 };
    let data_start = load_offset(&image, b"IniF") as usize - bias;
    assert_eq!(&image[data_start..data_start + bytes.len()], bytes);

    let pidn = tag_entries(&image)
        .into_iter()
        .find(|(name, _)| *name == b"PIdn")
        .expect("PIdn tag was not emitted")
        .1;
    assert_eq!(u32::from_le_bytes(pidn[..4].try_into().unwrap()), 1);
    let name_len = u32::from_le_bytes(pidn[4..8].try_into().unwrap()) as usize;
    assert_eq!(&pidn[8..8 + name_len], b"eth-burner");
    let length_offset = 8 + name_len + ((4 - (name_len & 3)) & 3);
    let declared_len = u32::from_le_bytes(pidn[length_offset..length_offset + 4].try_into().unwrap());
    assert_eq!(declared_len, bytes.len() as u32);
    assert_eq!(&pidn[length_offset + 4..length_offset + 36], &sha256(bytes));
}

#[test]
fn main_image_load_offset_matches_pidn_program_range() {
    for alignment in [0usize, 0x10, 0x100, 0x114, 0x800] {
        assert_program_layout(false, true, alignment, &program(0x11, 777));
    }
}

#[test]
fn main_image_without_mrex_load_offset_matches_program_range() {
    for alignment in [0usize, 0x10, 0x100, 0x114, 0x800] {
        assert_program_layout(false, false, alignment, &program(0x22, 555));
    }
}

#[test]
fn detached_image_load_offset_matches_pidn_program_range() {
    for alignment in [0usize, 0x10, 0x100, 0x114, 0x800] {
        assert_program_layout(true, false, alignment, &program(0x33, 641));
    }
}

#[test]
fn swap_image_offsets_remain_page_aligned() {
    let bytes = program(0x44, 509);
    let section = MiniElfSection {
        virt: 0x1_0000,
        size: bytes.len() as u32,
        flags: MiniElfFlags::NONE,
        name: ".text".to_string(),
    };
    let mut args = XousArguments::new(0, 0, 0);
    args.add(IniS::new(0x1_0000, vec![section], bytes.clone()));

    let mut out = Cursor::new(Vec::new());
    args.write(&mut out).expect("write swap image");
    let image = out.into_inner();
    let data_start = load_offset(&image, b"IniS") as usize;
    assert_eq!(data_start & 0xfff, 0);
    assert_eq!(&image[data_start..data_start + bytes.len()], &bytes[..]);
}
