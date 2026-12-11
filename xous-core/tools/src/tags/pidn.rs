use std::collections::BTreeMap;
use std::fmt;
use std::io;

use crate::xous_arguments::{XousArgument, XousArgumentCode, XousSize};

pub const PROGRAM_IDENTITY_VERSION: u32 = 1;
pub const PROGRAM_DIGEST_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramIdentity {
    pub length: u32,
    pub digest: [u8; PROGRAM_DIGEST_LEN],
}

#[derive(Debug, Default)]
pub struct ProgramIdentities {
    entries: BTreeMap<String, ProgramIdentity>,
}

impl ProgramIdentities {
    pub fn new() -> Self { Self { entries: BTreeMap::new() } }

    pub fn set(&mut self, name: &str, length: u32, digest: [u8; PROGRAM_DIGEST_LEN]) {
        assert!(
            !self.entries.contains_key(name),
            "duplicate program identity name: {}",
            name
        );
        self.entries.insert(name.to_owned(), ProgramIdentity { length, digest });
    }
}

impl fmt::Display for ProgramIdentities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "    program identities (PIdn):")?;
        for (name, identity) in self.entries.iter() {
            writeln!(f, "        {name}: {} bytes sha256", identity.length)?;
        }
        Ok(())
    }
}

impl XousArgument for ProgramIdentities {
    fn code(&self) -> XousArgumentCode { u32::from_le_bytes(*b"PIdn") }

    fn length(&self) -> XousSize {
        let mut size = 4usize;
        for (name, _) in self.entries.iter() {
            size += 4 + name.len() + ((4 - (name.len() & 3)) & 3) + 4 + PROGRAM_DIGEST_LEN;
        }
        size as XousSize
    }

    fn serialize(&self, output: &mut dyn io::Write) -> io::Result<usize> {
        let mut written = 0;
        written += output.write(&PROGRAM_IDENTITY_VERSION.to_le_bytes())?;
        for (name, identity) in self.entries.iter() {
            written += output.write(&(name.len() as u32).to_le_bytes())?;
            written += output.write(name.as_bytes())?;
            let padding = (4 - (name.len() & 3)) & 3;
            for _ in 0..padding {
                written += output.write(&[0])?;
            }
            written += output.write(&identity.length.to_le_bytes())?;
            written += output.write(&identity.digest)?;
        }
        Ok(written)
    }
}
