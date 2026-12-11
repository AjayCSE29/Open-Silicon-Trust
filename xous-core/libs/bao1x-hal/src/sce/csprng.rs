//! Deterministic ChaCha8 expansion for the post-handoff global CSPRNG.
//!
//! This module provides pseudorandom output from a 256-bit seeded state. It
//! does not add fresh physical entropy; callers must not describe its output as
//! hardware-backed after the ownership handoff.

use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};

fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

/// Generate one 32-bit output and advance the 8-word state.
///
/// The state is treated as a 256-bit seed. One ChaCha8 generator instance is
/// created per call; the returned word is emitted first and the following 256
/// bits become the next state.
pub fn next_u32(state: &mut [u32; 8]) -> u32 {
    let mut seed = [0u8; 32];
    for (chunk, word) in seed.chunks_mut(4).zip(state.iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }

    let mut rng = ChaCha8Rng::from_seed(seed);
    wipe_bytes(&mut seed);
    let output = rng.next_u32();

    let mut next = [0u8; 32];
    for chunk in next.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    for (word, chunk) in state.iter_mut().zip(next.chunks(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    wipe_bytes(&mut next);

    output
}
