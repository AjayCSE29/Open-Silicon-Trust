//! Keystore-side security entropy plumbing.
//!
//! The actual hardware/health checks live in the kernel. This module contains
//! only the bounded word-to-byte fill and typed error propagation so it can be
//! tested with mocked word sources.

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SecurityEntropyError {
    NotReady,
    Timeout,
    HealthFailure,
    RepeatedOutput,
    AccessDenied,
    InternalError,
}

/// Source of four conditioned 32-bit words from the kernel security path.
pub trait WordSource {
    fn next_words(&mut self) -> Result<[u32; 4], SecurityEntropyError>;
}

/// Fill `dest` from four-word batches. On any error, partially written bytes are
/// left for the caller's `Zeroizing` buffer to wipe; no fallback source is used.
pub fn fill_bytes<S: WordSource>(
    source: &mut S,
    dest: &mut [u8],
) -> Result<(), SecurityEntropyError> {
    let mut offset = 0usize;
    while offset < dest.len() {
        let mut words = source.next_words()?;
        for word in words.iter() {
            for &byte in word.to_le_bytes().iter() {
                if offset < dest.len() {
                    dest[offset] = byte;
                    offset += 1;
                }
            }
        }
        zeroize::Zeroize::zeroize(&mut words);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSource {
        calls: usize,
        result: Box<dyn Fn(usize) -> Result<[u32; 4], SecurityEntropyError>>,
    }

    impl WordSource for MockSource {
        fn next_words(&mut self) -> Result<[u32; 4], SecurityEntropyError> {
            self.calls += 1;
            (self.result)(self.calls)
        }
    }

    fn healthy(call: usize) -> Result<[u32; 4], SecurityEntropyError> {
        Ok([call as u32, 0x11, 0x22, 0x33])
    }

    #[test]
    fn fills_in_four_word_batches() {
        let mut source = MockSource { calls: 0, result: Box::new(healthy) };
        let mut dest = [0u8; 32];
        assert_eq!(fill_bytes(&mut source, &mut dest), Ok(()));
        assert_eq!(source.calls, 2);
        assert_eq!(&dest[..4], &1u32.to_le_bytes());
        assert_eq!(&dest[16..20], &2u32.to_le_bytes());
    }

    #[test]
    fn propagates_each_entropy_error_without_fallback() {
        for error in [
            SecurityEntropyError::NotReady,
            SecurityEntropyError::Timeout,
            SecurityEntropyError::HealthFailure,
            SecurityEntropyError::RepeatedOutput,
            SecurityEntropyError::AccessDenied,
            SecurityEntropyError::InternalError,
        ] {
            let mut source = MockSource { calls: 0, result: Box::new(move |_| Err(error)) };
            let mut dest = [0u8; 32];
            assert_eq!(fill_bytes(&mut source, &mut dest), Err(error));
            assert_eq!(source.calls, 1);
        }
    }

    #[test]
    fn failure_on_later_batch_propagates() {
        let mut source = MockSource {
            calls: 0,
            result: Box::new(|call| {
                if call == 1 {
                    healthy(call)
                } else {
                    Err(SecurityEntropyError::Timeout)
                }
            }),
        };
        let mut dest = [0u8; 32];
        assert_eq!(fill_bytes(&mut source, &mut dest), Err(SecurityEntropyError::Timeout));
        assert_eq!(source.calls, 2);
    }

    #[test]
    fn partial_fill_failure_is_never_reported_as_success() {
        let mut source = MockSource {
            calls: 0,
            result: Box::new(|call| {
                if call == 1 {
                    healthy(call)
                } else {
                    Err(SecurityEntropyError::Timeout)
                }
            }),
        };
        let mut dest = [0xaau8; 48];
        assert_eq!(fill_bytes(&mut source, &mut dest), Err(SecurityEntropyError::Timeout));
        assert_eq!(source.calls, 2);
        // The first 16 bytes were written, but no success was returned and no
        // fallback source was invoked.
        assert_eq!(&dest[..4], &1u32.to_le_bytes());
    }
}
