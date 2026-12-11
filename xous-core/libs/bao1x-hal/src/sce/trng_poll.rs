//! Pure polling and refill accounting for the TRNG raw path.
//!
//! This module deliberately has no hardware dependencies so its exact
//! accounting can be exercised by the host test crate.

#[allow(dead_code)]
pub(crate) const RAW_ENTRIES: usize = 16;
#[allow(dead_code)]
pub(crate) const RAW_GUARDBAND: usize = 2;

/// Number of bounded readiness waits performed by one full buffer refill.
#[allow(dead_code)]
pub(crate) const RAW_WAITS_PER_REFILL: u32 = (RAW_ENTRIES + RAW_GUARDBAND) as u32;

/// Explicit polling budget for a sequence of TRNG readiness waits.
///
/// A budget is consumed by every status-register read, including the read that
/// observes `BUFREADY`. When the budget reaches zero, no further status reads
/// are allowed and the caller must fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollBudget {
    remaining: u32,
}

impl PollBudget {
    pub const fn new(remaining: u32) -> Self { Self { remaining } }

    pub const fn remaining(&self) -> u32 { self.remaining }

    /// Consume one poll. Returns `false` when no budget remains.
    ///
    /// The zero-budget case never reads hardware and never underflows.
    pub fn try_consume(&mut self) -> bool {
        match self.remaining.checked_sub(1) {
            Some(remaining) => {
                self.remaining = remaining;
                true
            }
            None => false,
        }
    }
}

/// Wait for a readiness predicate, bounded by both a per-wait poll limit and
/// the shared total budget.
#[allow(dead_code)]
pub(crate) fn wait_ready<F>(budget: &mut PollBudget, max_polls: u32, is_ready: &mut F) -> bool
where
    F: FnMut() -> bool,
{
    let mut polls = 0u32;
    while polls < max_polls {
        if !budget.try_consume() {
            return false;
        }
        polls = polls.saturating_add(1);
        if is_ready() {
            return true;
        }
    }
    false
}

/// Refill the software raw buffer and perform the existing guardband steps,
/// charging every readiness wait to the same budget.
///
/// On failure, entries already filled remain in `raw`; the caller owns any
/// cleanup policy for shared buffer state.
#[allow(dead_code)]
pub(crate) fn refill_raw_buffer<F, G, H>(
    raw: &mut [Option<u32>; RAW_ENTRIES],
    budget: &mut PollBudget,
    max_polls: u32,
    mut is_ready: F,
    mut read_sample: G,
    mut guardband_read: H,
) -> bool
where
    F: FnMut() -> bool,
    G: FnMut() -> u32,
    H: FnMut(),
{
    for entry in raw.iter_mut() {
        if !wait_ready(budget, max_polls, &mut is_ready) {
            return false;
        }
        *entry = Some(read_sample());
    }

    for _ in 0..RAW_GUARDBAND {
        if !wait_ready(budget, max_polls, &mut is_ready) {
            return false;
        }
        guardband_read();
    }
    true
}

/// Take the first buffered raw word, if any. This path performs no polling.
#[allow(dead_code)]
pub(crate) fn take_buffered(raw: &mut [Option<u32>; RAW_ENTRIES]) -> Option<u32> {
    for entry in raw.iter_mut() {
        if let Some(word) = entry.take() {
            return Some(word);
        }
    }
    None
}

/// Budget used by the single-shot compatibility API.
#[allow(dead_code)]
pub(crate) fn single_shot_poll_budget(max_polls: u32) -> PollBudget {
    PollBudget::new(max_polls.saturating_mul(RAW_WAITS_PER_REFILL))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_budget_consumes_and_exhausts() {
        let mut budget = PollBudget::new(2);
        assert_eq!(budget.remaining(), 2);
        assert!(budget.try_consume());
        assert_eq!(budget.remaining(), 1);
        assert!(budget.try_consume());
        assert_eq!(budget.remaining(), 0);
        assert!(!budget.try_consume());
        assert_eq!(budget.remaining(), 0);
    }

    #[test]
    fn poll_budget_zero_never_reads() {
        let mut budget = PollBudget::new(0);
        let mut reads = 0;
        let ready = wait_ready(&mut budget, 10, &mut || {
            reads += 1;
            true
        });
        assert!(!ready);
        assert_eq!(reads, 0);
    }

    #[test]
    fn poll_budget_integer_boundary() {
        let mut budget = PollBudget::new(u32::MAX);
        assert!(budget.try_consume());
        assert_eq!(budget.remaining(), u32::MAX - 1);
        assert_eq!(single_shot_poll_budget(u32::MAX).remaining(), u32::MAX);
        assert_eq!(single_shot_poll_budget(1_000_000).remaining(), 18_000_000);
    }

    #[test]
    fn wait_ready_counts_successful_probe() {
        let mut budget = PollBudget::new(10);
        let mut reads = 0;
        let ready = wait_ready(&mut budget, 10, &mut || {
            reads += 1;
            reads == 3
        });
        assert!(ready);
        assert_eq!(reads, 3);
        assert_eq!(budget.remaining(), 7);
    }

    #[test]
    fn wait_ready_uses_budget_across_calls() {
        let mut budget = PollBudget::new(5);
        let reads = core::cell::Cell::new(0u32);
        let mut never = || {
            reads.set(reads.get() + 1);
            false
        };
        assert!(!wait_ready(&mut budget, 3, &mut never));
        assert_eq!(reads.get(), 3);
        assert_eq!(budget.remaining(), 2);
        assert!(!wait_ready(&mut budget, 10, &mut never));
        assert_eq!(reads.get(), 5);
        assert_eq!(budget.remaining(), 0);
        assert!(!wait_ready(&mut budget, 10, &mut never));
        assert_eq!(reads.get(), 5);
    }

    #[test]
    fn wait_ready_respects_per_wait_cap_without_draining_budget() {
        let mut budget = PollBudget::new(100);
        let mut reads = 0;
        let ready = wait_ready(&mut budget, 4, &mut || {
            reads += 1;
            false
        });
        assert!(!ready);
        assert_eq!(reads, 4);
        assert_eq!(budget.remaining(), 96);
    }

    #[test]
    fn refill_success_consumes_refill_and_guardband() {
        let mut raw = [None; RAW_ENTRIES];
        let mut budget = PollBudget::new(100);
        let mut reads = 0u32;
        let mut samples = 0u32;
        let mut guardband = 0u32;
        let ok = refill_raw_buffer(
            &mut raw,
            &mut budget,
            5,
            || {
                reads += 1;
                true
            },
            || {
                samples += 1;
                samples
            },
            || {
                guardband += 1;
            },
        );
        assert!(ok);
        assert_eq!(reads, RAW_WAITS_PER_REFILL);
        assert_eq!(samples, RAW_ENTRIES as u32);
        assert_eq!(guardband, RAW_GUARDBAND as u32);
        assert_eq!(budget.remaining(), 100 - RAW_WAITS_PER_REFILL);
        assert!(raw.iter().all(|entry| entry.is_some()));
    }

    #[test]
    fn refill_timeout_midway_leaves_partial_buffer() {
        let mut raw = [None; RAW_ENTRIES];
        let mut budget = PollBudget::new(100);
        let mut reads = 0u32;
        let mut samples = 0u32;
        let mut guardband = 0u32;
        let ok = refill_raw_buffer(
            &mut raw,
            &mut budget,
            3,
            || {
                reads += 1;
                reads <= 5
            },
            || {
                samples += 1;
                samples
            },
            || {
                guardband += 1;
            },
        );
        assert!(!ok);
        assert_eq!(reads, 5 + 3);
        assert_eq!(samples, 5);
        assert_eq!(guardband, 0);
        assert!(raw[..5].iter().all(|entry| entry.is_some()));
        assert!(raw[5..].iter().all(|entry| entry.is_none()));
        assert_eq!(budget.remaining(), 100 - 8);
    }

    #[test]
    fn refill_timeout_during_guardband() {
        let mut raw = [None; RAW_ENTRIES];
        let mut budget = PollBudget::new(100);
        let mut reads = 0u32;
        let mut samples = 0u32;
        let mut guardband = 0u32;
        let ok = refill_raw_buffer(
            &mut raw,
            &mut budget,
            2,
            || {
                reads += 1;
                reads <= (RAW_ENTRIES as u32 + 1)
            },
            || {
                samples += 1;
                samples
            },
            || {
                guardband += 1;
            },
        );
        assert!(!ok);
        assert_eq!(samples, RAW_ENTRIES as u32);
        assert_eq!(guardband, 1);
        assert_eq!(reads, RAW_ENTRIES as u32 + 1 + 2);
        assert!(raw.iter().all(|entry| entry.is_some()));
    }

    #[test]
    fn refill_budget_is_not_implicitly_reset() {
        let mut raw = [None; RAW_ENTRIES];
        let mut budget = PollBudget::new(RAW_WAITS_PER_REFILL);
        let reads = core::cell::Cell::new(0u32);
        let mut ready = || {
            reads.set(reads.get() + 1);
            true
        };
        assert!(refill_raw_buffer(&mut raw, &mut budget, 5, &mut ready, &mut || 1, &mut || {}));
        assert_eq!(budget.remaining(), 0);
        assert_eq!(reads.get(), RAW_WAITS_PER_REFILL);

        let mut second = [None; RAW_ENTRIES];
        assert!(!refill_raw_buffer(
            &mut second,
            &mut budget,
            5,
            &mut ready,
            &mut || 1,
            &mut || {}
        ));
        assert_eq!(reads.get(), RAW_WAITS_PER_REFILL);
        assert_eq!(budget.remaining(), 0);
        assert!(second.iter().all(|entry| entry.is_none()));
    }

    #[test]
    fn drain_path_does_not_poll_or_consume_budget() {
        let mut raw = [None; RAW_ENTRIES];
        raw[0] = Some(11);
        raw[1] = Some(22);
        let budget = PollBudget::new(0);
        assert_eq!(take_buffered(&mut raw), Some(11));
        assert_eq!(take_buffered(&mut raw), Some(22));
        assert_eq!(take_buffered(&mut raw), None);
        assert_eq!(budget.remaining(), 0);
    }
}
