#![allow(dead_code)]

// Exercise the pure TRNG polling/ownership/CSPRNG logic without pulling the
// hardware-facing bao1x-hal build into a host target.
#[path = "../../bao1x-hal/src/sce/trng_poll.rs"]
mod trng_poll;
#[path = "../../bao1x-hal/src/sce/trng_owner.rs"]
mod trng_owner;
#[path = "../../bao1x-hal/src/sce/csprng.rs"]
mod csprng;

#[cfg(test)]
mod tests {
    use super::csprng;
    use super::trng_owner::{SecurityCallerError, SecurityFailureClass, TrngOwner};
    use std::collections::HashSet;

    #[test]
    fn ownership_transitions_are_monotonic() {
        assert!(TrngOwner::KernelSeed.can_transition_to(TrngOwner::SecurityInit));
        assert!(TrngOwner::SecurityInit.can_transition_to(TrngOwner::SecurityOnly));
        assert!(TrngOwner::SecurityInit.can_transition_to(TrngOwner::Quarantined));
        assert!(TrngOwner::SecurityOnly.can_transition_to(TrngOwner::Quarantined));

        assert!(!TrngOwner::SecurityOnly.can_transition_to(TrngOwner::KernelSeed));
        assert!(!TrngOwner::SecurityOnly.can_transition_to(TrngOwner::SecurityInit));
        assert!(!TrngOwner::Quarantined.can_transition_to(TrngOwner::KernelSeed));
        assert!(!TrngOwner::Quarantined.can_transition_to(TrngOwner::SecurityOnly));
        assert!(!TrngOwner::KernelSeed.can_transition_to(TrngOwner::SecurityOnly));
    }

    #[test]
    fn raw_access_is_limited_to_kernel_seed() {
        assert!(TrngOwner::KernelSeed.may_access_raw());
        assert!(!TrngOwner::SecurityInit.may_access_raw());
        assert!(!TrngOwner::SecurityOnly.may_access_raw());
        assert!(!TrngOwner::Quarantined.may_access_raw());
    }

    #[test]
    fn security_raw_access_is_limited_to_init_and_security_only() {
        assert!(!TrngOwner::KernelSeed.security_may_access_raw());
        assert!(TrngOwner::SecurityInit.security_may_access_raw());
        assert!(TrngOwner::SecurityOnly.security_may_access_raw());
        assert!(!TrngOwner::Quarantined.security_may_access_raw());
    }

    #[test]
    fn security_operation_failures_quarantine() {
        for failure in [
            SecurityFailureClass::HardwareHealth,
            SecurityFailureClass::StickyHealth,
            SecurityFailureClass::PollBudgetExhausted,
            SecurityFailureClass::ReadinessTimeout,
            SecurityFailureClass::RejectedOutput,
            SecurityFailureClass::UnexpectedState,
        ] {
            assert!(failure.quarantines());
        }
    }

    #[test]
    fn caller_errors_do_not_quarantine() {
        assert!(!SecurityCallerError::NotAuthorized.quarantines());
        assert!(!SecurityCallerError::NotReady.quarantines());
    }

    #[test]
    fn unknown_owner_value_fails_closed() {
        assert_eq!(TrngOwner::from_u8(0), TrngOwner::KernelSeed);
        assert_eq!(TrngOwner::from_u8(2), TrngOwner::SecurityOnly);
        assert_eq!(TrngOwner::from_u8(3), TrngOwner::Quarantined);
        assert_eq!(TrngOwner::from_u8(99), TrngOwner::Quarantined);
    }

    #[test]
    fn csprng_is_deterministic_for_the_same_state() {
        let seed = [
            0x0123_4567,
            0x89ab_cdef,
            0x1111_2222,
            0x3333_4444,
            0x5555_6666,
            0x7777_8888,
            0x9999_aaaa,
            0xbbbb_cccc,
        ];
        let mut a = seed;
        let mut b = seed;
        assert_eq!(csprng::next_u32(&mut a), csprng::next_u32(&mut b));
        assert_eq!(a, b);
    }

    #[test]
    fn csprng_advances_state_and_varies_output() {
        let mut state = [
            0x0123_4567,
            0x89ab_cdef,
            0x1111_2222,
            0x3333_4444,
            0x5555_6666,
            0x7777_8888,
            0x9999_aaaa,
            0xbbbb_cccc,
        ];
        let original = state;
        let mut outputs = HashSet::new();
        for _ in 0..1024 {
            outputs.insert(csprng::next_u32(&mut state));
        }
        assert_ne!(state, original);
        assert_eq!(outputs.len(), 1024);
    }
}
