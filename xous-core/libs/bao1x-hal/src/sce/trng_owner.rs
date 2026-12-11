//! Kernel-owned TRNG ownership state machine.
//!
//! This module is deliberately hardware-free so the transition rules can be
//! tested on the host.

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum TrngOwner {
    /// Kernel bootstrap may seed the global CSPRNG from raw hardware.
    KernelSeed = 0,
    /// Global seeding is complete; security initialization is in progress.
    SecurityInit = 1,
    /// Security initialization succeeded; only the PID-3 security path may
    /// access the physical TRNG.
    SecurityOnly = 2,
    /// No further physical TRNG access is permitted for the rest of this boot.
    Quarantined = 3,
}

impl TrngOwner {
    /// Decode a stored owner value. Unknown values fail closed.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::KernelSeed,
            1 => Self::SecurityInit,
            2 => Self::SecurityOnly,
            _ => Self::Quarantined,
        }
    }

    pub const fn as_u8(self) -> u8 { self as u8 }

    /// True only while the kernel may still read raw hardware for global
    /// CSPRNG seeding.
    pub const fn may_access_raw(self) -> bool { matches!(self, Self::KernelSeed) }

    /// True once the ownership handoff has occurred.
    pub const fn is_handoff(self) -> bool {
        matches!(self, Self::SecurityOnly | Self::Quarantined)
    }

    /// True only while the security entropy path may access hardware.
    pub const fn security_available(self) -> bool { matches!(self, Self::SecurityOnly) }

    /// True while bounded security raw access is allowed during initialization
    /// or normal security-only operation.
    pub const fn security_may_access_raw(self) -> bool {
        matches!(self, Self::SecurityInit | Self::SecurityOnly)
    }

    /// Allowed irreversible transitions for the current boot.
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::KernelSeed, Self::SecurityInit)
                | (Self::KernelSeed, Self::Quarantined)
                | (Self::SecurityInit, Self::SecurityOnly)
                | (Self::SecurityInit, Self::Quarantined)
                | (Self::SecurityOnly, Self::Quarantined)
        )
    }
}

/// Security-operation failures that make the physical TRNG unavailable for the
/// remainder of the boot.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SecurityFailureClass {
    HardwareHealth,
    StickyHealth,
    PollBudgetExhausted,
    ReadinessTimeout,
    RejectedOutput,
    UnexpectedState,
}

impl SecurityFailureClass {
    pub const fn quarantines(self) -> bool { true }
}

/// Caller-facing rejections that must not quarantine the hardware.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SecurityCallerError {
    NotAuthorized,
    NotReady,
}

impl SecurityCallerError {
    pub const fn quarantines(self) -> bool { false }
}
