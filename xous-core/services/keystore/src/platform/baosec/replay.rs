//! Keystore-owned replay protection and transaction-approval state.
//!
//! This module is deliberately free of hardware dependencies so it can be
//! tested on the host. The Keystore server supplies the entropy source and the
//! monotonic clock.

#![allow(dead_code)]

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Keystore replay-session identifier length.
pub const SESSION_LEN: usize = 16;
/// Keystore-issued challenge length.
pub const CHALLENGE_LEN: usize = 32;
/// Challenge lifetime in Keystore monotonic milliseconds.
pub const CHALLENGE_TIMEOUT_MS: u64 = 30_000;
/// Minimum interval between successful new challenge generations.
pub const MIN_CHALLENGE_INTERVAL_MS: u64 = 1_000;
/// Maximum number of transaction approval digests retained per boot.
pub const APPROVAL_LEDGER_CAPACITY: usize = 32;

/// Source of fresh session/challenge material. Production uses the Keystore
/// TRNG service; tests use deterministic or failing fakes.
pub trait EntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    EntropyUnavailable,
    CounterExhausted,
    NoPendingChallenge,
    WrongSession,
    WrongCounter,
    WrongChallenge,
    Expired,
    ClockUnavailable,
    RateLimited { retry_after_ms: u64 },
}

/// A challenge returned to the caller. The challenge buffer is zeroized on drop.
pub struct IssuedChallenge {
    pub session_id: [u8; SESSION_LEN],
    pub challenge: Zeroizing<[u8; CHALLENGE_LEN]>,
    pub counter: u64,
    pub expires_at_ms: u64,
}

struct PendingChallenge {
    challenge: Zeroizing<[u8; CHALLENGE_LEN]>,
    counter: u64,
    expires_at_ms: u64,
}

/// Generate a fresh 128-bit session identifier.
pub fn generate_session<E: EntropySource>(entropy: &mut E) -> Result<[u8; SESSION_LEN], ReplayError> {
    let mut session = [0u8; SESSION_LEN];
    entropy
        .fill_bytes(&mut session)
        .map_err(|_| ReplayError::EntropyUnavailable)?;
    if session.iter().all(|&byte| byte == 0) {
        session.zeroize();
        return Err(ReplayError::EntropyUnavailable);
    }
    Ok(session)
}

/// Per-boot challenge state. Only one challenge is outstanding at a time.
pub struct ReplayState {
    session_id: [u8; SESSION_LEN],
    counter: u64,
    last_issued_ms: Option<u64>,
    pending: Option<PendingChallenge>,
}

impl ReplayState {
    pub fn new(session_id: [u8; SESSION_LEN]) -> Self {
        Self { session_id, counter: 0, last_issued_ms: None, pending: None }
    }

    pub fn session_id(&self) -> &[u8; SESSION_LEN] { &self.session_id }

    pub fn counter(&self) -> u64 { self.counter }

    /// Return the outstanding challenge if it is still valid, otherwise issue a
    /// fresh challenge subject to the minimum generation interval.
    ///
    /// A valid pending challenge is returned unchanged. An expired challenge is
    /// cleared. Clock regression or unavailability fails closed. Rate limiting
    /// never consumes entropy and never replaces a valid pending challenge.
    pub fn issue_challenge<E: EntropySource>(
        &mut self,
        now_ms: u64,
        entropy: &mut E,
    ) -> Result<IssuedChallenge, ReplayError> {
        if let Some(last_issued_ms) = self.last_issued_ms {
            if now_ms < last_issued_ms {
                return Err(ReplayError::ClockUnavailable);
            }
        }

        if let Some(pending) = self.pending.as_ref() {
            if now_ms <= pending.expires_at_ms {
                return Ok(IssuedChallenge {
                    session_id: self.session_id,
                    challenge: Zeroizing::new(*pending.challenge),
                    counter: pending.counter,
                    expires_at_ms: pending.expires_at_ms,
                });
            }
            self.pending.take();
        }

        if self.counter == u64::MAX {
            return Err(ReplayError::CounterExhausted);
        }

        if let Some(last_issued_ms) = self.last_issued_ms {
            let elapsed_ms = now_ms.saturating_sub(last_issued_ms);
            if elapsed_ms < MIN_CHALLENGE_INTERVAL_MS {
                return Err(ReplayError::RateLimited {
                    retry_after_ms: MIN_CHALLENGE_INTERVAL_MS - elapsed_ms,
                });
            }
        }

        let mut challenge = Zeroizing::new([0u8; CHALLENGE_LEN]);
        entropy
            .fill_bytes(&mut challenge[..])
            .map_err(|_| ReplayError::EntropyUnavailable)?;
        if challenge.iter().all(|&byte| byte == 0) {
            return Err(ReplayError::EntropyUnavailable);
        }

        self.counter += 1;
        self.last_issued_ms = Some(now_ms);
        let expires_at_ms = now_ms.saturating_add(CHALLENGE_TIMEOUT_MS);
        self.pending = Some(PendingChallenge {
            challenge: Zeroizing::new(*challenge),
            counter: self.counter,
            expires_at_ms,
        });

        Ok(IssuedChallenge {
            session_id: self.session_id,
            challenge,
            counter: self.counter,
            expires_at_ms,
        })
    }

    /// Validate and consume the outstanding challenge.
    ///
    /// On success the pending challenge is removed, so a second call with the
    /// same values returns `NoPendingChallenge`.
    pub fn consume_challenge(
        &mut self,
        session_id: &[u8; SESSION_LEN],
        challenge: &[u8; CHALLENGE_LEN],
        counter: u64,
        now_ms: u64,
    ) -> Result<(), ReplayError> {
        let pending = self.pending.as_ref().ok_or(ReplayError::NoPendingChallenge)?;

        if !bool::from(self.session_id.ct_eq(session_id)) {
            return Err(ReplayError::WrongSession);
        }
        if pending.counter != counter {
            return Err(ReplayError::WrongCounter);
        }
        if now_ms > pending.expires_at_ms {
            self.pending.take();
            return Err(ReplayError::Expired);
        }
        if !bool::from(pending.challenge.ct_eq(challenge)) {
            return Err(ReplayError::WrongChallenge);
        }

        self.pending.take();
        Ok(())
    }
}

impl Drop for ReplayState {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.pending.take();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    Duplicate,
    Full,
}

/// Fixed-capacity, non-evicting ledger of transaction approval digests.
pub struct ApprovalLedger {
    entries: [Option<[u8; 32]>; APPROVAL_LEDGER_CAPACITY],
    len: usize,
}

impl ApprovalLedger {
    pub fn new() -> Self {
        Self { entries: [None; APPROVAL_LEDGER_CAPACITY], len: 0 }
    }

    pub fn len(&self) -> usize { self.len }

    /// Check for a duplicate and reserve a slot. No entry is ever evicted.
    pub fn reserve(&mut self, digest: [u8; 32]) -> Result<(), LedgerError> {
        for entry in self.entries[..self.len].iter().flatten() {
            if bool::from(entry.ct_eq(&digest)) {
                return Err(LedgerError::Duplicate);
            }
        }
        if self.len == APPROVAL_LEDGER_CAPACITY {
            return Err(LedgerError::Full);
        }
        self.entries[self.len] = Some(digest);
        self.len += 1;
        Ok(())
    }
}

impl Default for ApprovalLedger {
    fn default() -> Self { Self::new() }
}

impl Drop for ApprovalLedger {
    fn drop(&mut self) {
        for entry in self.entries.iter_mut() {
            if let Some(digest) = entry {
                digest.zeroize();
            }
        }
        self.len = 0;
    }
}

/// Domain for the future trusted-UI approval token binding.
///
/// This domain is fixed by the protocol and is never supplied by a host or the
/// Burner. It is distinct from the transaction-approval, capability, and BIP32
/// derivation domains.
pub const APPROVAL_TOKEN_DOMAIN: &[u8] = b"OpenSiliconTrust/ApprovalToken/v1";

/// Encoded length of the canonical approval-binding preimage.
pub const APPROVAL_BINDING_ENCODING_LEN: usize =
    APPROVAL_TOKEN_DOMAIN.len() + SESSION_LEN + CHALLENGE_LEN + 8 + 32 + 20 + 4 + 8 + 32;

/// Context that a trusted UI approval must bind.
///
/// This is host-only scaffolding: it defines the exact fields that must be
/// authenticated by the future trusted UI channel. It does not implement token
/// issuance or UI authentication.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApprovalBinding {
    pub session_id: [u8; SESSION_LEN],
    pub challenge: [u8; CHALLENGE_LEN],
    pub counter: u64,
    pub transaction_digest: [u8; 32],
    pub account: [u8; 20],
    pub policy_version: u32,
    pub expires_at_ms: u64,
    pub unique_id: [u8; 32],
}

/// Future one-time approval token.
///
/// `authentication_tag` must be produced and verified by the authenticated
/// trusted UI channel. This scaffold does not generate or validate it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApprovalToken {
    pub binding: ApprovalBinding,
    pub authentication_tag: [u8; 32],
}

/// Canonical, fixed-width encoding of an [`ApprovalBinding`].
///
/// The encoding is a plain concatenation of the following fields, in order:
///
/// | Offset | Length | Field | Encoding |
/// | --- | --- | --- | --- |
/// | 0 | 33 | domain | [`APPROVAL_TOKEN_DOMAIN`] |
/// | 33 | 16 | `session_id` | bytes |
/// | 49 | 32 | `challenge` | bytes |
/// | 81 | 8 | `counter` | `u64` little-endian |
/// | 89 | 32 | `transaction_digest` | bytes |
/// | 121 | 20 | `account` | bytes |
/// | 141 | 4 | `policy_version` | `u32` little-endian |
/// | 145 | 8 | `expires_at_ms` | `u64` little-endian |
/// | 153 | 32 | `unique_id` | bytes |
///
/// Every field has a fixed width, so the concatenation is unambiguous. The
/// function never reads Rust struct layout or padding and uses explicit
/// little-endian integer encoding, so the result is stable across
/// architectures.
pub fn encode_approval_binding(binding: &ApprovalBinding) -> [u8; APPROVAL_BINDING_ENCODING_LEN] {
    fn write(out: &mut [u8], offset: &mut usize, field: &[u8]) {
        let end = *offset + field.len();
        out[*offset..end].copy_from_slice(field);
        *offset = end;
    }

    let mut out = [0u8; APPROVAL_BINDING_ENCODING_LEN];
    let mut offset = 0usize;
    write(&mut out, &mut offset, APPROVAL_TOKEN_DOMAIN);
    write(&mut out, &mut offset, &binding.session_id);
    write(&mut out, &mut offset, &binding.challenge);
    write(&mut out, &mut offset, &binding.counter.to_le_bytes());
    write(&mut out, &mut offset, &binding.transaction_digest);
    write(&mut out, &mut offset, &binding.account);
    write(&mut out, &mut offset, &binding.policy_version.to_le_bytes());
    write(&mut out, &mut offset, &binding.expires_at_ms.to_le_bytes());
    write(&mut out, &mut offset, &binding.unique_id);
    debug_assert_eq!(offset, APPROVAL_BINDING_ENCODING_LEN);
    out
}

/// Digest over every field the trusted UI approval must bind.
///
/// This is a domain-separated binding digest, not an authentication tag. It
/// does not prove that a human approved anything.
pub fn approval_binding_digest(binding: &ApprovalBinding) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(encode_approval_binding(binding));
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..]);
    out
}

impl ApprovalToken {
    /// The canonical binding digest that the UI must authenticate.
    ///
    /// The digest alone is not an authentication tag and does not establish
    /// human approval.
    pub fn binding_digest(&self) -> [u8; 32] {
        approval_binding_digest(&self.binding)
    }
}

/// Expected Keystore context for validating a future approval binding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedApprovalContext {
    pub session_id: [u8; SESSION_LEN],
    pub challenge: [u8; CHALLENGE_LEN],
    pub counter: u64,
    pub transaction_digest: [u8; 32],
    pub account: [u8; 20],
    pub policy_version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalBindingError {
    WrongSession,
    WrongChallenge,
    WrongCounter,
    WrongTransactionDigest,
    WrongAccount,
    WrongPolicyVersion,
    Expired,
}

/// Validate a binding against the current Keystore context.
///
/// This checks binding fields and expiry only. It does not authenticate the
/// approval token, does not prove human approval, and does not consume an
/// approval ID.
///
/// Expiry is exclusive: a binding is invalid once `now_ms >= expires_at_ms`.
/// `now_ms` must come from the Keystore monotonic clock; this function has no
/// clock state and cannot itself detect clock regression. Callers must reject
/// regressions (as the replay state does) and must recheck expiry immediately
/// before any future signing operation, after trusted UI interaction.
pub fn validate_approval_binding(
    binding: &ApprovalBinding,
    expected: &ExpectedApprovalContext,
    now_ms: u64,
) -> Result<(), ApprovalBindingError> {
    if !bool::from(binding.session_id.ct_eq(&expected.session_id)) {
        return Err(ApprovalBindingError::WrongSession);
    }
    if !bool::from(binding.challenge.ct_eq(&expected.challenge)) {
        return Err(ApprovalBindingError::WrongChallenge);
    }
    if binding.counter != expected.counter {
        return Err(ApprovalBindingError::WrongCounter);
    }
    if !bool::from(binding.transaction_digest.ct_eq(&expected.transaction_digest)) {
        return Err(ApprovalBindingError::WrongTransactionDigest);
    }
    if !bool::from(binding.account.ct_eq(&expected.account)) {
        return Err(ApprovalBindingError::WrongAccount);
    }
    if binding.policy_version != expected.policy_version {
        return Err(ApprovalBindingError::WrongPolicyVersion);
    }
    if now_ms >= binding.expires_at_ms {
        return Err(ApprovalBindingError::Expired);
    }
    Ok(())
}

/// Compute the Keystore-side approval digest for a decoded transaction.
///
/// The canonical transaction signing hash binds all transaction fields. The
/// surrounding domain, session, account, path, type and policy version bind the
/// approval to this Keystore boot and policy profile.
pub fn approval_digest(
    session_id: &[u8; SESSION_LEN],
    account: &[u8; 20],
    policy_version: u32,
    request: &signer_core::SignRequest,
) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use signer_core::{DecodedTx, MessageKind};

    let MessageKind::Transaction(tx) = &request.message else {
        return None;
    };

    let (tx_type, chain_id) = match tx {
        DecodedTx::Legacy(t) => (1u8, t.chain_id),
        DecodedTx::Eip1559(t) => (2u8, Some(t.chain_id)),
        DecodedTx::Eip7702(t) => (4u8, Some(t.chain_id)),
    };

    if request.derivation_path != signer_signing::ethereum_derivation_path() {
        return None;
    }

    let signing_hash = signer_signing::signing_hash(request);

    let mut hasher = Sha256::new();
    hasher.update(b"OpenSiliconTrust/TxApproval/v1");
    hasher.update(session_id);
    hasher.update([tx_type]);
    hasher.update([chain_id.is_some() as u8]);
    hasher.update(chain_id.unwrap_or(0).to_le_bytes());
    for child in &request.derivation_path.components {
        hasher.update(child.to_u32().to_le_bytes());
    }
    hasher.update(account);
    hasher.update(signing_hash.as_slice());
    hasher.update(policy_version.to_le_bytes());

    let digest = hasher.finalize();
    let mut approval = [0u8; 32];
    approval.copy_from_slice(&digest[..]);
    Some(approval)
}

/// Verify the optional ERC-4527 expected-signer address against the account
/// derived inside Keystore, and require the fixed Ethereum path.
///
/// In ERC-4527, `address` is the expected signer/account address; it is not an
/// instruction to select an arbitrary key.
pub fn request_matches_account(
    request: &signer_core::SignRequest,
    account: &signer_signing::EthereumAccountPublic,
) -> bool {
    if request.derivation_path != signer_signing::ethereum_derivation_path() {
        return false;
    }
    match request.address {
        Some(address) => address.as_slice() == account.address,
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use signer_core::alloy_consensus::{TxEip1559, TxEip7702, TxLegacy};
    use signer_core::alloy_primitives::{Address, Bytes, TxKind, U256};
    use signer_core::{DecodedTx, MessageKind, SignRequest};

    struct FakeEntropy {
        byte: u8,
        fail: bool,
        calls: usize,
    }

    impl FakeEntropy {
        fn new(byte: u8) -> Self { Self { byte, fail: false, calls: 0 } }
    }

    impl EntropySource for FakeEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ()> {
            self.calls += 1;
            if self.fail {
                return Err(());
            }
            for byte in dest.iter_mut() {
                *byte = self.byte;
                self.byte = self.byte.wrapping_add(1);
                if self.byte == 0 {
                    self.byte = 1;
                }
            }
            Ok(())
        }
    }

    fn session() -> [u8; SESSION_LEN] {
        let mut s = [0u8; SESSION_LEN];
        for (index, byte) in s.iter_mut().enumerate() {
            *byte = index as u8 + 1;
        }
        s
    }

    fn legacy_request(
        to: Address,
        value: u128,
        nonce: u64,
        gas_price: u128,
        chain_id: Option<u64>,
        address: Option<Address>,
    ) -> SignRequest {
        let tx = TxLegacy {
            chain_id,
            nonce,
            gas_price,
            gas_limit: 21_000,
            to: TxKind::Call(to),
            value: U256::from(value),
            input: Bytes::new(),
        };
        SignRequest {
            request_id: Some([0x55; 16]),
            chain_id,
            derivation_path: signer_signing::ethereum_derivation_path(),
            address,
            origin: None,
            raw_sign_data: Vec::new(),
            message: MessageKind::Transaction(DecodedTx::Legacy(tx)),
        }
    }

    fn eip1559_request(
        to: Address,
        value: u128,
        nonce: u64,
        max_fee_per_gas: u128,
        chain_id: u64,
    ) -> SignRequest {
        let tx = signer_core::alloy_consensus::TxEip1559 {
            chain_id,
            nonce,
            max_priority_fee_per_gas: max_fee_per_gas,
            max_fee_per_gas,
            gas_limit: 21_000,
            to: TxKind::Call(to),
            value: U256::from(value),
            input: Bytes::new(),
            access_list: Default::default(),
        };
        SignRequest {
            request_id: Some([0x55; 16]),
            chain_id: Some(chain_id),
            derivation_path: signer_signing::ethereum_derivation_path(),
            address: Some(to),
            origin: None,
            raw_sign_data: Vec::new(),
            message: MessageKind::Transaction(DecodedTx::Eip1559(tx)),
        }
    }

    fn account(address: Address) -> signer_signing::EthereumAccountPublic {
        signer_signing::EthereumAccountPublic {
            address: address.into_array(),
            public_key: [0x04; 65],
        }
    }

    #[test]
    fn challenge_is_issued_with_session_and_monotonic_counter() {
        let mut state = ReplayState::new(session());
        let mut entropy = FakeEntropy::new(0x40);
        let first = state.issue_challenge(100, &mut entropy).unwrap();
        assert_eq!(first.session_id, session());
        assert_eq!(first.counter, 1);
        assert_eq!(first.expires_at_ms, 100 + CHALLENGE_TIMEOUT_MS);
        assert!(first.challenge.iter().any(|&byte| byte != 0));
        assert_eq!(entropy.calls, 1);

        let coalesced = state.issue_challenge(200, &mut entropy).unwrap();
        assert_eq!(coalesced.counter, first.counter);
        assert_eq!(coalesced.expires_at_ms, first.expires_at_ms);
        assert_eq!(*coalesced.challenge, *first.challenge);
        assert_eq!(entropy.calls, 1);

        assert_eq!(
            state.consume_challenge(&session(), &first.challenge, first.counter, 201),
            Ok(())
        );
        let second = state.issue_challenge(100 + MIN_CHALLENGE_INTERVAL_MS, &mut entropy).unwrap();
        assert_eq!(second.counter, 2);
        assert_eq!(state.counter(), 2);
        assert_eq!(entropy.calls, 2);
    }

    #[test]
    fn coalesces_unexpired_pending_without_entropy() {
        let mut state = ReplayState::new(session());
        let mut entropy = FakeEntropy::new(0x10);
        let first = state.issue_challenge(0, &mut entropy).unwrap();
        let mut failing = FakeEntropy { byte: 0xaa, fail: true, calls: 0 };
        let coalesced = state.issue_challenge(10, &mut failing).unwrap();
        assert_eq!(coalesced.counter, first.counter);
        assert_eq!(*coalesced.challenge, *first.challenge);
        assert_eq!(failing.calls, 0);
        assert_eq!(
            state.consume_challenge(&session(), &first.challenge, first.counter, 11),
            Ok(())
        );
    }

    #[test]
    fn rate_limits_new_generation_without_entropy_or_counter_change() {
        let mut state = ReplayState::new(session());
        let mut entropy = FakeEntropy::new(0x18);
        let first = state.issue_challenge(0, &mut entropy).unwrap();
        assert_eq!(
            state.consume_challenge(&session(), &first.challenge, first.counter, 1),
            Ok(())
        );
        assert_eq!(state.counter(), 1);
        assert_eq!(entropy.calls, 1);

        assert!(matches!(
            state.issue_challenge(MIN_CHALLENGE_INTERVAL_MS - 1, &mut entropy),
            Err(ReplayError::RateLimited { retry_after_ms: 1 })
        ));
        assert_eq!(state.counter(), 1);
        assert_eq!(entropy.calls, 1);

        let second = state.issue_challenge(MIN_CHALLENGE_INTERVAL_MS, &mut entropy).unwrap();
        assert_eq!(second.counter, 2);
        assert_eq!(entropy.calls, 2);
    }

    #[test]
    fn clock_regression_fails_closed_without_invalidating_pending() {
        let mut state = ReplayState::new(session());
        let mut entropy = FakeEntropy::new(0x1c);
        let issued = state.issue_challenge(1_000, &mut entropy).unwrap();
        assert!(matches!(
            state.issue_challenge(999, &mut entropy),
            Err(ReplayError::ClockUnavailable)
        ));
        assert_eq!(entropy.calls, 1);
        assert_eq!(
            state.consume_challenge(&session(), &issued.challenge, issued.counter, 1_001),
            Ok(())
        );
    }

    #[test]
    fn challenge_is_one_time_and_expires() {
        let mut state = ReplayState::new(session());
        let mut entropy = FakeEntropy::new(0x20);
        let issued = state.issue_challenge(0, &mut entropy).unwrap();
        let challenge = *issued.challenge;
        let counter = issued.counter;

        assert_eq!(state.consume_challenge(&session(), &challenge, counter, 1), Ok(()));
        assert_eq!(
            state.consume_challenge(&session(), &challenge, counter, 2),
            Err(ReplayError::NoPendingChallenge)
        );

        let issued = state.issue_challenge(MIN_CHALLENGE_INTERVAL_MS, &mut entropy).unwrap();
        let challenge = *issued.challenge;
        let counter = issued.counter;
        assert_eq!(
            state.consume_challenge(
                &session(),
                &challenge,
                counter,
                MIN_CHALLENGE_INTERVAL_MS + CHALLENGE_TIMEOUT_MS + 1,
            ),
            Err(ReplayError::Expired)
        );
        assert_eq!(
            state.consume_challenge(&session(), &challenge, counter, MIN_CHALLENGE_INTERVAL_MS + 11),
            Err(ReplayError::NoPendingChallenge)
        );
    }

    #[test]
    fn wrong_session_counter_and_challenge_fail_without_consuming() {
        let mut state = ReplayState::new(session());
        let mut entropy = FakeEntropy::new(0x30);
        let issued = state.issue_challenge(0, &mut entropy).unwrap();
        let challenge = *issued.challenge;
        let counter = issued.counter;
        let mut other_session = session();
        other_session[0] ^= 1;

        assert_eq!(
            state.consume_challenge(&other_session, &challenge, counter, 1),
            Err(ReplayError::WrongSession)
        );
        assert_eq!(
            state.consume_challenge(&session(), &challenge, counter + 1, 1),
            Err(ReplayError::WrongCounter)
        );
        assert_eq!(
            state.consume_challenge(&session(), &[0xff; CHALLENGE_LEN], counter, 1),
            Err(ReplayError::WrongChallenge)
        );
        assert_eq!(state.consume_challenge(&session(), &challenge, counter, 2), Ok(()));
    }

    #[test]
    fn entropy_failure_and_counter_overflow_fail_closed() {
        let mut state = ReplayState::new(session());
        let mut entropy = FakeEntropy { byte: 1, fail: true, calls: 0 };
        assert!(matches!(
            state.issue_challenge(0, &mut entropy),
            Err(ReplayError::EntropyUnavailable)
        ));

        state.counter = u64::MAX;
        let mut entropy = FakeEntropy::new(1);
        assert!(matches!(
            state.issue_challenge(0, &mut entropy),
            Err(ReplayError::CounterExhausted)
        ));
    }

    #[test]
    fn partial_entropy_failure_does_not_issue_challenge() {
        struct PartialFailEntropy;

        impl EntropySource for PartialFailEntropy {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ()> {
                if let Some(first) = dest.first_mut() {
                    *first = 0xaa;
                }
                Err(())
            }
        }

        let mut state = ReplayState::new(session());
        assert!(matches!(
            state.issue_challenge(0, &mut PartialFailEntropy),
            Err(ReplayError::EntropyUnavailable)
        ));
        assert_eq!(state.counter(), 0);
    }

    #[test]
    fn failed_issuance_does_not_advance_counter_or_last_issue_time() {
        let mut state = ReplayState::new(session());
        let mut good = FakeEntropy::new(1);
        let first = state.issue_challenge(0, &mut good).unwrap();
        assert_eq!(
            state.consume_challenge(&session(), &first.challenge, first.counter, 1),
            Ok(())
        );

        let mut failing = FakeEntropy { byte: 2, fail: true, calls: 0 };
        assert!(matches!(
            state.issue_challenge(MIN_CHALLENGE_INTERVAL_MS, &mut failing),
            Err(ReplayError::EntropyUnavailable)
        ));
        assert_eq!(state.counter(), 1);
        assert_eq!(failing.calls, 1);

        let second = state.issue_challenge(MIN_CHALLENGE_INTERVAL_MS, &mut good).unwrap();
        assert_eq!(second.counter, 2);
    }

    #[test]
    fn session_generation_rejects_entropy_failure_and_zero() {
        let mut failing = FakeEntropy { byte: 1, fail: true, calls: 0 };
        assert_eq!(generate_session(&mut failing), Err(ReplayError::EntropyUnavailable));

        struct ZeroEntropy;
        impl EntropySource for ZeroEntropy {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ()> {
                dest.fill(0);
                Ok(())
            }
        }
        assert_eq!(generate_session(&mut ZeroEntropy), Err(ReplayError::EntropyUnavailable));
    }

    #[test]
    fn ledger_rejects_duplicates_and_never_evicts() {
        let mut ledger = ApprovalLedger::new();
        for index in 0..APPROVAL_LEDGER_CAPACITY {
            let mut digest = [0u8; 32];
            digest[0] = index as u8;
            assert_eq!(ledger.reserve(digest), Ok(()));
        }
        assert_eq!(ledger.len(), APPROVAL_LEDGER_CAPACITY);
        assert_eq!(
            ledger.reserve([0xff; 32]),
            Err(LedgerError::Full),
            "full ledger must not evict an existing digest"
        );
        let mut ledger = ApprovalLedger::new();
        assert_eq!(ledger.reserve([0x42; 32]), Ok(()));
        assert_eq!(ledger.reserve([0x42; 32]), Err(LedgerError::Duplicate));
    }

    #[test]
    fn restart_drops_challenge_state() {
        let mut old = ReplayState::new(session());
        let mut entropy = FakeEntropy::new(0x50);
        let issued = old.issue_challenge(0, &mut entropy).unwrap();
        let challenge = *issued.challenge;
        let counter = issued.counter;
        drop(old);

        let mut restarted = ReplayState::new([0x99; SESSION_LEN]);
        assert_eq!(
            restarted.consume_challenge(&session(), &challenge, counter, 1),
            Err(ReplayError::NoPendingChallenge)
        );
    }

    fn approval_binding() -> ApprovalBinding {
        ApprovalBinding {
            session_id: session(),
            challenge: [0x42; CHALLENGE_LEN],
            counter: 7,
            transaction_digest: [0x11; 32],
            account: [0x22; 20],
            policy_version: 1,
            expires_at_ms: 1_000,
            unique_id: [0x33; 32],
        }
    }

    fn expected_context() -> ExpectedApprovalContext {
        ExpectedApprovalContext {
            session_id: session(),
            challenge: [0x42; CHALLENGE_LEN],
            counter: 7,
            transaction_digest: [0x11; 32],
            account: [0x22; 20],
            policy_version: 1,
        }
    }

    const APPROVAL_BINDING_KAT_HEX: &str = "4f70656e53696c69636f6e54727573742f417070726f76616c546f6b656e2f76310102030405060708090a0b0c0d0e0f10424242424242424242424242424242424242424242424242424242424242424207000000000000001111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222201000000e8030000000000003333333333333333333333333333333333333333333333333333333333333333";
    const APPROVAL_BINDING_KAT_DIGEST_HEX: &str =
        "cea491722b15226107435124a6f2c5980200782caf9f328d2eaea0d284d780ba";

    fn decode_hex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0);
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn digest_with_domain(binding: &ApprovalBinding, domain: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let encoded = encode_approval_binding(binding);
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(&encoded[APPROVAL_TOKEN_DOMAIN.len()..]);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest[..]);
        out
    }

    #[test]
    fn approval_binding_encoding_known_answer() {
        let encoded = encode_approval_binding(&approval_binding());
        let expected = decode_hex(APPROVAL_BINDING_KAT_HEX);

        assert_eq!(APPROVAL_BINDING_ENCODING_LEN, 185);
        assert_eq!(encoded.len(), expected.len());
        assert_eq!(encoded.as_slice(), expected.as_slice());
    }

    #[test]
    fn approval_binding_digest_known_answer() {
        let expected = decode_hex(APPROVAL_BINDING_KAT_DIGEST_HEX);
        let digest = approval_binding_digest(&approval_binding());
        assert_eq!(digest.as_slice(), expected.as_slice());
    }

    #[test]
    fn approval_binding_encoding_is_reproducible() {
        let binding = approval_binding();
        let first = encode_approval_binding(&binding);
        let second = encode_approval_binding(&binding);

        assert_eq!(first, second);
        assert_eq!(&first[..APPROVAL_TOKEN_DOMAIN.len()], APPROVAL_TOKEN_DOMAIN);
        assert_eq!(
            approval_binding_digest(&binding),
            approval_binding_digest(&binding)
        );
    }

    #[test]
    fn approval_binding_encoding_uses_explicit_little_endian_widths() {
        let mut binding = approval_binding();
        binding.counter = 0x0102_0304_0506_0708;
        binding.policy_version = 0x0102_0304;
        binding.expires_at_ms = 0x0102_0304_0506_0708;
        let encoded = encode_approval_binding(&binding);

        assert_eq!(&encoded[81..89], &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        assert_eq!(&encoded[141..145], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(&encoded[145..153], &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    }

    #[test]
    fn approval_binding_digest_has_dedicated_domain() {
        let binding = approval_binding();
        let canonical = approval_binding_digest(&binding);

        assert_eq!(digest_with_domain(&binding, APPROVAL_TOKEN_DOMAIN), canonical);
        assert_ne!(
            digest_with_domain(&binding, b"OpenSiliconTrust/TxApproval/v1"),
            canonical
        );
        assert_ne!(
            digest_with_domain(&binding, b"OpenSiliconTrust/ApprovalToken/v2"),
            canonical
        );
        assert_ne!(
            APPROVAL_TOKEN_DOMAIN,
            b"OpenSiliconTrust/TxApproval/v1".as_slice()
        );
        assert_ne!(
            APPROVAL_TOKEN_DOMAIN,
            b"OpenSiliconTrust/SignCap/v1".as_slice()
        );
        assert_ne!(
            APPROVAL_TOKEN_DOMAIN,
            b"OpenSiliconTrust/Ethereum/BIP32/v1".as_slice()
        );
    }

    #[test]
    fn approval_binding_validates_current_context() {
        let binding = approval_binding();
        let expected = expected_context();
        assert_eq!(validate_approval_binding(&binding, &expected, 999), Ok(()));
        assert_eq!(
            validate_approval_binding(&binding, &expected, 1_000),
            Err(ApprovalBindingError::Expired)
        );
    }

    #[test]
    fn approval_binding_rejects_each_context_substitution() {
        let binding = approval_binding();
        let expected = expected_context();

        let mut wrong = expected;
        wrong.session_id[0] ^= 1;
        assert_eq!(validate_approval_binding(&binding, &wrong, 1), Err(ApprovalBindingError::WrongSession));

        let mut wrong = expected;
        wrong.challenge[0] ^= 1;
        assert_eq!(validate_approval_binding(&binding, &wrong, 1), Err(ApprovalBindingError::WrongChallenge));

        let mut wrong = expected;
        wrong.counter += 1;
        assert_eq!(validate_approval_binding(&binding, &wrong, 1), Err(ApprovalBindingError::WrongCounter));

        let mut wrong = expected;
        wrong.transaction_digest[0] ^= 1;
        assert_eq!(
            validate_approval_binding(&binding, &wrong, 1),
            Err(ApprovalBindingError::WrongTransactionDigest)
        );

        let mut wrong = expected;
        wrong.account[0] ^= 1;
        assert_eq!(validate_approval_binding(&binding, &wrong, 1), Err(ApprovalBindingError::WrongAccount));

        let mut wrong = expected;
        wrong.policy_version += 1;
        assert_eq!(
            validate_approval_binding(&binding, &wrong, 1),
            Err(ApprovalBindingError::WrongPolicyVersion)
        );
    }

    #[test]
    fn approval_binding_rejects_multiple_context_substitutions() {
        let binding = approval_binding();
        let expected = expected_context();

        let mut wrong = expected;
        wrong.session_id[0] ^= 1;
        wrong.challenge[0] ^= 1;
        wrong.counter += 1;
        wrong.transaction_digest[0] ^= 1;
        wrong.account[0] ^= 1;
        wrong.policy_version += 1;
        assert_eq!(
            validate_approval_binding(&binding, &wrong, 1),
            Err(ApprovalBindingError::WrongSession)
        );

        let mut wrong = expected;
        wrong.account[0] ^= 1;
        wrong.policy_version += 1;
        assert_eq!(
            validate_approval_binding(&binding, &wrong, 1),
            Err(ApprovalBindingError::WrongAccount)
        );
    }

    #[test]
    fn approval_binding_expiry_boundaries() {
        let mut binding = approval_binding();
        let expected = expected_context();

        binding.expires_at_ms = 1_000;
        assert_eq!(validate_approval_binding(&binding, &expected, 999), Ok(()));
        assert_eq!(
            validate_approval_binding(&binding, &expected, 1_000),
            Err(ApprovalBindingError::Expired)
        );
        assert_eq!(
            validate_approval_binding(&binding, &expected, 1_001),
            Err(ApprovalBindingError::Expired)
        );

        binding.expires_at_ms = 0;
        assert_eq!(
            validate_approval_binding(&binding, &expected, 0),
            Err(ApprovalBindingError::Expired)
        );

        binding.expires_at_ms = 1;
        assert_eq!(validate_approval_binding(&binding, &expected, 0), Ok(()));

        binding.expires_at_ms = u64::MAX;
        assert_eq!(
            validate_approval_binding(&binding, &expected, u64::MAX - 1),
            Ok(())
        );
        assert_eq!(
            validate_approval_binding(&binding, &expected, u64::MAX),
            Err(ApprovalBindingError::Expired)
        );
    }

    #[test]
    fn approval_binding_expiry_is_pure_and_needs_monotonic_caller() {
        let mut binding = approval_binding();
        let expected = expected_context();
        binding.expires_at_ms = 1_000;

        // This stateless comparison cannot detect a regressed clock. Callers
        // must use Keystore monotonic time and reject regressions; the replay
        // state already does so before issuing or consuming challenges.
        assert_eq!(validate_approval_binding(&binding, &expected, 500), Ok(()));
        assert_eq!(
            validate_approval_binding(&binding, &expected, 1_000),
            Err(ApprovalBindingError::Expired)
        );
    }

    #[test]
    fn approval_token_digest_binds_every_context_field() {
        let baseline = approval_binding_digest(&approval_binding());

        let mut changed_session = approval_binding();
        changed_session.session_id[0] ^= 1;
        assert_ne!(approval_binding_digest(&changed_session), baseline);

        let mut changed_challenge = approval_binding();
        changed_challenge.challenge[0] ^= 1;
        assert_ne!(approval_binding_digest(&changed_challenge), baseline);

        let mut changed_counter = approval_binding();
        changed_counter.counter += 1;
        assert_ne!(approval_binding_digest(&changed_counter), baseline);

        let mut changed_transaction = approval_binding();
        changed_transaction.transaction_digest[0] ^= 1;
        assert_ne!(approval_binding_digest(&changed_transaction), baseline);

        let mut changed_account = approval_binding();
        changed_account.account[0] ^= 1;
        assert_ne!(approval_binding_digest(&changed_account), baseline);

        let mut changed_policy = approval_binding();
        changed_policy.policy_version += 1;
        assert_ne!(approval_binding_digest(&changed_policy), baseline);

        let mut changed_expiry = approval_binding();
        changed_expiry.expires_at_ms += 1;
        assert_ne!(approval_binding_digest(&changed_expiry), baseline);

        let mut changed_id = approval_binding();
        changed_id.unique_id[0] ^= 1;
        assert_ne!(approval_binding_digest(&changed_id), baseline);

        let mut changed_many = approval_binding();
        changed_many.session_id[0] ^= 1;
        changed_many.counter += 1;
        changed_many.policy_version += 1;
        changed_many.expires_at_ms += 1;
        changed_many.unique_id[0] ^= 1;
        assert_ne!(approval_binding_digest(&changed_many), baseline);
        assert_ne!(approval_binding_digest(&changed_many), approval_binding_digest(&changed_session));
    }

    #[test]
    fn approval_token_carries_binding_digest_and_authentication_tag() {
        let token = ApprovalToken {
            binding: approval_binding(),
            authentication_tag: [0x55; 32],
        };
        assert_eq!(token.binding_digest(), approval_binding_digest(&token.binding));
        assert_eq!(token.authentication_tag, [0x55; 32]);
    }

    #[test]
    fn approval_digest_rejects_non_fixed_path() {
        let recipient = Address::from([0x11; 20]);
        let mut request = legacy_request(recipient, 100, 1, 10, Some(11155111), Some(recipient));
        request.derivation_path.components[4].index = 1;
        assert!(approval_digest(&session(), &recipient.into_array(), 1, &request).is_none());
    }

    #[test]
    fn approval_digest_binds_transaction_fields_and_session() {
        let recipient = Address::from([0x11; 20]);
        let account = account(recipient);
        let base = legacy_request(recipient, 100, 1, 10, Some(11155111), Some(recipient));
        let baseline = approval_digest(&session(), &account.address, 1, &base).unwrap();

        let changed_value = legacy_request(recipient, 101, 1, 10, Some(11155111), Some(recipient));
        let changed_fee = legacy_request(recipient, 100, 1, 11, Some(11155111), Some(recipient));
        let changed_nonce = legacy_request(recipient, 100, 2, 10, Some(11155111), Some(recipient));
        let changed_chain = legacy_request(recipient, 100, 1, 10, Some(1), Some(recipient));
        let changed_to = legacy_request(Address::from([0x22; 20]), 100, 1, 10, Some(11155111), Some(recipient));

        for request in [&changed_value, &changed_fee, &changed_nonce, &changed_chain, &changed_to] {
            let digest = approval_digest(&session(), &account.address, 1, request).unwrap();
            assert_ne!(digest, baseline);
        }

        let mut other_session = session();
        other_session[1] ^= 1;
        assert_ne!(
            approval_digest(&other_session, &account.address, 1, &base).unwrap(),
            baseline
        );
        assert_ne!(
            approval_digest(&session(), &account.address, 2, &base).unwrap(),
            baseline
        );
    }

    #[test]
    fn approval_digest_binds_account_and_transaction_type() {
        let recipient = Address::from([0x11; 20]);
        let acct = account(recipient);
        let legacy = legacy_request(recipient, 100, 1, 10, Some(11155111), Some(recipient));
        let eip1559 = eip1559_request(recipient, 100, 1, 10, 11155111);
        let legacy_digest = approval_digest(&session(), &acct.address, 1, &legacy).unwrap();
        let eip1559_digest = approval_digest(&session(), &acct.address, 1, &eip1559).unwrap();
        assert_ne!(legacy_digest, eip1559_digest);

        let other_account = account(Address::from([0x22; 20]));
        assert_ne!(
            approval_digest(&session(), &other_account.address, 1, &legacy).unwrap(),
            legacy_digest
        );
    }

    #[test]
    fn address_binding_requires_fixed_path_and_derived_account() {
        let address = Address::from([0x11; 20]);
        let account = account(address);
        let matching = legacy_request(address, 1, 0, 1, Some(11155111), Some(address));
        assert!(request_matches_account(&matching, &account));

        let wrong = legacy_request(address, 1, 0, 1, Some(11155111), Some(Address::from([0x22; 20])));
        assert!(!request_matches_account(&wrong, &account));

        let no_address = legacy_request(address, 1, 0, 1, Some(11155111), None);
        assert!(request_matches_account(&no_address, &account));

        let mut wrong_path = no_address;
        wrong_path.derivation_path.components[4].index = 1;
        assert!(!request_matches_account(&wrong_path, &account));
    }

    fn transaction_request(tx: DecodedTx) -> SignRequest {
        SignRequest {
            request_id: None,
            chain_id: None,
            derivation_path: signer_signing::ethereum_derivation_path(),
            address: None,
            origin: None,
            raw_sign_data: Vec::new(),
            message: MessageKind::Transaction(tx),
        }
    }

    fn eip1559_transaction() -> TxEip1559 {
        TxEip1559 {
            chain_id: 11_155_111,
            nonce: 1,
            max_priority_fee_per_gas: 2,
            max_fee_per_gas: 3,
            gas_limit: 21_000,
            to: TxKind::Call(Address::from([0x11; 20])),
            value: U256::from(4u64),
            input: Bytes::new(),
            access_list: Default::default(),
        }
    }

    fn eip7702_transaction() -> TxEip7702 {
        TxEip7702 {
            chain_id: 11_155_111,
            nonce: 1,
            max_priority_fee_per_gas: 2,
            max_fee_per_gas: 3,
            gas_limit: 21_000,
            to: Address::from([0x11; 20]),
            value: U256::from(4u64),
            input: Bytes::new(),
            access_list: Default::default(),
            authorization_list: Vec::new(),
        }
    }

    #[test]
    fn approval_digest_binds_eip1559_fields() {
        let account = Address::from([0x22; 20]);
        let base = eip1559_transaction();
        let baseline =
            approval_digest(&session(), &account.into_array(), 1, &transaction_request(DecodedTx::Eip1559(base.clone())))
                .unwrap();

        let mut variants = Vec::new();
        let mut tx = base.clone();
        tx.chain_id += 1;
        variants.push(("chain_id", tx));
        let mut tx = base.clone();
        tx.nonce += 1;
        variants.push(("nonce", tx));
        let mut tx = base.clone();
        tx.max_priority_fee_per_gas += 1;
        variants.push(("max_priority_fee_per_gas", tx));
        let mut tx = base.clone();
        tx.max_fee_per_gas += 1;
        variants.push(("max_fee_per_gas", tx));
        let mut tx = base.clone();
        tx.gas_limit += 1;
        variants.push(("gas_limit", tx));
        let mut tx = base.clone();
        tx.to = TxKind::Call(Address::from([0x33; 20]));
        variants.push(("to", tx));
        let mut tx = base.clone();
        tx.to = TxKind::Create;
        variants.push(("contract creation", tx));
        let mut tx = base.clone();
        tx.value += U256::from(1u64);
        variants.push(("value", tx));
        let mut tx = base;
        tx.input = Bytes::from_static(b"x");
        variants.push(("input", tx));

        for (label, tx) in variants {
            let digest = approval_digest(
                &session(),
                &account.into_array(),
                1,
                &transaction_request(DecodedTx::Eip1559(tx)),
            )
            .unwrap();
            assert_ne!(digest, baseline, "{label} must change the EIP-1559 approval digest");
        }
    }

    #[test]
    fn approval_digest_binds_eip7702_fields() {
        let account = Address::from([0x22; 20]);
        let base = eip7702_transaction();
        let baseline =
            approval_digest(&session(), &account.into_array(), 1, &transaction_request(DecodedTx::Eip7702(base.clone())))
                .unwrap();

        let mut variants = Vec::new();
        let mut tx = base.clone();
        tx.chain_id += 1;
        variants.push(("chain_id", tx));
        let mut tx = base.clone();
        tx.nonce += 1;
        variants.push(("nonce", tx));
        let mut tx = base.clone();
        tx.max_priority_fee_per_gas += 1;
        variants.push(("max_priority_fee_per_gas", tx));
        let mut tx = base.clone();
        tx.max_fee_per_gas += 1;
        variants.push(("max_fee_per_gas", tx));
        let mut tx = base.clone();
        tx.gas_limit += 1;
        variants.push(("gas_limit", tx));
        let mut tx = base.clone();
        tx.to = Address::from([0x33; 20]);
        variants.push(("to", tx));
        let mut tx = base.clone();
        tx.value += U256::from(1u64);
        variants.push(("value", tx));
        let mut tx = base;
        tx.input = Bytes::from_static(b"x");
        variants.push(("input", tx));

        for (label, tx) in variants {
            let digest = approval_digest(
                &session(),
                &account.into_array(),
                1,
                &transaction_request(DecodedTx::Eip7702(tx)),
            )
            .unwrap();
            assert_ne!(digest, baseline, "{label} must change the EIP-7702 approval digest");
        }
    }

    #[test]
    fn approval_digest_handles_maximum_transaction_values() {
        let account = Address::from([0x22; 20]);
        let tx = TxEip1559 {
            chain_id: u64::MAX,
            nonce: u64::MAX,
            max_priority_fee_per_gas: u128::MAX,
            max_fee_per_gas: u128::MAX,
            gas_limit: u64::MAX,
            to: TxKind::Call(Address::from([0x11; 20])),
            value: U256::MAX,
            input: Bytes::new(),
            access_list: Default::default(),
        };
        let digest = approval_digest(
            &session(),
            &account.into_array(),
            1,
            &transaction_request(DecodedTx::Eip1559(tx.clone())),
        )
        .unwrap();

        let mut changed = tx;
        changed.nonce = 0;
        let changed = approval_digest(
            &session(),
            &account.into_array(),
            1,
            &transaction_request(DecodedTx::Eip1559(changed)),
        )
        .unwrap();
        assert_ne!(digest, changed);
    }
}
