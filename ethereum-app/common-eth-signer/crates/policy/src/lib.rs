//! Device-side signing policy for Open Silicon Trust.
//!
//! This module validates decoded requests before signing.
//! Host-side validation is never considered authoritative.

use core::fmt;

use signer_core::alloy_primitives::{Address, U256};
use signer_core::{ChildNumber, DecodedTx, DerivationPath, MessageKind, SignRequest, TxDisplay};

pub const SEPOLIA_CHAIN_ID: u64 = 11155111;

/// Version of the trusted policy profile. Bound into transaction approval digests.
pub const POLICY_VERSION: u32 = 1;

// 0.01 ETH in wei.
pub const MAX_TRANSFER_WEI: u128 = 10_000_000_000_000_000;

// 0.001 ETH in wei. This limits the maximum total transaction fee.
pub const MAX_TOTAL_FEE_WEI: u128 = 1_000_000_000_000_000;

// Strict native-ETH-transfer profile: exactly 21,000 gas.
pub const STANDARD_TRANSFER_GAS_LIMIT: u64 = 21_000;

/// Trusted aggregate per-boot budget limits. There is deliberately no default
/// configured budget: production must supply a trusted policy source first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetLimits {
    pub max_total_value_wei: u128,
    pub max_total_fee_wei: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetError {
    /// No trusted aggregate budget has been configured.
    Unavailable,
    ValueExceeded,
    FeeExceeded,
    Overflow,
}

/// Fixed-memory per-boot aggregate budget. Reservation is all-or-nothing; a
/// failed reservation does not consume budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregateBudget {
    limits: Option<BudgetLimits>,
    spent_value: U256,
    spent_fee: U256,
}

impl AggregateBudget {
    pub const fn new(limits: Option<BudgetLimits>) -> Self {
        Self { limits, spent_value: U256::ZERO, spent_fee: U256::ZERO }
    }

    pub fn limits(&self) -> Option<BudgetLimits> { self.limits }

    pub fn spent_value(&self) -> U256 { self.spent_value }

    pub fn spent_fee(&self) -> U256 { self.spent_fee }

    pub fn try_reserve(&mut self, value: U256, max_fee: U256) -> Result<(), BudgetError> {
        let limits = self.limits.ok_or(BudgetError::Unavailable)?;
        let new_value = self.spent_value.checked_add(value).ok_or(BudgetError::Overflow)?;
        let new_fee = self.spent_fee.checked_add(max_fee).ok_or(BudgetError::Overflow)?;

        if new_value > U256::from(limits.max_total_value_wei) {
            return Err(BudgetError::ValueExceeded);
        }
        if new_fee > U256::from(limits.max_total_fee_wei) {
            return Err(BudgetError::FeeExceeded);
        }

        self.spent_value = new_value;
        self.spent_fee = new_fee;
        Ok(())
    }
}

/// Trusted policy configuration abstraction.
///
/// The default is fail-closed: empty allowlist and no aggregate budget. A
/// production configuration must be compiled into signed firmware or supplied
/// through independently authenticated, versioned and anti-rollback-protected
/// data.
#[derive(Debug, Clone, Copy)]
pub struct PolicyConfig<'a> {
    pub allowed_recipients: &'a [Address],
    pub aggregate_budget: Option<BudgetLimits>,
    pub version: u32,
}

impl Default for PolicyConfig<'_> {
    fn default() -> Self {
        Self { allowed_recipients: &[], aggregate_budget: None, version: POLICY_VERSION }
    }
}

/// Compile-time trusted policy profile.
///
/// This is intentionally fail-closed: empty recipient allowlist and no
/// aggregate budget. A production profile may only replace it through signed
/// firmware or independently authenticated, versioned, anti-rollback-protected
/// policy data.
pub const TRUSTED_POLICY_CONFIG: PolicyConfig<'static> =
    PolicyConfig { allowed_recipients: &[], aggregate_budget: None, version: POLICY_VERSION };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    UnsupportedPayload,
    UnsupportedTransactionType,
    ChainBindingMismatch,
    WrongChain,
    ReplayProtectionRequired,
    DerivationPathNotAllowed,
    ContractCreationNotAllowed,
    CalldataNotAllowed,
    RecipientNotAllowlisted,
    TransferLimitExceeded,
    FeeLimitExceeded,
    AccessListNotAllowed,
    InvalidGasLimit,
    PriorityFeeExceedsMaxFee,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsupportedPayload => "only Ethereum transactions are permitted",
            Self::UnsupportedTransactionType => "transaction type is not permitted",
            Self::ChainBindingMismatch => "request and transaction chain IDs differ",
            Self::WrongChain => "only Sepolia transactions are permitted",
            Self::ReplayProtectionRequired => {
                "legacy transaction requires EIP-155 replay protection"
            }
            Self::DerivationPathNotAllowed => "derivation path is not permitted",
            Self::ContractCreationNotAllowed => "contract creation is not permitted",
            Self::CalldataNotAllowed => "transaction calldata is not permitted",
            Self::RecipientNotAllowlisted => "recipient is not allowlisted",
            Self::TransferLimitExceeded => "transfer exceeds the configured limit",
            Self::FeeLimitExceeded => "maximum transaction fee exceeds the configured limit",
            Self::AccessListNotAllowed => "EIP-1559 access lists are not permitted",
            Self::InvalidGasLimit => "only 21000-gas native ETH transfers are permitted",
            Self::PriorityFeeExceedsMaxFee => "priority fee exceeds maximum fee",
        };

        f.write_str(message)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionType {
    Legacy,
    Eip1559,
    Eip7702,
}

pub struct Policy<'a> {
    allowed_recipients: &'a [Address],
    version: u32,
}

impl<'a> Policy<'a> {
    pub const fn new(allowed_recipients: &'a [Address]) -> Self {
        Self { allowed_recipients, version: POLICY_VERSION }
    }

    pub const fn from_config(config: PolicyConfig<'a>) -> Self {
        Self { allowed_recipients: config.allowed_recipients, version: config.version }
    }

    pub const fn version(&self) -> u32 { self.version }

    pub const fn allowed_recipients(&self) -> &[Address] { self.allowed_recipients }

    /// Validate a fully decoded signing request.
    ///
    /// Must be called inside the device signing process, before
    /// invoking the Ethereum signing implementation.
    pub fn validate(&self, request: &SignRequest) -> Result<(), PolicyError> {
        request
            .validate_chain_binding()
            .map_err(|_| PolicyError::ChainBindingMismatch)?;

        let MessageKind::Transaction(tx) = &request.message else {
            return Err(PolicyError::UnsupportedPayload);
        };

        let (tx_type, chain_id) = match tx {
            DecodedTx::Legacy(t) => {
                validate_gas_limit(t.gas_limit)?;
                (TransactionType::Legacy, t.chain_id)
            }
            DecodedTx::Eip1559(t) => {
                validate_gas_limit(t.gas_limit)?;
                validate_access_list_empty(t.access_list.is_empty())?;
                validate_eip1559_fees(t.max_fee_per_gas, t.max_priority_fee_per_gas)?;
                (TransactionType::Eip1559, Some(t.chain_id))
            }
            DecodedTx::Eip7702(_) => {
                return Err(PolicyError::UnsupportedTransactionType);
            }
        };

        let display = tx.display();

        validate_fields(
            &request.derivation_path,
            tx_type,
            chain_id,
            &display,
            self.allowed_recipients,
        )
    }
}

fn validate_gas_limit(gas_limit: u64) -> Result<(), PolicyError> {
    if gas_limit == STANDARD_TRANSFER_GAS_LIMIT {
        Ok(())
    } else {
        Err(PolicyError::InvalidGasLimit)
    }
}

fn validate_access_list_empty(is_empty: bool) -> Result<(), PolicyError> {
    if is_empty {
        Ok(())
    } else {
        Err(PolicyError::AccessListNotAllowed)
    }
}

fn validate_eip1559_fees(
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> Result<(), PolicyError> {
    if max_priority_fee_per_gas <= max_fee_per_gas {
        Ok(())
    } else {
        Err(PolicyError::PriorityFeeExceedsMaxFee)
    }
}

fn is_approved_path(path: &DerivationPath) -> bool {
    let expected = [
        ChildNumber {
            index: 44,
            hardened: true,
        },
        ChildNumber {
            index: 60,
            hardened: true,
        },
        ChildNumber {
            index: 0,
            hardened: true,
        },
        ChildNumber {
            index: 0,
            hardened: false,
        },
        ChildNumber {
            index: 0,
            hardened: false,
        },
    ];

    path.components.as_slice() == expected.as_slice()
}

fn validate_fields(
    path: &DerivationPath,
    tx_type: TransactionType,
    chain_id: Option<u64>,
    tx: &TxDisplay,
    allowed_recipients: &[Address],
) -> Result<(), PolicyError> {
    if !is_approved_path(path) {
        return Err(PolicyError::DerivationPathNotAllowed);
    }

    match tx_type {
        TransactionType::Legacy => {
            if chain_id.is_none() {
                return Err(PolicyError::ReplayProtectionRequired);
            }
        }
        TransactionType::Eip1559 => {}
        TransactionType::Eip7702 => {
            return Err(PolicyError::UnsupportedTransactionType);
        }
    }

    if chain_id != Some(SEPOLIA_CHAIN_ID) {
        return Err(PolicyError::WrongChain);
    }

    if !tx.calldata.is_empty() {
        return Err(PolicyError::CalldataNotAllowed);
    }

    let recipient = tx.to.ok_or(PolicyError::ContractCreationNotAllowed)?;

    if !allowed_recipients.contains(&recipient) {
        return Err(PolicyError::RecipientNotAllowlisted);
    }

    if tx.value > U256::from(MAX_TRANSFER_WEI) {
        return Err(PolicyError::TransferLimitExceeded);
    }

    if tx.max_fee > U256::from(MAX_TOTAL_FEE_WEI) {
        return Err(PolicyError::FeeLimitExceeded);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_path() -> DerivationPath {
        DerivationPath {
            components: vec![
                ChildNumber {
                    index: 44,
                    hardened: true,
                },
                ChildNumber {
                    index: 60,
                    hardened: true,
                },
                ChildNumber {
                    index: 0,
                    hardened: true,
                },
                ChildNumber {
                    index: 0,
                    hardened: false,
                },
                ChildNumber {
                    index: 0,
                    hardened: false,
                },
            ],
        }
    }

    fn tx_display(
        recipient: Option<Address>,
        value: u128,
        max_fee: u128,
        calldata: Vec<u8>,
    ) -> TxDisplay {
        TxDisplay {
            to: recipient,
            value: U256::from(value),
            max_fee: U256::from(max_fee),
            chain_id: Some(SEPOLIA_CHAIN_ID),
            calldata,
            calldata_digest: None,
        }
    }

    fn validate(
        tx_type: TransactionType,
        chain_id: Option<u64>,
        display: &TxDisplay,
        allowlist: &[Address],
    ) -> Result<(), PolicyError> {
        validate_fields(&demo_path(), tx_type, chain_id, display, allowlist)
    }

    #[test]
    fn accepts_allowlisted_sepolia_eip1559_transfer() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), MAX_TRANSFER_WEI, MAX_TOTAL_FEE_WEI, vec![]);

        assert_eq!(
            validate(
                TransactionType::Eip1559,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[recipient],
            ),
            Ok(())
        );
    }

    #[test]
    fn accepts_replay_protected_legacy_transaction() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, 100, vec![]);

        assert_eq!(
            validate(
                TransactionType::Legacy,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[recipient],
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_pre_eip155_legacy_transaction() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, 100, vec![]);

        assert_eq!(
            validate(TransactionType::Legacy, None, &display, &[recipient]),
            Err(PolicyError::ReplayProtectionRequired)
        );
    }

    #[test]
    fn rejects_wrong_chain() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, 100, vec![]);

        assert_eq!(
            validate(TransactionType::Eip1559, Some(1), &display, &[recipient]),
            Err(PolicyError::WrongChain)
        );
    }

    #[test]
    fn rejects_eip7702() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, 100, vec![]);

        assert_eq!(
            validate(
                TransactionType::Eip7702,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[recipient],
            ),
            Err(PolicyError::UnsupportedTransactionType)
        );
    }

    #[test]
    fn rejects_unknown_recipient() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, 100, vec![]);

        assert_eq!(
            validate(
                TransactionType::Eip1559,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[],
            ),
            Err(PolicyError::RecipientNotAllowlisted)
        );
    }

    #[test]
    fn rejects_contract_creation() {
        let display = tx_display(None, 100, 100, vec![]);

        assert_eq!(
            validate(
                TransactionType::Eip1559,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[],
            ),
            Err(PolicyError::ContractCreationNotAllowed)
        );
    }

    #[test]
    fn rejects_calldata() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, 100, vec![0x12]);

        assert_eq!(
            validate(
                TransactionType::Eip1559,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[recipient],
            ),
            Err(PolicyError::CalldataNotAllowed)
        );
    }

    #[test]
    fn rejects_excessive_transfer() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), MAX_TRANSFER_WEI + 1, 100, vec![]);

        assert_eq!(
            validate(
                TransactionType::Eip1559,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[recipient],
            ),
            Err(PolicyError::TransferLimitExceeded)
        );
    }

    #[test]
    fn rejects_excessive_total_fee() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, MAX_TOTAL_FEE_WEI + 1, vec![]);

        assert_eq!(
            validate(
                TransactionType::Eip1559,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[recipient],
            ),
            Err(PolicyError::FeeLimitExceeded)
        );
    }

    #[test]
    fn rejects_unapproved_derivation_path() {
        let recipient = Address::from([0x11; 20]);
        let display = tx_display(Some(recipient), 100, 100, vec![]);
        let mut path = demo_path();
        path.components[4].index = 1;

        assert_eq!(
            validate_fields(
                &path,
                TransactionType::Eip1559,
                Some(SEPOLIA_CHAIN_ID),
                &display,
                &[recipient],
            ),
            Err(PolicyError::DerivationPathNotAllowed)
        );
    }

    #[test]
    fn accepts_standard_transfer_gas_limit() {
        assert_eq!(validate_gas_limit(STANDARD_TRANSFER_GAS_LIMIT), Ok(()));
    }

    #[test]
    fn rejects_nonstandard_gas_limits() {
        for gas_limit in [0, 20_999, 21_001, 100_000] {
            assert_eq!(
                validate_gas_limit(gas_limit),
                Err(PolicyError::InvalidGasLimit),
                "unexpected result for gas limit {gas_limit}"
            );
        }
    }

    #[test]
    fn rejects_nonempty_access_lists() {
        assert_eq!(
            validate_access_list_empty(false),
            Err(PolicyError::AccessListNotAllowed)
        );
    }

    #[test]
    fn accepts_empty_access_lists() {
        assert_eq!(validate_access_list_empty(true), Ok(()));
    }

    #[test]
    fn accepts_priority_fee_equal_to_max_fee() {
        assert_eq!(validate_eip1559_fees(10, 10), Ok(()));
    }

    #[test]
    fn rejects_priority_fee_above_max_fee() {
        assert_eq!(
            validate_eip1559_fees(10, 11),
            Err(PolicyError::PriorityFeeExceedsMaxFee)
        );
    }

    #[test]
    fn default_policy_config_stays_empty_and_unbudgeted() {
        let config = PolicyConfig::default();
        assert!(config.allowed_recipients.is_empty());
        assert_eq!(config.aggregate_budget, None);
        assert_eq!(config.version, POLICY_VERSION);
    }

    #[test]
    fn trusted_policy_profile_is_fail_closed() {
        assert!(TRUSTED_POLICY_CONFIG.allowed_recipients.is_empty());
        assert_eq!(TRUSTED_POLICY_CONFIG.aggregate_budget, None);
        assert_eq!(TRUSTED_POLICY_CONFIG.version, POLICY_VERSION);

        let policy = Policy::from_config(TRUSTED_POLICY_CONFIG);
        assert_eq!(policy.version(), POLICY_VERSION);
        assert!(policy.allowed_recipients().is_empty());
    }

    #[test]
    fn policy_from_config_preserves_version_and_recipients() {
        let recipient = Address::from([0x11; 20]);
        let recipients = [recipient];
        let config = PolicyConfig {
            allowed_recipients: &recipients,
            aggregate_budget: None,
            version: 7,
        };
        let policy = Policy::from_config(config);
        assert_eq!(policy.version(), 7);
        assert_eq!(policy.allowed_recipients(), &recipients);
    }

    #[test]
    fn aggregate_budget_is_fail_closed_without_trusted_limits() {
        let mut budget = AggregateBudget::new(None);
        assert_eq!(budget.try_reserve(U256::from(1), U256::from(1)), Err(BudgetError::Unavailable));
        assert_eq!(budget.spent_value(), U256::ZERO);
        assert_eq!(budget.spent_fee(), U256::ZERO);
    }

    #[test]
    fn aggregate_budget_boundaries_and_failed_reservations() {
        let mut budget = AggregateBudget::new(Some(BudgetLimits {
            max_total_value_wei: 100,
            max_total_fee_wei: 10,
        }));

        assert_eq!(budget.try_reserve(U256::from(60), U256::from(5)), Ok(()));
        assert_eq!(budget.try_reserve(U256::from(40), U256::from(5)), Ok(()));
        assert_eq!(budget.try_reserve(U256::from(1), U256::ZERO), Err(BudgetError::ValueExceeded));
        assert_eq!(budget.spent_value(), U256::from(100));
        assert_eq!(budget.spent_fee(), U256::from(10));

        let mut budget = AggregateBudget::new(Some(BudgetLimits {
            max_total_value_wei: 100,
            max_total_fee_wei: 10,
        }));
        assert_eq!(budget.try_reserve(U256::from(1), U256::from(11)), Err(BudgetError::FeeExceeded));
        assert_eq!(budget.spent_value(), U256::ZERO);
        assert_eq!(budget.spent_fee(), U256::ZERO);
    }

    #[test]
    fn aggregate_budget_overflow_fails_closed() {
        let mut budget = AggregateBudget::new(Some(BudgetLimits {
            max_total_value_wei: u128::MAX,
            max_total_fee_wei: u128::MAX,
        }));
        assert_eq!(
            budget.try_reserve(U256::MAX, U256::ZERO),
            Err(BudgetError::ValueExceeded)
        );
        assert_eq!(
            budget.try_reserve(U256::MAX, U256::MAX),
            Err(BudgetError::ValueExceeded)
        );
    }
}
