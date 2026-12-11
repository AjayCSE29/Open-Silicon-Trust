use alloy_consensus::{TxEip1559, TxEip7702, TxLegacy};
use alloy_dyn_abi::TypedData;
use alloy_primitives::{Address, B256, U256};
use core::fmt;

use crate::digest::calldata_digest;
use crate::error::SignerError;

/// A single BIP-32 derivation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildNumber {
    /// The child index *without* the hardening bit (0..=0x7fff_ffff).
    pub index: u32,
    pub hardened: bool,
}

impl ChildNumber {
    /// The raw 32-bit value, with the hardening bit set when hardened.
    pub fn to_u32(self) -> u32 {
        if self.hardened {
            self.index | 0x8000_0000
        } else {
            self.index
        }
    }
}

impl fmt::Display for ChildNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.index, if self.hardened { "'" } else { "" })
    }
}

/// A BIP-32 derivation path (`crypto-keypath` in ERC-4527).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DerivationPath {
    pub components: Vec<ChildNumber>,
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "m")?;
        for c in &self.components {
            write!(f, "/{c}")?;
        }
        Ok(())
    }
}

/// An EIP-191 `personal_sign` message (ERC-4527 data-type 3 / `eth-raw-bytes`).
#[derive(Debug, Clone)]
pub struct PersonalMessage {
    /// The raw message bytes exactly as received in `sign-data`.
    pub raw: Vec<u8>,
    /// The message decoded as UTF-8 for display, if it is valid UTF-8.
    pub as_utf8: Option<String>,
}

impl PersonalMessage {
    pub fn new(raw: Vec<u8>) -> Self {
        let as_utf8 = core::str::from_utf8(&raw).ok().map(str::to_owned);
        Self { raw, as_utf8 }
    }
}

/// EIP-712 typed data (ERC-4527 data-type 2) plus the ERC-8213 display digests.
#[derive(Debug, Clone)]
pub struct TypedData712 {
    /// The original UTF-8 JSON string, kept for readable scrolling display.
    pub json: String,
    /// The parsed typed data, used for hashing.
    pub typed_data: TypedData,
    /// ERC-8213 "EIP-712 Digest": the value actually signed.
    pub eip712_digest: B256,
    /// ERC-8213 "Domain Hash": `hashStruct(eip712Domain)`.
    pub domain_hash: B256,
    /// ERC-8213 "Message Hash": `hashStruct(message)`.
    pub message_hash: B256,
}

/// A decoded Ethereum transaction. Named to avoid clashing with
/// [`alloy_primitives::TxKind`] (the create/call destination type).
#[derive(Debug, Clone)]
pub enum DecodedTx {
    /// Legacy transaction (ERC-4527 data-type 1).
    Legacy(TxLegacy),
    /// EIP-1559 typed transaction (EIP-2718 type `0x02`).
    Eip1559(TxEip1559),
    /// EIP-7702 typed transaction (EIP-2718 type `0x04`).
    Eip7702(TxEip7702),
}

impl DecodedTx {
    /// Project the transaction into the common fields shown to the user.
    pub fn display(&self) -> TxDisplay {
        match self {
            DecodedTx::Legacy(t) => TxDisplay {
                to: t.to.to().copied(),
                value: t.value,
                max_fee: fee(t.gas_price, t.gas_limit),
                chain_id: t.chain_id,
                calldata: t.input.to_vec(),
                calldata_digest: digest_of(&t.input),
            },
            DecodedTx::Eip1559(t) => TxDisplay {
                to: t.to.to().copied(),
                value: t.value,
                max_fee: fee(t.max_fee_per_gas, t.gas_limit),
                chain_id: Some(t.chain_id),
                calldata: t.input.to_vec(),
                calldata_digest: digest_of(&t.input),
            },
            DecodedTx::Eip7702(t) => TxDisplay {
                to: Some(t.to),
                value: t.value,
                max_fee: fee(t.max_fee_per_gas, t.gas_limit),
                chain_id: Some(t.chain_id),
                calldata: t.input.to_vec(),
                calldata_digest: digest_of(&t.input),
            },
        }
    }

    /// Project the transaction into a lossless summary of signing-relevant
    /// fields for a future trusted display.
    ///
    /// Unlike [`Self::display`], this keeps every field that enters the signing
    /// hash, including nonce, gas parameters and list contents.
    pub fn summary(&self) -> TxSummary {
        match self {
            DecodedTx::Legacy(t) => TxSummary {
                tx_type: if t.chain_id.is_some() {
                    SummaryTxType::LegacyEip155
                } else {
                    SummaryTxType::LegacyPreEip155
                },
                chain_id: t.chain_id,
                nonce: t.nonce,
                to: t.to.to().copied(),
                value: t.value,
                gas_limit: t.gas_limit,
                gas_price: Some(t.gas_price),
                max_fee_per_gas: None,
                max_priority_fee_per_gas: None,
                max_total_fee: checked_fee(t.gas_price, t.gas_limit),
                access_list: Vec::new(),
                calldata: t.input.to_vec(),
                calldata_digest: digest_of(&t.input),
                authorization_list: Vec::new(),
            },
            DecodedTx::Eip1559(t) => TxSummary {
                tx_type: SummaryTxType::Eip1559,
                chain_id: Some(t.chain_id),
                nonce: t.nonce,
                to: t.to.to().copied(),
                value: t.value,
                gas_limit: t.gas_limit,
                gas_price: None,
                max_fee_per_gas: Some(t.max_fee_per_gas),
                max_priority_fee_per_gas: Some(t.max_priority_fee_per_gas),
                max_total_fee: checked_fee(t.max_fee_per_gas, t.gas_limit),
                access_list: t
                    .access_list
                    .iter()
                    .map(|item| AccessListEntry {
                        address: item.address,
                        storage_keys: item.storage_keys.clone(),
                    })
                    .collect(),
                calldata: t.input.to_vec(),
                calldata_digest: digest_of(&t.input),
                authorization_list: Vec::new(),
            },
            DecodedTx::Eip7702(t) => TxSummary {
                tx_type: SummaryTxType::Eip7702,
                chain_id: Some(t.chain_id),
                nonce: t.nonce,
                to: Some(t.to),
                value: t.value,
                gas_limit: t.gas_limit,
                gas_price: None,
                max_fee_per_gas: Some(t.max_fee_per_gas),
                max_priority_fee_per_gas: Some(t.max_priority_fee_per_gas),
                max_total_fee: checked_fee(t.max_fee_per_gas, t.gas_limit),
                access_list: t
                    .access_list
                    .iter()
                    .map(|item| AccessListEntry {
                        address: item.address,
                        storage_keys: item.storage_keys.clone(),
                    })
                    .collect(),
                calldata: t.input.to_vec(),
                calldata_digest: digest_of(&t.input),
                authorization_list: t
                    .authorization_list
                    .iter()
                    .map(|authorization| AuthorizationEntry {
                        chain_id: *authorization.chain_id(),
                        address: *authorization.address(),
                        nonce: authorization.nonce(),
                        y_parity: authorization.y_parity(),
                        r: authorization.r(),
                        s: authorization.s(),
                    })
                    .collect(),
            },
        }
    }
}

fn fee(per_gas: u128, gas_limit: u64) -> U256 {
    U256::from(per_gas).saturating_mul(U256::from(gas_limit))
}

fn checked_fee(per_gas: u128, gas_limit: u64) -> Option<U256> {
    U256::from(per_gas).checked_mul(U256::from(gas_limit))
}

fn digest_of(calldata: &[u8]) -> Option<B256> {
    if calldata.is_empty() {
        None
    } else {
        Some(calldata_digest(calldata))
    }
}

/// Common transaction fields projected for display (per the brief + ERC-8213).
#[derive(Debug, Clone)]
pub struct TxDisplay {
    pub to: Option<Address>,
    pub value: U256,
    /// Maximum fee = gas_price * gas_limit (legacy) or max_fee_per_gas * gas_limit.
    pub max_fee: U256,
    pub chain_id: Option<u64>,
    pub calldata: Vec<u8>,
    /// ERC-8213 Calldata Digest, present only when calldata is non-empty.
    pub calldata_digest: Option<B256>,
}

/// Transaction type as seen by a lossless display summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryTxType {
    LegacyPreEip155,
    LegacyEip155,
    Eip1559,
    Eip7702,
}

/// One EIP-2930 access-list entry with every signed storage key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessListEntry {
    pub address: Address,
    pub storage_keys: Vec<B256>,
}

/// One EIP-7702 authorization-list entry with every signed field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationEntry {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

/// Lossless summary of every transaction field that enters the signing hash.
///
/// This is the data model a future trusted display should render. It contains
/// raw values; formatting (ETH decimals, checksummed addresses, chain names)
/// must be a separate, non-authoritative presentation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxSummary {
    pub tx_type: SummaryTxType,
    /// `None` only for a pre-EIP-155 legacy transaction.
    pub chain_id: Option<u64>,
    pub nonce: u64,
    /// `None` means contract creation.
    pub to: Option<Address>,
    pub value: U256,
    pub gas_limit: u64,
    /// Present only for legacy transactions (wei per gas).
    pub gas_price: Option<u128>,
    /// Present only for EIP-1559 / EIP-7702 (wei per gas).
    pub max_fee_per_gas: Option<u128>,
    /// Present only for EIP-1559 / EIP-7702 (wei per gas).
    pub max_priority_fee_per_gas: Option<u128>,
    /// Per-gas fee cap multiplied by the gas limit; `None` on arithmetic overflow.
    pub max_total_fee: Option<U256>,
    pub access_list: Vec<AccessListEntry>,
    pub calldata: Vec<u8>,
    /// ERC-8213 Calldata Digest, present only when calldata is non-empty.
    pub calldata_digest: Option<B256>,
    pub authorization_list: Vec<AuthorizationEntry>,
}

impl TxSummary {
    pub fn is_contract_creation(&self) -> bool { self.to.is_none() }

    pub fn is_pre_eip155(&self) -> bool {
        self.tx_type == SummaryTxType::LegacyPreEip155
    }

    pub fn has_calldata(&self) -> bool { !self.calldata.is_empty() }

    pub fn has_access_list(&self) -> bool { !self.access_list.is_empty() }

    pub fn has_authorization_list(&self) -> bool { !self.authorization_list.is_empty() }
}

/// The kind of data being signed, decoded from `data-type` + `sign-data`.
#[derive(Debug, Clone)]
pub enum MessageKind {
    Eip191(PersonalMessage),
    Eip712(TypedData712),
    Transaction(DecodedTx),
}

/// A fully decoded ERC-4527 `eth-sign-request`.
#[derive(Debug, Clone)]
pub struct SignRequest {
    /// `request-id` (UUID), echoed back in the `eth-signature`.
    pub request_id: Option<[u8; 16]>,
    /// `chain-id` (ERC-4527 key 4, optional). `None` when the wallet omitted
    /// it. This is envelope metadata only: the signature commits to the chain
    /// id inside the transaction body, and [`SignRequest::validate_chain_binding`]
    /// rejects any disagreement between the two.
    pub chain_id: Option<u64>,
    /// `derivation-path` of the signing key.
    pub derivation_path: DerivationPath,
    /// Optional `address` for verifying the derived key.
    pub address: Option<Address>,
    /// Optional `origin` (e.g. wallet name).
    pub origin: Option<String>,
    /// The raw `sign-data` bytes, kept verbatim for audit / re-hashing.
    pub raw_sign_data: Vec<u8>,
    /// The decoded payload.
    pub message: MessageKind,
}

impl SignRequest {
    /// Fail-closed cross-check between the request-level `chain-id` (envelope
    /// metadata a malicious wallet controls independently) and the chain id
    /// embedded in the transaction the signature actually commits to
    /// ([`SignerError::ChainIdMismatch`] on disagreement).
    ///
    /// Nothing to compare — nothing to check: an absent request `chain-id`
    /// (optional per ERC-4527), a non-transaction payload (EIP-191 / EIP-712),
    /// or a pre-EIP-155 legacy transaction. The latter is deliberately
    /// signable — the replay-anywhere mechanism behind deterministic
    /// multi-chain deployments (CreateX / Nick's method) — and the display
    /// layer warns that it is valid on ALL chains instead of naming one.
    ///
    /// Called at the decode boundary and again immediately before signing, so
    /// a fault on one check does not authorize a mismatched signature.
    pub fn validate_chain_binding(&self) -> Result<(), SignerError> {
        let MessageKind::Transaction(tx) = &self.message else {
            return Ok(());
        };
        let tx_chain_id = match tx {
            DecodedTx::Legacy(t) => t.chain_id,
            DecodedTx::Eip1559(t) => Some(t.chain_id),
            DecodedTx::Eip7702(t) => Some(t.chain_id),
        };
        if let (Some(request), Some(transaction)) = (self.chain_id, tx_chain_id) {
            if request != transaction {
                return Err(SignerError::ChainIdMismatch {
                    request,
                    transaction,
                });
            }
        }
        Ok(())
    }
}
