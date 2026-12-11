//! The pure view-model: a `SignRequest` projected into display-ready strings.
//!
//! This module has no I/O and no UI dependency, so it is fully unit-testable
//! without a window. Every backend (headless, console, Slint) renders the same
//! [`ConfirmViewModel`].

use alloy_primitives::{Address, B256, U256};
use signer_core::{DecodedTx, MessageKind, SignRequest, SummaryTxType};

/// What the screen shows for one confirmation, fully pre-formatted.
#[derive(Debug, Clone)]
pub struct ConfirmViewModel {
    pub title: String,
    pub origin: Option<String>,
    /// The request-level `chain-id` (envelope metadata; absent when the wallet
    /// omitted it). For transactions the authoritative value is
    /// [`TxView::chain_id`], taken from the RLP body that is actually signed;
    /// decoding guarantees the two agree whenever both are present.
    pub chain_id: Option<u64>,
    pub derivation_path: String,
    /// The derived signer address (EIP-55 checksummed).
    pub signer_address: String,
    pub body: ConfirmBody,
}

#[derive(Debug, Clone)]
pub enum ConfirmBody {
    /// EIP-191 personal_sign message.
    Message { text: String, is_hex: bool },
    /// EIP-712 typed data with the ERC-8213 digests.
    TypedData {
        json_pretty: String,
        eip712_digest: String,
        domain_hash: String,
        message_hash: String,
    },
    /// A transaction summary.
    Transaction(TxView),
}

#[derive(Debug, Clone)]
pub struct TxView {
    pub tx_type: String,
    pub to: String,
    pub value: String,
    /// Exact value in wei, so the formatted ETH string is never authoritative.
    pub value_wei: String,
    pub nonce: String,
    pub gas_limit: String,
    pub max_fee: String,
    /// Legacy gas price in wei per gas.
    pub gas_price: Option<String>,
    /// EIP-1559 / EIP-7702 fee caps in wei per gas.
    pub max_fee_per_gas: Option<String>,
    pub max_priority_fee_per_gas: Option<String>,
    /// The chain id from the RLP transaction body — the value the signature
    /// commits to. This, not the request-level `chain-id`, is what sign pages
    /// must render. A pre-EIP-155 transaction (no chain id in the signed
    /// bytes) renders the ALL CHAINS warning instead of a number.
    pub chain_id: String,
    /// Full access-list entries (address and every storage key).
    pub access_list: Vec<String>,
    /// Advanced tab: raw calldata hex (only when calldata is present).
    pub calldata_hex: Option<String>,
    /// Advanced tab: ERC-8213 Calldata Digest (only when calldata is present).
    pub calldata_digest: Option<String>,
    /// Full EIP-7702 authorization entries.
    pub authorization_list: Vec<String>,
}

/// Build the view-model for a decoded request and its derived signer address.
pub fn build_view_model(req: &SignRequest, signer: Address) -> ConfirmViewModel {
    let body = match &req.message {
        MessageKind::Eip191(m) => match &m.as_utf8 {
            Some(text) => ConfirmBody::Message {
                text: text.clone(),
                is_hex: false,
            },
            None => ConfirmBody::Message {
                text: format!("0x{}", hex::encode(&m.raw)),
                is_hex: true,
            },
        },
        MessageKind::Eip712(td) => ConfirmBody::TypedData {
            json_pretty: pretty_json(&td.json),
            eip712_digest: hex0x(td.eip712_digest),
            domain_hash: hex0x(td.domain_hash),
            message_hash: hex0x(td.message_hash),
        },
        MessageKind::Transaction(tx) => ConfirmBody::Transaction(tx_view(tx)),
    };

    let title = match &body {
        ConfirmBody::Message { .. } => "Sign Message",
        ConfirmBody::TypedData { .. } => "Sign Typed Data",
        ConfirmBody::Transaction(_) => "Sign Transaction",
    }
    .to_string();

    ConfirmViewModel {
        title,
        origin: req.origin.clone(),
        chain_id: req.chain_id,
        derivation_path: req.derivation_path.to_string(),
        signer_address: signer.to_string(),
        body,
    }
}

fn tx_view(tx: &DecodedTx) -> TxView {
    let summary = tx.summary();
    let tx_type = match summary.tx_type {
        SummaryTxType::LegacyPreEip155 | SummaryTxType::LegacyEip155 => "Legacy",
        SummaryTxType::Eip1559 => "EIP-1559",
        SummaryTxType::Eip7702 => "EIP-7702",
    }
    .to_string();

    TxView {
        tx_type,
        to: summary
            .to
            .map(|a| a.to_string())
            .unwrap_or_else(|| "(contract creation)".to_string()),
        value: format_ether(summary.value),
        value_wei: format!("{} wei", summary.value),
        nonce: summary.nonce.to_string(),
        gas_limit: summary.gas_limit.to_string(),
        max_fee: summary
            .max_total_fee
            .map(format_ether)
            .unwrap_or_else(|| "overflow (invalid)".to_string()),
        gas_price: summary.gas_price.map(|v| format!("{v} wei/gas")),
        max_fee_per_gas: summary.max_fee_per_gas.map(|v| format!("{v} wei/gas")),
        max_priority_fee_per_gas: summary
            .max_priority_fee_per_gas
            .map(|v| format!("{v} wei/gas")),
        chain_id: summary
            .chain_id
            .map(|c| c.to_string())
            // Pre-EIP-155: the signature carries no replay protection, so the
            // honest chain-id line is the consequence, not a number.
            .unwrap_or_else(|| "ALL CHAINS (no replay protection)".to_string()),
        access_list: summary
            .access_list
            .iter()
            .map(|entry| {
                let keys = entry
                    .storage_keys
                    .iter()
                    .map(|key| hex0x(*key))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{} [{}]", entry.address, keys)
            })
            .collect(),
        calldata_hex: summary
            .has_calldata()
            .then(|| format!("0x{}", hex::encode(&summary.calldata))),
        calldata_digest: summary.calldata_digest.map(hex0x),
        authorization_list: summary
            .authorization_list
            .iter()
            .map(|authorization| {
                format!(
                    "chain {} -> {} nonce {} yParity {} r {} s {}",
                    authorization.chain_id,
                    authorization.address,
                    authorization.nonce,
                    authorization.y_parity,
                    authorization.r,
                    authorization.s
                )
            })
            .collect(),
    }
}

fn hex0x(h: B256) -> String {
    h.to_string()
}

/// Format wei as a decimal ETH string (18 decimals, trailing zeros trimmed).
fn format_ether(wei: U256) -> String {
    let divisor = U256::from(10u64).pow(U256::from(18u64));
    let whole = wei / divisor;
    let frac = wei % divisor;
    if frac.is_zero() {
        return format!("{whole} ETH");
    }
    let frac_padded = format!("{:0>18}", frac.to_string());
    let trimmed = frac_padded.trim_end_matches('0');
    format!("{whole}.{trimmed} ETH")
}

fn pretty_json(json: &str) -> String {
    serde_json::from_str::<serde_json::Value>(json)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or_else(|_| json.to_string())
}
