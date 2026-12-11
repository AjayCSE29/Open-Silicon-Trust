//! Lossless transaction-summary tests for the future trusted display model.

use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use signer_core::alloy_consensus::{TxEip1559, TxEip7702, TxLegacy};
use signer_core::alloy_primitives::{address, Address, Bytes, TxKind, B256, U256};
use signer_core::{DecodedTx, SummaryTxType};

const TO: Address = address!("4675c7e5baafbffbca748158becba61ef3b0a263");

fn legacy_tx() -> TxLegacy {
    TxLegacy {
        chain_id: Some(11155111),
        nonce: 7,
        gas_price: 20_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(TO),
        value: U256::from(1_000_000_000_000_000_000u128),
        input: Bytes::from_static(b"abc"),
    }
}

#[test]
fn legacy_summary_is_lossless() {
    let tx = legacy_tx();
    let summary = DecodedTx::Legacy(tx.clone()).summary();

    assert_eq!(summary.tx_type, SummaryTxType::LegacyEip155);
    assert_eq!(summary.chain_id, Some(11155111));
    assert_eq!(summary.nonce, tx.nonce);
    assert_eq!(summary.to, Some(TO));
    assert_eq!(summary.value, tx.value);
    assert_eq!(summary.gas_limit, tx.gas_limit);
    assert_eq!(summary.gas_price, Some(tx.gas_price));
    assert_eq!(summary.max_fee_per_gas, None);
    assert_eq!(summary.max_priority_fee_per_gas, None);
    assert_eq!(
        summary.max_total_fee,
        Some(U256::from(tx.gas_price) * U256::from(tx.gas_limit))
    );
    assert_eq!(summary.calldata, b"abc");
    assert!(summary.calldata_digest.is_some());
    assert!(summary.access_list.is_empty());
    assert!(summary.authorization_list.is_empty());
    assert!(!summary.is_contract_creation());
    assert!(!summary.is_pre_eip155());
}

#[test]
fn pre_eip155_and_contract_creation_are_explicit() {
    let tx = TxLegacy {
        chain_id: None,
        to: TxKind::Create,
        ..legacy_tx()
    };
    let summary = DecodedTx::Legacy(tx).summary();

    assert_eq!(summary.tx_type, SummaryTxType::LegacyPreEip155);
    assert_eq!(summary.chain_id, None);
    assert_eq!(summary.to, None);
    assert!(summary.is_pre_eip155());
    assert!(summary.is_contract_creation());
}

#[test]
fn eip1559_summary_includes_fee_caps_and_access_list() {
    let storage_keys = vec![B256::from([0x11; 32]), B256::from([0x22; 32])];
    let tx = TxEip1559 {
        chain_id: 11155111,
        nonce: 9,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 60_000,
        to: TxKind::Call(TO),
        value: U256::from(5u64),
        input: Bytes::from_static(b"calldata"),
        access_list: AccessList(vec![AccessListItem {
            address: TO,
            storage_keys: storage_keys.clone(),
        }]),
    };
    let summary = DecodedTx::Eip1559(tx.clone()).summary();

    assert_eq!(summary.tx_type, SummaryTxType::Eip1559);
    assert_eq!(summary.chain_id, Some(tx.chain_id));
    assert_eq!(summary.nonce, tx.nonce);
    assert_eq!(summary.gas_price, None);
    assert_eq!(summary.max_fee_per_gas, Some(tx.max_fee_per_gas));
    assert_eq!(
        summary.max_priority_fee_per_gas,
        Some(tx.max_priority_fee_per_gas)
    );
    assert_eq!(
        summary.max_total_fee,
        Some(U256::from(tx.max_fee_per_gas) * U256::from(tx.gas_limit))
    );
    assert_eq!(summary.access_list.len(), 1);
    assert_eq!(summary.access_list[0].address, TO);
    assert_eq!(summary.access_list[0].storage_keys, storage_keys);
    assert_eq!(summary.calldata, b"calldata");
    assert!(summary.has_calldata());
    assert!(summary.has_access_list());
    assert!(!summary.has_authorization_list());
}

#[test]
fn eip7702_summary_includes_authorization_list() {
    let authorization = SignedAuthorization::new_unchecked(
        Authorization {
            chain_id: U256::from(11155111u64),
            address: TO,
            nonce: 3,
        },
        1,
        U256::from(0x1234u64),
        U256::from(0x5678u64),
    );
    let tx = TxEip7702 {
        chain_id: 11155111,
        nonce: 4,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 100_000,
        to: TO,
        value: U256::ZERO,
        input: Bytes::new(),
        access_list: Default::default(),
        authorization_list: vec![authorization],
    };
    let summary = DecodedTx::Eip7702(tx).summary();

    assert_eq!(summary.tx_type, SummaryTxType::Eip7702);
    assert_eq!(summary.to, Some(TO));
    assert_eq!(summary.authorization_list.len(), 1);
    let item = &summary.authorization_list[0];
    assert_eq!(item.chain_id, U256::from(11155111u64));
    assert_eq!(item.address, TO);
    assert_eq!(item.nonce, 3);
    assert_eq!(item.y_parity, 1);
    assert_eq!(item.r, U256::from(0x1234u64));
    assert_eq!(item.s, U256::from(0x5678u64));
    assert!(summary.has_authorization_list());
}

#[test]
fn maximum_fee_values_are_checked_without_saturation() {
    let tx = TxEip1559 {
        chain_id: u64::MAX,
        nonce: u64::MAX,
        max_priority_fee_per_gas: u128::MAX,
        max_fee_per_gas: u128::MAX,
        gas_limit: u64::MAX,
        to: TxKind::Call(TO),
        value: U256::MAX,
        input: Bytes::new(),
        access_list: Default::default(),
    };
    let summary = DecodedTx::Eip1559(tx).summary();
    let expected = U256::from(u128::MAX).checked_mul(U256::from(u64::MAX)).unwrap();

    assert_eq!(summary.chain_id, Some(u64::MAX));
    assert_eq!(summary.nonce, u64::MAX);
    assert_eq!(summary.gas_limit, u64::MAX);
    assert_eq!(summary.value, U256::MAX);
    assert_eq!(summary.max_total_fee, Some(expected));
}
