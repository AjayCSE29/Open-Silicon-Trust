//! Unit tests for the pure view-model — no window, no backend.

use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{address, B256, Bytes, TxKind, U256};
use signer_core::{DecodedTx, DerivationPath, MessageKind, PersonalMessage, SignRequest};
use signer_displaying::{
    build_view_model, render_text, ConfirmBody, ConfirmationUi, Decision, HeadlessUi,
};

const SIGNER: alloy_primitives::Address = address!("9858EfFD232B4033E47d90003D41EC34EcaEda94");

fn req(message: MessageKind) -> SignRequest {
    SignRequest {
        request_id: None,
        chain_id: Some(1),
        derivation_path: DerivationPath::default(),
        address: None,
        origin: Some("Test Wallet".into()),
        raw_sign_data: vec![],
        message,
    }
}

#[test]
fn message_view_model() {
    let vm = build_view_model(
        &req(MessageKind::Eip191(PersonalMessage::new(b"Hello".to_vec()))),
        SIGNER,
    );
    assert_eq!(vm.title, "Sign Message");
    assert_eq!(vm.signer_address, SIGNER.to_string());
    match vm.body {
        ConfirmBody::Message { text, is_hex } => {
            assert_eq!(text, "Hello");
            assert!(!is_hex);
        }
        _ => panic!("expected message body"),
    }
}

#[test]
fn transaction_view_model_formats_value_fee_and_digest() {
    let calldata =
        hex::decode("a9059cbb0000000000000000000000004675c7e5baafbffbca748158becba61ef3b0a2630000000000000000000000000000000000000000000000000de0b6b3a7640000")
            .unwrap();
    let tx = alloy_consensus::TxEip1559 {
        chain_id: 1,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 60_000,
        to: TxKind::Call(address!("4675c7e5baafbffbca748158becba61ef3b0a263")),
        value: U256::from(1_500_000_000_000_000_000u128), // 1.5 ETH
        input: Bytes::from(calldata),
        access_list: Default::default(),
    };
    let vm = build_view_model(&req(MessageKind::Transaction(DecodedTx::Eip1559(tx))), SIGNER);
    let ConfirmBody::Transaction(t) = vm.body else {
        panic!("expected tx body");
    };
    assert_eq!(t.tx_type, "EIP-1559");
    assert_eq!(t.value, "1.5 ETH");
    assert_eq!(t.value_wei, "1500000000000000000 wei");
    assert_eq!(t.nonce, "0");
    assert_eq!(t.gas_limit, "60000");
    assert_eq!(t.max_fee, "0.0012 ETH"); // 20 gwei * 60000 = 1.2e15 wei
    assert_eq!(t.gas_price, None);
    assert_eq!(t.max_fee_per_gas.as_deref(), Some("20000000000 wei/gas"));
    assert_eq!(
        t.max_priority_fee_per_gas.as_deref(),
        Some("1000000000 wei/gas")
    );
    assert!(t.access_list.is_empty());
    assert!(t.authorization_list.is_empty());
    assert!(t.calldata_hex.is_some());
    assert_eq!(
        t.calldata_digest.as_deref(),
        Some("0x812cee5d9cc7461c04bbcd7b70af9c28b243ac5d74d3453b008b93b7dac69985")
    );
}

/// Display honesty: the transaction body's chain id — the value the signature
/// commits to — is what the sign page renders, never the request-level
/// (attacker-chosen) CBOR chain-id. Decoding rejects such a mismatched
/// request outright; this locks the projection itself so no future backend
/// can regress to the envelope value.
#[test]
fn tx_view_renders_the_rlp_chain_id_not_the_request_one() {
    let tx = alloy_consensus::TxEip1559 {
        chain_id: 56, // what would actually be signed
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(address!("4675c7e5baafbffbca748158becba61ef3b0a263")),
        value: U256::ZERO,
        input: Bytes::new(),
        access_list: Default::default(),
    };
    // The envelope claims mainnet.
    let vm = build_view_model(&req(MessageKind::Transaction(DecodedTx::Eip1559(tx))), SIGNER);
    let ConfirmBody::Transaction(t) = &vm.body else {
        panic!("expected tx body");
    };
    assert_eq!(t.chain_id, "56");
    // The console rendering shows the transaction's own chain id, and only it.
    let text = signer_displaying::render_text(&vm);
    assert!(text.contains("Chain ID:    56"), "rendered:\n{text}");
    assert!(!text.contains("Chain ID:    1\n"), "rendered:\n{text}");
}

/// Deliberate pre-EIP-155 policy: a legacy transaction without a chain id is
/// signable (replay-based deterministic deployments), and honest display is
/// the safety measure — the chain-id line must state the ALL CHAINS
/// consequence instead of naming a chain, even when the envelope names one.
#[test]
fn pre_eip155_tx_view_warns_it_is_valid_on_all_chains() {
    let tx = alloy_consensus::TxLegacy {
        chain_id: None,
        nonce: 0,
        gas_price: 100_000_000_000,
        gas_limit: 100_000,
        to: TxKind::Call(address!("4675c7e5baafbffbca748158becba61ef3b0a263")),
        value: U256::ZERO,
        input: Bytes::new(),
    };
    // req() sets the envelope chain-id to Some(1); it must not leak through.
    let vm = build_view_model(&req(MessageKind::Transaction(DecodedTx::Legacy(tx))), SIGNER);
    let ConfirmBody::Transaction(t) = &vm.body else {
        panic!("expected tx body");
    };
    assert_eq!(t.chain_id, "ALL CHAINS (no replay protection)");
    let text = signer_displaying::render_text(&vm);
    assert!(
        text.contains("Chain ID:    ALL CHAINS (no replay protection)"),
        "rendered:\n{text}"
    );
    assert!(!text.contains("Chain ID:    1\n"), "rendered:\n{text}");
}

#[test]
fn headless_records_and_decides() {
    let mut ui = HeadlessUi::scripted([Decision::Reject, Decision::Approve]);
    let vm = build_view_model(
        &req(MessageKind::Eip191(PersonalMessage::new(b"hi".to_vec()))),
        SIGNER,
    );
    assert_eq!(ui.confirm(&vm).unwrap(), Decision::Reject);
    assert_eq!(ui.confirm(&vm).unwrap(), Decision::Approve);
    assert_eq!(ui.confirm(&vm).unwrap(), Decision::Reject); // default after script
    assert_eq!(ui.shown.len(), 3);
}

fn eip1559_with_value(value: U256) -> alloy_consensus::TxEip1559 {
    alloy_consensus::TxEip1559 {
        chain_id: 1,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 2,
        gas_limit: 21_000,
        to: TxKind::Call(address!("4675c7e5baafbffbca748158becba61ef3b0a263")),
        value,
        input: Bytes::new(),
        access_list: Default::default(),
    }
}

#[test]
fn value_formatting_is_exact_and_never_rounds() {
    let cases = [
        (U256::ZERO, "0 ETH", "0 wei"),
        (U256::from(1u64), "0.000000000000000001 ETH", "1 wei"),
        (
            U256::from(999_999_999_999_999_999u64),
            "0.999999999999999999 ETH",
            "999999999999999999 wei",
        ),
        (
            U256::from(1_000_000_000_000_000_000u64),
            "1 ETH",
            "1000000000000000000 wei",
        ),
        (
            U256::from(1_000_000_000_000_000_001u64),
            "1.000000000000000001 ETH",
            "1000000000000000001 wei",
        ),
        (
            U256::from(1_230_000_000_000_000_000u64),
            "1.23 ETH",
            "1230000000000000000 wei",
        ),
    ];

    for (wei, expected_eth, expected_wei) in cases {
        let vm = build_view_model(
            &req(MessageKind::Transaction(DecodedTx::Eip1559(
                eip1559_with_value(wei),
            ))),
            SIGNER,
        );
        let ConfirmBody::Transaction(t) = vm.body else {
            panic!("expected tx body");
        };
        assert_eq!(t.value, expected_eth);
        assert_eq!(t.value_wei, expected_wei);
    }
}

#[test]
fn legacy_view_includes_gas_price_and_typed_fee_fields_are_absent() {
    let tx = alloy_consensus::TxLegacy {
        chain_id: Some(1),
        nonce: 3,
        gas_price: 100_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(address!("4675c7e5baafbffbca748158becba61ef3b0a263")),
        value: U256::ZERO,
        input: Bytes::new(),
    };
    let vm = build_view_model(&req(MessageKind::Transaction(DecodedTx::Legacy(tx))), SIGNER);
    let ConfirmBody::Transaction(t) = vm.body else {
        panic!("expected tx body");
    };
    assert_eq!(t.nonce, "3");
    assert_eq!(t.gas_limit, "21000");
    assert_eq!(t.gas_price.as_deref(), Some("100000000000 wei/gas"));
    assert_eq!(t.max_fee_per_gas, None);
    assert_eq!(t.max_priority_fee_per_gas, None);
}

#[test]
fn view_includes_full_access_and_authorization_lists() {
    let storage_key = B256::from([0x44; 32]);
    let authorization = SignedAuthorization::new_unchecked(
        Authorization {
            chain_id: U256::from(1u64),
            address: address!("1111111111111111111111111111111111111111"),
            nonce: 9,
        },
        1,
        U256::from(0x1234u64),
        U256::from(0x5678u64),
    );
    let tx = alloy_consensus::TxEip7702 {
        chain_id: 1,
        nonce: 2,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 100_000,
        to: address!("4675c7e5baafbffbca748158becba61ef3b0a263"),
        value: U256::ZERO,
        input: Bytes::new(),
        access_list: AccessList(vec![AccessListItem {
            address: address!("2222222222222222222222222222222222222222"),
            storage_keys: vec![storage_key],
        }]),
        authorization_list: vec![authorization],
    };
    let vm = build_view_model(&req(MessageKind::Transaction(DecodedTx::Eip7702(tx))), SIGNER);
    let ConfirmBody::Transaction(t) = vm.body else {
        panic!("expected tx body");
    };

    assert_eq!(t.access_list.len(), 1);
    assert!(t.access_list[0].contains("0x2222222222222222222222222222222222222222"));
    assert!(t.access_list[0].contains(&storage_key.to_string()));
    assert_eq!(t.authorization_list.len(), 1);
    assert!(t.authorization_list[0].contains("chain 1"));
    assert!(t.authorization_list[0].contains("0x1111111111111111111111111111111111111111"));
    assert!(t.authorization_list[0].contains("nonce 9"));
    assert!(t.authorization_list[0].contains("yParity 1"));
}

#[test]
fn rendered_transaction_does_not_hide_signing_fields() {
    let tx = alloy_consensus::TxEip1559 {
        chain_id: 1,
        nonce: 42,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 60_000,
        to: TxKind::Call(address!("4675c7e5baafbffbca748158becba61ef3b0a263")),
        value: U256::from(1_500_000_000_000_000_000u64),
        input: Bytes::from_static(&[0xaa, 0xbb]),
        access_list: AccessList(vec![AccessListItem {
            address: address!("2222222222222222222222222222222222222222"),
            storage_keys: vec![B256::from([0x44; 32])],
        }]),
    };
    let vm = build_view_model(&req(MessageKind::Transaction(DecodedTx::Eip1559(tx))), SIGNER);
    let text = render_text(&vm);

    for expected in [
        "Type:        EIP-1559",
        "Nonce:       42",
        "Gas limit:   60000",
        "Value (wei): 1500000000000000000 wei",
        "Max fee/gas: 20000000000 wei/gas",
        "Priority fee: 1000000000 wei/gas",
        "Access list: 0x2222222222222222222222222222222222222222",
        "Calldata:    0xaabb",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
}
