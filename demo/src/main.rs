// SPDX-License-Identifier: Apache-2.0
//! Host-only Open Silicon Trust demonstration adapter.
//!
//! This binary runs real signer validation logic, the real Keystore replay
//! module source, and real Keystore API envelope helpers. It never signs,
//! derives keys, contacts Xous, or touches hardware.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use alloy_consensus::{SignableTransaction, TxEip1559, TxLegacy};
use alloy_primitives::{Address, Bytes, TxKind, U256};
use ciborium::value::{Integer, Value};
use serde_json::{json, Value as Json};
use signer_core::{MessageKind, SignRequest};
use signer_decoding::{decode_sign_data, decode_sign_request};
use signer_policy::{Policy, TRUSTED_POLICY_CONFIG};

// Include the actual Keystore replay implementation. It is deliberately
// hardware-free and is the same source used by the host replay tests.
#[path = "../../xous-core/services/keystore/src/platform/baosec/replay.rs"]
mod ost_replay;

const SEPOLIA_CHAIN_ID: u64 = 11_155_111;
const RECIPIENT: Address = Address::new([0x11; 20]);

fn int(n: i128) -> Value {
    Value::Integer(Integer::try_from(n).expect("integer fits CBOR"))
}

fn keypath() -> Value {
    let comps = Value::Array(vec![
        int(44),
        Value::Bool(true),
        int(60),
        Value::Bool(true),
        int(0),
        Value::Bool(true),
        int(0),
        Value::Bool(false),
        int(0),
        Value::Bool(false),
    ]);
    Value::Tag(304, Box::new(Value::Map(vec![(int(1), comps)])))
}

fn build_request(
    data_type: i128,
    sign_data: Vec<u8>,
    chain_id: Option<u64>,
    address: Option<Address>,
) -> Vec<u8> {
    let mut entries = vec![
        (int(1), Value::Tag(37, Box::new(Value::Bytes(vec![0xab; 16])))),
        (int(2), Value::Bytes(sign_data)),
        (int(3), Value::Tag(401, Box::new(int(data_type)))),
    ];
    if let Some(chain_id) = chain_id {
        entries.push((int(4), int(chain_id as i128)));
    }
    entries.push((int(5), keypath()));
    if let Some(address) = address {
        entries.push((int(6), Value::Bytes(address.to_vec())));
    }
    entries.push((int(7), Value::Text("OST host demo".into())));
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(entries), &mut out).expect("CBOR into Vec cannot fail");
    out
}

fn valid_typed_tx() -> (Vec<u8>, Vec<u8>) {
    let tx = TxEip1559 {
        chain_id: SEPOLIA_CHAIN_ID,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(RECIPIENT),
        value: U256::from(1_000_000_000_000_000u128), // 0.001 ETH
        input: Bytes::new(),
        access_list: Default::default(),
    };
    let mut sign_data = Vec::new();
    tx.encode_for_signing(&mut sign_data);
    let cbor = build_request(4, sign_data.clone(), Some(SEPOLIA_CHAIN_ID), None);
    (cbor, sign_data)
}

fn tx_summary_json(req: &SignRequest) -> Json {
    let MessageKind::Transaction(tx) = &req.message else {
        return json!({"kind": "not-a-transaction"});
    };
    let s = tx.summary();
    json!({
        "tx_type": format!("{:?}", s.tx_type),
        "chain_id": s.chain_id,
        "nonce": s.nonce,
        "to": s.to.map(|a| format!("{a:?}")),
        "value_wei": s.value.to_string(),
        "gas_limit": s.gas_limit,
        "gas_price_wei": s.gas_price.map(|v| v.to_string()),
        "max_fee_per_gas_wei": s.max_fee_per_gas.map(|v| v.to_string()),
        "max_priority_fee_per_gas_wei": s.max_priority_fee_per_gas.map(|v| v.to_string()),
        "max_total_fee_wei": s.max_total_fee.map(|v| v.to_string()),
        "calldata_len": s.calldata.len(),
        "access_list_len": s.access_list.len(),
        "authorization_list_len": s.authorization_list.len(),
        "derivation_path": req.derivation_path.to_string(),
    })
}

fn keystore_envelope_check(cbor: &[u8]) -> Json {
    use keystore_api::{
        checked_open_silicon_sign_request, open_silicon_sign_capability_matches,
        OpenSiliconSignRequest, MAX_OPEN_SILICON_SIGN_REQUEST, OPEN_SILICON_CHALLENGE_LEN,
        OPEN_SILICON_SESSION_LEN, OPEN_SILICON_SIGN_AUTH_LEN, OPEN_SILICON_SIGN_REQUEST_VERSION,
    };

    if cbor.len() > MAX_OPEN_SILICON_SIGN_REQUEST {
        return json!({"status": "error", "detail": "demo CBOR exceeds envelope capacity"});
    }

    let mut request_cbor = [0u8; MAX_OPEN_SILICON_SIGN_REQUEST];
    request_cbor[..cbor.len()].copy_from_slice(cbor);

    let request = OpenSiliconSignRequest {
        version: OPEN_SILICON_SIGN_REQUEST_VERSION,
        request_len: cbor.len() as u32,
        auth_cap: [0x5a; OPEN_SILICON_SIGN_AUTH_LEN],
        session_id: [0x11; OPEN_SILICON_SESSION_LEN],
        challenge: [0x22; OPEN_SILICON_CHALLENGE_LEN],
        counter: 1,
        request_cbor,
    };

    match rkyv::to_bytes::<rkyv::rancor::Error>(&request) {
        Ok(bytes) => match checked_open_silicon_sign_request(&bytes) {
            Ok(checked) => {
                let expected = [0x5a; OPEN_SILICON_SIGN_AUTH_LEN];
                let capability_match =
                    open_silicon_sign_capability_matches(Some(&expected), &checked.auth_cap);
                let payload_match = checked.payload.as_slice() == cbor;
                json!({
                    "status": "ok",
                    "capability_match": capability_match,
                    "payload_match": payload_match,
                    "payload_len": checked.payload.len(),
                    "counter": checked.counter,
                })
            }
            Err(error) => json!({"status": "error", "detail": format!("{error:?}")}),
        },
        Err(error) => json!({"status": "error", "detail": format!("rkyv: {error:?}")}),
    }
}

struct DeterministicEntropy {
    next: u8,
}

impl DeterministicEntropy {
    fn new(seed: u8) -> Self {
        Self { next: if seed == 0 { 1 } else { seed } }
    }
}

impl ost_replay::EntropySource for DeterministicEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ()> {
        for byte in dest.iter_mut() {
            *byte = self.next;
            self.next = self.next.wrapping_add(1);
            if self.next == 0 {
                self.next = 1;
            }
        }
        Ok(())
    }
}

fn event(code: u32, name: &str, expected_pulses: u32, expected_gate_bursts: u32) -> Json {
    json!({
        "code": code,
        "name": name,
        "expected_pulses": expected_pulses,
        "expected_gate_bursts": expected_gate_bursts,
    })
}

fn result_ok(detail: impl Into<String>, extra: Json) -> Json {
    let mut value = json!({"status": "ok", "detail": detail.into()});
    if let Json::Object(extra) = extra {
        if let Json::Object(map) = &mut value {
            map.extend(extra);
        }
    }
    value
}

fn result_error(error: &str) -> Json {
    json!({"status": "error", "detail": error})
}

#[allow(unused_assignments)]
fn main() {
    let mut out_dir = PathBuf::from("evidence");
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out" && i + 1 < args.len() {
            out_dir = PathBuf::from(&args[i + 1]);
            i += 2;
        } else {
            eprintln!("usage: {} [--out DIR]", args[0]);
            std::process::exit(2);
        }
    }
    fs::create_dir_all(out_dir.join("inputs")).expect("create evidence/inputs");

    let mut scenarios = Vec::new();

    // Scenario 1: valid structured Ethereum request.
    let (valid_cbor, valid_sign_data) = valid_typed_tx();
    fs::write(out_dir.join("inputs/valid_request.cbor.hex"), hex::encode(&valid_cbor))
        .expect("write valid request hex");
    fs::write(out_dir.join("inputs/valid_request.sign_data.hex"), hex::encode(&valid_sign_data))
        .expect("write valid sign-data hex");

    let decoded = decode_sign_request(&valid_cbor);
    match decoded {
        Ok(request) => {
            let policy = Policy::new(&[RECIPIENT]);
            let policy_result = policy.validate(&request);
            let signing_hash = signer_signing::signing_hash(&request);
            let envelope = keystore_envelope_check(&valid_cbor);
            let summary = tx_summary_json(&request);
            let actual = match policy_result {
                Ok(()) => result_ok(
                    "decode_sign_request=Ok; Policy::new(host test allowlist).validate=Ok; signing_hash computed; no signature produced",
                    json!({
                        "decode": "Ok",
                        "policy": "Ok",
                        "policy_profile": "host test allowlist via Policy::new; production TRUSTED_POLICY_CONFIG remains empty",
                        "signing_hash": hex::encode(signing_hash.as_slice()),
                        "signature_produced": false,
                        "keystore_envelope": envelope,
                    }),
                ),
                Err(error) => result_error(&format!(
                    "decode_sign_request=Ok; Policy::validate={error:?}"
                )),
            };
            scenarios.push(json!({
                "id": "valid_request",
                "description": "Valid structured ERC-4527 EIP-1559 request accepted by real decode and policy logic",
                "api": [
                    "signer_decoding::decode_sign_request",
                    "signer_policy::Policy::new",
                    "signer_policy::Policy::validate",
                    "signer_signing::signing_hash",
                    "keystore_api::checked_open_silicon_sign_request",
                    "keystore_api::open_silicon_sign_capability_matches"
                ],
                "evidence_kind": "runtime-api",
                "actual_result": actual,
                "decoded": summary,
                "request_cbor_hex": hex::encode(&valid_cbor),
                "events": [event(1, "REQUEST_RECEIVED", 1, 1)],
                "max_cycles": 1_000_000,
            }));
        }
        Err(error) => {
            scenarios.push(json!({
                "id": "valid_request",
                "description": "Valid structured ERC-4527 EIP-1559 request",
                "api": ["signer_decoding::decode_sign_request"],
                "evidence_kind": "runtime-api",
                "actual_result": result_error(&format!("unexpected decode failure: {error}")),
                "request_cbor_hex": hex::encode(&valid_cbor),
                "events": [event(1, "REQUEST_RECEIVED", 1, 1)],
                "max_cycles": 1_000_000,
            }));
        }
    }

    // Scenario 2: malformed CBOR.
    let malformed = [0xffu8, 0x00, 0x12];
    fs::write(out_dir.join("inputs/malformed_cbor.hex"), hex::encode(malformed))
        .expect("write malformed cbor");
    let malformed_result = decode_sign_request(&malformed);
    let malformed_actual = match malformed_result {
        Ok(_) => result_ok("unexpectedly decoded", json!({})),
        Err(error) => result_error(&format!("decode_sign_request={error}")),
    };
    scenarios.push(json!({
        "id": "malformed_cbor",
        "description": "Malformed CBOR sign-request",
        "api": ["signer_decoding::decode_sign_request"],
        "evidence_kind": "runtime-api",
        "actual_result": malformed_actual,
        "request_cbor_hex": hex::encode(malformed),
        "events": [event(2, "VALIDATION_REJECTED", 2, 1)],
        "max_cycles": 1_000_000,
    }));

    // Scenario 3: invalid/non-canonical transaction encoding.
    let legacy = TxLegacy {
        chain_id: Some(SEPOLIA_CHAIN_ID),
        nonce: 0,
        gas_price: 20_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(RECIPIENT),
        value: U256::from(1u128),
        input: Bytes::new(),
    };
    let mut noncanonical = Vec::new();
    legacy.encode_for_signing(&mut noncanonical);
    noncanonical.push(0x00); // trailing byte: non-canonical
    fs::write(
        out_dir.join("inputs/noncanonical_tx.sign_data.hex"),
        hex::encode(&noncanonical),
    )
    .expect("write noncanonical tx");
    let noncanonical_actual = match decode_sign_data(&noncanonical) {
        Ok(_) => result_ok("unexpectedly decoded", json!({})),
        Err(error) => result_error(&format!("decode_sign_data={error}")),
    };
    scenarios.push(json!({
        "id": "noncanonical_tx",
        "description": "Legacy RLP transaction with a trailing byte rejected as non-canonical",
        "api": ["signer_decoding::decode_sign_data"],
        "evidence_kind": "runtime-api",
        "actual_result": noncanonical_actual,
        "request_sign_data_hex": hex::encode(&noncanonical),
        "events": [event(2, "VALIDATION_REJECTED", 2, 1)],
        "max_cycles": 1_000_000,
    }));

    // Scenario 4: policy rejection using the production fail-closed profile.
    let policy_actual = match decode_sign_request(&valid_cbor) {
        Ok(request) => {
            let policy = Policy::from_config(TRUSTED_POLICY_CONFIG);
            match policy.validate(&request) {
                Ok(()) => result_ok("production policy unexpectedly accepted", json!({})),
                Err(error) => result_error(&format!("Policy::from_config(TRUSTED_POLICY_CONFIG).validate={error:?}")),
            }
        }
        Err(error) => result_error(&format!("decode_sign_request={error}")),
    };
    scenarios.push(json!({
        "id": "policy_rejection",
        "description": "Valid transaction rejected by the production fail-closed policy (empty recipient allowlist)",
        "api": ["signer_decoding::decode_sign_request", "signer_policy::Policy::from_config", "signer_policy::Policy::validate"],
        "evidence_kind": "runtime-api",
        "actual_result": policy_actual,
        "request_cbor_hex": hex::encode(&valid_cbor),
        "events": [event(2, "VALIDATION_REJECTED", 2, 1)],
        "max_cycles": 1_000_000,
    }));

    // Scenario 5: real challenge lifecycle followed by replay rejection.
    let session = [0x33u8; ost_replay::SESSION_LEN];
    let mut replay_state = ost_replay::ReplayState::new(session);
    let mut entropy = DeterministicEntropy::new(0x40);
    let mut replay_steps = Vec::new();
    let mut replay_actual = result_error("replay sequence did not complete");
    let mut replay_events = vec![event(3, "CHALLENGE_ISSUED", 3, 1)];

    match replay_state.issue_challenge(1_000, &mut entropy) {
        Ok(issued) => {
            replay_steps.push(json!({
                "step": "issue_challenge",
                "result": "Ok",
                "counter": issued.counter,
                "expires_at_ms": issued.expires_at_ms,
                "challenge_len": issued.challenge.len(),
            }));
            let session_id = session;
            let counter = issued.counter;
            let challenge = *issued.challenge;
            let first_consume =
                replay_state.consume_challenge(&session_id, &challenge, counter, 1_001);
            replay_steps.push(json!({
                "step": "consume_challenge",
                "result": match first_consume { Ok(()) => "Ok", Err(_) => "Err" },
            }));
            let replay_consume =
                replay_state.consume_challenge(&session_id, &challenge, counter, 1_002);
            replay_steps.push(json!({
                "step": "consume_challenge(same challenge again)",
                "result": match replay_consume { Ok(()) => "Ok".to_string(), Err(error) => format!("{error:?}") },
            }));
            if first_consume.is_ok() {
                match replay_consume {
                    Err(ost_replay::ReplayError::NoPendingChallenge) => {
                        replay_actual = result_ok(
                            "issue_challenge=Ok; first consume=Ok; replay consume=Err(NoPendingChallenge)",
                            json!({"steps": replay_steps}),
                        );
                        replay_events.push(event(4, "REPLAY_REJECTED", 4, 1));
                    }
                    other => {
                        replay_actual = result_error(&format!(
                            "unexpected replay result: {other:?}"
                        ));
                    }
                }
            } else {
                replay_actual = result_error("first challenge consume failed");
            }
        }
        Err(error) => {
            replay_actual = result_error(&format!("issue_challenge={error:?}"));
        }
    }
    scenarios.push(json!({
        "id": "challenge_replay_rejection",
        "description": "Real Keystore replay state: challenge issued, consumed once, then replayed",
        "api": [
            "xous-core/services/keystore/src/platform/baosec/replay.rs::ReplayState::issue_challenge",
            "xous-core/services/keystore/src/platform/baosec/replay.rs::ReplayState::consume_challenge"
        ],
        "evidence_kind": "runtime-api",
        "actual_result": replay_actual,
        "events": replay_events,
        "max_cycles": 1_000_000,
        "entropy_source": "deterministic host test source; real replay state machine",
    }));

    // Scenario 6: signing-disabled gate. This is deliberately source-only.
    let server_source = include_str!(
        "../../xous-core/services/keystore/src/platform/baosec/server.rs"
    );
    let disabled_gate_present =
        server_source.contains("const OPEN_SILICON_SIGNING_ENABLED: bool = false;");
    let not_ready = keystore_api::open_silicon_sign_status::NOT_READY;
    scenarios.push(json!({
        "id": "signing_blocked",
        "description": "Keystore signing-disabled gate; no host-callable runtime API",
        "api": ["source inspection: xous-core/services/keystore/src/platform/baosec/server.rs"],
        "evidence_kind": "source-inspection",
        "actual_result": {
            "status": "source-inspection-only",
            "detail": "OPEN_SILICON_SIGNING_ENABLED is a private const bool = false in the Xous Keystore server; there is no host-callable runtime function for this gate",
            "disabled_gate_present_in_source": disabled_gate_present,
            "shared_status_constant": not_ready,
            "shared_status_name": "NOT_READY",
            "runtime_keystore_executed": false,
        },
        "events": [event(5, "SIGNING_BLOCKED", 5, 1)],
        "max_cycles": 1_000_000,
        "limitation": "Source-inspection only. This does not claim Xous Keystore runtime execution or IPC.",
    }));

    let extra_checks = json!([
        {
            "id": "invalid_event_code",
            "description": "Invalid event code 9 must produce no PC0 pulses and no PC2 gate",
            "events": [event(9, "INVALID_UNSUPPORTED", 0, 0)],
            "max_cycles": 1_000_000,
        },
        {
            "id": "event_sequence",
            "description": "FIFO0 sequence 1,2,3,4,5,9 must produce ordered bursts and final idle",
            "events": [
                event(1, "REQUEST_RECEIVED", 1, 1),
                event(2, "VALIDATION_REJECTED", 2, 1),
                event(3, "CHALLENGE_ISSUED", 3, 1),
                event(4, "REPLAY_REJECTED", 4, 1),
                event(5, "SIGNING_BLOCKED", 5, 1),
                event(9, "INVALID_UNSUPPORTED", 0, 0)
            ],
            "max_cycles": 2_000_000,
        }
    ]);

    let limitations = json!([
        "No Xous Keystore runtime execution, Keystore IPC, hardware TRNG runtime, physical Dabao execution, physical approval, or transaction signing is claimed.",
        "The valid-request scenario uses a host test allowlist via Policy::new; the production TRUSTED_POLICY_CONFIG remains empty and fail-closed.",
        "The challenge/replay scenario uses a deterministic host EntropySource; the ReplayState state machine is the real source implementation.",
        "The signing-blocked scenario is source-inspection only because OPEN_SILICON_SIGNING_ENABLED is private to the Xous Keystore server and not host-callable.",
        "The BIO component is an informational standalone diagnostic, not a Keystore-to-BIO event feed or authorization channel.",
    ]);

    let mut source_revisions = BTreeMap::new();
    source_revisions.insert(
        "ethereum-app",
        "9a9795e3b0904d1cfceb7b0b50b982ec540d7807",
    );
    source_revisions.insert(
        "xous-core",
        "d1d4b9bca6300468f9c1392ec8696820c2778da8",
    );
    source_revisions.insert("bio-sim", "7e9c9615e1c900c7ddae1c4645a87078b217abc3");
    source_revisions.insert(
        "boot1-installed-reference",
        "5397e1b48",
    );

    let document = json!({
        "schema_version": 1,
        "generated_at_utc": chrono_like_timestamp(),
        "source_revisions": source_revisions,
        "scenarios": scenarios,
        "extra_checks": extra_checks,
        "limitations": limitations,
    });

    fs::write(
        out_dir.join("scenarios.json"),
        serde_json::to_vec_pretty(&document).expect("serialize scenarios"),
    )
    .expect("write scenarios.json");
    println!("wrote {}", out_dir.join("scenarios.json").display());
}

// The demo intentionally avoids a chrono dependency. This is only an evidence
// label; reproducibility is anchored by source revisions and SHA-256 hashes.
fn chrono_like_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}
