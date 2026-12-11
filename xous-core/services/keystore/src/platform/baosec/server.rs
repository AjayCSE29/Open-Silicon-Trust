use bao1x_api::{APP_OWC_BEGIN, BackupFlags, OneWayErr};
use bao1x_hal::acram::MAX_ONEWAY_COUNTERS;
use bao1x_hal::board::{BOOKEND_END, BOOKEND_START};
use bao1x_hal::rram::Reram;
use keystore_api::*;
use num_traits::*;
use xous::SID;
use xous_ipc::Buffer;

use crate::platform::KeyStore;

use super::ipc_guard::ReleaseOnDrop;

#[cfg(feature = "open-silicon-trust")]
use super::replay;
#[cfg(feature = "open-silicon-trust")]
use zeroize::Zeroize;

#[cfg(feature = "open-silicon-trust")]
const OPEN_SILICON_SIGNING_ENABLED: bool = false;
const _: () = assert!(!OPEN_SILICON_SIGNING_ENABLED);

#[cfg(feature = "open-silicon-trust")]
fn load_signing_capability() -> Option<zeroize::Zeroizing<[u8; OPEN_SILICON_SIGN_AUTH_LEN]>> {
    keystore_api::take_open_silicon_sign_capability()
}

#[cfg(feature = "open-silicon-trust")]
const _: () = assert!(bao1x_api::platform_call::SECURITY_ENTROPY_WORDS == 4);

#[cfg(feature = "open-silicon-trust")]
struct SecurityEntropy;

#[cfg(feature = "open-silicon-trust")]
impl SecurityEntropy {
    fn next_words() -> Result<[u32; 4], super::entropy::SecurityEntropyError> {
        match xous::rsyscall(xous::SysCall::PlatformSpecific(
            bao1x_api::platform_call::SECURITY_ENTROPY,
            0,
            0,
            0,
            0,
            0,
            0,
        )) {
            Ok(xous::Result::Scalar5(w0, w1, w2, w3, _)) => {
                Ok([w0 as u32, w1 as u32, w2 as u32, w3 as u32])
            }
            Ok(_) => Err(super::entropy::SecurityEntropyError::InternalError),
            Err(xous::Error::UseBeforeInit | xous::Error::Unavailable) => {
                Err(super::entropy::SecurityEntropyError::NotReady)
            }
            Err(xous::Error::Timeout) => Err(super::entropy::SecurityEntropyError::Timeout),
            Err(xous::Error::HardwareError) => {
                Err(super::entropy::SecurityEntropyError::HealthFailure)
            }
            Err(xous::Error::SecurityError) => {
                Err(super::entropy::SecurityEntropyError::RepeatedOutput)
            }
            Err(xous::Error::AccessDenied) => {
                Err(super::entropy::SecurityEntropyError::AccessDenied)
            }
            Err(_) => Err(super::entropy::SecurityEntropyError::InternalError),
        }
    }
}

#[cfg(feature = "open-silicon-trust")]
struct KernelWordSource;

#[cfg(feature = "open-silicon-trust")]
impl super::entropy::WordSource for KernelWordSource {
    fn next_words(
        &mut self,
    ) -> Result<[u32; 4], super::entropy::SecurityEntropyError> {
        SecurityEntropy::next_words()
    }
}

#[cfg(feature = "open-silicon-trust")]
impl replay::EntropySource for SecurityEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ()> {
        super::entropy::fill_bytes(&mut KernelWordSource, dest).map_err(|_| ())
    }
}

#[cfg(feature = "open-silicon-trust")]
struct ReplayClock {
    cid: xous::CID,
}

#[cfg(feature = "open-silicon-trust")]
impl ReplayClock {
    fn new() -> Option<Self> {
        let sid = xous::SID::from_bytes(b"ticktimer-server")?;
        let cid = xous::connect(sid).ok()?;
        Some(Self { cid })
    }

    fn try_elapsed_ms(&self) -> Result<u64, replay::ReplayError> {
        let opcode = num_traits::ToPrimitive::to_usize(&ticktimer::api::Opcode::ElapsedMs)
            .ok_or(replay::ReplayError::ClockUnavailable)?;
        let response = xous::send_message(
            self.cid,
            xous::Message::new_blocking_scalar(opcode, 0, 0, 0, 0),
        )
        .map_err(|_| replay::ReplayError::ClockUnavailable)?;
        match response {
            xous::Result::Scalar2(upper, lower) => {
                Ok(upper as u64 | ((lower as u64) << 32))
            }
            _ => Err(replay::ReplayError::ClockUnavailable),
        }
    }
}

#[cfg(feature = "open-silicon-trust")]
fn challenge_failure_response(error: replay::ReplayError) -> OpenSiliconChallengeResponse {
    let retry_after_ms = match error {
        replay::ReplayError::RateLimited { retry_after_ms } => {
            retry_after_ms.min(u32::MAX as u64) as u32
        }
        _ => 0,
    };
    OpenSiliconChallengeResponse {
        status: challenge_error_status(error),
        session_id: [0u8; OPEN_SILICON_SESSION_LEN],
        challenge: [0u8; OPEN_SILICON_CHALLENGE_LEN],
        counter: 0,
        expires_at_ms: 0,
        timeout_ms: 0,
        retry_after_ms,
    }
}

#[cfg(feature = "open-silicon-trust")]
fn open_silicon_challenge_response(context: &mut ReplayContext) -> OpenSiliconChallengeResponse {
    let now_ms = match context.clock.try_elapsed_ms() {
        Ok(now_ms) => now_ms,
        Err(error) => {
            log::warn!("OpenSiliconGetChallenge: clock unavailable: {:?}", error);
            return challenge_failure_response(error);
        }
    };
    match context.state.issue_challenge(now_ms, &mut context.entropy) {
        Ok(issued) => {
            let mut challenge = [0u8; OPEN_SILICON_CHALLENGE_LEN];
            challenge.copy_from_slice(&issued.challenge[..]);
            OpenSiliconChallengeResponse {
                status: open_silicon_challenge_status::OK,
                session_id: issued.session_id,
                challenge,
                counter: issued.counter,
                expires_at_ms: issued.expires_at_ms,
                timeout_ms: replay::CHALLENGE_TIMEOUT_MS as u32,
                retry_after_ms: 0,
            }
        }
        Err(error) => {
            log::warn!("OpenSiliconGetChallenge: challenge issuance failed: {:?}", error);
            challenge_failure_response(error)
        }
    }
}

#[cfg(feature = "open-silicon-trust")]
struct ReplayContext {
    state: replay::ReplayState,
    entropy: SecurityEntropy,
    clock: ReplayClock,
    #[allow(dead_code)]
    ledger: replay::ApprovalLedger,
}

#[cfg(feature = "open-silicon-trust")]
impl ReplayContext {
    // Entropy comes only from the PID-3-restricted kernel security path. There
    // is no fallback RNG; any timeout, health or service error disables
    // challenge issuance.
    fn new() -> Option<Self> {
        let mut entropy = SecurityEntropy;
        let session = replay::generate_session(&mut entropy).ok()?;
        let clock = ReplayClock::new()?;
        Some(Self {
            state: replay::ReplayState::new(session),
            entropy,
            clock,
            ledger: replay::ApprovalLedger::new(),
        })
    }
}

#[cfg(feature = "open-silicon-trust")]
fn challenge_error_status(error: replay::ReplayError) -> u32 {
    use keystore_api::open_silicon_challenge_status as status;
    match error {
        replay::ReplayError::EntropyUnavailable => status::ENTROPY_UNAVAILABLE,
        replay::ReplayError::CounterExhausted => status::COUNTER_EXHAUSTED,
        replay::ReplayError::RateLimited { .. } => status::RATE_LIMITED,
        replay::ReplayError::ClockUnavailable => status::NOT_READY,
        replay::ReplayError::NoPendingChallenge
        | replay::ReplayError::WrongSession
        | replay::ReplayError::WrongCounter
        | replay::ReplayError::WrongChallenge
        | replay::ReplayError::Expired => status::INTERNAL_ERROR,
    }
}

#[cfg(feature = "open-silicon-trust")]
fn sign_challenge_error_status(error: replay::ReplayError, challenge: &[u8; OPEN_SILICON_CHALLENGE_LEN]) -> u32 {
    use keystore_api::open_silicon_sign_status as status;
    match error {
        replay::ReplayError::NoPendingChallenge => {
            if challenge.iter().all(|&byte| byte == 0) {
                status::CHALLENGE_REQUIRED
            } else {
                status::REPLAY_REJECTED
            }
        }
        replay::ReplayError::Expired => status::CHALLENGE_EXPIRED,
        replay::ReplayError::WrongSession
        | replay::ReplayError::WrongCounter
        | replay::ReplayError::WrongChallenge => status::REPLAY_REJECTED,
        replay::ReplayError::EntropyUnavailable
        | replay::ReplayError::CounterExhausted
        | replay::ReplayError::ClockUnavailable
        | replay::ReplayError::RateLimited { .. } => status::NOT_READY,
    }
}

pub fn keystore(sid: SID) -> ! {
    let hal = bao1x_hal_service::Hal::new();
    let mut rram = Reram::new();
    let mut store = KeyStore::init_mappings(&mut rram);
    let mut backup_mgr = bao1x_hal::buram::BackupManager::new();
    // does nothing if the keys are already initialized
    store.ensure_system_init(&mut rram);
    // derive the master key
    store.derive_master_key();

    #[cfg(feature = "open-silicon-trust")]
    let signing_capability = load_signing_capability();
    #[cfg(feature = "open-silicon-trust")]
    if signing_capability.is_none() {
        log::warn!("OpenSiliconSign: no signing capability provisioned; signing requests will be rejected");
    }

    if store.is_collateral_erased() {
        log::info!("{}COLLATERAL.ERASED,{}", BOOKEND_START, BOOKEND_END);
    } else {
        log::error!("Collateral is not erased - protocol error for Baochip firmwares!");
        log::info!("{}COLLATERAL.FAIL,{}", BOOKEND_START, BOOKEND_END);
    }

    #[cfg(feature = "swap")]
    let xns = xous_names::XousNames::new().unwrap();

    #[cfg(feature = "open-silicon-trust")]
    let mut replay_context = ReplayContext::new();
    #[cfg(feature = "open-silicon-trust")]
    if replay_context.is_none() {
        log::warn!("OpenSiliconGetChallenge: replay entropy/clock unavailable; challenges disabled");
    }

    let mut msg_opt = None;

    // allow preemption once the keystore has claimed locks on all its critical resources
    hal.set_preemption(true);
    loop {
        xous::reply_and_receive_next(sid, &mut msg_opt).unwrap();
        let msg = msg_opt.as_mut().unwrap();
        let opcode = num_traits::FromPrimitive::from_usize(msg.body.id()).unwrap_or(Opcode::InvalidCall);
        let moved_memory = match &msg.body {
            xous::Message::Move(memory) => Some(memory.buf),
            _ => None,
        };
        let _moved_memory = ReleaseOnDrop::new(moved_memory, |memory| {
            if let Err(error) = xous::unmap_memory(memory) {
                log::error!("keystore: failed to release moved IPC page: {:?}", error);
            }
        });
        log::debug!("{:?}", opcode);
        match opcode {
            Opcode::AesOracle => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                    // as_flat saves a copy step, but we have to deserialize some enums manually
                    let mut aes_op = buffer.to_original::<AesOp, _>().unwrap();
                    // TODO: add hardening checks to the deserialization of AesOp. Can't assume the
                    // values are correct coming into this server.
                    store.aes_op(&mut aes_op).expect("couldn't perform AES op");
                    buffer.replace(aes_op).unwrap();
                }
            }
            Opcode::AesKwp => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                    let mut kwp = buffer.to_original::<KeyWrapper, _>().unwrap();
                    // TODO: add hardening checks to the deserialization of AesOp. Can't assume the
                    // values are correct coming into this server.
                    store.aes_kwp(&mut kwp).expect("couldn't wrap key");
                    buffer.replace(kwp).unwrap();
                }
            }
            Opcode::Ephemeral => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let ephemeral_op: EphemeralOp =
                        num_traits::FromPrimitive::from_usize(scalar.arg1).expect("invalid ephemeral op");
                    let offset = match ephemeral_op {
                        EphemeralOp::GetLsb | EphemeralOp::SetLsb => 0,
                        EphemeralOp::GetMsb | EphemeralOp::SetMsb => bao1x_hal::buram::KEY_LEN / 2,
                    };
                    match ephemeral_op {
                        EphemeralOp::SetLsb | EphemeralOp::SetMsb => {
                            let mut key = backup_mgr.get_backup_key();
                            key[offset..offset + 4].copy_from_slice(&scalar.arg2.to_le_bytes());
                            key[offset + 4..offset + 8].copy_from_slice(&scalar.arg3.to_le_bytes());
                            key[offset + 8..offset + 12].copy_from_slice(&scalar.arg4.to_le_bytes());
                            // zeroize
                            scalar.arg1 = 0;
                            scalar.arg2 = 0;
                            scalar.arg3 = 0;
                            scalar.arg4 = 0;
                            backup_mgr.set_backup_key(key);
                        }
                        EphemeralOp::GetLsb | EphemeralOp::GetMsb => {
                            let key = backup_mgr.get_backup_key();
                            scalar.arg2 =
                                u32::from_le_bytes(key[offset..offset + 4].try_into().unwrap()) as usize;
                            scalar.arg3 =
                                u32::from_le_bytes(key[offset + 4..offset + 8].try_into().unwrap()) as usize;
                            scalar.arg4 =
                                u32::from_le_bytes(key[offset + 8..offset + 12].try_into().unwrap()) as usize;
                        }
                    }
                }
            }
            Opcode::GetFlags => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let flags = backup_mgr.get_flags();
                    scalar.arg1 = flags.raw_value() as usize;
                }
            }
            Opcode::SetFlags => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let flag = BackupFlags::new_with_raw_value(scalar.arg1 as u32);
                    backup_mgr.set_flags(flag);
                }
            }
            #[cfg(feature = "open-silicon-trust")]
            Opcode::OpenSiliconGetChallenge => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mapped_len = mem.buf.len();
                    let offset = mem.offset.map(|value| value.get());
                    let valid = mem.valid.map(|value| value.get());

                    match checked_open_silicon_message_bounds(mapped_len, offset, valid) {
                        Ok(_used) => {
                            let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                            let parsed = checked_open_silicon_challenge_request(buffer.as_ref());
                            buffer.as_mut().zeroize();
                            let response = match parsed {
                                Err(error) => {
                                    log::warn!(
                                        "OpenSiliconGetChallenge: invalid request envelope: {:?}",
                                        error
                                    );
                                    OpenSiliconChallengeResponse {
                                        status: open_silicon_challenge_status::INVALID_REQUEST,
                                        session_id: [0u8; OPEN_SILICON_SESSION_LEN],
                                        challenge: [0u8; OPEN_SILICON_CHALLENGE_LEN],
                                        counter: 0,
                                        expires_at_ms: 0,
                                        timeout_ms: 0,
                                        retry_after_ms: 0,
                                    }
                                }
                                Ok(mut request) => {
                                    let authorized = open_silicon_sign_capability_matches(
                                        signing_capability.as_ref().map(|cap| &**cap),
                                        &request.auth_cap,
                                    );
                                    request.auth_cap.zeroize();
                                    if !authorized {
                                        log::warn!(
                                            "OpenSiliconGetChallenge: caller did not present the per-boot signing capability"
                                        );
                                        OpenSiliconChallengeResponse {
                                            status: open_silicon_challenge_status::NOT_AUTHORIZED,
                                            session_id: [0u8; OPEN_SILICON_SESSION_LEN],
                                            challenge: [0u8; OPEN_SILICON_CHALLENGE_LEN],
                                            counter: 0,
                                            expires_at_ms: 0,
                                            timeout_ms: 0,
                                            retry_after_ms: 0,
                                        }
                                    } else {
                                        match replay_context.as_mut() {
                                            None => OpenSiliconChallengeResponse {
                                                status: open_silicon_challenge_status::NOT_READY,
                                                session_id: [0u8; OPEN_SILICON_SESSION_LEN],
                                                challenge: [0u8; OPEN_SILICON_CHALLENGE_LEN],
                                                counter: 0,
                                                expires_at_ms: 0,
                                                timeout_ms: 0,
                                                retry_after_ms: 0,
                                            },
                                            Some(context) => {
                                                open_silicon_challenge_response(context)
                                            }
                                        }
                                    }
                                }
                            };

                            if let Err(error) = buffer.replace(response) {
                                log::error!(
                                    "OpenSiliconGetChallenge: could not write response: {}",
                                    error
                                );
                            }
                        }
                        Err(error) => {
                            log::warn!(
                                "OpenSiliconGetChallenge: refusing invalid IPC bounds: {:?}",
                                error
                            );
                        }
                    }
                } else {
                    log::warn!("OpenSiliconGetChallenge: expected a memory message");
                }
            }
            #[cfg(feature = "open-silicon-trust")]
            Opcode::OpenSiliconSign => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    // Check the actual mapped length and all advisory metadata
                    // BEFORE constructing Buffer, which trusts the offset.
                    let mapped_len = mem.buf.len();
                    let offset = mem.offset.map(|value| value.get());
                    let valid = mem.valid.map(|value| value.get());

                    match checked_open_silicon_message_bounds(
                        mapped_len,
                        offset,
                        valid,
                    ) {
                        Ok(_used) => {
                            let mut buffer =
                                unsafe { Buffer::from_memory_message_mut(mem) };

                            // Envelope -> capability -> one-time challenge -> disabled gate.
                            // No CBOR or policy evaluation occurs while signing is disabled.
                            let parsed = checked_open_silicon_sign_envelope(buffer.as_ref());
                            let (status, request_id, has_request_id) =
                                match parsed {
                                    Err(error) => {
                                        log::warn!(
                                            "OpenSiliconSign: invalid request envelope: {:?}",
                                            error
                                        );
                                        (
                                            open_silicon_sign_status::INVALID_REQUEST,
                                            [0u8; 16],
                                            false,
                                        )
                                    }
                                    Ok(checked) => {
                                        let authorized = open_silicon_sign_capability_matches(
                                            signing_capability.as_ref().map(|cap| &**cap),
                                            &*checked.auth_cap,
                                        );

                                        if !authorized {
                                            log::warn!(
                                                "OpenSiliconSign: caller did not present the per-boot signing capability"
                                            );
                                            (
                                                open_silicon_sign_status::NOT_AUTHORIZED,
                                                [0u8; 16],
                                                false,
                                            )
                                        } else {
                                            let session_id = *checked.session_id;
                                            let request_len = checked.request_len;
                                            let challenge = checked.challenge;
                                            let counter = checked.counter;

                                            let challenge_status = if challenge
                                                .iter()
                                                .all(|&byte| byte == 0)
                                            {
                                                Some(open_silicon_sign_status::CHALLENGE_REQUIRED)
                                            } else {
                                                match replay_context.as_mut() {
                                                None => Some(open_silicon_sign_status::NOT_READY),
                                                Some(context) => {
                                                    match context.clock.try_elapsed_ms() {
                                                        Err(error) => {
                                                            log::warn!(
                                                                "OpenSiliconSign: clock unavailable: {:?}",
                                                                error
                                                            );
                                                            Some(open_silicon_sign_status::NOT_READY)
                                                        }
                                                        Ok(now_ms) => match context.state.consume_challenge(
                                                            &session_id,
                                                            &*challenge,
                                                            counter,
                                                            now_ms,
                                                        ) {
                                                            Err(error) => Some(
                                                                sign_challenge_error_status(error, &*challenge),
                                                            ),
                                                            Ok(()) if !OPEN_SILICON_SIGNING_ENABLED => {
                                                                Some(open_silicon_sign_status::NOT_READY)
                                                            }
                                                            Ok(()) => None,
                                                        },
                                                    }
                                                }
                                                }
                                            };

                                            let result = if let Some(status) = challenge_status {
                                                (status, [0u8; 16], false)
                                            } else {
                                                // This path remains unreachable while
                                                // OPEN_SILICON_SIGNING_ENABLED is false.
                                                let payload = match checked_open_silicon_sign_payload(
                                                    buffer.as_ref(),
                                                    request_len,
                                                ) {
                                                    Ok(payload) => payload,
                                                    Err(error) => {
                                                        log::warn!(
                                                            "OpenSiliconSign: payload extraction failed: {:?}",
                                                            error
                                                        );
                                                        zeroize::Zeroizing::new(Vec::new())
                                                    }
                                                };
                                                match signer_decoding::decode_sign_request(&*payload) {
                                                    Err(error) => {
                                                        log::warn!(
                                                            "OpenSiliconSign: CBOR decoding failed: {:?}",
                                                            error
                                                        );
                                                        (
                                                            open_silicon_sign_status::INVALID_REQUEST,
                                                            [0u8; 16],
                                                            false,
                                                        )
                                                    }
                                                    Ok(request) => {
                                                        let request_id = request.request_id;
                                                        let response_id =
                                                            request_id.unwrap_or([0u8; 16]);
                                                        let has_request_id = request_id.is_some();

                                                        match store.ethereum_account_public() {
                                                            Err(_) => (
                                                                open_silicon_sign_status::NOT_READY,
                                                                response_id,
                                                                has_request_id,
                                                            ),
                                                            Ok(account) if !replay::request_matches_account(&request, &account) => (
                                                                open_silicon_sign_status::ADDRESS_MISMATCH,
                                                                response_id,
                                                                has_request_id,
                                                            ),
                                                            Ok(_account) => {
                                                                // Intentionally empty: no recipient is
                                                                // authorized at this development stage.
                                                                let policy =
                                                                    signer_policy::Policy::from_config(
                                                                        signer_policy::TRUSTED_POLICY_CONFIG,
                                                                    );

                                                                match policy.validate(&request) {
                                                            Err(error) => {
                                                                log::warn!(
                                                                    "OpenSiliconSign: transaction rejected by device policy: {:?}",
                                                                    error
                                                                );
                                                                (
                                                                    open_silicon_sign_status::POLICY_REJECTED,
                                                                    response_id,
                                                                    has_request_id,
                                                                )
                                                            }
                                                            Ok(()) => {
                                                                // Policy success is not signing
                                                                // authorization while the signer
                                                                // implementation remains disabled.
                                                                log::warn!(
                                                                    "OpenSiliconSign: policy passed, but signing is not enabled"
                                                                );
                                                                (
                                                                    open_silicon_sign_status::NOT_READY,
                                                                    response_id,
                                                                    has_request_id,
                                                                )
                                                            }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            };

                                            result
                                        }
                                    }
                                };

                            buffer.as_mut().zeroize();
                            let response = OpenSiliconSignResponse {
                                status,
                                signature_len: 0,
                                signature: [0u8; MAX_OPEN_SILICON_SIGNATURE],
                                request_id,
                                has_request_id,
                            };

                            if let Err(error) = buffer.replace(response) {
                                log::error!(
                                    "OpenSiliconSign: could not write response: {}",
                                    error
                                );
                            }
                        }
                        Err(error) => {
                            // Do not construct Buffer or touch the mapped bytes
                            // when the message metadata fails validation.
                            log::warn!(
                                "OpenSiliconSign: refusing invalid IPC bounds: {:?}",
                                error
                            );
                        }
                    }
                } else {
                    log::warn!(
                        "OpenSiliconSign: expected a memory message"
                    );
                }
            }
            #[cfg(feature = "open-silicon-trust")]
            Opcode::OpenSiliconGetAddress => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mapped_len = mem.buf.len();
                    let offset = mem.offset.map(|value| value.get());
                    let valid = mem.valid.map(|value| value.get());

                    match checked_open_silicon_message_bounds(mapped_len, offset, valid) {
                        Ok(_used) => {
                            let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                            let (status, address, public_key, public_key_len) =
                                match checked_open_silicon_address_request(buffer.as_ref()) {
                                    Err(error) => {
                                        log::warn!(
                                            "OpenSiliconGetAddress: invalid request envelope: {:?}",
                                            error
                                        );
                                        (
                                            open_silicon_address_status::INVALID_REQUEST,
                                            [0u8; OPEN_SILICON_ETH_ADDRESS_LEN],
                                            [0u8; OPEN_SILICON_PUBLIC_KEY_LEN],
                                            0u32,
                                        )
                                    }
                                    Ok(_request) => match store.ethereum_account_public() {
                                        Ok(account) => (
                                            open_silicon_address_status::OK,
                                            account.address,
                                            account.public_key,
                                            OPEN_SILICON_PUBLIC_KEY_LEN as u32,
                                        ),
                                        Err(xous::Error::UseBeforeInit) => (
                                            open_silicon_address_status::NOT_READY,
                                            [0u8; OPEN_SILICON_ETH_ADDRESS_LEN],
                                            [0u8; OPEN_SILICON_PUBLIC_KEY_LEN],
                                            0u32,
                                        ),
                                        Err(error) => {
                                            log::warn!(
                                                "OpenSiliconGetAddress: derivation failed: {:?}",
                                                error
                                            );
                                            (
                                                open_silicon_address_status::INTERNAL_ERROR,
                                                [0u8; OPEN_SILICON_ETH_ADDRESS_LEN],
                                                [0u8; OPEN_SILICON_PUBLIC_KEY_LEN],
                                                0u32,
                                            )
                                        }
                                    },
                                };

                            let response = OpenSiliconGetAddressResponse {
                                status,
                                public_key_len,
                                address,
                                public_key,
                            };

                            if let Err(error) = buffer.replace(response) {
                                log::error!(
                                    "OpenSiliconGetAddress: could not write response: {}",
                                    error
                                );
                            }
                        }
                        Err(error) => {
                            log::warn!(
                                "OpenSiliconGetAddress: refusing invalid IPC bounds: {:?}",
                                error
                            );
                        }
                    }
                } else {
                    log::warn!("OpenSiliconGetAddress: expected a memory message");
                }
            }
            Opcode::Bootwait => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let is_some = scalar.arg1 != 0;
                    let enable = scalar.arg2 != 0;
                    match store.set_bootwait(if is_some { Some(enable) } else { None }) {
                        Ok(last) => {
                            if last {
                                scalar.arg1 = 1;
                            } else {
                                scalar.arg1 = 0;
                            }
                        }
                        _ => panic!("Couldn't set bootwait"),
                    }
                }
            }
            Opcode::IsDeveloper => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    if store.is_developer() { scalar.arg1 = 0 } else { scalar.arg1 = 1 }
                }
            }
            Opcode::IncOneWayCounter => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    if [scalar.arg2, scalar.arg3, scalar.arg4] == OWC_MAGIC_INC
                        && scalar.arg1 < MAX_ONEWAY_COUNTERS
                    {
                        if !cfg!(feature = "owc-inc") && scalar.arg1 < APP_OWC_BEGIN {
                            scalar.arg1 = OneWayErr::OutOfBounds.to_usize().unwrap();
                        } else {
                            match unsafe { store.owc.inc(scalar.arg1) } {
                                Ok(_) => {
                                    scalar.arg1 = OneWayErr::None.to_usize().unwrap();
                                }
                                Err(e) => scalar.arg1 = e.to_usize().unwrap(),
                            }
                        }
                    } else {
                        scalar.arg1 = OneWayErr::InternalError.to_usize().unwrap();
                    }
                }
            }
            Opcode::GetOneWayCounter => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    if [scalar.arg2, scalar.arg3, scalar.arg4] == OWC_MAGIC_GET
                        && scalar.arg1 < MAX_ONEWAY_COUNTERS
                    {
                        match store.owc.get(scalar.arg1) {
                            Ok(val) => {
                                scalar.arg1 = OneWayErr::None.to_usize().unwrap();
                                scalar.arg2 = val as usize;
                            }
                            Err(e) => scalar.arg1 = e.to_usize().unwrap(),
                        }
                    } else {
                        scalar.arg1 = OneWayErr::InternalError.to_usize().unwrap();
                    }
                }
            }
            #[cfg(feature = "app-keys")]
            Opcode::AppKeyOp => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                    // as_flat saves a copy step, but we have to deserialize some enums manually
                    let mut app_key = buffer.to_original::<AppKey, _>().unwrap();
                    match app_key {
                        AppKey::ReadRequest { guard, index } => {
                            if guard != APPKEY_GUARD {
                                app_key = AppKey::InternalError;
                            } else {
                                match store.read_app_key(index) {
                                    Ok(d) => app_key = AppKey::ReadResponse { data: d },
                                    Err(xous::Error::AccessDenied) => app_key = AppKey::AccessDenied,
                                    _ => app_key = AppKey::InternalError,
                                }
                            }
                        }
                        AppKey::Write { guard, index, data } => {
                            if guard != APPKEY_GUARD {
                                app_key = AppKey::InternalError
                            } else {
                                match store.write_app_key(&mut rram, index, data) {
                                    Ok(_) => app_key = AppKey::Success,
                                    Err(xous::Error::AccessDenied) => app_key = AppKey::AccessDenied,
                                    Err(xous::Error::HardwareError) => app_key = AppKey::WriteError,
                                    _ => app_key = AppKey::InternalError,
                                }
                            }
                        }
                        _ => app_key = AppKey::InternalError,
                    }
                    buffer.replace(app_key).unwrap();
                }
            }
            #[cfg(feature = "swap")]
            Opcode::EnsureSwapEncryption => {
                if let Some(mem) = msg.body.memory_message() {
                    let buffer = unsafe { Buffer::from_memory_message(mem) };
                    let swap_call = buffer.to_original::<SwapEncryptCall, _>().unwrap();
                    if let Ok(cid) = xns.request_connection_blocking(&swap_call.status_server) {
                        #[cfg(feature = "legacy-swap-key")]
                        let key = store.get_swap_key(&mut rram);
                        #[cfg(not(feature = "legacy-swap-key"))]
                        let key = store.get_swap_key();
                        if !store.is_developer() {
                            let _ = store
                                .ensure_swap_encryption(cid, swap_call.status_opcode, swap_call.token, key)
                                .inspect_err(|e| log::info!("Couldn't ensure swap encryption: {:?}", e));
                        }
                        // set completion to 100%
                        xous::try_send_message(
                            cid,
                            xous::Message::new_scalar(
                                swap_call.status_opcode as usize,
                                100,
                                swap_call.token[0] as usize,
                                swap_call.token[1] as usize,
                                swap_call.token[2] as usize,
                            ),
                        )
                        .ok();
                        log::info!("{}SWAP.ENCRYPTED,{}", BOOKEND_START, BOOKEND_END);
                    } else {
                        log::warn!(
                            "Swap encryption check skipped because the caller provided an invalid server name for status feedback"
                        );
                    }
                }
            }
            Opcode::InvalidCall => {
                log::error!("Invalid call in keystore: {:?}", opcode);
            }
        }

    }
}
