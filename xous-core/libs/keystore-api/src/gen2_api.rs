pub const SERVER_NAME_KEYS: &str = "_Keystore server_";

/// Size of a checksummed block in pages. 0x100 = 256 pages,
/// or 1 MiB for a checksummed block. This is specified in 4kiB pages
/// because it really doesn't make sense to checksum anything smaller
/// than that, and it allows us to grow the size of a single checksummed
/// block to well over 4GiB.
pub const CHECKSUM_BLOCKLEN_PAGE: u32 = 0x100;
/// TODO: set PDDB length based on board-specific config params
pub const TOTAL_CHECKSUMS: u32 = 4096 * 1024 / (CHECKSUM_BLOCKLEN_PAGE * 4096);

#[derive(num_derive::FromPrimitive, num_derive::ToPrimitive, Debug)]
pub enum Opcode {
    /// initiate an AES oracle operation
    AesOracle = 4,
    /// initiate key wrapper operation
    AesKwp = 5,
    /// Ephemeral secret operations. Split into MSB/LSB pairs, because we want to strictly use
    /// scalar messages only for this. This helps to ensure to leakage of secrets to memory pages
    /// (there is some risk of stack spillage, but this at least reduces the attack surface).
    /// The ephemeral secret is 192 bits long - so the `Scalar` operation is split into 1x control
    /// word, and 3x 32 bit words that transmit the secret.
    Ephemeral = 256,
    /// Flag operations
    GetFlags = 512,
    SetFlags = 513,
    /// One way counter operations
    GetOneWayCounter = 768,
    IncOneWayCounter = 769,

    /// Application key operations
    #[cfg(feature = "app-keys")]
    AppKeyOp = 1024,

    /// Call to trigger that swap is encrypted
    #[cfg(feature = "swap")]
    EnsureSwapEncryption = 1536,

    /// Open Silicon Trust: authorize and sign a bounded Ethereum request.
    #[cfg(feature = "open-silicon-trust")]
    OpenSiliconSign = 2048,

    /// Open Silicon Trust: return the fixed Ethereum account's public address.
    #[cfg(feature = "open-silicon-trust")]
    OpenSiliconGetAddress = 2049,

    /// Open Silicon Trust: issue a one-time capability-authenticated challenge.
    #[cfg(feature = "open-silicon-trust")]
    OpenSiliconGetChallenge = 2050,

    // ----- below are non-cryptographic opcodes but used to manipulate sensitive state -----
    /// Set bootwait parameters
    Bootwait = 4096,
    IsDeveloper = 4097,

    /// Used to map unknown opcodes
    InvalidCall = 65535,
}

#[derive(num_derive::FromPrimitive, num_derive::ToPrimitive, Debug)]
pub enum EphemeralOp {
    GetLsb,
    SetLsb,
    GetMsb,
    SetMsb,
}

/// Series of magic numbers not meant for cryptographic authentication,
/// but for detecting fat-fingered API implementations.
pub const OWC_MAGIC_GET: [usize; 3] = [0x2b46_2ab3, 0xf7e3_1b59, 0x7bba_d222];
pub const OWC_MAGIC_INC: [usize; 3] = [0xeb5d_fc81, 0x8b6d_6a90, 0xf720_491a];
pub const APPKEY_GUARD: [u32; 4] = [0x3936_e7a6, 0xfc53_a1f7, 0xf2eb_16f3, 0xd2cc_22d9];


/// Maximum raw ERC-4527 CBOR request size for the initial profile.
#[cfg(feature = "open-silicon-trust")]
pub const MAX_OPEN_SILICON_SIGN_REQUEST: usize = 2048;

/// Maximum recoverable Ethereum signature size.
#[cfg(feature = "open-silicon-trust")]
pub const MAX_OPEN_SILICON_SIGNATURE: usize = 72;
pub const MIN_OPEN_SILICON_SIGNATURE: usize = 64;

/// Version of the signing request envelope.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_SIGN_REQUEST_VERSION: u32 = 2;

/// Per-boot caller-authorization capability length.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_SIGN_AUTH_LEN: usize = 32;

/// Keystore replay-session identifier length.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_SESSION_LEN: usize = 16;

/// Keystore-issued one-time challenge length.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_CHALLENGE_LEN: usize = 32;

/// Version of the challenge request envelope.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_CHALLENGE_REQUEST_VERSION: u32 = 1;

/// Capability-authenticated challenge request.
#[cfg(feature = "open-silicon-trust")]
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct OpenSiliconChallengeRequest {
    pub version: u32,
    pub auth_cap: [u8; OPEN_SILICON_SIGN_AUTH_LEN],
}

#[cfg(feature = "open-silicon-trust")]
impl core::fmt::Debug for OpenSiliconChallengeRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenSiliconChallengeRequest")
            .field("version", &self.version)
            .field("auth_cap", &"[REDACTED]")
            .finish()
    }
}

#[cfg(feature = "open-silicon-trust")]
impl Drop for OpenSiliconChallengeRequest {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.auth_cap);
    }
}

/// Challenge response. `challenge` is not a long-term secret, but it must not
/// be logged.
#[cfg(feature = "open-silicon-trust")]
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct OpenSiliconChallengeResponse {
    pub status: u32,
    pub session_id: [u8; OPEN_SILICON_SESSION_LEN],
    pub challenge: [u8; OPEN_SILICON_CHALLENGE_LEN],
    pub counter: u64,
    pub expires_at_ms: u64,
    pub timeout_ms: u32,
    pub retry_after_ms: u32,
}

#[cfg(feature = "open-silicon-trust")]
impl core::fmt::Debug for OpenSiliconChallengeResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenSiliconChallengeResponse")
            .field("status", &self.status)
            .field("session_id", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("counter", &self.counter)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("timeout_ms", &self.timeout_ms)
            .field("retry_after_ms", &self.retry_after_ms)
            .finish()
    }
}

#[cfg(feature = "open-silicon-trust")]
impl Drop for OpenSiliconChallengeResponse {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.session_id);
        zeroize::Zeroize::zeroize(&mut self.challenge);
    }
}

/// Stable challenge response status values.
#[cfg(feature = "open-silicon-trust")]
pub mod open_silicon_challenge_status {
    pub const OK: u32 = 0;
    pub const INVALID_REQUEST: u32 = 1;
    pub const NOT_AUTHORIZED: u32 = 2;
    pub const NOT_READY: u32 = 3;
    pub const ENTROPY_UNAVAILABLE: u32 = 4;
    pub const COUNTER_EXHAUSTED: u32 = 5;
    pub const INTERNAL_ERROR: u32 = 6;
    pub const RATE_LIMITED: u32 = 7;
}
/// Read and immediately zero a capability page supplied by the loader.
///
/// This helper is used only on the hardware path. The marker environment
/// variable is non-secret; the capability itself never enters the environment.
#[cfg(feature = "open-silicon-trust")]
pub fn take_open_silicon_sign_capability(
) -> Option<zeroize::Zeroizing<[u8; OPEN_SILICON_SIGN_AUTH_LEN]>> {
    if std::env::var_os(bao1x_api::OPEN_SILICON_SIGN_CAP_PRESENT_ENV).is_none() {
        return None;
    }

    let slot = bao1x_api::OPEN_SILICON_SIGN_CAP_VADDR as *mut u8;
    read_and_wipe_open_silicon_capability(slot).map(zeroize::Zeroizing::new)
}

/// Read a fixed-size capability from `slot`, then zero that exact range.
///
/// Callers must ensure `slot` is a mapped, writable capability page.
#[cfg(feature = "open-silicon-trust")]
fn read_and_wipe_open_silicon_capability(
    slot: *mut u8,
) -> Option<[u8; OPEN_SILICON_SIGN_AUTH_LEN]> {
    if slot.is_null() {
        return None;
    }

    let mut capability = [0u8; OPEN_SILICON_SIGN_AUTH_LEN];
    unsafe {
        for (index, byte) in capability.iter_mut().enumerate() {
            *byte = core::ptr::read_volatile(slot.add(index));
        }
        for index in 0..OPEN_SILICON_SIGN_AUTH_LEN {
            core::ptr::write_volatile(slot.add(index), 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

    if capability.iter().all(|&byte| byte == 0) {
        None
    } else {
        Some(capability)
    }
}

/// Fixed-size request envelope containing raw ERC-4527 CBOR and caller authorization.
#[cfg(feature = "open-silicon-trust")]
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct OpenSiliconSignRequest {
    pub version: u32,
    pub request_len: u32,
    pub auth_cap: [u8; OPEN_SILICON_SIGN_AUTH_LEN],
    pub session_id: [u8; OPEN_SILICON_SESSION_LEN],
    pub challenge: [u8; OPEN_SILICON_CHALLENGE_LEN],
    pub counter: u64,
    pub request_cbor: [u8; MAX_OPEN_SILICON_SIGN_REQUEST],
}

#[cfg(feature = "open-silicon-trust")]
impl core::fmt::Debug for OpenSiliconSignRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenSiliconSignRequest")
            .field("version", &self.version)
            .field("request_len", &self.request_len)
            .field("auth_cap", &"[REDACTED]")
            .field("session_id", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("counter", &self.counter)
            .field("request_cbor", &"...")
            .finish()
    }
}

#[cfg(feature = "open-silicon-trust")]
impl Drop for OpenSiliconSignRequest {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.auth_cap);
        zeroize::Zeroize::zeroize(&mut self.session_id);
        zeroize::Zeroize::zeroize(&mut self.challenge);
        zeroize::Zeroize::zeroize(&mut self.request_cbor);
    }
}

/// Response envelope. Signature is meaningful only when status is OK.
#[cfg(feature = "open-silicon-trust")]
#[derive(Debug, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct OpenSiliconSignResponse {
    pub status: u32,
    pub signature_len: u32,
    pub signature: [u8; MAX_OPEN_SILICON_SIGNATURE],
    pub request_id: [u8; 16],
    pub has_request_id: bool,
}

/// Stable response status values.
#[cfg(feature = "open-silicon-trust")]
pub mod open_silicon_sign_status {
    pub const OK: u32 = 0;
    pub const INVALID_REQUEST: u32 = 1;
    pub const POLICY_REJECTED: u32 = 2;
    pub const SIGNING_FAILED: u32 = 3;
    pub const INTERNAL_ERROR: u32 = 4;
    pub const NOT_READY: u32 = 5;
    pub const NOT_AUTHORIZED: u32 = 6;
    pub const CHALLENGE_REQUIRED: u32 = 7;
    pub const CHALLENGE_EXPIRED: u32 = 8;
    pub const REPLAY_REJECTED: u32 = 9;
    pub const ADDRESS_MISMATCH: u32 = 10;
    pub const USER_REJECTED: u32 = 11;
    pub const APPROVAL_TIMEOUT: u32 = 12;
    pub const APPROVAL_UNAVAILABLE: u32 = 13;
    pub const BUDGET_EXCEEDED: u32 = 14;
}

/// Fixed Ethereum address length.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_ETH_ADDRESS_LEN: usize = 20;

/// Uncompressed SEC1 public key length.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_PUBLIC_KEY_LEN: usize = 65;

/// Version of the public-address request envelope.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_GET_ADDRESS_REQUEST_VERSION: u32 = 1;

/// Fixed-size request for the Keystore's fixed Ethereum account address.
#[cfg(feature = "open-silicon-trust")]
#[derive(Debug, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct OpenSiliconGetAddressRequest {
    pub version: u32,
}

/// Public-only response. The public key is present only for successful requests.
#[cfg(feature = "open-silicon-trust")]
#[derive(Debug, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct OpenSiliconGetAddressResponse {
    pub status: u32,
    pub public_key_len: u32,
    pub address: [u8; OPEN_SILICON_ETH_ADDRESS_LEN],
    pub public_key: [u8; OPEN_SILICON_PUBLIC_KEY_LEN],
}

/// Stable public-address response status values.
#[cfg(feature = "open-silicon-trust")]
pub mod open_silicon_address_status {
    pub const OK: u32 = 0;
    pub const INVALID_REQUEST: u32 = 1;
    pub const INTERNAL_ERROR: u32 = 4;
    pub const NOT_READY: u32 = 5;
}

#[cfg(all(test, feature = "open-silicon-trust"))]
mod open_silicon_tests {
    use super::*;

    #[test]
    fn request_envelope_passes_checked_archive_validation() {
        let mut request_cbor = [0u8; MAX_OPEN_SILICON_SIGN_REQUEST];
        request_cbor[..3].copy_from_slice(&[0x01, 0x02, 0x03]);

        let request = OpenSiliconSignRequest {
            version: OPEN_SILICON_SIGN_REQUEST_VERSION,
            request_len: 3,
            auth_cap: [0x5a; OPEN_SILICON_SIGN_AUTH_LEN],
            session_id: [0x11; OPEN_SILICON_SESSION_LEN],
            challenge: [0x22; OPEN_SILICON_CHALLENGE_LEN],
            counter: 1,
            request_cbor,
        };

        let bytes =
            rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();

        let archived =
            rkyv::api::high::access::<
                ArchivedOpenSiliconSignRequest,
                rkyv::rancor::Error,
            >(&bytes)
            .unwrap();

        assert_eq!(archived.request_len, 3);
        assert_eq!(&archived.request_cbor[..3], &[1, 2, 3]);
    }

    #[test]
    fn capability_page_read_clears_slot() {
        let mut slot = [0u8; OPEN_SILICON_SIGN_AUTH_LEN];
        for (index, byte) in slot.iter_mut().enumerate() {
            *byte = 0x40u8.wrapping_add(index as u8);
        }
        let expected = slot;

        let capability =
            read_and_wipe_open_silicon_capability(slot.as_mut_ptr()).expect("nonzero capability");

        assert_eq!(capability, expected);
        assert_eq!(slot, [0u8; OPEN_SILICON_SIGN_AUTH_LEN]);
        assert!(
            read_and_wipe_open_silicon_capability(slot.as_mut_ptr()).is_none(),
            "a consumed capability page must not yield a second capability"
        );
    }

    #[test]
    fn all_zero_capability_page_is_rejected() {
        let mut slot = [0u8; OPEN_SILICON_SIGN_AUTH_LEN];
        assert!(read_and_wipe_open_silicon_capability(slot.as_mut_ptr()).is_none());
        assert!(read_and_wipe_open_silicon_capability(core::ptr::null_mut()).is_none());
    }

    #[test]
    fn request_debug_redacts_capability() {
        let mut capability = [0u8; OPEN_SILICON_SIGN_AUTH_LEN];
        for (index, byte) in capability.iter_mut().enumerate() {
            *byte = 0xd0u8.wrapping_add(index as u8);
        }
        let request = OpenSiliconSignRequest {
            version: OPEN_SILICON_SIGN_REQUEST_VERSION,
            request_len: 3,
            auth_cap: capability,
            session_id: [0x33; OPEN_SILICON_SESSION_LEN],
            challenge: [0x44; OPEN_SILICON_CHALLENGE_LEN],
            counter: 7,
            request_cbor: [0x5a; MAX_OPEN_SILICON_SIGN_REQUEST],
        };

        let lowercase_hex: String =
            capability.iter().map(|byte| format!("{byte:02x}")).collect();
        let uppercase_hex = lowercase_hex.to_uppercase();
        let decimal = format!("{capability:?}");
        let session_hex: String =
            request.session_id.iter().map(|byte| format!("{byte:02x}")).collect();
        let challenge_hex: String =
            request.challenge.iter().map(|byte| format!("{byte:02x}")).collect();

        for rendered in [format!("{request:?}"), format!("{request:#?}")] {
            assert!(rendered.contains("[REDACTED]"));
            assert!(!rendered.contains(&lowercase_hex));
            assert!(!rendered.contains(&uppercase_hex));
            assert!(!rendered.contains(&decimal));
            assert!(!rendered.contains(&session_hex));
            assert!(!rendered.contains(&challenge_hex));
            assert!(!rendered.contains("208"));
            assert!(!rendered.contains("d0d1d2d3"));
            assert!(!rendered.contains("D0D1D2D3"));
        }
    }

    #[test]
    fn response_envelope_passes_checked_archive_validation() {
        let response = OpenSiliconSignResponse {
            status: open_silicon_sign_status::OK,
            signature_len: 65,
            signature: [0x42; MAX_OPEN_SILICON_SIGNATURE],
            request_id: [0x11; 16],
            has_request_id: true,
        };

        let bytes =
            rkyv::to_bytes::<rkyv::rancor::Error>(&response).unwrap();

        let archived =
            rkyv::api::high::access::<
                ArchivedOpenSiliconSignResponse,
                rkyv::rancor::Error,
            >(&bytes)
            .unwrap();

        assert_eq!(archived.status, open_silicon_sign_status::OK);
        assert_eq!(archived.signature_len, 65);
        assert!(archived.has_request_id);
    }
}

#[cfg(feature = "open-silicon-trust")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSiliconEnvelopeError {
    InvalidArchive,
    InvalidRequestLength,
    InvalidRequestVersion,
    InvalidMessageBounds,
    InvalidResponseLength,
    InvalidResponseStatus,
}

/// Expected mapped size of the one-page Open Silicon Trust IPC buffer.
#[cfg(feature = "open-silicon-trust")]
pub const OPEN_SILICON_BUFFER_SIZE: usize = 4096;

/// Validate untrusted Xous memory-message metadata.
///
/// `mapped_len` comes from the mapped MemoryRange, while offset and valid
/// are sender-controlled advisory values.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_message_bounds(
    mapped_len: usize,
    offset: Option<usize>,
    valid: Option<usize>,
) -> Result<usize, OpenSiliconEnvelopeError> {
    if mapped_len != OPEN_SILICON_BUFFER_SIZE {
        return Err(OpenSiliconEnvelopeError::InvalidMessageBounds);
    }

    let used = offset.ok_or(OpenSiliconEnvelopeError::InvalidMessageBounds)?;
    let advertised = valid.ok_or(OpenSiliconEnvelopeError::InvalidMessageBounds)?;

    if advertised != mapped_len || used == 0 || used > mapped_len {
        return Err(OpenSiliconEnvelopeError::InvalidMessageBounds);
    }

    Ok(used)
}

/// Constant-time check of a presented per-boot signing capability.
#[cfg(feature = "open-silicon-trust")]
pub fn open_silicon_sign_capability_matches(
    expected: Option<&[u8; OPEN_SILICON_SIGN_AUTH_LEN]>,
    presented: &[u8; OPEN_SILICON_SIGN_AUTH_LEN],
) -> bool {
    use subtle::ConstantTimeEq;
    expected
        .map(|expected| bool::from(expected.ct_eq(presented)))
        .unwrap_or(false)
}

/// Checked, bounded signing envelope extracted without allocating the CBOR payload.
#[cfg(feature = "open-silicon-trust")]
pub struct CheckedOpenSiliconSignEnvelope {
    pub auth_cap: zeroize::Zeroizing<[u8; OPEN_SILICON_SIGN_AUTH_LEN]>,
    pub session_id: zeroize::Zeroizing<[u8; OPEN_SILICON_SESSION_LEN]>,
    pub challenge: zeroize::Zeroizing<[u8; OPEN_SILICON_CHALLENGE_LEN]>,
    pub counter: u64,
    pub request_len: usize,
}

/// Checked, bounded signing request extracted from an untrusted IPC buffer.
#[cfg(feature = "open-silicon-trust")]
pub struct CheckedOpenSiliconSignRequest {
    pub auth_cap: zeroize::Zeroizing<[u8; OPEN_SILICON_SIGN_AUTH_LEN]>,
    pub session_id: zeroize::Zeroizing<[u8; OPEN_SILICON_SESSION_LEN]>,
    pub challenge: zeroize::Zeroizing<[u8; OPEN_SILICON_CHALLENGE_LEN]>,
    pub counter: u64,
    pub payload: zeroize::Zeroizing<Vec<u8>>,
}

fn validate_open_silicon_sign_archive<'a>(
    archived: &'a ArchivedOpenSiliconSignRequest,
) -> Result<usize, OpenSiliconEnvelopeError> {
    if archived.version != OPEN_SILICON_SIGN_REQUEST_VERSION {
        return Err(OpenSiliconEnvelopeError::InvalidRequestVersion);
    }
    let len = usize::try_from(archived.request_len)
        .map_err(|_| OpenSiliconEnvelopeError::InvalidRequestLength)?;
    if len == 0 || len > MAX_OPEN_SILICON_SIGN_REQUEST {
        return Err(OpenSiliconEnvelopeError::InvalidRequestLength);
    }
    Ok(len)
}

/// Validate an archived signing envelope and copy only its bounded metadata.
///
/// The caller can authenticate the capability before materializing the CBOR
/// payload with `checked_open_silicon_sign_payload`.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_sign_envelope(
    bytes: &[u8],
) -> Result<CheckedOpenSiliconSignEnvelope, OpenSiliconEnvelopeError> {
    let archived =
        rkyv::api::high::access::<
            ArchivedOpenSiliconSignRequest,
            rkyv::rancor::Error,
        >(bytes)
        .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;
    let request_len = validate_open_silicon_sign_archive(archived)?;

    Ok(CheckedOpenSiliconSignEnvelope {
        auth_cap: zeroize::Zeroizing::new(archived.auth_cap),
        session_id: zeroize::Zeroizing::new(archived.session_id),
        challenge: zeroize::Zeroizing::new(archived.challenge),
        counter: archived.counter.into(),
        request_len,
    })
}

/// Materialize the validated CBOR payload after envelope authentication.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_sign_payload(
    bytes: &[u8],
    request_len: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, OpenSiliconEnvelopeError> {
    if request_len == 0 || request_len > MAX_OPEN_SILICON_SIGN_REQUEST {
        return Err(OpenSiliconEnvelopeError::InvalidRequestLength);
    }
    let archived =
        rkyv::api::high::access::<
            ArchivedOpenSiliconSignRequest,
            rkyv::rancor::Error,
        >(bytes)
        .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;
    let declared = validate_open_silicon_sign_archive(archived)?;
    if declared != request_len {
        return Err(OpenSiliconEnvelopeError::InvalidRequestLength);
    }

    let mut payload = Vec::with_capacity(request_len);
    payload.extend_from_slice(&archived.request_cbor[..request_len]);
    Ok(zeroize::Zeroizing::new(payload))
}

/// Validate an archived request and extract its authorization and CBOR payload.
///
/// This function performs checked archive validation before deserialization.
/// It does not authorize or decode the Ethereum request.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_sign_request(
    bytes: &[u8],
) -> Result<CheckedOpenSiliconSignRequest, OpenSiliconEnvelopeError> {
    let envelope = checked_open_silicon_sign_envelope(bytes)?;
    let payload = checked_open_silicon_sign_payload(bytes, envelope.request_len)?;
    Ok(CheckedOpenSiliconSignRequest {
        auth_cap: envelope.auth_cap,
        session_id: envelope.session_id,
        challenge: envelope.challenge,
        counter: envelope.counter,
        payload,
    })
}

/// Validate and deserialize a capability-authenticated challenge request.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_challenge_request(
    bytes: &[u8],
) -> Result<OpenSiliconChallengeRequest, OpenSiliconEnvelopeError> {
    let archived = rkyv::api::high::access::<
        ArchivedOpenSiliconChallengeRequest,
        rkyv::rancor::Error,
    >(bytes)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    let request = rkyv::api::high::deserialize::<
        OpenSiliconChallengeRequest,
        rkyv::rancor::Error,
    >(archived)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    if request.version != OPEN_SILICON_CHALLENGE_REQUEST_VERSION {
        return Err(OpenSiliconEnvelopeError::InvalidRequestVersion);
    }

    Ok(request)
}

/// Validate and deserialize a Keystore challenge response using checked Rkyv access.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_challenge_response(
    bytes: &[u8],
) -> Result<OpenSiliconChallengeResponse, OpenSiliconEnvelopeError> {
    use open_silicon_challenge_status as status;

    let archived = rkyv::api::high::access::<
        ArchivedOpenSiliconChallengeResponse,
        rkyv::rancor::Error,
    >(bytes)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    let response = rkyv::api::high::deserialize::<
        OpenSiliconChallengeResponse,
        rkyv::rancor::Error,
    >(archived)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    if !matches!(
        response.status,
        status::OK
            | status::INVALID_REQUEST
            | status::NOT_AUTHORIZED
            | status::NOT_READY
            | status::ENTROPY_UNAVAILABLE
            | status::COUNTER_EXHAUSTED
            | status::INTERNAL_ERROR
            | status::RATE_LIMITED
    ) {
        return Err(OpenSiliconEnvelopeError::InvalidResponseStatus);
    }

    Ok(response)
}

/// Backwards-compatible payload-only helper.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_payload(
    bytes: &[u8],
) -> Result<Vec<u8>, OpenSiliconEnvelopeError> {
    checked_open_silicon_sign_request(bytes).map(|request| request.payload.to_vec())
}


#[cfg(all(test, feature = "open-silicon-trust"))]
mod open_silicon_validation_tests {
    use super::*;

    fn make_request(len: u32) -> OpenSiliconSignRequest {
        let mut request_cbor = [0u8; MAX_OPEN_SILICON_SIGN_REQUEST];
        request_cbor[0] = 0xa0;

        OpenSiliconSignRequest {
            version: OPEN_SILICON_SIGN_REQUEST_VERSION,
            request_len: len,
            auth_cap: [0x5a; OPEN_SILICON_SIGN_AUTH_LEN],
            session_id: [0x11; OPEN_SILICON_SESSION_LEN],
            challenge: [0x22; OPEN_SILICON_CHALLENGE_LEN],
            counter: 1,
            request_cbor,
        }
    }

    #[test]
    fn extracts_valid_payload() {
        let request = make_request(1);
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();

        assert_eq!(
            checked_open_silicon_payload(&bytes).unwrap(),
            vec![0xa0]
        );
    }

    #[test]
    fn rejects_empty_request() {
        let request = make_request(0);
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();

        assert_eq!(
            checked_open_silicon_payload(&bytes),
            Err(OpenSiliconEnvelopeError::InvalidRequestLength)
        );
    }

    #[test]
    fn rejects_oversized_declared_request() {
        let request = make_request(
            (MAX_OPEN_SILICON_SIGN_REQUEST + 1) as u32
        );
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();

        assert_eq!(
            checked_open_silicon_payload(&bytes),
            Err(OpenSiliconEnvelopeError::InvalidRequestLength)
        );
    }

    #[test]
    fn extracts_authorization_capability() {
        let request = make_request(1);
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();
        let checked = checked_open_silicon_sign_request(&bytes).unwrap();
        assert_eq!(*checked.auth_cap, [0x5a; OPEN_SILICON_SIGN_AUTH_LEN]);
        assert_eq!(*checked.session_id, [0x11; OPEN_SILICON_SESSION_LEN]);
        assert_eq!(*checked.challenge, [0x22; OPEN_SILICON_CHALLENGE_LEN]);
        assert_eq!(checked.counter, 1);
        assert_eq!(&*checked.payload, &[0xa0]);
    }

    #[test]
    fn checked_envelope_separates_metadata_from_payload() {
        let request = make_request(3);
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();
        let envelope = checked_open_silicon_sign_envelope(&bytes).unwrap();
        assert_eq!(*envelope.auth_cap, [0x5a; OPEN_SILICON_SIGN_AUTH_LEN]);
        assert_eq!(*envelope.session_id, [0x11; OPEN_SILICON_SESSION_LEN]);
        assert_eq!(*envelope.challenge, [0x22; OPEN_SILICON_CHALLENGE_LEN]);
        assert_eq!(envelope.counter, 1);
        assert_eq!(envelope.request_len, 3);

        assert!(matches!(
            checked_open_silicon_sign_payload(&bytes, 2),
            Err(OpenSiliconEnvelopeError::InvalidRequestLength)
        ));
        let payload = checked_open_silicon_sign_payload(&bytes, envelope.request_len).unwrap();
        assert_eq!(&*payload, &[0xa0, 0, 0]);
    }

    #[test]
    fn challenge_request_and_response_validate() {
        let request = OpenSiliconChallengeRequest {
            version: OPEN_SILICON_CHALLENGE_REQUEST_VERSION,
            auth_cap: [0x5a; OPEN_SILICON_SIGN_AUTH_LEN],
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();
        assert_eq!(
            checked_open_silicon_challenge_request(&bytes).unwrap().auth_cap,
            request.auth_cap
        );

        let mut wrong = request;
        wrong.version += 1;
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&wrong).unwrap();
        assert_eq!(
            checked_open_silicon_challenge_request(&bytes).err(),
            Some(OpenSiliconEnvelopeError::InvalidRequestVersion)
        );

        let response = OpenSiliconChallengeResponse {
            status: open_silicon_challenge_status::OK,
            session_id: [0x11; OPEN_SILICON_SESSION_LEN],
            challenge: [0x22; OPEN_SILICON_CHALLENGE_LEN],
            counter: 9,
            expires_at_ms: 1234,
            timeout_ms: 30_000,
            retry_after_ms: 0,
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&response).unwrap();
        let decoded = checked_open_silicon_challenge_response(&bytes).unwrap();
        assert_eq!(decoded.session_id, response.session_id);
        assert_eq!(decoded.challenge, response.challenge);
        assert_eq!(decoded.counter, response.counter);
        assert_eq!(decoded.retry_after_ms, 0);

        let rate_limited = OpenSiliconChallengeResponse {
            status: open_silicon_challenge_status::RATE_LIMITED,
            session_id: [0u8; OPEN_SILICON_SESSION_LEN],
            challenge: [0u8; OPEN_SILICON_CHALLENGE_LEN],
            counter: 0,
            expires_at_ms: 0,
            timeout_ms: 0,
            retry_after_ms: 750,
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&rate_limited).unwrap();
        let decoded = checked_open_silicon_challenge_response(&bytes).unwrap();
        assert_eq!(decoded.status, open_silicon_challenge_status::RATE_LIMITED);
        assert_eq!(decoded.retry_after_ms, 750);

        let mut bad_status = response;
        bad_status.status = 999;
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_status).unwrap();
        assert_eq!(
            checked_open_silicon_challenge_response(&bytes).err(),
            Some(OpenSiliconEnvelopeError::InvalidResponseStatus)
        );
    }

    #[test]
    fn authorization_capability_comparison() {
        let expected = [0x5au8; OPEN_SILICON_SIGN_AUTH_LEN];
        let mut presented = expected;
        assert!(open_silicon_sign_capability_matches(Some(&expected), &presented));
        presented[0] ^= 1;
        assert!(!open_silicon_sign_capability_matches(Some(&expected), &presented));
        assert!(!open_silicon_sign_capability_matches(None, &expected));
    }

    #[test]
    fn rejects_wrong_request_version() {
        let mut request = make_request(1);
        request.version = OPEN_SILICON_SIGN_REQUEST_VERSION + 1;
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();
        assert_eq!(
            checked_open_silicon_sign_request(&bytes).err(),
            Some(OpenSiliconEnvelopeError::InvalidRequestVersion)
        );
    }

    #[test]
    fn rejects_truncated_archive() {
        let request = make_request(1);
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();

        let truncated = &bytes[..bytes.len() - 1];

        assert_eq!(
            checked_open_silicon_payload(truncated),
            Err(OpenSiliconEnvelopeError::InvalidArchive)
        );
    }
}


#[cfg(all(test, feature = "open-silicon-trust"))]
mod open_silicon_bounds_tests {
    use super::*;

    #[test]
    fn accepts_valid_one_page_message() {
        assert_eq!(
            checked_open_silicon_message_bounds(4096, Some(2500), Some(4096)),
            Ok(2500)
        );
    }

    #[test]
    fn rejects_missing_metadata() {
        assert_eq!(
            checked_open_silicon_message_bounds(4096, None, Some(4096)),
            Err(OpenSiliconEnvelopeError::InvalidMessageBounds)
        );
        assert_eq!(
            checked_open_silicon_message_bounds(4096, Some(2500), None),
            Err(OpenSiliconEnvelopeError::InvalidMessageBounds)
        );
    }

    #[test]
    fn rejects_out_of_bounds_offsets() {
        for offset in [0, 4097, usize::MAX] {
            assert_eq!(
                checked_open_silicon_message_bounds(4096, Some(offset), Some(4096)),
                Err(OpenSiliconEnvelopeError::InvalidMessageBounds)
            );
        }
    }

    #[test]
    fn rejects_incorrect_mapping_size_or_valid_length() {
        assert_eq!(
            checked_open_silicon_message_bounds(8192, Some(2500), Some(8192)),
            Err(OpenSiliconEnvelopeError::InvalidMessageBounds)
        );
        assert_eq!(
            checked_open_silicon_message_bounds(4096, Some(2500), Some(8192)),
            Err(OpenSiliconEnvelopeError::InvalidMessageBounds)
        );
    }
}


/// Validate and deserialize a public-address request using checked Rkyv access.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_address_request(
    bytes: &[u8],
) -> Result<OpenSiliconGetAddressRequest, OpenSiliconEnvelopeError> {
    let archived = rkyv::api::high::access::<
        ArchivedOpenSiliconGetAddressRequest,
        rkyv::rancor::Error,
    >(bytes)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    let request = rkyv::api::high::deserialize::<
        OpenSiliconGetAddressRequest,
        rkyv::rancor::Error,
    >(archived)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    if request.version != OPEN_SILICON_GET_ADDRESS_REQUEST_VERSION {
        return Err(OpenSiliconEnvelopeError::InvalidRequestVersion);
    }

    Ok(request)
}

/// Validate and deserialize a public-address response using checked Rkyv access.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_address_response(
    bytes: &[u8],
) -> Result<OpenSiliconGetAddressResponse, OpenSiliconEnvelopeError> {
    let archived = rkyv::api::high::access::<
        ArchivedOpenSiliconGetAddressResponse,
        rkyv::rancor::Error,
    >(bytes)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    let response = rkyv::api::high::deserialize::<
        OpenSiliconGetAddressResponse,
        rkyv::rancor::Error,
    >(archived)
    .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    if !matches!(
        response.status,
        open_silicon_address_status::OK
            | open_silicon_address_status::INVALID_REQUEST
            | open_silicon_address_status::INTERNAL_ERROR
            | open_silicon_address_status::NOT_READY
    ) {
        return Err(OpenSiliconEnvelopeError::InvalidResponseStatus);
    }

    let public_key_len = usize::try_from(response.public_key_len)
        .map_err(|_| OpenSiliconEnvelopeError::InvalidResponseLength)?;
    if (response.status == open_silicon_address_status::OK
        && public_key_len != OPEN_SILICON_PUBLIC_KEY_LEN)
        || (response.status != open_silicon_address_status::OK && public_key_len != 0)
    {
        return Err(OpenSiliconEnvelopeError::InvalidResponseLength);
    }

    Ok(response)
}

/// Validate and deserialize a Keystore signing response using checked Rkyv access.
#[cfg(feature = "open-silicon-trust")]
pub fn checked_open_silicon_response(
    bytes: &[u8],
) -> Result<OpenSiliconSignResponse, OpenSiliconEnvelopeError> {
    let archived =
        rkyv::api::high::access::<
            ArchivedOpenSiliconSignResponse,
            rkyv::rancor::Error,
        >(bytes)
        .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    let response =
        rkyv::api::high::deserialize::<
            OpenSiliconSignResponse,
            rkyv::rancor::Error,
        >(archived)
        .map_err(|_| OpenSiliconEnvelopeError::InvalidArchive)?;

    use open_silicon_sign_status as status;

    if !matches!(
        response.status,
        status::OK
            | status::INVALID_REQUEST
            | status::POLICY_REJECTED
            | status::SIGNING_FAILED
            | status::INTERNAL_ERROR
            | status::NOT_READY
            | status::NOT_AUTHORIZED
            | status::CHALLENGE_REQUIRED
            | status::CHALLENGE_EXPIRED
            | status::REPLAY_REJECTED
            | status::ADDRESS_MISMATCH
            | status::USER_REJECTED
            | status::APPROVAL_TIMEOUT
            | status::APPROVAL_UNAVAILABLE
            | status::BUDGET_EXCEEDED
    ) {
        return Err(OpenSiliconEnvelopeError::InvalidResponseStatus);
    }

    let signature_len = usize::try_from(response.signature_len)
        .map_err(|_| OpenSiliconEnvelopeError::InvalidResponseLength)?;

    if signature_len > MAX_OPEN_SILICON_SIGNATURE
        || (response.status == status::OK && signature_len < MIN_OPEN_SILICON_SIGNATURE)
        || (response.status != status::OK && signature_len != 0)
    {
        return Err(OpenSiliconEnvelopeError::InvalidResponseLength);
    }

    Ok(response)
}

#[cfg(all(test, feature = "open-silicon-trust"))]
mod open_silicon_response_validation_tests {
    use super::*;

    fn make_response(status: u32, signature_len: u32) -> OpenSiliconSignResponse {
        OpenSiliconSignResponse {
            status,
            signature_len,
            signature: [0x42; MAX_OPEN_SILICON_SIGNATURE],
            request_id: [0x11; 16],
            has_request_id: true,
        }
    }

    fn archive(response: &OpenSiliconSignResponse) -> Vec<u8> {
        rkyv::to_bytes::<rkyv::rancor::Error>(response).unwrap().to_vec()
    }

    #[test]
    fn accepts_valid_not_ready_response() {
        let bytes = archive(&make_response(
            open_silicon_sign_status::NOT_READY,
            0,
        ));

        let response = checked_open_silicon_response(&bytes).unwrap();

        assert_eq!(response.status, open_silicon_sign_status::NOT_READY);
        assert_eq!(response.signature_len, 0);
        assert!(response.has_request_id);
    }

    #[test]
    fn accepts_valid_signature_response() {
        let bytes = archive(&make_response(open_silicon_sign_status::OK, 65));

        let response = checked_open_silicon_response(&bytes).unwrap();

        assert_eq!(response.status, open_silicon_sign_status::OK);
        assert_eq!(response.signature_len, 65);
    }

    #[test]
    fn rejects_short_success_signature() {
        let bytes = archive(&make_response(open_silicon_sign_status::OK, 63));

        assert_eq!(
            checked_open_silicon_response(&bytes).unwrap_err(),
            OpenSiliconEnvelopeError::InvalidResponseLength
        );
    }

    #[test]
    fn accepts_authorization_statuses_without_signature() {
        for status in [
            open_silicon_sign_status::CHALLENGE_REQUIRED,
            open_silicon_sign_status::CHALLENGE_EXPIRED,
            open_silicon_sign_status::REPLAY_REJECTED,
            open_silicon_sign_status::ADDRESS_MISMATCH,
            open_silicon_sign_status::USER_REJECTED,
            open_silicon_sign_status::APPROVAL_TIMEOUT,
            open_silicon_sign_status::APPROVAL_UNAVAILABLE,
            open_silicon_sign_status::BUDGET_EXCEEDED,
        ] {
            let response = make_response(status, 0);
            let bytes = archive(&response);
            assert!(checked_open_silicon_response(&bytes).is_ok(), "status {status}");
        }
    }

    #[test]
    fn rejects_unknown_status() {
        let bytes = archive(&make_response(999, 0));

        assert_eq!(
            checked_open_silicon_response(&bytes).unwrap_err(),
            OpenSiliconEnvelopeError::InvalidResponseStatus
        );
    }

    #[test]
    fn rejects_oversized_signature() {
        let bytes = archive(&make_response(
            open_silicon_sign_status::OK,
            (MAX_OPEN_SILICON_SIGNATURE + 1) as u32,
        ));

        assert_eq!(
            checked_open_silicon_response(&bytes).unwrap_err(),
            OpenSiliconEnvelopeError::InvalidResponseLength
        );
    }

    #[test]
    fn rejects_success_without_signature() {
        let bytes = archive(&make_response(open_silicon_sign_status::OK, 0));

        assert_eq!(
            checked_open_silicon_response(&bytes).unwrap_err(),
            OpenSiliconEnvelopeError::InvalidResponseLength
        );
    }

    #[test]
    fn rejects_failure_with_signature() {
        let bytes = archive(&make_response(
            open_silicon_sign_status::NOT_READY,
            65,
        ));

        assert_eq!(
            checked_open_silicon_response(&bytes).unwrap_err(),
            OpenSiliconEnvelopeError::InvalidResponseLength
        );
    }

    #[test]
    fn accepts_not_authorized_response() {
        let bytes = archive(&make_response(
            open_silicon_sign_status::NOT_AUTHORIZED,
            0,
        ));
        let response = checked_open_silicon_response(&bytes).unwrap();
        assert_eq!(response.status, open_silicon_sign_status::NOT_AUTHORIZED);
        assert_eq!(response.signature_len, 0);
    }

    #[test]
    fn rejects_truncated_response() {
        let bytes = archive(&make_response(
            open_silicon_sign_status::NOT_READY,
            0,
        ));

        assert_eq!(
            checked_open_silicon_response(&bytes[..bytes.len() - 1]).unwrap_err(),
            OpenSiliconEnvelopeError::InvalidArchive
        );
    }
}


#[cfg(all(test, feature = "open-silicon-trust"))]
mod open_silicon_address_tests {
    use super::*;



    #[test]
    fn address_request_accepts_expected_version() {
        let request = OpenSiliconGetAddressRequest {
            version: OPEN_SILICON_GET_ADDRESS_REQUEST_VERSION,
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();
        assert_eq!(
            checked_open_silicon_address_request(&bytes).unwrap().version,
            OPEN_SILICON_GET_ADDRESS_REQUEST_VERSION
        );
    }

    #[test]
    fn address_request_rejects_wrong_version_and_truncation() {
        let request = OpenSiliconGetAddressRequest { version: 99 };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&request).unwrap();
        assert_eq!(
            checked_open_silicon_address_request(&bytes),
            Err(OpenSiliconEnvelopeError::InvalidRequestVersion)
        );
        assert_eq!(
            checked_open_silicon_address_request(&bytes[..bytes.len() - 1]),
            Err(OpenSiliconEnvelopeError::InvalidArchive)
        );
    }

    #[test]
    fn address_response_contains_public_data_only_and_validates_key_length() {
        let mut response = OpenSiliconGetAddressResponse {
            status: open_silicon_address_status::OK,
            public_key_len: OPEN_SILICON_PUBLIC_KEY_LEN as u32,
            address: [0x11; OPEN_SILICON_ETH_ADDRESS_LEN],
            public_key: [0x22; OPEN_SILICON_PUBLIC_KEY_LEN],
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&response).unwrap();
        let decoded = checked_open_silicon_address_response(&bytes).unwrap();
        assert_eq!(decoded.address, response.address);
        assert_eq!(decoded.public_key, response.public_key);

        response.public_key_len = 0;
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&response).unwrap();
        assert_eq!(
            checked_open_silicon_address_response(&bytes),
            Err(OpenSiliconEnvelopeError::InvalidResponseLength)
        );
    }

    #[test]
    fn address_response_failure_has_no_public_key() {
        let response = OpenSiliconGetAddressResponse {
            status: open_silicon_address_status::NOT_READY,
            public_key_len: 0,
            address: [0u8; OPEN_SILICON_ETH_ADDRESS_LEN],
            public_key: [0u8; OPEN_SILICON_PUBLIC_KEY_LEN],
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&response).unwrap();
        assert_eq!(
            checked_open_silicon_address_response(&bytes).unwrap().status,
            open_silicon_address_status::NOT_READY
        );
    }

    #[test]
    fn address_response_rejects_unknown_status() {
        let response = OpenSiliconGetAddressResponse {
            status: 999,
            public_key_len: 0,
            address: [0u8; OPEN_SILICON_ETH_ADDRESS_LEN],
            public_key: [0u8; OPEN_SILICON_PUBLIC_KEY_LEN],
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&response).unwrap();
        assert_eq!(
            checked_open_silicon_address_response(&bytes),
            Err(OpenSiliconEnvelopeError::InvalidResponseStatus)
        );
    }
}
