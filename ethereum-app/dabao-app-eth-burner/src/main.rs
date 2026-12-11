//! Ethereum burner signer for the dabao (no screen, no PIN).
//!
//! The host talks to it over USB HID (a single vendor-defined interface) or,
//! in the emulator, a TCP socket; see `protocol.cddl`. Every request is
//! answered at once: nothing is shown and nothing is confirmed. On hardware, the
//! Ethereum key is derived inside Keystore PID 3 from its hardware-derived master
//! key and never enters this process. The host emulator keeps a test-only seed
//! file so it can run without hardware.
//!
//! Anyone with access to the USB port can sign anything with this key: use it
//! for test networks and small amounts only.
#[cfg(not(target_os = "xous"))]
use signer_policy::Policy;
#[allow(dead_code)] // error codes and helpers the burner doesn't use
mod protocol;
mod transport;

use protocol::{ErrorCode, Request, TYPE_CUSTOM, TYPE_ERC4527};
#[cfg(not(target_os = "xous"))]
use sha2::{Digest, Sha256};
use signer_core::DerivationPath;
#[cfg(not(target_os = "xous"))]
use signer_signing::PublicNode;
#[cfg(not(target_os = "xous"))]
use zeroize::Zeroizing;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Emulator-only seed storage. Hardware builds never store or load this seed.
mod store {
    #[cfg(not(target_os = "xous"))]
    pub const MAGIC: &[u8; 8] = b"ETHBURN1";
    #[cfg(not(target_os = "xous"))]
    pub type Slot = [u8; 32];

    #[cfg(not(target_os = "xous"))]
    pub trait Slots {
        fn read(&mut self, i: usize) -> Option<Slot>;
        fn write(&mut self, i: usize, data: &Slot) -> bool;
    }

    /// IPC client for the Keystore public-address and signing operations.
    #[cfg(target_os = "xous")]
    pub struct Keystore {
        cid: xous::CID,
        sign_cap: Option<zeroize::Zeroizing<[u8; keystore_api::OPEN_SILICON_SIGN_AUTH_LEN]>>,
    }

    #[cfg(target_os = "xous")]
    impl Keystore {
        pub fn open() -> Self {
            let xns = xous_names::XousNames::new().unwrap();
            let cid = xns
                .request_connection_blocking(keystore_api::SERVER_NAME_KEYS)
                .expect("keystore");
            let sign_cap = keystore_api::take_open_silicon_sign_capability();
            if sign_cap.is_some() {
                log::info!("Keystore signing capability loaded");
            } else {
                log::warn!("Keystore signing capability unavailable; signing will be rejected");
            }
            Keystore { cid, sign_cap }
        }

        fn auth_cap(&self) -> Result<[u8; keystore_api::OPEN_SILICON_SIGN_AUTH_LEN], &'static str> {
            self.sign_cap
                .as_ref()
                .map(|capability| **capability)
                .ok_or("Keystore signing capability unavailable")
        }

        /// Request a one-time, capability-authenticated challenge from Keystore.
        ///
        /// The challenge, session and counter are internal to the USB/IPC bridge;
        /// they are never included in the host protocol or logs.
        pub fn open_silicon_get_challenge(
            &self,
        ) -> Result<keystore_api::OpenSiliconChallengeResponse, &'static str> {
            let request = keystore_api::OpenSiliconChallengeRequest {
                version: keystore_api::OPEN_SILICON_CHALLENGE_REQUEST_VERSION,
                auth_cap: self.auth_cap()?,
            };
            let mut buffer =
                xous_ipc::Buffer::into_buf(request)
                    .map_err(|_| "could not serialize challenge request")?;

            let ipc_result = buffer
                .lend_mut(
                    self.cid,
                    keystore_api::Opcode::OpenSiliconGetChallenge as u32,
                )
                .map_err(|_| "Keystore challenge IPC call failed")?;

            let (offset, valid) = match ipc_result {
                xous::Result::MemoryReturned(offset, valid) => (offset, valid),
                _ => return Err("unexpected Keystore challenge IPC response"),
            };

            let returned_len = offset
                .map(|value| value.get())
                .ok_or("Keystore returned no challenge response length")?;
            let valid_len = valid
                .map(|value| value.get())
                .ok_or("Keystore returned no valid challenge buffer length")?;

            if returned_len == 0
                || returned_len > keystore_api::OPEN_SILICON_BUFFER_SIZE
                || valid_len != keystore_api::OPEN_SILICON_BUFFER_SIZE
            {
                return Err("Keystore returned invalid challenge memory bounds");
            }

            let parsed = keystore_api::checked_open_silicon_challenge_response(buffer.as_ref())
                .map_err(|_| "Keystore returned an invalid challenge response");
            zeroize::Zeroize::zeroize(buffer.as_mut());
            parsed
        }

        /// Send an ERC-4527 CBOR request to the trusted Keystore process.
        ///
        /// The application does not decode, authorize, or sign this request.
        pub fn open_silicon_sign(
            &self,
            cbor: &[u8],
        ) -> Result<keystore_api::OpenSiliconSignResponse, &'static str> {
            if cbor.is_empty()
                || cbor.len() > keystore_api::MAX_OPEN_SILICON_SIGN_REQUEST
            {
                return Err("request size is invalid");
            }

            let mut challenge_response = self.open_silicon_get_challenge()?;
            match challenge_response.status {
                keystore_api::open_silicon_challenge_status::OK => {}
                keystore_api::open_silicon_challenge_status::RATE_LIMITED => {
                    log::warn!(
                        "Keystore challenge rate limited; retry after {} ms",
                        challenge_response.retry_after_ms
                    );
                    zeroize::Zeroize::zeroize(&mut challenge_response.challenge);
                    return Err("Keystore challenge rate limited");
                }
                _ => {
                    zeroize::Zeroize::zeroize(&mut challenge_response.challenge);
                    return Err("Keystore challenge unavailable");
                }
            }
            if challenge_response.challenge.iter().all(|&byte| byte == 0) {
                zeroize::Zeroize::zeroize(&mut challenge_response.challenge);
                return Err("Keystore returned an empty challenge");
            }

            let mut request_cbor =
                [0u8; keystore_api::MAX_OPEN_SILICON_SIGN_REQUEST];
            request_cbor[..cbor.len()].copy_from_slice(cbor);

            let request = keystore_api::OpenSiliconSignRequest {
                version: keystore_api::OPEN_SILICON_SIGN_REQUEST_VERSION,
                request_len: cbor.len() as u32,
                auth_cap: self.auth_cap()?,
                session_id: challenge_response.session_id,
                challenge: challenge_response.challenge,
                counter: challenge_response.counter,
                request_cbor,
            };
            zeroize::Zeroize::zeroize(&mut challenge_response.challenge);

            let mut buffer =
                xous_ipc::Buffer::into_buf(request)
                    .map_err(|_| "could not serialize signing request")?;

            let ipc_result = buffer
                .lend_mut(
                    self.cid,
                    keystore_api::Opcode::OpenSiliconSign as u32,
                )
                .map_err(|_| "Keystore IPC call failed")?;

            // A valid mutable-borrow response must return memory metadata.
            let (offset, valid) = match ipc_result {
                xous::Result::MemoryReturned(offset, valid) => (offset, valid),
                _ => return Err("unexpected Keystore IPC response"),
            };

            let returned_len = offset
                .map(|value| value.get())
                .ok_or("Keystore returned no response length")?;

            let valid_len = valid
                .map(|value| value.get())
                .ok_or("Keystore returned no valid buffer length")?;

            if returned_len == 0
                || returned_len > keystore_api::OPEN_SILICON_BUFFER_SIZE
                || valid_len != keystore_api::OPEN_SILICON_BUFFER_SIZE
            {
                return Err("Keystore returned invalid memory bounds");
            }

            let parsed = keystore_api::checked_open_silicon_response(buffer.as_ref())
                .map_err(|_| "Keystore returned an invalid response");
            zeroize::Zeroize::zeroize(buffer.as_mut());
            parsed
        }

        /// Request the fixed Ethereum account public address from Keystore.
        pub fn open_silicon_get_address(
            &self,
        ) -> Result<keystore_api::OpenSiliconGetAddressResponse, &'static str> {
            let request = keystore_api::OpenSiliconGetAddressRequest {
                version: keystore_api::OPEN_SILICON_GET_ADDRESS_REQUEST_VERSION,
            };
            let mut buffer =
                xous_ipc::Buffer::into_buf(request)
                    .map_err(|_| "could not serialize address request")?;
            let ipc_result = buffer
                .lend_mut(self.cid, keystore_api::Opcode::OpenSiliconGetAddress as u32)
                .map_err(|_| "Keystore IPC call failed")?;
            let (offset, valid) = match ipc_result {
                xous::Result::MemoryReturned(offset, valid) => (offset, valid),
                _ => return Err("unexpected Keystore IPC response"),
            };
            let returned_len = offset
                .map(|value| value.get())
                .ok_or("Keystore returned no response length")?;
            let valid_len = valid
                .map(|value| value.get())
                .ok_or("Keystore returned no valid buffer length")?;
            if returned_len == 0
                || returned_len > keystore_api::OPEN_SILICON_BUFFER_SIZE
                || valid_len != keystore_api::OPEN_SILICON_BUFFER_SIZE
            {
                return Err("Keystore returned invalid memory bounds");
            }
            keystore_api::checked_open_silicon_address_response(buffer.as_ref())
                .map_err(|_| "Keystore returned an invalid address response")
        }
    }

    /// Emulator: a host file, `ETH_BURNER_SEED` or `target/eth-burner-seed.bin`
    /// in this crate. Not secret.
    #[cfg(not(target_os = "xous"))]
    pub struct HostFile(std::path::PathBuf);

    #[cfg(not(target_os = "xous"))]
    impl HostFile {
        pub fn open() -> Self {
            let path = std::env::var_os("ETH_BURNER_SEED")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("target/eth-burner-seed.bin")
                });
            log::info!("emulated seed storage: {path:?} (not secret)");
            HostFile(path)
        }
    }

    #[cfg(not(target_os = "xous"))]
    impl Slots for HostFile {
        fn read(&mut self, i: usize) -> Option<Slot> {
            match std::fs::read(&self.0) {
                Ok(d) if d.len() == 64 => d[32 * i..32 * i + 32].try_into().ok(),
                _ => Some([0; 32]),
            }
        }

        fn write(&mut self, i: usize, data: &Slot) -> bool {
            let mut d = std::fs::read(&self.0)
                .ok()
                .filter(|d| d.len() == 64)
                .unwrap_or_else(|| vec![0; 64]);
            d[32 * i..32 * i + 32].copy_from_slice(data);
            if let Some(dir) = self.0.parent() {
                std::fs::create_dir_all(dir).ok();
            }
            std::fs::write(&self.0, d)
                .map_err(|e| log::error!("can't write {:?}: {e}", self.0))
                .is_ok()
        }
    }
}

#[cfg(not(target_os = "xous"))]
use store::Slots;

#[cfg(not(target_os = "xous"))]
fn header(entropy: &[u8; 32]) -> store::Slot {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(store::MAGIC);
    h[8..].copy_from_slice(&Sha256::digest(entropy)[..24]);
    h
}

/// The stored entropy, if a complete seed is stored.
#[cfg(not(target_os = "xous"))]
fn load(slots: &mut impl Slots) -> Option<Zeroizing<[u8; 32]>> {
    let h = slots.read(1)?;
    if &h[..8] != store::MAGIC {
        return None;
    }
    let entropy = Zeroizing::new(slots.read(0)?);
    (header(&entropy) == h).then_some(entropy)
}

/// 32 bytes from the chip TRNG: the TRNG service (`getrandom`) and the
/// kernel's hardware entropy pool (server IDs), mixed with SHA-256.
#[cfg(not(target_os = "xous"))]
fn fresh_entropy() -> Zeroizing<[u8; 32]> {
    let mut pool = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut pool[..32]).expect("TRNG");
    for chunk in pool[32..].chunks_mut(16) {
        let id = xous::create_server_id().expect("kernel entropy").to_array();
        for (j, w) in id.iter().enumerate() {
            chunk[4 * j..4 * j + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    let mut h = Sha256::new();
    h.update(b"eth-burner/v1");
    h.update(&pool[..]);
    Zeroizing::new(h.finalize().into())
}

/// The stored seed, or a new one stored on first boot.
#[cfg(not(target_os = "xous"))]
fn load_or_create(slots: &mut impl Slots) -> Zeroizing<[u8; 32]> {
    if let Some(e) = load(slots) {
        log::info!("burner seed loaded");
        return e;
    }
    let entropy = fresh_entropy();
    // entropy first, header last: a power cut in between leaves no seed
    if !(slots.write(0, &entropy) && slots.write(1, &header(&entropy))) {
        panic!("can't store the burner seed");
    }
    match load(slots) {
        Some(e) if *e == *entropy => log::info!("new burner seed created and stored"),
        _ => panic!("the burner seed doesn't read back"),
    }
    entropy
}

struct Burner {
    #[cfg(target_os = "xous")]
    keystore: store::Keystore,
    #[cfg(not(target_os = "xous"))]
    seed: Zeroizing<[u8; 64]>,
}

fn error(code: ErrorCode, msg: &str) -> Vec<u8> {
    protocol::encode_frame(TYPE_CUSTOM, &protocol::error_response(code, msg))
}

fn is_fixed_ethereum_path(path: &DerivationPath) -> bool {
    path == &signer_signing::ethereum_derivation_path()
}

impl Burner {
    #[cfg(not(target_os = "xous"))]
    fn node(&self, path: &DerivationPath) -> Result<PublicNode, Vec<u8>> {
        PublicNode::from_seed(&self.seed, path)
            .map_err(|_| error(ErrorCode::InvalidRequest, "invalid path"))
    }

    fn get_address(&self, message: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
        let Ok(Request::GetAddress(path)) = protocol::decode_request(message) else {
            return Err(error(ErrorCode::InvalidRequest, ""));
        };
        if !is_fixed_ethereum_path(&path) {
            return Err(error(ErrorCode::InvalidRequest, "unsupported derivation path"));
        }

        #[cfg(target_os = "xous")]
        {
            use keystore_api::open_silicon_address_status as status;

            let response = self.keystore.open_silicon_get_address().map_err(|reason| {
                log::error!("OpenSiliconGetAddress IPC failed: {reason}");
                error(ErrorCode::Internal, "Keystore IPC failure")
            })?;

            match response.status {
                status::OK => {
                    if response.public_key_len as usize != keystore_api::OPEN_SILICON_PUBLIC_KEY_LEN
                        || response.public_key[0] != 0x04
                    {
                        return Err(error(ErrorCode::Internal, "invalid public key"));
                    }
                    let address = signer_signing::address_of_uncompressed_public(&response.public_key)
                        .map_err(|_| error(ErrorCode::Internal, "invalid public key"))?;
                    if address.as_slice() != response.address {
                        return Err(error(ErrorCode::Internal, "address/public key mismatch"));
                    }
                    let address = address.to_checksum(None);
                    log::info!("get-address {path}: {address}");
                    let reply = protocol::address_response(&response.public_key, &address);
                    Ok(protocol::encode_frame(TYPE_CUSTOM, &reply))
                }
                status::NOT_READY => Err(error(ErrorCode::NotReady, "Keystore master key is not ready")),
                status::INVALID_REQUEST => Err(error(ErrorCode::InvalidRequest, "Keystore rejected address request")),
                status::INTERNAL_ERROR => Err(error(ErrorCode::Internal, "Keystore address operation failed")),
                _ => Err(error(ErrorCode::Internal, "unknown Keystore response")),
            }
        }

        #[cfg(not(target_os = "xous"))]
        {
            let node = self.node(&path)?;
            let address = node.address().to_checksum(None);
            log::info!("get-address {path}: {address}");
            let reply = protocol::address_response(&node.uncompressed(), &address);
            Ok(protocol::encode_frame(TYPE_CUSTOM, &reply))
        }
    }

    #[cfg(not(target_os = "xous"))]
    /// ERC-4527 `eth-sign-request`: signed without review. Emulator only.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
        let req = signer_decoding::decode_sign_request(message)
            .map_err(|e| error(ErrorCode::InvalidRequest, &e.to_string()))?;

        // Fail closed until a competition demo recipient is configured.
        // This allowlist is device-side, never supplied by the USB host.
        Policy::new(&[])
            .validate(&req)
            .map_err(|e| error(ErrorCode::InvalidRequest, &e.to_string()))?;
        let key = signer_signing::key_from_seed(&self.seed, &req.derivation_path)
            .map_err(|_| error(ErrorCode::InvalidRequest, "invalid path"))?;
        if req
            .address
            .is_some_and(|a| a != signer_signing::address_of(&key))
        {
            return Err(error(
                ErrorCode::InvalidRequest,
                "address mismatch: not this device's key",
            ));
        }
        let sig = signer_signing::sign_request(&req, &key).map_err(|e| {
            log::error!("signing failed: {e}");
            error(ErrorCode::Internal, &e.to_string())
        })?;
        log::info!("sign-request {}: signed", req.derivation_path);
        Ok(protocol::encode_frame(
            TYPE_ERC4527,
            &signer_decoding::encode_eth_signature(req.request_id, &sig, None),
        ))
    }

    /// On-device signing is delegated to Keystore PID 3.
    #[cfg(target_os = "xous")]
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
        use keystore_api::open_silicon_sign_status as status;

        let response = self.keystore.open_silicon_sign(message).map_err(|reason| {
            log::error!("OpenSiliconSign IPC failed: {reason}");
            error(ErrorCode::Internal, "Keystore IPC failure")
        })?;

        match response.status {
            status::OK => {
                let signature_len = response.signature_len as usize;
                let request_id = if response.has_request_id {
                    Some(response.request_id)
                } else {
                    None
                };

                let payload = signer_decoding::encode_eth_signature(
                    request_id,
                    &response.signature[..signature_len],
                    None,
                );

                Ok(protocol::encode_frame(TYPE_ERC4527, &payload))
            }
            status::INVALID_REQUEST => {
                Err(error(ErrorCode::InvalidRequest, "invalid signing request"))
            }
            status::POLICY_REJECTED => {
                Err(error(ErrorCode::InvalidRequest, "device policy rejected request"))
            }
            status::NOT_AUTHORIZED => {
                Err(error(ErrorCode::NotReady, "Keystore signing is not authorized"))
            }
            status::NOT_READY => {
                Err(error(ErrorCode::NotReady, "Keystore signer is not ready"))
            }
            status::CHALLENGE_REQUIRED
            | status::CHALLENGE_EXPIRED
            | status::REPLAY_REJECTED
            | status::ADDRESS_MISMATCH
            | status::USER_REJECTED
            | status::APPROVAL_TIMEOUT
            | status::APPROVAL_UNAVAILABLE
            | status::BUDGET_EXCEEDED => Err(error(
                ErrorCode::NotReady,
                "Keystore signing authorization is unavailable",
            )),
            status::SIGNING_FAILED | status::INTERNAL_ERROR => {
                Err(error(ErrorCode::Internal, "Keystore signing operation failed"))
            }
            _ => Err(error(ErrorCode::Internal, "unknown Keystore response")),
        }
    }
}

impl transport::Handler for Burner {
    fn request(&mut self, ty: u8, message: &[u8]) -> Vec<u8> {
        let r = match ty {
            TYPE_CUSTOM => self.get_address(message),
            TYPE_ERC4527 => self.sign(message),
            _ => Err(error(ErrorCode::Unsupported, "")),
        };
        r.unwrap_or_else(|e| e)
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("eth-burner {VERSION}, PID {}", xous::process::id());

    #[cfg(target_os = "xous")]
    let burner = Burner { keystore: store::Keystore::open() };

    #[cfg(not(target_os = "xous"))]
    let burner = {
        let mut slots = store::HostFile::open();
        let entropy = load_or_create(&mut slots);
        let seed = Zeroizing::new(signer_signing::seed_from_entropy(&entropy[..], "").expect("seed"));
        drop(entropy);
        Burner { seed }
    };

    #[cfg(target_os = "xous")]
    if let Ok(response) = burner.keystore.open_silicon_get_address() {
        if response.status == keystore_api::open_silicon_address_status::OK {
            let address = signer_core::alloy_primitives::Address::from_slice(&response.address)
                .to_checksum(None);
            log::info!("burner address m/44'/60'/0'/0/0: {address}");
        }
    }

    #[cfg(not(target_os = "xous"))]
    if let Ok(node) = burner.node(&signer_signing::ethereum_derivation_path()) {
        log::info!(
            "burner address m/44'/60'/0'/0/0: {}",
            node.address().to_checksum(None)
        );
    }

    transport::serve(burner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Mem([store::Slot; 2]);

    impl Slots for Mem {
        fn read(&mut self, i: usize) -> Option<store::Slot> {
            Some(self.0[i])
        }

        fn write(&mut self, i: usize, data: &store::Slot) -> bool {
            self.0[i] = *data;
            true
        }
    }

    #[test]
    fn a_seed_is_only_used_once_its_header_is_stored() {
        let mut m = Mem::default();
        assert!(load(&mut m).is_none());
        m.0[0] = [7; 32];
        assert!(load(&mut m).is_none(), "entropy without header");
        m.0[1] = header(&[7; 32]);
        assert_eq!(*load(&mut m).unwrap(), [7; 32]);
        m.0[0][5] ^= 1;
        assert!(load(&mut m).is_none(), "header of another seed");
    }

    #[test]
    fn rejects_arbitrary_derivation_paths() {
        let fixed = signer_signing::ethereum_derivation_path();
        assert!(is_fixed_ethereum_path(&fixed));
        let mut other = fixed.clone();
        other.components[0].index = 45;
        assert!(!is_fixed_ethereum_path(&other));
        let mut deeper = fixed.clone();
        deeper.components.push(signer_core::ChildNumber { index: 1, hardened: false });
        assert!(!is_fixed_ethereum_path(&deeper));
    }
}
