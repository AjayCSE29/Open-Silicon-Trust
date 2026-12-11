//! Key derivation from BIP-39 entropy and signing of decoded eth-sign-requests.

mod hashing;
mod seed;
mod sign;

pub use hashing::signing_hash;
pub use seed::{
    address_and_public_from_seed, address_of, address_of_public, address_of_uncompressed_public,
    ethereum_account_from_master_key,
    ethereum_derivation_path, ethereum_seed_from_master_key, key_from_entropy, key_from_seed,
    seed_from_entropy, AccountKey, AccountXpub, EthereumAccountPublic, PublicNode,
    ETHEREUM_BIP32_DOMAIN,
};
pub use sign::sign_request;

/// The secp256k1 signing key type used across the workspace.
pub use k256::ecdsa::SigningKey;
