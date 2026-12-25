//! Types shared by the Guardian Vault account and its factory.
#![no_std]

use soroban_sdk::{contracttype, Address, BytesN};

/// Fixed at creation. `daily_limit`, keys and guardians can later be changed
/// with the owner's ML-DSA key; token and timings cannot.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Uncompressed secp256r1 passkey.
    pub passkey: BytesN<65>,
    /// sha256 of the WebAuthn relying party id.
    pub rp_id_hash: BytesN<32>,
    /// sha256 of the owner's ML-DSA-65 public key.
    pub owner_key_hash: BytesN<32>,
    /// sha256 of each guardian's ML-DSA-65 public key.
    pub guardians: soroban_sdk::Vec<BytesN<32>>,
    pub token: Address,
    pub daily_limit: i128,
    /// Length of the spending window ("day") in seconds. At least one hour.
    pub day_seconds: u64,
    /// Both delays are at least 30 seconds.
    pub payment_delay: u64,
    pub recovery_delay: u64,
}
