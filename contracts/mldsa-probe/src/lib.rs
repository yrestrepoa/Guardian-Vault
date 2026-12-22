//! Phase 1 spike: can a Soroban contract on testnet verify an ML-DSA-65
//! signature produced in TypeScript, and what does it cost?
#![no_std]

use soroban_sdk::{contract, contractimpl, symbol_short, Bytes, BytesN, Env};

/// FIPS 204 context string; the signer must use the same bytes.
const CONTEXT: &[u8] = b"guardian-vault:v1";

#[contract]
pub struct Probe;

#[contractimpl]
impl Probe {
    /// Stores only the hash of the public key.
    pub fn __constructor(env: Env, key_hash: BytesN<32>) {
        env.storage()
            .instance()
            .set(&symbol_short!("key"), &key_hash);
    }

    /// Traps if the key does not match the stored hash or the signature is
    /// invalid. Returns the number of accepted signatures.
    pub fn verify(
        env: Env,
        public_key: BytesN<1952>,
        message: Bytes,
        signature: BytesN<3309>,
    ) -> u32 {
        Self::check_key(&env, &public_key);
        let context = Bytes::from_slice(&env, CONTEXT);
        env.crypto()
            .ml_dsa_65_verify(&public_key, &message, &signature, &context);
        Self::bump(&env)
    }

    /// Same arguments and storage work as `verify`, without the signature
    /// check. Used to isolate the cost of ML-DSA.
    pub fn baseline(
        env: Env,
        public_key: BytesN<1952>,
        _message: Bytes,
        _signature: BytesN<3309>,
    ) -> u32 {
        Self::check_key(&env, &public_key);
        Self::bump(&env)
    }
}

impl Probe {
    fn check_key(env: &Env, public_key: &BytesN<1952>) {
        let stored: BytesN<32> = env.storage().instance().get(&symbol_short!("key")).unwrap();
        let actual: BytesN<32> = env.crypto().sha256(&public_key.clone().into()).into();
        assert!(stored == actual, "unknown key");
    }

    fn bump(env: &Env) -> u32 {
        let count: u32 = env
            .storage()
            .instance()
            .get(&symbol_short!("count"))
            .unwrap_or(0)
            + 1;
        env.storage()
            .instance()
            .set(&symbol_short!("count"), &count);
        count
    }
}
