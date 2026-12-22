//! ML-DSA-65 authorizations. The signed message binds domain, network, account,
//! operation, arguments, nonce and expiry, so anyone may submit it but nobody
//! can alter or replay it.

use soroban_sdk::{xdr::ToXdr, Bytes, BytesN, Env, Symbol, Val, Vec};

use crate::types::{Config, DataKey, Error, PqAuth};

/// Both the message domain and the FIPS 204 context string.
pub const DOMAIN: &[u8] = b"guardian-vault:v1";

#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    Owner,
    Guardian,
}

/// XDR of `(domain, network id, account, operation, args, nonce, expires_at)`.
pub fn message(env: &Env, operation: &str, args: Vec<Val>, nonce: u64, expires_at: u64) -> Bytes {
    (
        Bytes::from_slice(env, DOMAIN),
        env.ledger().network_id(),
        env.current_contract_address(),
        Symbol::new(env, operation),
        args,
        nonce,
        expires_at,
    )
        .to_xdr(env)
}

pub fn key_hash(env: &Env, public_key: &BytesN<1952>) -> BytesN<32> {
    env.crypto().sha256(&public_key.clone().into()).into()
}

pub fn next_nonce(env: &Env, key_hash: &BytesN<32>) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::Nonce(key_hash.clone()))
        .unwrap_or(0)
}

/// Verifies `auth`, consumes its nonce and returns who signed. Traps if the
/// signature itself is invalid.
pub fn authorize(
    env: &Env,
    config: &Config,
    auth: &PqAuth,
    operation: &str,
    args: Vec<Val>,
) -> Result<(Role, BytesN<32>), Error> {
    let signer = key_hash(env, &auth.public_key);
    let role = if signer == config.owner_key_hash {
        Role::Owner
    } else if config.guardians.contains(&signer) {
        Role::Guardian
    } else {
        return Err(Error::UnknownSigner);
    };
    if env.ledger().timestamp() > auth.expires_at {
        return Err(Error::Expired);
    }
    let nonce = next_nonce(env, &signer);
    if auth.nonce != nonce {
        return Err(Error::BadNonce);
    }
    env.crypto().ml_dsa_65_verify(
        &auth.public_key,
        &message(env, operation, args, auth.nonce, auth.expires_at),
        &auth.signature,
        &Bytes::from_slice(env, DOMAIN),
    );
    env.storage()
        .instance()
        .set(&DataKey::Nonce(signer.clone()), &(nonce + 1));
    Ok((role, signer))
}
