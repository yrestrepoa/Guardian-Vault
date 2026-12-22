//! Deploys configured Guardian Vault accounts. Has no owner and no upgrade
//! entry point: the account code it deploys is fixed at construction.
#![no_std]

use guardian_types::Config;
use soroban_sdk::{
    contract, contractevent, contractimpl, contracttype, xdr::ToXdr, Address, BytesN,
    ContractExecutable, Env,
};

#[cfg(test)]
mod test;

/// Ledgers close about every 5 s: 17 280 per day.
const TTL_THRESHOLD: u32 = 30 * 17_280;
const TTL_EXTEND_TO: u32 = 90 * 17_280;

#[contracttype]
pub enum DataKey {
    AccountWasm,
}

#[contractevent]
pub struct AccountCreated {
    #[topic]
    pub account: Address,
    pub owner_key_hash: BytesN<32>,
}

#[contract]
pub struct GuardianFactory;

#[contractimpl]
impl GuardianFactory {
    pub fn __constructor(env: Env, account_wasm_hash: BytesN<32>) {
        env.storage()
            .instance()
            .set(&DataKey::AccountWasm, &account_wasm_hash);
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    /// Anyone may call this. The address commits to the whole configuration,
    /// so nobody can take it with different keys.
    pub fn create_account(env: Env, config: Config, salt: BytesN<32>) -> Address {
        let wasm: BytesN<32> = Self::account_wasm_hash(env.clone());
        let owner_key_hash = config.owner_key_hash.clone();
        let account = env
            .deployer()
            .with_current_contract(full_salt(&env, &config, salt))
            .deploy_contract(ContractExecutable::Wasm(wasm), (config,));
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        AccountCreated {
            account: account.clone(),
            owner_key_hash,
        }
        .publish(&env);
        account
    }

    /// Where `create_account` would deploy, so it can be funded in advance.
    pub fn account_address(env: Env, config: Config, salt: BytesN<32>) -> Address {
        env.deployer()
            .with_current_contract(full_salt(&env, &config, salt))
            .deployed_address()
    }

    pub fn account_wasm_hash(env: Env) -> BytesN<32> {
        // Set by the constructor, so it always exists.
        env.storage().instance().get(&DataKey::AccountWasm).unwrap()
    }
}

fn full_salt(env: &Env, config: &Config, salt: BytesN<32>) -> BytesN<32> {
    env.crypto()
        .sha256(&(config.clone(), salt).to_xdr(env))
        .into()
}
