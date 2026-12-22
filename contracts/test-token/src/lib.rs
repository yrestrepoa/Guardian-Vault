//! TESTNET ONLY. A faucet token for the demo: anyone can mint. It has no
//! value and is not a complete SEP-41 implementation (no allowances).
#![no_std]

use soroban_sdk::{contract, contractevent, contractimpl, contracttype, Address, Env, String};

/// Per `mint` call: 10 000 units with 7 decimals.
const MAX_MINT: i128 = 10_000 * 10_000_000;

#[contracttype]
pub enum DataKey {
    Balance(Address),
}

#[contractevent]
pub struct Transfer {
    #[topic]
    pub from: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contract]
pub struct TestToken;

#[contractimpl]
impl TestToken {
    pub fn mint(env: Env, to: Address, amount: i128) {
        assert!(amount > 0 && amount <= MAX_MINT, "bad amount");
        credit(&env, to, amount);
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "bad amount");
        let balance = Self::balance(env.clone(), from.clone());
        assert!(balance >= amount, "insufficient balance");
        env.storage()
            .persistent()
            .set(&DataKey::Balance(from.clone()), &(balance - amount));
        credit(&env, to.clone(), amount);
        Transfer { from, to, amount }.publish(&env);
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Balance(id))
            .unwrap_or(0)
    }

    pub fn decimals() -> u32 {
        7
    }

    pub fn symbol(env: Env) -> String {
        String::from_str(&env, "GVT")
    }
}

/// Ledgers close about every 5 s: 17 280 per day. Testnet entries would
/// otherwise expire within days.
const TTL_THRESHOLD: u32 = 30 * 17_280;
const TTL_EXTEND_TO: u32 = 90 * 17_280;

fn credit(env: &Env, to: Address, amount: i128) {
    let balance = TestToken::balance(env.clone(), to.clone());
    let key = DataKey::Balance(to);
    env.storage().persistent().set(&key, &(balance + amount));
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}
