use soroban_sdk::Env;

use crate::types::{Config, DataKey};

/// Ledgers close about every 5 s: 17 280 per day.
const DAY_IN_LEDGERS: u32 = 17_280;
pub const TTL_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;
pub const TTL_EXTEND_TO: u32 = 90 * DAY_IN_LEDGERS;

pub fn config(env: &Env) -> Config {
    // Set by the constructor, so it always exists.
    env.storage().instance().get(&DataKey::Config).unwrap()
}

pub fn set_config(env: &Env, config: &Config) {
    env.storage().instance().set(&DataKey::Config, config);
}

pub fn is_frozen(env: &Env) -> bool {
    env.storage()
        .instance()
        .get(&DataKey::Frozen)
        .unwrap_or(false)
}

pub fn epoch(env: &Env) -> u32 {
    env.storage().instance().get(&DataKey::Epoch).unwrap_or(0)
}

/// Every queued payment created before this call can no longer execute.
pub fn bump_epoch(env: &Env) {
    let next = epoch(env) + 1;
    env.storage().instance().set(&DataKey::Epoch, &next);
}

pub fn extend_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}
