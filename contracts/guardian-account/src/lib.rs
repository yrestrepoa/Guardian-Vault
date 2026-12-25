//! Guardian Vault smart account.
//!
//! The passkey moves at most `daily_limit` per window. Everything else needs
//! ML-DSA-65: the owner's key or the guardians'. The contract has no upgrade
//! entry point.
#![no_std]

mod events;
mod passkey;
mod pq;
mod storage;
mod types;

#[cfg(test)]
mod test;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    token::TokenClient,
    Address, BytesN, Env, IntoVal, Val, Vec,
};
use stellar_accounts::verifiers::webauthn::WebAuthnSigData;

use pq::Role;
pub use types::{
    Config, DataKey, Error, NewKeys, Payment, PendingRecovery, PqAuth, RecoveryVote, Spent,
};

#[contract]
pub struct GuardianAccount;

#[contractimpl]
impl CustomAccountInterface for GuardianAccount {
    type Signature = WebAuthnSigData;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: WebAuthnSigData,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        passkey::check_auth(&env, signature_payload, signature, auth_contexts)
    }
}

#[contractimpl]
impl GuardianAccount {
    pub fn __constructor(env: Env, config: Config) -> Result<(), Error> {
                                                                                                                                                                                    if config.daily_limit < 0
            || config.day_seconds < MIN_DAY_SECONDS
            || config.payment_delay < MIN_DELAY
            || config.recovery_delay < MIN_DELAY
        {
            return Err(Error::InvalidConfig);
        }
        check_guardians(&config.guardians, &config.owner_key_hash)?;
        storage::set_config(&env, &config);
        storage::extend_ttl(&env);
        events::Created {
            owner_key_hash: config.owner_key_hash,
            daily_limit: config.daily_limit,
        }
        .publish(&env);
        Ok(())
    }

    // ---- Payments above the daily limit --------------------------------

    /// Queues a payment. Authorized by the passkey.
    pub fn propose_payment(env: Env, to: Address, amount: i128) -> Result<u64, Error> {
        env.current_contract_address().require_auth();
        require_not_frozen(&env)?;
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let config = storage::config(&env);
        let id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextPayment)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::NextPayment, &(id + 1));
        let ready_at = env
            .ledger()
            .timestamp()
            .saturating_add(config.payment_delay);
        let payment = Payment {
            to: to.clone(),
            amount,
            ready_at,
            epoch: storage::epoch(&env),
        };
        let key = DataKey::Payment(id);
        env.storage().persistent().set(&key, &payment);
        env.storage()
            .persistent()
            .extend_ttl(&key, storage::TTL_THRESHOLD, storage::TTL_EXTEND_TO);
        storage::extend_ttl(&env);
        events::PaymentProposed {
            id,
            to,
            amount,
            ready_at,
        }
        .publish(&env);
        Ok(id)
    }

    /// Anyone may execute a queued payment once its delay has passed.
    pub fn execute_payment(env: Env, id: u64) -> Result<(), Error> {
        require_not_frozen(&env)?;
        let payment = live_payment(&env, id)?;
        if env.ledger().timestamp() < payment.ready_at {
            return Err(Error::TooEarly);
        }
        pay(&env, id, payment);
        Ok(())
    }

    /// A guardian's approval executes a queued payment without waiting.
    /// Signed operation `approve_payment`, args `[id, to, amount]`.
    pub fn approve_payment(env: Env, id: u64, auth: PqAuth) -> Result<(), Error> {
        require_not_frozen(&env)?;
        let config = storage::config(&env);
        let payment = live_payment(&env, id)?;
        let args = payment_args(&env, id, &payment);
        let (role, _) = pq::authorize(&env, &config, &auth, "approve_payment", args)?;
        if role != Role::Guardian {
            return Err(Error::UnknownSigner);
        }
        pay(&env, id, payment);
        Ok(())
    }

    /// Owner or any guardian. Signed operation `cancel_payment`, args `[id]`.
    pub fn cancel_payment(env: Env, id: u64, auth: PqAuth) -> Result<(), Error> {
        let config = storage::config(&env);
        let args = Vec::from_array(&env, [id.into_val(&env)]);
        let (_, by) = pq::authorize(&env, &config, &auth, "cancel_payment", args)?;
        let key = DataKey::Payment(id);
        if !env.storage().persistent().has(&key) {
            return Err(Error::UnknownPayment);
        }
        env.storage().persistent().remove(&key);
        storage::extend_ttl(&env);
        events::PaymentCancelled { id, by }.publish(&env);
        Ok(())
    }

    // ---- Freeze --------------------------------------------------------

    /// One guardian is enough. Invalidates all queued payments, so none of them
    /// can run after unfreezing. Signed operation `freeze`, no args.
    pub fn freeze(env: Env, auth: PqAuth) -> Result<(), Error> {
        let config = storage::config(&env);
        let (role, by) = pq::authorize(&env, &config, &auth, "freeze", Vec::new(&env))?;
        if role != Role::Guardian {
            return Err(Error::UnknownSigner);
        }
        require_not_frozen(&env)?;
        env.storage().instance().set(&DataKey::Frozen, &true);
        env.storage().instance().remove(&DataKey::UnfreezeVotes);
        storage::bump_epoch(&env);
        storage::extend_ttl(&env);
        events::Frozen { by }.publish(&env);
        Ok(())
    }

    /// The owner unfreezes alone; guardians need two separate calls.
    /// Signed operation `unfreeze`, no args.
    pub fn unfreeze(env: Env, auth: PqAuth) -> Result<(), Error> {
        let config = storage::config(&env);
        let (role, by) = pq::authorize(&env, &config, &auth, "unfreeze", Vec::new(&env))?;
        if !storage::is_frozen(&env) {
            return Err(Error::NotFrozen);
        }
        storage::extend_ttl(&env);
        if role == Role::Guardian {
            let mut votes: Vec<BytesN<32>> = env
                .storage()
                .instance()
                .get(&DataKey::UnfreezeVotes)
                .unwrap_or(Vec::new(&env));
            if votes.contains(&by) {
                return Err(Error::AlreadyApproved);
            }
            votes.push_back(by.clone());
            events::UnfreezeApproved { by: by.clone() }.publish(&env);
            if votes.len() < QUORUM {
                env.storage()
                    .instance()
                    .set(&DataKey::UnfreezeVotes, &votes);
                return Ok(());
            }
        }
        env.storage().instance().set(&DataKey::Frozen, &false);
        env.storage().instance().remove(&DataKey::UnfreezeVotes);
        events::Unfrozen { by }.publish(&env);
        Ok(())
    }

    // ---- Recovery ------------------------------------------------------

    /// One guardian's vote for new keys, counted for `VOTE_TTL` seconds. The
    /// second matching live vote starts the waiting period. Works while frozen.
    /// Signed operation `approve_recovery`, args `[passkey, owner_key_hash]`.
    pub fn approve_recovery(env: Env, keys: NewKeys, auth: PqAuth) -> Result<(), Error> {
        let config = storage::config(&env);
        let args = keys_args(&env, &keys);
        let (role, by) = pq::authorize(&env, &config, &auth, "approve_recovery", args)?;
        if role != Role::Guardian {
            return Err(Error::UnknownSigner);
        }
        check_guardians(&config.guardians, &keys.owner_key_hash)?;

        let stored: Vec<RecoveryVote> = env
            .storage()
            .instance()
            .get(&DataKey::RecoveryVotes)
            .unwrap_or(Vec::new(&env));
        // A guardian holds one vote; voting for other keys replaces it.
        let now = env.ledger().timestamp();
        let mut votes = Vec::new(&env);
        for vote in stored.iter() {
            if now >= vote.cast_at.saturating_add(VOTE_TTL) {
                continue;
            }
            if vote.guardian != by {
                votes.push_back(vote);
            } else if vote.keys == keys {
                return Err(Error::AlreadyApproved);
            }
        }
        votes.push_back(RecoveryVote {
            guardian: by.clone(),
            keys: keys.clone(),
            cast_at: now,
        });
        env.storage()
            .instance()
            .set(&DataKey::RecoveryVotes, &votes);
        events::RecoveryApproved {
            by,
            new_owner_key_hash: keys.owner_key_hash.clone(),
        }
        .publish(&env);

        let support = votes.iter().filter(|vote| vote.keys == keys).count() as u32;
        let pending: Option<PendingRecovery> = env.storage().instance().get(&DataKey::Recovery);
        // A third vote for the pending keys must not restart the clock.
        let already_pending = pending.is_some_and(|p| p.keys == keys);
        if support >= QUORUM && !already_pending {
            let ready_at = now.saturating_add(config.recovery_delay);
            events::RecoveryScheduled {
                new_owner_key_hash: keys.owner_key_hash.clone(),
                ready_at,
            }
            .publish(&env);
            env.storage()
                .instance()
                .set(&DataKey::Recovery, &PendingRecovery { keys, ready_at });
        }
        storage::extend_ttl(&env);
        Ok(())
    }

    /// Anyone may finish a recovery after the waiting period. Invalidates all
    /// queued payments. A frozen account stays frozen.
    pub fn execute_recovery(env: Env) -> Result<(), Error> {
        let pending: PendingRecovery = env
            .storage()
            .instance()
            .get(&DataKey::Recovery)
            .ok_or(Error::NoRecovery)?;
        if env.ledger().timestamp() < pending.ready_at {
            return Err(Error::TooEarly);
        }
        let mut config = storage::config(&env);
        config.passkey = pending.keys.passkey;
        config.owner_key_hash = pending.keys.owner_key_hash.clone();
        storage::set_config(&env, &config);
        storage::bump_epoch(&env);
        clear_recovery(&env);
        storage::extend_ttl(&env);
        events::Recovered {
            new_owner_key_hash: pending.keys.owner_key_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Owner's ML-DSA key only. Signed operation `cancel_recovery`, no args.
    pub fn cancel_recovery(env: Env, auth: PqAuth) -> Result<(), Error> {
        let by = require_owner(&env, &auth, "cancel_recovery", Vec::new(&env))?;
        if !env.storage().instance().has(&DataKey::RecoveryVotes) {
            return Err(Error::NoRecovery);
        }
        clear_recovery(&env);
        events::RecoveryCancelled { by }.publish(&env);
        Ok(())
    }

    // ---- Owner configuration -------------------------------------------

    /// Signed operation `set_keys`, args `[passkey, owner_key_hash]`.
    /// Invalidates queued payments and any recovery in progress.
    pub fn set_keys(env: Env, keys: NewKeys, auth: PqAuth) -> Result<(), Error> {
        require_owner(&env, &auth, "set_keys", keys_args(&env, &keys))?;
        let mut config = storage::config(&env);
        check_guardians(&config.guardians, &keys.owner_key_hash)?;
        config.passkey = keys.passkey;
        config.owner_key_hash = keys.owner_key_hash.clone();
        storage::set_config(&env, &config);
        storage::bump_epoch(&env);
        clear_recovery(&env);
        events::KeysChanged {
            new_owner_key_hash: keys.owner_key_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Signed operation `set_daily_limit`, args `[limit]`.
    pub fn set_daily_limit(env: Env, limit: i128, auth: PqAuth) -> Result<(), Error> {
        let args = Vec::from_array(&env, [limit.into_val(&env)]);
        require_owner(&env, &auth, "set_daily_limit", args)?;
        if limit < 0 {
            return Err(Error::InvalidConfig);
        }
        let mut config = storage::config(&env);
        config.daily_limit = limit;
        storage::set_config(&env, &config);
        events::LimitChanged { daily_limit: limit }.publish(&env);
        Ok(())
    }

    /// Signed operation `set_guardians`, args `[guardians]`. Discards votes
    /// cast by the previous set.
    pub fn set_guardians(env: Env, guardians: Vec<BytesN<32>>, auth: PqAuth) -> Result<(), Error> {
        let args = Vec::from_array(&env, [guardians.clone().into_val(&env)]);
        require_owner(&env, &auth, "set_guardians", args)?;
        let mut config = storage::config(&env);
        check_guardians(&guardians, &config.owner_key_hash)?;
        config.guardians = guardians.clone();
        storage::set_config(&env, &config);
        env.storage().instance().remove(&DataKey::UnfreezeVotes);
        clear_recovery(&env);
        events::GuardiansChanged { guardians }.publish(&env);
        Ok(())
    }

    // ---- Other tokens --------------------------------------------------

    /// Sends out a token other than the configured one, which the passkey
    /// cannot move. Owner only, and not while frozen. Signed operation
    /// `withdraw_other`, args `[token, to, amount]`.
    pub fn withdraw_other(
        env: Env,
        token: Address,
        to: Address,
        amount: i128,
        auth: PqAuth,
    ) -> Result<(), Error> {
        let args = Vec::from_array(
            &env,
            [
                token.into_val(&env),
                to.into_val(&env),
                amount.into_val(&env),
            ],
        );
        require_owner(&env, &auth, "withdraw_other", args)?;
        require_not_frozen(&env)?;
        if token == storage::config(&env).token {
            return Err(Error::ConfiguredToken);
        }
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        TokenClient::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
        events::OtherWithdrawn { token, to, amount }.publish(&env);
        Ok(())
    }

    // ---- Views ---------------------------------------------------------

    pub fn config(env: Env) -> Config {
        storage::config(&env)
    }

    pub fn is_frozen(env: Env) -> bool {
        storage::is_frozen(&env)
    }

    pub fn spent(env: Env) -> Spent {
        passkey::spent(&env, &storage::config(&env))
    }

    pub fn nonce(env: Env, key_hash: BytesN<32>) -> u64 {
        pq::next_nonce(&env, &key_hash)
    }

    /// A queued payment that can still execute, if any.
    pub fn payment(env: Env, id: u64) -> Option<Payment> {
        live_payment(&env, id).ok()
    }

    pub fn recovery(env: Env) -> Option<PendingRecovery> {
        env.storage().instance().get(&DataKey::Recovery)
    }
}

/// Guardian approvals needed to unfreeze or recover.
const QUORUM: u32 = 2;
const GUARDIANS: u32 = 3;
/// How long a recovery vote counts.
const VOTE_TTL: u64 = 7 * 86_400;
// Testnet values: raise them before holding real money.
/// Shortest payment and recovery delay, in seconds.
const MIN_DELAY: u64 = 30;
/// Shortest spending window, in seconds.
const MIN_DAY_SECONDS: u64 = 3_600;

/// Exactly three distinct guardians, none of them the owner key.
fn check_guardians(guardians: &Vec<BytesN<32>>, owner: &BytesN<32>) -> Result<(), Error> {
    if guardians.len() != GUARDIANS || guardians.contains(owner) {
        return Err(Error::InvalidConfig);
    }
    for i in 0..GUARDIANS {
        if guardians.first_index_of(guardians.get_unchecked(i)) != Some(i) {
            return Err(Error::InvalidConfig);
        }
    }
    Ok(())
}

fn require_not_frozen(env: &Env) -> Result<(), Error> {
    if storage::is_frozen(env) {
        return Err(Error::Frozen);
    }
    Ok(())
}

fn require_owner(
    env: &Env,
    auth: &PqAuth,
    operation: &str,
    args: Vec<Val>,
) -> Result<BytesN<32>, Error> {
    let config = storage::config(env);
    let (role, by) = pq::authorize(env, &config, auth, operation, args)?;
    if role != Role::Owner {
        return Err(Error::UnknownSigner);
    }
    storage::extend_ttl(env);
    Ok(by)
}

fn keys_args(env: &Env, keys: &NewKeys) -> Vec<Val> {
    Vec::from_array(
        env,
        [
            keys.passkey.clone().into_val(env),
            keys.owner_key_hash.clone().into_val(env),
        ],
    )
}

fn payment_args(env: &Env, id: u64, payment: &Payment) -> Vec<Val> {
    Vec::from_array(
        env,
        [
            id.into_val(env),
            payment.to.clone().into_val(env),
            payment.amount.into_val(env),
        ],
    )
}

fn live_payment(env: &Env, id: u64) -> Result<Payment, Error> {
    let payment: Payment = env
        .storage()
        .persistent()
        .get(&DataKey::Payment(id))
        .ok_or(Error::UnknownPayment)?;
    if payment.epoch != storage::epoch(env) {
        return Err(Error::PaymentInvalidated);
    }
    Ok(payment)
}

/// Removes the entry before moving funds.
fn pay(env: &Env, id: u64, payment: Payment) {
    env.storage().persistent().remove(&DataKey::Payment(id));
    storage::extend_ttl(env);
    let token = TokenClient::new(env, &storage::config(env).token);
    token.transfer(
        &env.current_contract_address(),
        &payment.to,
        &payment.amount,
    );
    events::PaymentExecuted {
        id,
        to: payment.to,
        amount: payment.amount,
    }
    .publish(env);
}

fn clear_recovery(env: &Env) {
    env.storage().instance().remove(&DataKey::Recovery);
    env.storage().instance().remove(&DataKey::RecoveryVotes);
}
