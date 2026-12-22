//! What the passkey is allowed to do: `transfer` of the configured token up to
//! the daily limit, and `propose_payment` on this account. Nothing else.

use soroban_sdk::{
    auth::{Context, ContractContext},
    crypto::Hash,
    Bytes, Env, Symbol, TryFromVal, Vec,
};
use stellar_accounts::verifiers::webauthn::{self, WebAuthnSigData};

use crate::{
    events, storage,
    types::{Config, DataKey, Error, Spent},
};

pub fn check_auth(
    env: &Env,
    signature_payload: Hash<32>,
    signature: WebAuthnSigData,
    contexts: Vec<Context>,
) -> Result<(), Error> {
    if storage::is_frozen(env) {
        return Err(Error::Frozen);
    }
    let config = storage::config(env);
    verify_assertion(env, &config, signature_payload, &signature)?;

    if contexts.is_empty() {
        return Err(Error::NotAllowed);
    }
    // Sum every transfer in this authorization before touching the counter.
    let mut total: i128 = 0;
    for context in contexts.iter() {
        let amount = allowed_amount(env, &config, context)?;
        total = total.checked_add(amount).ok_or(Error::DailyLimitExceeded)?;
    }
    if total > 0 {
        record_spend(env, &config, total)?;
    }
    storage::extend_ttl(env);
    Ok(())
}

/// Traps inside the OpenZeppelin verifier if the assertion is invalid.
fn verify_assertion(
    env: &Env,
    config: &Config,
    signature_payload: Hash<32>,
    signature: &WebAuthnSigData,
) -> Result<(), Error> {
    webauthn::verify(
        env,
        &Bytes::from_array(env, &signature_payload.to_array()),
        &config.passkey,
        signature,
    );
    // The first 32 bytes of authenticator data are sha256(rpId). The verifier
    // has already checked the length.
    let rp_id_hash = Bytes::from(config.rp_id_hash.clone());
    if signature.authenticator_data.slice(0..32) != rp_id_hash {
        return Err(Error::WrongRpId);
    }
    Ok(())
}

/// Amount this context spends, or an error if the passkey may not authorize it.
fn allowed_amount(env: &Env, config: &Config, context: Context) -> Result<i128, Error> {
    let Context::Contract(ContractContext {
        contract,
        fn_name,
        args,
    }) = context
    else {
        return Err(Error::NotAllowed);
    };
    let this = env.current_contract_address();
    if contract == this && fn_name == Symbol::new(env, "propose_payment") {
        return Ok(0);
    }
    if contract != config.token || fn_name != Symbol::new(env, "transfer") || args.len() != 3 {
        return Err(Error::NotAllowed);
    }
    let from = args
        .get(0)
        .and_then(|v| soroban_sdk::Address::try_from_val(env, &v).ok())
        .ok_or(Error::NotAllowed)?;
    if from != this {
        return Err(Error::NotAllowed);
    }
    let amount = args
        .get(2)
        .and_then(|v| i128::try_from_val(env, &v).ok())
        .ok_or(Error::NotAllowed)?;
    if amount <= 0 {
        return Err(Error::InvalidAmount);
    }
    Ok(amount)
}

pub fn spent(env: &Env, config: &Config) -> Spent {
    let window = env.ledger().timestamp() / config.day_seconds;
    match env.storage().instance().get::<_, Spent>(&DataKey::Spent) {
        Some(spent) if spent.window == window => spent,
        _ => Spent { window, amount: 0 },
    }
}

fn record_spend(env: &Env, config: &Config, amount: i128) -> Result<(), Error> {
    let mut spent = spent(env, config);
    spent.amount = spent
        .amount
        .checked_add(amount)
        .filter(|total| *total <= config.daily_limit)
        .ok_or(Error::DailyLimitExceeded)?;
    env.storage().instance().set(&DataKey::Spent, &spent);
    events::PasskeySpend {
        amount,
        spent_in_window: spent.amount,
    }
    .publish(env);
    Ok(())
}
