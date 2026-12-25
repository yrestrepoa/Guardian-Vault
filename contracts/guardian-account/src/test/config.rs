//! ML-DSA authorization rules and owner-only configuration.

use super::*;

#[test]
fn rejects_invalid_repeated_expired_and_foreign_signatures() {
    let s = Setup::new();
    let env = &s.env;
    let args: Vec<Val> = (500i128,).into_val(env);
    let hour = env.ledger().timestamp() + 3600;

    let mut invalid = s.sign(&s.owner, "set_daily_limit", (500i128,));
    let mut bytes = invalid.signature.to_array();
    bytes[100] ^= 1;
    invalid.signature = BytesN::from_array(env, &bytes);
    assert!(
        s.client().try_set_daily_limit(&500, &invalid).is_err(),
        "invalid"
    );

    // Signed for a limit of 500, submitted with another argument.
    let altered = s.sign(&s.owner, "set_daily_limit", (500i128,));
    assert!(
        s.client().try_set_daily_limit(&5_000, &altered).is_err(),
        "altered argument"
    );

    // Signed for another account with the same keys.
    let twin = register(env, &s.token, &s.passkey, &s.owner, &s.guardians);
    let foreign = s.sign_full(&twin, &s.owner, "set_daily_limit", args.clone(), 0, hour);
    assert!(
        s.client().try_set_daily_limit(&500, &foreign).is_err(),
        "other account"
    );

    let expired = s.sign_full(
        &s.account,
        &s.owner,
        "set_daily_limit",
        args,
        0,
        env.ledger().timestamp() - 1,
    );
    assert_eq!(
        s.client().try_set_daily_limit(&500, &expired),
        Err(Ok(Error::Expired))
    );

    let good = s.sign(&s.owner, "set_daily_limit", (500i128,));
    s.client().set_daily_limit(&500, &good);
    assert_eq!(
        s.client().try_set_daily_limit(&500, &good),
        Err(Ok(Error::BadNonce)),
        "replay"
    );
    assert_eq!(s.client().config().daily_limit, 500);
}

#[test]
fn configuration_needs_the_owner() {
    let s = Setup::new();
    let guardian = s.sign(&s.guardians[0], "set_daily_limit", (500i128,));
    assert_eq!(
        s.client().try_set_daily_limit(&500, &guardian),
        Err(Ok(Error::UnknownSigner))
    );

    let keys = s.new_keys(&Passkey::new(20), &PqKey::new(21));
    let args = (keys.passkey.clone(), keys.owner_key_hash.clone());
    let guardian = s.sign(&s.guardians[0], "set_keys", args);
    assert_eq!(
        s.client().try_set_keys(&keys, &guardian),
        Err(Ok(Error::UnknownSigner))
    );
}

#[test]
fn changing_keys_invalidates_the_queue() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let id = s.propose(&to, 1_000);
    let (passkey, owner) = (Passkey::new(20), PqKey::new(21));
    let keys = s.new_keys(&passkey, &owner);
    let auth = s.sign(
        &s.owner,
        "set_keys",
        (keys.passkey.clone(), keys.owner_key_hash.clone()),
    );
    s.client().set_keys(&keys, &auth);
    s.wait(PAYMENT_DELAY);
    assert_eq!(
        s.client().try_execute_payment(&id),
        Err(Ok(Error::PaymentInvalidated))
    );
    assert!(!s.pay(&to, 1), "old passkey");
}

#[test]
fn guardians_can_be_replaced() {
    let s = Setup::new();
    let env = &s.env;
    let fresh = [PqKey::new(30), PqKey::new(31), PqKey::new(32)];
    let list = Vec::from_array(
        env,
        [fresh[0].hash(env), fresh[1].hash(env), fresh[2].hash(env)],
    );
    let auth = s.sign(&s.owner, "set_guardians", (list.clone(),));
    s.client().set_guardians(&list, &auth);

    let old = s.sign(&s.guardians[0], "freeze", s.no_args());
    assert_eq!(s.client().try_freeze(&old), Err(Ok(Error::UnknownSigner)));
    let new = s.sign(&fresh[0], "freeze", s.no_args());
    s.client().freeze(&new);

    let repeated = Vec::from_array(
        env,
        [fresh[0].hash(env), fresh[0].hash(env), fresh[2].hash(env)],
    );
    let auth = s.sign(&s.owner, "set_guardians", (repeated.clone(),));
    assert_eq!(
        s.client().try_set_guardians(&repeated, &auth),
        Err(Ok(Error::InvalidConfig))
    );
}

#[test]
fn delays_and_window_have_a_minimum() {
    let s = Setup::new();
    let env = &s.env;
    let valid = Config {
        payment_delay: 30,
        recovery_delay: 30,
        day_seconds: 3_600,
        ..s.client().config()
    };
    env.register(GuardianAccount, (valid.clone(),));

    for short in [
        Config {
            payment_delay: 29,
            ..valid.clone()
        },
        Config {
            recovery_delay: 29,
            ..valid.clone()
        },
        Config {
            day_seconds: 3_599,
            ..valid.clone()
        },
    ] {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env.register(GuardianAccount, (short,));
        }));
        assert!(result.is_err());
    }
}

#[test]
fn only_the_owner_withdraws_other_tokens() {
    let s = Setup::new();
    let env = &s.env;
    let to = Address::generate(env);
    let other = env
        .register_stellar_asset_contract_v2(Address::generate(env))
        .address();
    env.mock_all_auths();
    StellarAssetClient::new(env, &other).mint(&s.account, &500);
    env.set_auths(&[]);
    let balance = |of: &Address| TokenClient::new(env, &other).balance(of);
    let sign = |key: &PqKey, token: &Address, amount: i128| {
        s.sign(key, "withdraw_other", (token.clone(), to.clone(), amount))
    };

    let guardian = sign(&s.guardians[0], &other, 500);
    assert_eq!(
        s.client().try_withdraw_other(&other, &to, &500, &guardian),
        Err(Ok(Error::UnknownSigner))
    );
    let configured = sign(&s.owner, &s.token, 500);
    assert_eq!(
        s.client()
            .try_withdraw_other(&s.token, &to, &500, &configured),
        Err(Ok(Error::ConfiguredToken))
    );
    let nothing = sign(&s.owner, &other, 0);
    assert_eq!(
        s.client().try_withdraw_other(&other, &to, &0, &nothing),
        Err(Ok(Error::InvalidAmount))
    );
    // Signed for 1, submitted for 500.
    let altered = sign(&s.owner, &other, 1);
    assert!(s
        .client()
        .try_withdraw_other(&other, &to, &500, &altered)
        .is_err());

    s.freeze();
    let frozen = sign(&s.owner, &other, 500);
    assert_eq!(
        s.client().try_withdraw_other(&other, &to, &500, &frozen),
        Err(Ok(Error::Frozen))
    );
    let auth = s.sign(&s.owner, "unfreeze", s.no_args());
    s.client().unfreeze(&auth);

    let owner = sign(&s.owner, &other, 500);
    s.client().withdraw_other(&other, &to, &500, &owner);
    assert_eq!(balance(&to), 500);
    assert_eq!(balance(&s.account), 0);
    assert_eq!(s.balance(&s.account), 10_000);
}
