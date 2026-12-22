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
