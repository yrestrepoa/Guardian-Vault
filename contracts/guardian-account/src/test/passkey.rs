//! What the passkey can and cannot authorize.

use super::*;
use soroban_sdk::auth::{ContractExecutable, CreateContractHostFnContext};

#[test]
fn pays_within_the_limit_and_accumulates() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    assert!(s.pay(&to, 60));
    assert!(s.pay(&to, 40));
    assert!(!s.pay(&to, 1), "limit is cumulative across payments");
    assert_eq!(s.balance(&to), 100);
    assert_eq!(s.client().spent().amount, 100);
}

#[test]
fn a_rejected_payment_does_not_consume_the_limit() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    assert!(!s.pay(&to, 1_000));
    assert!(s.pay(&to, 100));
}

#[test]
fn transfers_in_one_authorization_are_summed() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let sixty = s.transfer_context(&to, 60);
    assert_eq!(
        s.check(&[sixty.clone(), sixty.clone()]),
        Err(Error::DailyLimitExceeded)
    );
    assert_eq!(s.client().spent().amount, 0);
    assert_eq!(s.check(&[sixty]), Ok(()));
}

#[test]
fn the_limit_resets_in_the_next_window() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    assert!(s.pay(&to, 100));
    s.wait(DAY - 200);
    assert!(!s.pay(&to, 1), "still the same window");
    s.wait(200);
    assert!(s.pay(&to, 100));
    assert_eq!(s.balance(&to), 200);
}

#[test]
fn approve_and_every_other_call_are_rejected() {
    let s = Setup::new();
    let env = &s.env;
    let other = Address::generate(env);
    let approve = s.context(
        &s.token,
        "approve",
        (s.account.clone(), other.clone(), 1i128, 1000u32).into_val(env),
    );
    assert_eq!(
        s.check(core::slice::from_ref(&approve)),
        Err(Error::NotAllowed)
    );
    assert_eq!(
        s.check(&[s.transfer_context(&other, 1), approve]),
        Err(Error::NotAllowed),
        "one forbidden context rejects the whole authorization"
    );
    for function in ["burn", "transfer_from", "set_admin"] {
        let context = s.context(
            &s.token,
            function,
            (s.account.clone(), other.clone(), 1i128).into_val(env),
        );
        assert_eq!(s.check(&[context]), Err(Error::NotAllowed));
    }
    // Same function on a token that is not the configured one.
    let foreign = s.context(
        &other,
        "transfer",
        (s.account.clone(), other.clone(), 1i128).into_val(env),
    );
    assert_eq!(s.check(&[foreign]), Err(Error::NotAllowed));
    // Admin functions of the account itself.
    let admin = s.context(&s.account, "set_daily_limit", s.no_args());
    assert_eq!(s.check(&[admin]), Err(Error::NotAllowed));
    let deploy = Context::CreateContractHostFn(CreateContractHostFnContext {
        executable: ContractExecutable::Wasm(BytesN::from_array(env, &[0; 32])),
        salt: BytesN::from_array(env, &[0; 32]),
    });
    assert_eq!(s.check(&[deploy]), Err(Error::NotAllowed));
    assert_eq!(s.check(&[]), Err(Error::NotAllowed));
}

#[test]
fn negative_and_zero_amounts_are_rejected() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    assert_eq!(
        s.check(&[s.transfer_context(&to, 0)]),
        Err(Error::InvalidAmount)
    );
    // A negative amount must not refund the counter.
    assert_eq!(
        s.check(&[s.transfer_context(&to, -50)]),
        Err(Error::InvalidAmount)
    );
}

#[test]
fn rejects_bad_assertions() {
    let s = Setup::new();
    let env = &s.env;
    let context = [s.transfer_context(&Address::generate(env), 1)];
    let payload = [9; 32];

    let stranger = Passkey::new(50).assert(env, &payload);
    assert!(
        s.check_with(&payload, stranger, &context).is_err(),
        "another account's passkey"
    );

    let other_challenge = s.passkey.assert(env, &[8; 32]);
    assert!(
        s.check_with(&payload, other_challenge, &context).is_err(),
        "replayed challenge"
    );

    let other_site = s.passkey.assert_with(env, &payload, "evil.example", FLAGS);
    assert_eq!(
        s.check_with(&payload, other_site, &context),
        Err(Error::WrongRpId)
    );

    let unverified = s.passkey.assert_with(env, &payload, RP_ID, 0x01);
    assert!(
        s.check_with(&payload, unverified, &context).is_err(),
        "no user verification"
    );

    let mut tampered = s.passkey.assert(env, &payload);
    tampered.signature = BytesN::from_array(env, &[1; 64]);
    assert!(s.check_with(&payload, tampered, &context).is_err());

    assert_eq!(s.client().spent().amount, 0);
    // Control: the same harness accepts a good assertion.
    let good = s.passkey.assert(env, &payload);
    assert_eq!(s.check_with(&payload, good, &context), Ok(()));
}

#[test]
fn an_authorization_cannot_be_replayed_or_used_after_expiry() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let token = TokenClient::new(&s.env, &s.token);

    let entry = s.transfer_entry(&to, 10);
    s.env.set_auths(core::slice::from_ref(&entry));
    assert!(token.try_transfer(&s.account, &to, &10).is_ok());
    s.env.set_auths(&[entry]);
    assert!(token.try_transfer(&s.account, &to, &10).is_err(), "replay");

    let late = s.transfer_entry(&to, 10);
    s.env
        .ledger()
        .with_mut(|ledger| ledger.sequence_number += 101);
    s.env.set_auths(&[late]);
    assert!(token.try_transfer(&s.account, &to, &10).is_err(), "expired");
    assert_eq!(s.balance(&to), 10);
}
