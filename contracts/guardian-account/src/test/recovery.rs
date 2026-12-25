//! Guardian recovery.

use super::*;

#[test]
fn two_of_three_recover_a_frozen_account_and_old_keys_die() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let queued = s.propose(&to, 1_000);
    s.freeze();

    let (passkey, owner) = (Passkey::new(20), PqKey::new(21));
    let keys = s.new_keys(&passkey, &owner);
    s.vote(0, &keys).unwrap();
    assert_eq!(s.client().recovery(), None, "one vote is not enough");
    assert_eq!(s.vote(0, &keys), Err(Error::AlreadyApproved));
    assert_eq!(
        s.client().try_execute_recovery(),
        Err(Ok(Error::NoRecovery))
    );
    s.vote(1, &keys).unwrap();

    s.wait(RECOVERY_DELAY - 1);
    assert_eq!(s.client().try_execute_recovery(), Err(Ok(Error::TooEarly)));
    s.wait(1);
    s.client().execute_recovery();

    assert!(s.client().is_frozen(), "stays frozen");
    assert_eq!(
        s.client().try_execute_recovery(),
        Err(Ok(Error::NoRecovery))
    );
    assert_eq!(s.client().payment(&queued), None);

    // The old owner key is now a stranger.
    let old = s.sign(&s.owner, "unfreeze", s.no_args());
    assert_eq!(s.client().try_unfreeze(&old), Err(Ok(Error::UnknownSigner)));
    let new = s.sign(&owner, "unfreeze", s.no_args());
    s.client().unfreeze(&new);

    assert_eq!(
        s.client().try_execute_payment(&queued),
        Err(Ok(Error::PaymentInvalidated))
    );
    // The old passkey is useless, the new one works.
    assert!(!s.pay(&to, 1));
    let args = (s.account.clone(), to.clone(), 1i128).into_val(&s.env);
    s.env
        .set_auths(&[s.entry(&passkey, &s.token, "transfer", args)]);
    assert!(TokenClient::new(&s.env, &s.token)
        .try_transfer(&s.account, &to, &1)
        .is_ok());
}

#[test]
fn the_owner_can_cancel_a_recovery() {
    let s = Setup::new();
    let keys = s.new_keys(&Passkey::new(20), &PqKey::new(21));
    s.vote(0, &keys).unwrap();
    s.vote(1, &keys).unwrap();

    for key in [&s.guardians[2], &PqKey::new(99)] {
        let auth = s.sign(key, "cancel_recovery", s.no_args());
        assert_eq!(
            s.client().try_cancel_recovery(&auth),
            Err(Ok(Error::UnknownSigner))
        );
    }
    let auth = s.sign(&s.owner, "cancel_recovery", s.no_args());
    s.client().cancel_recovery(&auth);

    s.wait(RECOVERY_DELAY);
    assert_eq!(
        s.client().try_execute_recovery(),
        Err(Ok(Error::NoRecovery))
    );
    // Old votes are gone: one new vote is not a quorum.
    s.vote(2, &keys).unwrap();
    assert_eq!(s.client().recovery(), None);
}

#[test]
fn guardians_must_agree_on_the_same_keys() {
    let s = Setup::new();
    let first = s.new_keys(&Passkey::new(20), &PqKey::new(21));
    let second = s.new_keys(&Passkey::new(22), &PqKey::new(23));
    s.vote(0, &first).unwrap();
    s.vote(1, &second).unwrap();
    assert_eq!(s.client().recovery(), None);
    s.vote(2, &second).unwrap();
    assert_eq!(s.client().recovery().unwrap().keys, second);
}

#[test]
fn a_third_vote_does_not_restart_the_clock() {
    let s = Setup::new();
    let keys = s.new_keys(&Passkey::new(20), &PqKey::new(21));
    s.vote(0, &keys).unwrap();
    s.vote(1, &keys).unwrap();
    let ready_at = s.client().recovery().unwrap().ready_at;
    s.wait(1000);
    s.vote(2, &keys).unwrap();
    assert_eq!(s.client().recovery().unwrap().ready_at, ready_at);
}

#[test]
fn recovery_votes_expire_after_seven_days() {
    let s = Setup::new();
    let week = 7 * DAY;
    let keys = s.new_keys(&Passkey::new(20), &PqKey::new(21));

    s.vote(0, &keys).unwrap();
    s.wait(week);
    s.vote(1, &keys).unwrap();
    assert_eq!(s.client().recovery(), None, "the first vote has expired");

    // The same guardian may vote again, and one second short of a week counts.
    s.vote(0, &keys).unwrap();
    s.wait(week - 1);
    assert_eq!(s.vote(0, &keys), Err(Error::AlreadyApproved));
    s.vote(2, &keys).unwrap();
    assert_eq!(s.client().recovery().unwrap().keys, keys);
}
