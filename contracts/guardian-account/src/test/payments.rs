//! Queued payments and freezing.

use super::*;
use soroban_sdk::testutils::Events;

#[test]
fn a_large_payment_waits_for_its_delay() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let id = s.propose(&to, 1_000);
    assert_eq!(
        s.client().try_execute_payment(&id),
        Err(Ok(Error::TooEarly))
    );
    s.wait(PAYMENT_DELAY);
    s.client().execute_payment(&id);
    // Token transfer and PaymentExecuted. Only the last call's events are kept.
    assert_eq!(s.env.events().all().events().len(), 2);
    assert_eq!(s.balance(&to), 1_000);
    assert_eq!(
        s.client().try_execute_payment(&id),
        Err(Ok(Error::UnknownPayment))
    );
}

#[test]
fn a_guardian_can_approve_without_waiting() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let id = s.propose(&to, 1_000);
    let args = (id, to.clone(), 1_000i128);

    let owner = s.sign(&s.owner, "approve_payment", args.clone());
    assert_eq!(
        s.client().try_approve_payment(&id, &owner),
        Err(Ok(Error::UnknownSigner))
    );
    let wrong_amount = s.sign(&s.guardians[1], "approve_payment", (id, to.clone(), 1i128));
    assert!(s.client().try_approve_payment(&id, &wrong_amount).is_err());

    let guardian = s.sign(&s.guardians[1], "approve_payment", args);
    s.client().approve_payment(&id, &guardian);
    assert_eq!(s.balance(&to), 1_000);
}

#[test]
fn owner_or_guardian_can_cancel() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    for key in [&s.owner, &s.guardians[2]] {
        let id = s.propose(&to, 500);
        let stranger = s.sign(&PqKey::new(99), "cancel_payment", (id,));
        assert_eq!(
            s.client().try_cancel_payment(&id, &stranger),
            Err(Ok(Error::UnknownSigner))
        );
        let auth = s.sign(key, "cancel_payment", (id,));
        s.client().cancel_payment(&id, &auth);
        s.wait(PAYMENT_DELAY);
        assert_eq!(
            s.client().try_execute_payment(&id),
            Err(Ok(Error::UnknownPayment))
        );
    }
}

#[test]
fn nothing_leaves_a_frozen_account() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let id = s.propose(&to, 1_000);
    s.freeze();
    s.wait(PAYMENT_DELAY);

    assert!(!s.pay(&to, 1));
    assert_eq!(s.check(&[s.transfer_context(&to, 1)]), Err(Error::Frozen));
    assert_eq!(s.client().try_execute_payment(&id), Err(Ok(Error::Frozen)));
    let approval = s.sign(
        &s.guardians[0],
        "approve_payment",
        (id, to.clone(), 1_000i128),
    );
    assert_eq!(
        s.client().try_approve_payment(&id, &approval),
        Err(Ok(Error::Frozen))
    );
    assert_eq!(s.balance(&to), 0);
}

#[test]
fn freezing_cancels_queued_payments_for_good() {
    let s = Setup::new();
    let to = Address::generate(&s.env);
    let id = s.propose(&to, 1_000);
    s.freeze();
    let auth = s.sign(&s.owner, "unfreeze", s.no_args());
    s.client().unfreeze(&auth);
    s.wait(PAYMENT_DELAY);

    assert_eq!(s.client().payment(&id), None);
    assert_eq!(
        s.client().try_execute_payment(&id),
        Err(Ok(Error::PaymentInvalidated))
    );
    let approval = s.sign(
        &s.guardians[0],
        "approve_payment",
        (id, to.clone(), 1_000i128),
    );
    assert_eq!(
        s.client().try_approve_payment(&id, &approval),
        Err(Ok(Error::PaymentInvalidated))
    );
    assert_eq!(s.balance(&to), 0);

    // Payments queued after unfreezing work as before.
    let next = s.propose(&to, 1_000);
    s.wait(PAYMENT_DELAY);
    s.client().execute_payment(&next);
    assert_eq!(s.balance(&to), 1_000);
}

#[test]
fn only_a_guardian_freezes() {
    let s = Setup::new();
    let owner = s.sign(&s.owner, "freeze", s.no_args());
    assert_eq!(s.client().try_freeze(&owner), Err(Ok(Error::UnknownSigner)));
    s.freeze();
    assert!(s.client().is_frozen());
}

#[test]
fn the_owner_unfreezes_alone() {
    let s = Setup::new();
    s.freeze();
    let auth = s.sign(&s.owner, "unfreeze", s.no_args());
    s.client().unfreeze(&auth);
    assert!(!s.client().is_frozen());
    assert!(s.pay(&Address::generate(&s.env), 1));
}

#[test]
fn guardians_need_two_different_approvals_to_unfreeze() {
    let s = Setup::new();
    s.freeze();
    let first = s.sign(&s.guardians[0], "unfreeze", s.no_args());
    s.client().unfreeze(&first);
    assert!(s.client().is_frozen());
    let again = s.sign(&s.guardians[0], "unfreeze", s.no_args());
    assert_eq!(
        s.client().try_unfreeze(&again),
        Err(Ok(Error::AlreadyApproved))
    );
    assert!(s.client().is_frozen());
    let second = s.sign(&s.guardians[1], "unfreeze", s.no_args());
    s.client().unfreeze(&second);
    assert!(!s.client().is_frozen());
}
