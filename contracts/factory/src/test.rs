//! Deploys the real account Wasm: run `stellar contract build` first.

use soroban_sdk::{testutils::Address as _, vec, Address, BytesN, Env};

use super::*;

mod account {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/release/guardian_account.wasm");
}

fn config(env: &Env) -> Config {
    let hash = |n: u8| BytesN::from_array(env, &[n; 32]);
    Config {
        passkey: BytesN::from_array(env, &[4; 65]),
        rp_id_hash: hash(1),
        owner_key_hash: hash(2),
        guardians: vec![env, hash(3), hash(4), hash(5)],
        token: Address::generate(env),
        daily_limit: 100,
        day_seconds: 86_400,
        payment_delay: 60,
        recovery_delay: 120,
    }
}

fn factory(env: &Env) -> GuardianFactoryClient<'_> {
    let wasm = env.deployer().upload_contract_wasm(account::WASM);
    GuardianFactoryClient::new(env, &env.register(GuardianFactory, (wasm,)))
}

#[test]
fn deploys_a_configured_account_at_the_predicted_address() {
    let env = Env::default();
    let factory = factory(&env);
    let config = config(&env);
    let salt = BytesN::from_array(&env, &[7; 32]);

    let predicted = factory.account_address(&config, &salt);
    let created = factory.create_account(&config, &salt);

    assert_eq!(created, predicted);
    let stored = account::Client::new(&env, &created).config();
    assert_eq!(stored.owner_key_hash, config.owner_key_hash);
    assert_eq!(stored.daily_limit, 100);
}

#[test]
fn a_different_configuration_gets_a_different_address() {
    let env = Env::default();
    let factory = factory(&env);
    let mine = config(&env);
    let mut attacker = mine.clone();
    attacker.owner_key_hash = BytesN::from_array(&env, &[9; 32]);
    let salt = BytesN::from_array(&env, &[7; 32]);

    assert_ne!(
        factory.account_address(&mine, &salt),
        factory.account_address(&attacker, &salt)
    );
}

#[test]
fn invalid_configurations_and_duplicates_are_rejected() {
    let env = Env::default();
    let factory = factory(&env);
    let salt = BytesN::from_array(&env, &[7; 32]);

    let mut invalid = config(&env);
    invalid.day_seconds = 0;
    assert!(factory.try_create_account(&invalid, &salt).is_err());

    let valid = config(&env);
    factory.create_account(&valid, &salt);
    assert!(factory.try_create_account(&valid, &salt).is_err());
}
