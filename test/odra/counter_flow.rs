// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Solana (Anchor) `counter` → pivot → Casper (Odra) : test de comportement sur la VM de test Odra.
use counter_casper::counter::{CounterContract, Error};
use odra::host::{Deployer, HostRef, NoArgs};

#[test]
fn counter_keeps_the_rules_of_the_solana_program() {
    let env = odra_test::env();
    let mut c = CounterContract::deploy(&env, NoArgs);
    let owner = env.get_account(0);
    let stranger = env.get_account(1);
    let key = [7u8; 32];

    env.set_caller(owner);
    assert_eq!(c.try_increment(key).unwrap_err(), Error::AccountNotInitialized.into());
    c.initialize(key, 5);
    assert_eq!(c.get_counter(key).unwrap().count, 5);
    assert_eq!(c.get_counter(key).unwrap().authority, owner);
    assert_eq!(c.try_initialize(key, 9).unwrap_err(), Error::AccountAlreadyInitialized.into());

    c.increment(key);
    c.add(key, 10);
    c.decrement(key);
    assert_eq!(c.get_counter(key).unwrap().count, 15);
    // MAX_STEP du programme d'origine
    assert_eq!(c.try_add(key, 1_000_000).unwrap_err(), Error::StepTooLarge.into());

    // seul le propriétaire agit
    env.set_caller(stranger);
    assert_eq!(c.try_increment(key).unwrap_err(), Error::Unauthorized.into());
    assert_eq!(c.try_reset(key).unwrap_err(), Error::Unauthorized.into());

    env.set_caller(owner);
    c.reset(key);
    assert_eq!(c.get_counter(key).unwrap().count, 0);
    assert_eq!(c.try_decrement(key).unwrap_err(), Error::Underflow.into());
}
