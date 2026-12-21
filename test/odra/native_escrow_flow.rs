// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Test de comportement du séquestre natif généré (exécuté par `PIVOT_CARGO=1 npm test`).
use native_escrow_casper::native_escrow::{Error, NativeEscrowContract};
use odra::casper_types::U512;
use odra::host::{Deployer, HostRef, NoArgs};

#[test]
fn escrow_pays_only_after_the_date() {
    let env = odra_test::env();
    let mut c = NativeEscrowContract::deploy(&env, NoArgs);
    let payer = env.get_account(0);
    let payee = env.get_account(1);
    let amount = U512::from(5_000_000_000u64);
    let finish_after = env.block_time_secs() + 100;
    env.set_caller(payer);
    c.with_tokens(amount).escrow_create(payee, 1u32, finish_after);
    let key = c.derive_escrow_key(payer, 1u32);
    assert!(c.get_escrow(key).is_some());
    // un second séquestre avec la même clé est refusé
    assert_eq!(c.with_tokens(amount).try_escrow_create(payee, 1u32, finish_after).unwrap_err(), Error::AlreadyExists.into());
    // trop tôt : rien ne sort
    assert_eq!(c.try_escrow_finish(key).unwrap_err(), Error::TooEarly.into());
    env.advance_block_time(101_000u64);
    let before = env.balance_of(&payee);
    c.escrow_finish(key);
    assert_eq!(env.balance_of(&payee), before + amount);
    assert!(c.get_escrow(key).is_none());
    // l'enregistrement est supprimé ; la fonction non traduite reste bloquée
    assert_eq!(c.try_escrow_finish(key).unwrap_err(), Error::NotFound.into());
    assert_eq!(c.try_escrow_cancel().unwrap_err(), Error::NotPorted.into());
}
