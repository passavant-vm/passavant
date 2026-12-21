// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// XRPL (Escrow, Check natifs de dareskro-xrpl) → pivot → Casper (Odra) : test de comportement sur la VM de test Odra.
use dareskro_casper::dareskro::{DareskroContract, Error};
use odra::casper_types::account::AccountHash;
use odra::casper_types::bytesrepr::Bytes;
use odra::casper_types::{U256, U512};
use odra::host::{Deployer, HostRef, NoArgs};
use odra::prelude::*;

fn native() -> Address {
    Address::Account(AccountHash::new([0u8; 32]))
}

#[test]
fn escrow_is_refunded_only_after_cancel_date() {
    let env = odra_test::env();
    let mut c = DareskroContract::deploy(&env, NoArgs);
    let owner = env.get_account(0);
    let dest = env.get_account(1);
    let now = env.block_time_secs();
    let amount = 3_000_000_000u64;

    env.set_caller(owner);
    // règles de EscrowCreate : montant non nul, dates cohérentes, montant joint exact
    assert_eq!(c.try_escrow_create(dest, native(), U256::zero(), Bytes::new(), now + 10, now + 100).unwrap_err(), Error::BadAmount.into());
    assert_eq!(c.with_tokens(U512::from(amount)).try_escrow_create(dest, native(), U256::from(amount), Bytes::new(), now + 100, now + 10).unwrap_err(), Error::BadExpiration.into());
    assert_eq!(c.with_tokens(U512::from(1u64)).try_escrow_create(dest, native(), U256::from(amount), Bytes::new(), now + 10, now + 100).unwrap_err(), Error::IncorrectNativeAmount.into());
    let seq = c.with_tokens(U512::from(amount)).escrow_create(dest, native(), U256::from(amount), Bytes::new(), now + 10, now + 100);
    assert_eq!(seq, 1);
    let key = c.derive_escrow_key(owner, seq);
    assert_eq!(c.get_escrow(key).unwrap().destination, dest);

    // EscrowFinish contient la vérification de cryptocondition, non traduite : la fonction est bloquée
    assert_eq!(c.try_escrow_finish(owner, seq, Bytes::new()).unwrap_err(), Error::NotPorted.into());
    // pas de reprise avant CancelAfter
    assert_eq!(c.try_escrow_cancel(owner, seq).unwrap_err(), Error::NoPermission.into());
    env.advance_block_time(101_000u64);
    let before = env.balance_of(&owner);
    env.set_caller(dest); // n'importe qui peut déclencher, l'argent revient au payeur
    c.escrow_cancel(owner, seq);
    assert_eq!(env.balance_of(&owner), before + U512::from(amount));
    assert!(c.get_escrow(key).is_none());
    assert_eq!(c.try_escrow_cancel(owner, seq).unwrap_err(), Error::NoTarget.into());
}

#[test]
fn check_is_cashed_by_its_destination_only() {
    let env = odra_test::env();
    let mut c = DareskroContract::deploy(&env, NoArgs);
    let payer = env.get_account(0);
    let dest = env.get_account(1);
    let stranger = env.get_account(2);
    let max = 1_000_000_000u64;

    env.set_caller(payer);
    assert_eq!(c.with_tokens(U512::from(max)).try_check_create(payer, U256::from(max), 0, [0u8; 32]).unwrap_err(), Error::Malformed.into());
    let id = c.with_tokens(U512::from(max)).check_create(dest, U256::from(max), 0, [9u8; 32]);
    assert_eq!(c.get_check(id).unwrap().send_max, U256::from(max));

    env.set_caller(stranger);
    assert_eq!(c.try_check_cash(id, U256::from(1u64)).unwrap_err(), Error::NoPermission.into());
    assert_eq!(c.try_check_cancel(id).unwrap_err(), Error::NoPermission.into());

    env.set_caller(dest);
    assert_eq!(c.try_check_cash(id, U256::from(max + 1)).unwrap_err(), Error::Unfunded.into());
    let dest_before = env.balance_of(&dest);
    let payer_before = env.balance_of(&payer);
    c.check_cash(id, U256::from(400_000_000u64));
    // la destination reçoit le montant encaissé (moins ses frais d'appel), le reste revient au payeur
    assert!(env.balance_of(&dest) > dest_before);
    assert_eq!(env.balance_of(&payer), payer_before + U512::from(600_000_000u64));
    assert!(c.get_check(id).is_none());
}
