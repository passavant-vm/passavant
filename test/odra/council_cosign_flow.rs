// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// `council` (test/corpus.ts) → pivot → Casper (Odra) : les cosignatures sur la VM de test Odra.
// Même suite que « cosignatures sur EVM » (test/host.test.ts, test/gen-solidity.test.ts) : une
// signature ne sert qu'une fois, et seulement pour l'appel signé.
use council_casper::council::{CouncilContract, CouncilContractHostRef, Error};
use odra::casper_types::bytesrepr::{Bytes, ToBytes};
use odra::casper_types::{U256, U512};
use odra::host::{Deployer, HostEnv, HostRef, NoArgs};
use odra::prelude::*;

/// La cosignature de `who` pour l'appel `decide(id, members, threshold)` fait par `caller`.
fn cosign(env: &HostEnv, c: &CouncilContractHostRef, caller: Address, who: Address, nonce: u64, id: U256, members: &Vec<Address>, threshold: u64) -> Bytes {
    let mut args: Vec<u8> = Vec::new();
    args.extend_from_slice(&id.to_bytes().unwrap());
    args.extend_from_slice(&members.to_bytes().unwrap());
    args.extend_from_slice(&threshold.to_bytes().unwrap());
    let mut n = [0u8; 32];
    n[24..].copy_from_slice(&nonce.to_be_bytes());
    let message = c.pivot_cosign_message(String::from("decide"), caller, U512::zero(), n, Bytes::from(args));
    let mut rec = n.to_vec();
    rec.extend_from_slice(&env.public_key(&who).to_bytes().unwrap());
    rec.extend_from_slice(&env.sign_message(&message, &who));
    Bytes::from(rec)
}

#[test]
fn a_cosignature_is_used_once_and_only_for_the_signed_call() {
    let env = odra_test::env();
    let mut c = CouncilContract::deploy(&env, NoArgs);
    let alice = env.get_account(0);
    let bob = env.get_account(1);
    let carol = env.get_account(2);
    let members = vec![alice, bob, carol];
    let one = U256::from(1u64);
    let two = U256::from(2u64);

    // acceptée
    env.set_caller(alice);
    let bobs = cosign(&env, &c, alice, bob, 1, one, &members, 2);
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![bobs.clone()]), Ok(2));
    // rejouée à l'identique
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![bobs.clone()]).unwrap_err(), Error::BadSignature.into());
    // pour d'autres arguments : la signature ne vaut pas pour ce message
    assert_eq!(c.try_decide(two, members.clone(), 2, vec![bobs.clone()]).unwrap_err(), Error::BadSignature.into());
    // par un autre appelant
    env.set_caller(carol);
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![bobs.clone()]).unwrap_err(), Error::BadSignature.into());
    // sans cosignature : seul l'appelant a signé
    env.set_caller(alice);
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![]).unwrap_err(), Error::NotEnoughSignatures.into());
    // abîmée
    let fresh = cosign(&env, &c, alice, bob, 2, one, &members, 2);
    let mut broken = fresh.to_vec();
    let last = broken.len() - 1;
    broken[last] ^= 0xff;
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![Bytes::from(broken)]).unwrap_err(), Error::BadSignature.into());
    // tronquée, ou sans clé publique lisible
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![Bytes::from(vec![0u8; 20])]).unwrap_err(), Error::BadSignature.into());
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![Bytes::from(vec![0xffu8; 40])]).unwrap_err(), Error::BadSignature.into());
    // la même, deux fois dans l'appel
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![fresh.clone(), fresh.clone()]).unwrap_err(), Error::BadSignature.into());
    // les refus n'ont rien noté : la signature neuve reste valable, une fois
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![fresh.clone()]), Ok(2));
    assert_eq!(c.try_decide(one, members.clone(), 2, vec![fresh]).unwrap_err(), Error::BadSignature.into());
    // signée par carol pour bob : carol compte, pas bob
    let carols = cosign(&env, &c, alice, carol, 3, one, &vec![alice, bob], 2);
    assert_eq!(c.try_decide(one, vec![alice, bob], 2, vec![carols]).unwrap_err(), Error::NotEnoughSignatures.into());
    assert_eq!(c.get_approved(one), 2);
}
