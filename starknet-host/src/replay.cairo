// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Rejoue un scénario préparé par src/run-starknet.ts : une suite de commandes (des éléments du
// corps) exécutée contre l'hôte déployé dans la machine de test de Cairo (`scarb cairo-test`).
// Chaque commande imprime une ligne « PV|… » que le pilote relit. Rien n'est comparé ici : la
// comparaison avec la machine de référence se fait hors chaîne.
//
// Commandes (le premier élément) :
//   0  fin
//   1  hôte : commission (2), exploitant            → PV|H|adresse de l'hôte|adresse du jeton natif
//   2  jeton d'essai : sel                          → PV|J|adresse
//   3  dotation : jeton, compte, montant (2)        → PV|F      (le compte autorise aussi l'hôte)
//   4  programme : longueur, mots de 31 octets      → PV|P|identifiant|adresse|gaz
//   5  appel : heure, accords d'abord (1/0), appel  → PV|C|ok|mot renvoyé|gaz, PV|E|clés|données…
//                                                     ou PV|C|err|données de la panique|gaz
//   6  lecture : programme, état, à clé, clé (2), décalage → PV|K|mot
//   7  solde : jeton, compte                        → PV|B|montant
//   8  natif d'un programme : identifiant           → PV|B|montant
//   9  jetons d'un programme : identifiant, jeton   → PV|B|montant
//   10 commissions perçues                          → PV|B|montant
//   11 accord seul : cosignataire, appel            → PV|A
//   12 retrait des commissions : qui, vers          → PV|W|ok| ou PV|W|err|données
//   13 appelant du jeton pour la suite : jeton, autorisation (2) du compte à l'hôte → PV|F
// Un mot qui désigne un texte long connu de l'hôte est suivi de PV|T|mot|octets (sérialisés).
use core::testing::get_available_gas;
use starknet::syscalls::deploy_syscall;
use starknet::testing::{pop_log_raw, set_block_timestamp, set_contract_address};
use starknet::{ContractAddress, SyscallResultTrait};
use crate::host::{
    IERC20Dispatcher, IERC20DispatcherTrait, IPivotHostDispatcher, IPivotHostDispatcherTrait, IPivotHostSafeDispatcher,
    IPivotHostSafeDispatcherTrait, PivotHost, TextArg,
};
use crate::mock_token::{IMockTokenDispatcher, IMockTokenDispatcherTrait, MockToken};

#[derive(Drop, Serde)]
struct CallSpec {
    caller: ContractAddress,
    id: u32,
    entry: u32,
    attached: u256,
    args: Array<u256>,
    lists: Array<u256>,
    texts: Array<TextArg>,
    cosigners: Array<ContractAddress>,
}

fn felt(ref s: Span<felt252>) -> felt252 {
    *s.pop_front().expect('flux tronque')
}

fn word(ref s: Span<felt252>) -> u256 {
    Serde::<u256>::deserialize(ref s).expect('mot attendu')
}

fn address(ref s: Span<felt252>) -> ContractAddress {
    felt(ref s).try_into().expect('adresse attendue')
}

fn small(ref s: Span<felt252>) -> u32 {
    felt(ref s).try_into().expect('petit entier attendu')
}

fn join(mut xs: Span<felt252>) -> ByteArray {
    let mut out: ByteArray = "";
    let mut first = true;
    while let Some(x) = xs.pop_front() {
        if !first {
            out.append(@",");
        }
        first = false;
        out.append(@format!("{}", *x));
    }
    out
}

/// Si le mot désigne un texte long connu de l'hôte, imprime ses octets.
fn show_text(host: IPivotHostDispatcher, w: u256) {
    if w.low % 256 != 0xff {
        return;
    }
    let t = host.text(w);
    if t.len() != 0 {
        let mut ser: Array<felt252> = array![];
        t.serialize(ref ser);
        println!("PV|T|{}|{}", w, join(ser.span()));
    }
}

fn digest(host: IPivotHostDispatcher, c: @CallSpec) -> felt252 {
    host.call_digest(*c.caller, *c.id, *c.entry, *c.attached, c.args.span(), c.lists.span(), c.texts.span())
}

fn drain(host: ContractAddress) {
    while let Some(_) = pop_log_raw(host) {}
}

fn token_class() -> starknet::ClassHash {
    MockToken::TEST_CLASS_HASH.try_into().unwrap()
}

#[feature("safe_dispatcher")]
pub fn run(mut s: Span<felt252>) {
    let zero: ContractAddress = 0.try_into().unwrap();
    let mut host = IPivotHostDispatcher { contract_address: zero };
    loop {
        let op = felt(ref s);
        if op == 0 {
            break;
        } else if op == 1 {
            // l'adresse de l'hôte ne dépend pas de la commission : elle est fixée après coup par l'exploitant
            let fee = word(ref s);
            let owner = address(ref s);
            let (native, _) = deploy_syscall(token_class(), 0, [18].span(), true).unwrap_syscall();
            let (at, _) = deploy_syscall(PivotHost::TEST_CLASS_HASH.try_into().unwrap(), 0, [owner.into(), native.into(), 0, 0].span(), true)
                .unwrap_syscall();
            host = IPivotHostDispatcher { contract_address: at };
            if fee != 0 {
                set_contract_address(owner);
                host.set_fee(fee);
            }
            println!("PV|H|{}|{}", word_of(at), word_of(native));
        } else if op == 2 {
            let (at, _) = deploy_syscall(token_class(), felt(ref s), [18].span(), true).unwrap_syscall();
            println!("PV|J|{}", word_of(at));
        } else if op == 3 {
            // dotation : le compte reçoit des jetons et autorise l'hôte à les prélever
            let token = address(ref s);
            let account = address(ref s);
            let amount = word(ref s);
            IMockTokenDispatcher { contract_address: token }.mint(account, amount);
            set_contract_address(account);
            IERC20Dispatcher { contract_address: token }.approve(host.contract_address, core::num::traits::Bounded::MAX);
            println!("PV|F");
        } else if op == 4 {
            let length = small(ref s);
            let words: Array<felt252> = Serde::deserialize(ref s).expect('programme attendu');
            let before = get_available_gas();
            let id = host.deploy(length, words.span());
            let gas = before - get_available_gas();
            println!("PV|P|{}|{}|{}", id, host.program_address(id), gas);
        } else if op == 5 {
            let time: u64 = felt(ref s).try_into().unwrap();
            let approve = felt(ref s);
            let c: CallSpec = Serde::deserialize(ref s).expect('appel attendu');
            set_block_timestamp(time);
            if approve == 1 && c.cosigners.len() != 0 {
                let d = digest(host, @c);
                for who in c.cosigners.span() {
                    set_contract_address(*who);
                    host.approve_call(d);
                }
            }
            drain(host.contract_address);
            set_contract_address(c.caller);
            let before = get_available_gas();
            let r = IPivotHostSafeDispatcher { contract_address: host.contract_address }
                .call(c.id, c.entry, c.attached, c.args.span(), c.lists.span(), c.texts.span(), c.cosigners.span());
            let gas = before - get_available_gas();
            match r {
                Ok(v) => {
                    println!("PV|C|ok|{}|{}", v, gas);
                    show_text(host, v);
                    while let Some((keys, data)) = pop_log_raw(host.contract_address) {
                        println!("PV|E|{}|{}", join(keys), join(data));
                        let mut data = data;
                        while let Some(w) = Serde::<u256>::deserialize(ref data) {
                            show_text(host, w);
                        }
                    }
                },
                Err(data) => { println!("PV|C|err|{}|{}", join(data.span()), gas); },
            }
        } else if op == 6 {
            let id = small(ref s);
            let state = small(ref s);
            let keyed = felt(ref s) == 1;
            let key = word(ref s);
            let offset = small(ref s);
            let w = host.peek(id, state, keyed, key, offset);
            println!("PV|K|{}", w);
            show_text(host, w);
        } else if op == 7 {
            let token = address(ref s);
            let account = address(ref s);
            println!("PV|B|{}", IERC20Dispatcher { contract_address: token }.balance_of(account));
        } else if op == 8 {
            println!("PV|B|{}", host.native_balance(small(ref s)));
        } else if op == 9 {
            let id = small(ref s);
            println!("PV|B|{}", host.token_balance(id, address(ref s)));
        } else if op == 10 {
            println!("PV|B|{}", host.fees_accrued());
        } else if op == 11 {
            let who = address(ref s);
            let c: CallSpec = Serde::deserialize(ref s).expect('appel attendu');
            set_contract_address(who);
            host.approve_call(digest(host, @c));
            println!("PV|A");
        } else if op == 12 {
            let who = address(ref s);
            let to = address(ref s);
            set_contract_address(who);
            match (IPivotHostSafeDispatcher { contract_address: host.contract_address }).withdraw_fees(to) {
                Ok(_) => println!("PV|W|ok|"),
                Err(data) => println!("PV|W|err|{}", join(data.span())),
            }
        } else if op == 13 {
            // le compte fixe l'autorisation qu'il donne à l'hôte sur un jeton
            let token = address(ref s);
            let account = address(ref s);
            let amount = word(ref s);
            set_contract_address(account);
            IERC20Dispatcher { contract_address: token }.approve(host.contract_address, amount);
            println!("PV|F");
        } else {
            panic!("commande inconnue");
        }
    }
    println!("PV|Z");
}

fn word_of(a: ContractAddress) -> u256 {
    let f: felt252 = a.into();
    f.into()
}
