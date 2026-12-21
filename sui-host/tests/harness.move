// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Banc d'essai de l'interpréteur Sui : joue les étapes d'un scénario avec `sui::test_scenario`
// (aucun nœud, aucun réseau) et écrit ce qu'il observe, une ligne par fait, par `std::debug::print`.
// Le module de scénario est engendré par src/run-sui.ts, qui relit ces lignes.
//
// Ce que le banc tient à la place de la chaîne :
// - les comptes sont des adresses choisies par le pilote ; leur solde est la somme de leurs pièces ;
// - un appelant qui n'a pas le montant à joindre ne peut pas bâtir la transaction : l'appel n'est
//   pas émis (« unsent ») ;
// - un cosignataire envoie d'abord sa transaction d'accord (`approve`) ;
// - un appel en échec passe par `try_invoke`, qui rend l'erreur au lieu d'arrêter l'essai : sur la
//   chaîne, `invoke` arrête la transaction avec ce même code et Sui annule tout.
#[test_only]
module pivot_host::harness;

use pivot_host::pivot_host::{Self as ph, Host, Tx};
use std::debug;
use sui::coin::{Self, Coin};
use sui::sui::SUI;
use sui::test_scenario::{Self as ts, Scenario};

/// Ce que l'hôte doit ne correspond pas à ce qu'il détient.
const E_INSOLVENT: u64 = 1;
/// Le nombre d'événements émis n'est pas celui du journal de l'appel.
const E_EVENTS: u64 = 2;

fun say(line: vector<u8>) {
    debug::print(&line.to_string());
}

fun dec(n: u64): vector<u8> {
    let mut out = vector[];
    let mut t = n;
    loop {
        out.push_back(48 + ((t % 10) as u8));
        t = t / 10;
        if (t == 0) break
    };
    out.reverse();
    out
}

fun hex(w: u256): vector<u8> {
    sui::hex::encode(sui::address::from_u256(w).to_bytes())
}

/// Clôt la transaction en cours : les objets rendus ou transférés redeviennent disponibles.
fun tick(sc: &mut Scenario) {
    let who = sc.sender();
    sc.next_tx(who);
}

fun bar(line: &mut vector<u8>, part: vector<u8>) {
    line.push_back(124);
    line.append(part);
}

/// Crée l'hôte ; l'exploitant est `owner`.
public fun setup(owner: address, fee: u64): Scenario {
    let mut sc = ts::begin(owner);
    ph::create(fee, sc.ctx());
    sc.next_tx(owner);
    let host = sc.take_shared<Host>();
    let mut line = b"HOST";
    bar(&mut line, sui::hex::encode(object::id(&host).to_bytes()));
    say(line);
    ts::return_shared(host);
    sc.next_tx(owner);
    sc
}

public fun fund<T>(sc: &mut Scenario, to: address, amount: u64) {
    if (amount != 0) transfer::public_transfer(coin::mint_for_testing<T>(amount, sc.ctx()), to);
    sc.next_tx(to);
}

/// Écrit le mot du jeton T et le nom de son type.
public fun token<T>() {
    let mut line = b"TOKEN";
    bar(&mut line, hex(ph::token_word<T>()));
    bar(&mut line, std::type_name::with_defining_ids<T>().into_string().into_bytes());
    say(line);
}

public fun deploy(sc: &mut Scenario, from: address, code: vector<u8>) {
    sc.next_tx(from);
    let mut host = sc.take_shared<Host>();
    let id = host.deploy(code, sc.ctx());
    let mut line = b"PROGRAM";
    bar(&mut line, dec(id));
    bar(&mut line, hex(host.program_address(id)));
    say(line);
    ts::return_shared(host);
    sc.next_tx(from);
}

/// Même dépôt, par morceaux de `chunk` octets (`stage` puis `deploy_staged`).
public fun deploy_staged(sc: &mut Scenario, from: address, code: vector<u8>, chunk: u64) {
    let mut at = 0;
    while (at < code.length()) {
        sc.next_tx(from);
        let mut host = sc.take_shared<Host>();
        let mut part = vector[];
        let mut i = 0;
        while (i < chunk && at + i < code.length()) {
            part.push_back(code[at + i]);
            i = i + 1;
        };
        host.stage(part, sc.ctx());
        ts::return_shared(host);
        at = at + chunk;
    };
    sc.next_tx(from);
    let mut host = sc.take_shared<Host>();
    let id = host.deploy_staged(sc.ctx());
    let mut line = b"PROGRAM";
    bar(&mut line, dec(id));
    bar(&mut line, hex(host.program_address(id)));
    say(line);
    ts::return_shared(host);
    sc.next_tx(from);
}

/// Toutes les pièces de type T de `who`, réunies en une seule.
fun gather<T>(sc: &mut Scenario, who: address): Coin<T> {
    let ids = ts::ids_for_address<Coin<T>>(who);
    let mut all = coin::zero<T>(sc.ctx());
    let mut i = 0;
    while (i < ids.length()) {
        all.join(ts::take_from_address_by_id<Coin<T>>(sc, who, ids[i]));
        i = i + 1;
    };
    all
}

fun give_back<T>(c: Coin<T>, who: address) {
    if (c.value() == 0) c.destroy_zero() else transfer::public_transfer(c, who);
}

public fun balance_of<T>(sc: &Scenario, who: address): u64 {
    let ids = ts::ids_for_address<Coin<T>>(who);
    let mut sum = 0;
    let mut i = 0;
    while (i < ids.length()) {
        let c = ts::take_from_address_by_id<Coin<T>>(sc, who, ids[i]);
        sum = sum + c.value();
        ts::return_to_address(who, c);
        i = i + 1;
    };
    sum
}

/// Les cosignataires approuvent l'appel, chacun par sa transaction.
fun approvals(sc: &mut Scenario, from: address, id: u64, entry: u64, args: &vector<u8>, cosigners: &vector<address>, value: u64) {
    let mut i = 0;
    while (i < cosigners.length()) {
        sc.next_tx(cosigners[i]);
        let mut host = sc.take_shared<Host>();
        let digest = host.cosign_digest(id, entry, args, from, value);
        host.approve(digest, sc.ctx());
        ts::return_shared(host);
        i = i + 1;
    };
}

/// Le paiement de l'appel (commission + montant joint), pris sur les pièces de l'appelant.
/// Rien si l'appelant n'a pas le montant à joindre : il ne pourrait pas bâtir la transaction.
fun payment(sc: &mut Scenario, host: &Host, from: address, value: u64): Option<Coin<SUI>> {
    let mut all = gather<SUI>(sc, from);
    if (all.value() < value) {
        give_back(all, from);
        return option::none()
    };
    let want = value + host.fee();
    let amount = if (want <= all.value()) want else all.value();
    let pay = all.split(amount, sc.ctx());
    give_back(all, from);
    option::some(pay)
}

fun report(host: &Host, tx: &Tx, with_writes: bool) {
    let mut line = b"CALL";
    bar(&mut line, dec(tx.tx_error()));
    bar(&mut line, if (tx.tx_has_return()) b"1" else b"0");
    bar(&mut line, hex(tx.tx_return()));
    bar(&mut line, dec(tx.tx_steps()));
    let (touched, written) = tx.tx_touched();
    bar(&mut line, dec(touched));
    bar(&mut line, dec(written));
    let mut texts = vector[tx.tx_return()];
    let mut events = vector[];
    let all = tx.tx_events();
    let mut i = 0;
    while (i < all.length()) {
        let (program, topic, words) = all[i].event_parts();
        if (i != 0) events.push_back(59);
        events.append(dec(program));
        events.push_back(58);
        events.append(hex(topic));
        let mut j = 0;
        while (j < words.length()) {
            events.push_back(if (j == 0) 58 else 44);
            events.append(hex(words[j]));
            texts.push_back(words[j]);
            j = j + 1;
        };
        i = i + 1;
    };
    bar(&mut line, events);
    // mots écrits (espace:emplacement:valeur), pour reprendre le scénario dans un autre essai
    let mut writes = vector[];
    if (with_writes && tx.tx_error() == 0) {
        let (spaces, keys, vals) = tx.tx_writes();
        let mut k = 0;
        while (k < keys.length()) {
            if (k != 0) writes.push_back(44);
            writes.append(dec(spaces[k]));
            writes.push_back(58);
            writes.append(hex(keys[k]));
            writes.push_back(58);
            writes.append(hex(vals[k]));
            k = k + 1;
        };
    };
    bar(&mut line, writes);
    say(line);
    if (tx.tx_error() == 0) say_texts(host, &texts);
}

/// Écrit le contenu des textes longs que ces mots désignent.
fun say_texts(host: &Host, words: &vector<u256>) {
    let mut i = 0;
    while (i < words.length()) {
        let w = words[i];
        if (w & 0xff == 0xff) {
            let b = host.text_bytes(w);
            if (!b.is_empty()) {
                let mut line = b"TEXT";
                bar(&mut line, hex(w));
                bar(&mut line, sui::hex::encode(b));
                say(line);
            };
        };
        i = i + 1;
    };
}

/// Vérifie que la transaction a émis les événements du journal (plus l'événement de fin d'appel).
fun check_events(sc: &mut Scenario, from: address, tx: &Tx) {
    let effects = sc.next_tx(from);
    let want = if (tx.tx_error() == 0) tx.tx_events().length() + 1 else 0;
    assert!(effects.num_user_events() == want, E_EVENTS);
}

/// Un appel sans jeton. `at` : heure du bloc, en secondes.
public fun call(sc: &mut Scenario, from: address, id: u64, entry: u64, args: vector<u8>, cosigners: vector<address>, value: u64, at: u64, writes: bool) {
    approvals(sc, from, id, entry, &args, &cosigners, value);
    sc.next_tx(from);
    let mut host = sc.take_shared<Host>();
    let pay = payment(sc, &host, from, value);
    if (pay.is_none()) {
        pay.destroy_none();
        say(b"CALL|unsent");
        ts::return_shared(host);
        sc.next_tx(from);
        return
    };
    let tx = host.try_invoke(id, entry, args, cosigners, pay.destroy_some(), at, sc.ctx());
    report(&host, &tx, writes);
    ts::return_shared(host);
    check_events(sc, from, &tx);
}

/// Un appel avec le jeton T : l'appelant présente toutes ses pièces de ce type, réunies.
public fun call_with<T>(sc: &mut Scenario, from: address, id: u64, entry: u64, args: vector<u8>, cosigners: vector<address>, value: u64, at: u64, writes: bool) {
    approvals(sc, from, id, entry, &args, &cosigners, value);
    sc.next_tx(from);
    let mut host = sc.take_shared<Host>();
    let pay = payment(sc, &host, from, value);
    if (pay.is_none()) {
        pay.destroy_none();
        say(b"CALL|unsent");
        ts::return_shared(host);
        sc.next_tx(from);
        return
    };
    let mut purse = gather<T>(sc, from);
    let tx = host.try_invoke_with<T>(id, entry, args, cosigners, pay.destroy_some(), &mut purse, at, sc.ctx());
    give_back(purse, from);
    report(&host, &tx, writes);
    ts::return_shared(host);
    check_events(sc, from, &tx);
}

/// Soldes natifs : le programme `id` (selon les comptes de l'hôte), puis chaque compte.
/// Vérifie au passage que l'hôte détient exactement ce qu'il doit.
public fun balances(sc: &mut Scenario, id: u64, accounts: vector<address>) {
    let host = sc.take_shared<Host>();
    let mut owed = host.fees_accrued();
    let mut p = 1;
    while (p <= host.program_count()) {
        owed = owed + host.native_balance(p);
        p = p + 1;
    };
    assert!(owed == host.treasury_value(), E_INSOLVENT);
    let mut line = b"NATIVE";
    bar(&mut line, dec(host.native_balance(id)));
    let held = host.treasury_value();
    ts::return_shared(host);
    let mut i = 0;
    while (i < accounts.length()) {
        bar(&mut line, dec(balance_of<SUI>(sc, accounts[i])));
        i = i + 1;
    };
    bar(&mut line, dec(held));
    say(line);
    tick(sc);
}

/// Soldes du jeton T : le programme `id`, puis chaque compte.
public fun token_balances<T>(sc: &mut Scenario, id: u64, accounts: vector<address>) {
    let host = sc.take_shared<Host>();
    let word = ph::token_word<T>();
    let mut owed = 0;
    let mut p = 1;
    while (p <= host.program_count()) {
        owed = owed + host.token_balance(p, word);
        p = p + 1;
    };
    assert!(owed == host.vault_value<T>(), E_INSOLVENT);
    let mut line = b"TOKENS";
    bar(&mut line, dec(host.token_balance(id, word)));
    let held = host.vault_value<T>();
    ts::return_shared(host);
    let mut i = 0;
    while (i < accounts.length()) {
        bar(&mut line, dec(balance_of<T>(sc, accounts[i])));
        i = i + 1;
    };
    bar(&mut line, dec(held));
    say(line);
    tick(sc);
}

/// Lecture de l'état : les mots aux décalages demandés (ou « absent » pour un enregistrement vide).
public fun read(sc: &mut Scenario, id: u64, state: u64, keyed: bool, key: u256, record: bool, offsets: vector<u64>) {
    let host = sc.take_shared<Host>();
    if (record && host.peek(id, state, keyed, key, 0) == 0) {
        say(b"READ|absent");
    } else {
        let mut line = b"READ";
        let mut words = vector[];
        let mut i = 0;
        while (i < offsets.length()) {
            let w = host.peek(id, state, keyed, key, offsets[i]);
            bar(&mut line, hex(w));
            words.push_back(w);
            i = i + 1;
        };
        say(line);
        say_texts(&host, &words);
    };
    ts::return_shared(host);
    tick(sc);
}

public fun finish(sc: Scenario) {
    let host = sc.take_shared<Host>();
    let mut line = b"FEES";
    bar(&mut line, dec(host.fees_accrued()));
    say(line);
    ts::return_shared(host);
    sc.end();
}

/// Marque le début d'un essai dans la sortie.
public fun begin(name: vector<u8>) {
    let mut line = b"BEGIN";
    bar(&mut line, name);
    say(line);
}

/// Reprise d'un scénario dans un nouvel essai : l'état laissé par l'essai précédent.
public fun restore(sc: &mut Scenario, spaces: vector<u64>, keys: vector<u256>, vals: vector<u256>) {
    let mut host = sc.take_shared<Host>();
    host.restore_for_testing(spaces, keys, vals);
    ts::return_shared(host);
    tick(sc);
}

public fun restore_funds(sc: &mut Scenario, fees_accrued: u64, treasury: u64) {
    let mut host = sc.take_shared<Host>();
    host.restore_funds_for_testing(fees_accrued, coin::mint_for_testing<SUI>(treasury, sc.ctx()));
    ts::return_shared(host);
    tick(sc);
}

public fun restore_vault<T>(sc: &mut Scenario, held: u64) {
    let mut host = sc.take_shared<Host>();
    host.restore_vault_for_testing(coin::mint_for_testing<T>(held, sc.ctx()));
    ts::return_shared(host);
    tick(sc);
}
