// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Essais de l'interpréteur Sui par ses VRAIES entrées (`invoke`, `invoke_with`, `approve`, …), celles
// qu'une transaction appellerait : un refus y est un arrêt de la transaction, dont le code est le
// sélecteur de l'erreur. Les scénarios du corpus, eux, passent par `try_invoke` (src/run-sui.ts).
//
// Les programmes sont ceux des essais TypeScript, compilés par src/bytecode.ts :
// séquestre (test/fixture-escrow.ts), coffre à jetons et conseil (test/corpus.ts).
#[test_only]
module pivot_host::host_tests;

use pivot_host::pivot_host::{Self as ph, Host, PivotEvent};
use sui::clock;
use sui::coin::{Self, Coin};
use sui::event;
use sui::sui::SUI;
use sui::test_scenario::{Self as ts, Scenario};

/// Jeton d'essai (et témoin à usage unique du module, pour ses métadonnées).
public struct HOST_TESTS has drop {}

const OWNER: address = @0x0123;
const ALICE: address = @0xA11CE;
const BOB: address = @0xB0B;
const CAROL: address = @0xCA201;

/// 0 escrow_create(payee, seq, finish_after) payant, 1 escrow_finish(escrow_key), 2 escrow_cancel (bloqué)
const ESCROW: vector<u8> =
    x"5056310300160304010000700103000000de00000200015c24c10d65ac9aa9e0f7f63d96fe83c89107fae52b4ef778334c906c1ec5c1ed12100150031103100320002623369fa61210032000220124100010032000220122012415100320002201220224100210032000220122032445100020002342007d43c5723b51141000200025220122032331050042009343085de625100020002522012202231101100020002522012201231102100020002704131002100160100210014474d6076b8c59cd26802398c83dd9ebb738c5cbca1c49d7db99eea45bc2b2a46e0245";
/// 0 deposit(token, amount), 1 withdraw(token, amount), 5 of(token, who), 8 native_decimals()
const VAULT: vector<u8> =
    x"50563109003a02020000007b0202000000a50303000000ae0303000000b70101040000bc0202040000c30101010000d70000040000da0000040010001213100161122000231001300000e47ec074122000241210011000664473a19dd210f1a7f902193214c0ee91dd35ee5b4d920cba8d519eca65a7b488ca034512200023100131050042008c43d0b32bf4122000231001300100e47ec074122000241000131210016145100010011210026145100012100110026145100066464510001001674645121310006021012315300000e47ec0742101244565464502124645";
/// 2 did_sign(who) → bool
const COUNCIL: vector<u8> =
    x"50563103001603050400006903030400008b010104000200110302001104100410017531020041004f10011004761741003f10030201300008e47ec074110310040201300008e47ec074110440001e1003100231050042005e43e246dc63100310002000241003464510007510027531000042007a43e246dc6310021001760200200024100010017646451000174645";
/// Un point d'entrée f(token) → décimales : LOADL 0, TOKDEC, RET1.
const DECIMALS: vector<u8> = x"50563101000a0101040010006846";
/// Clé dérivée escrow(ALICE, 7), calculée hors chaîne par `deriveKey` (src/bytecode.ts).
const KEY_ALICE_7: u256 = 0xc5ff90294b5a43583f34f6020c01232c1c4829974dff56b9643120c2e1e33a51;

fun w(v: u256): vector<u8> {
    sui::address::from_u256(v).to_bytes()
}

fun words(v: vector<u256>): vector<u8> {
    let mut out = vector[];
    v.do!(|x| out.append(w(x)));
    out
}

fun start(fee: u64, program: vector<u8>): Scenario {
    let mut sc = ts::begin(OWNER);
    ph::create(fee, sc.ctx());
    sc.next_tx(OWNER);
    let mut host = sc.take_shared<Host>();
    assert!(host.deploy(program, sc.ctx()) == 1);
    ts::return_shared(host);
    sc.next_tx(OWNER);
    sc
}

fun sui(sc: &mut Scenario, amount: u64): Coin<SUI> {
    coin::mint_for_testing<SUI>(amount, sc.ctx())
}

/// Appel sans jeton, par la vraie entrée, à l'heure de l'horloge du banc d'essai.
fun invoke(sc: &mut Scenario, from: address, entry: u64, args: vector<u8>, cosigners: vector<address>, paid: u64): u256 {
    sc.next_tx(from);
    let mut host = sc.take_shared<Host>();
    let payment = sui(sc, paid);
    let r = host.invoke(1, entry, args, cosigners, payment, clock::borrow(), sc.ctx());
    ts::return_shared(host);
    r
}

fun create_escrow(sc: &mut Scenario, paid: u64) {
    invoke(sc, ALICE, 0, words(vector[BOB.to_u256(), 7, 1000]), vector[], paid);
}

/// Met l'horloge à `seconds`.
fun at(sc: &mut Scenario, who: address, seconds: u64) {
    sc.next_tx(who);
    let builder = sc.ctx_builder().set_clock_timestamp(seconds * 1000);
    sc.next_with_context(builder);
}

#[test]
fun sequestre_par_les_vraies_entrees() {
    let mut sc = start(3, ESCROW);
    create_escrow(&mut sc, 33);
    sc.next_tx(ALICE);
    {
        let host = sc.take_shared<Host>();
        assert!(host.native_balance(1) == 30);
        assert!(host.fees_accrued() == 3);
        assert!(host.treasury_value() == 33);
        // l'enregistrement : marque de présence, payeur, bénéficiaire, montant, échéance
        assert!(host.peek(1, 0, true, KEY_ALICE_7, 0) == 1);
        assert!(host.peek(1, 0, true, KEY_ALICE_7, 1) == ALICE.to_u256());
        assert!(host.peek(1, 0, true, KEY_ALICE_7, 2) == BOB.to_u256());
        assert!(host.peek(1, 0, true, KEY_ALICE_7, 3) == 30);
        assert!(host.peek(1, 0, true, KEY_ALICE_7, 4) == 1000);
        ts::return_shared(host);
    };
    // à l'échéance (l'heure vient de l'objet Clock, en millisecondes), n'importe qui libère
    at(&mut sc, CAROL, 1000);
    invoke(&mut sc, CAROL, 1, w(KEY_ALICE_7), vector[], 3);
    let events = event::events_by_type<PivotEvent>();
    assert!(events.length() == 1);
    let (program, topic, data) = events[0].event_parts();
    assert!(program == 1);
    assert!(topic == 0x74d6076b8c59cd26802398c83dd9ebb738c5cbca1c49d7db99eea45bc2b2a46e);
    assert!(data == vector[BOB.to_u256(), 30]);
    let effects = sc.next_tx(BOB);
    // l'événement du programme et celui de fin d'appel
    assert!(effects.num_user_events() == 2);
    // le bénéficiaire a reçu une vraie pièce
    let paid = sc.take_from_address<Coin<SUI>>(BOB);
    assert!(paid.value() == 30);
    ts::return_to_address(BOB, paid);
    {
        let host = sc.take_shared<Host>();
        assert!(host.native_balance(1) == 0);
        assert!(host.treasury_value() == 6 && host.fees_accrued() == 6);
        // l'enregistrement est effacé : plus aucun mot
        assert!(host.peek(1, 0, true, KEY_ALICE_7, 0) == 0 && host.peek(1, 0, true, KEY_ALICE_7, 3) == 0);
        ts::return_shared(host);
    };
    // l'exploitant retire les commissions
    sc.next_tx(OWNER);
    {
        let mut host = sc.take_shared<Host>();
        host.withdraw_fees(OWNER, sc.ctx());
        assert!(host.treasury_value() == 0 && host.fees_accrued() == 0);
        ts::return_shared(host);
    };
    sc.next_tx(OWNER);
    let fees = sc.take_from_address<Coin<SUI>>(OWNER);
    assert!(fees.value() == 6);
    ts::return_to_address(OWNER, fees);
    sc.end();
}

#[test, expected_failure(abort_code = 0x664c6fdd, location = pivot_host::pivot_host)]
fun point_d_entree_non_traduit_arrete_avec_not_ported() {
    let mut sc = start(0, ESCROW);
    invoke(&mut sc, ALICE, 2, vector[], vector[], 0);
    abort
}

#[test, expected_failure(abort_code = 0x085de625, location = pivot_host::pivot_host)]
fun liberation_avant_l_echeance_arrete_avec_too_early() {
    let mut sc = start(0, ESCROW);
    create_escrow(&mut sc, 30);
    at(&mut sc, CAROL, 999);
    invoke(&mut sc, CAROL, 1, w(KEY_ALICE_7), vector[], 0);
    abort
}

#[test, expected_failure(abort_code = 0x23369fa6, location = pivot_host::pivot_host)]
fun creation_en_double_arrete_avec_already_exists() {
    let mut sc = start(0, ESCROW);
    create_escrow(&mut sc, 30);
    create_escrow(&mut sc, 10);
    abort
}

#[test, expected_failure(abort_code = 0x6604042a, location = pivot_host::pivot_host)]
fun paiement_sous_la_commission_arrete_avec_fee_required() {
    let mut sc = start(3, ESCROW);
    create_escrow(&mut sc, 2);
    abort
}

#[test, expected_failure(abort_code = 0x1574f9f3, location = pivot_host::pivot_host)]
fun montant_joint_a_une_entree_non_payante_arrete_avec_not_payable() {
    let mut sc = start(0, ESCROW);
    invoke(&mut sc, CAROL, 1, w(KEY_ALICE_7), vector[], 1);
    abort
}

#[test, expected_failure(abort_code = 0x30cd7471, location = pivot_host::pivot_host)]
fun seul_l_exploitant_retire_les_commissions() {
    let mut sc = start(3, ESCROW);
    sc.next_tx(ALICE);
    let mut host = sc.take_shared<Host>();
    host.withdraw_fees(ALICE, sc.ctx());
    abort
}

#[test, expected_failure(abort_code = 0xcd4e6167, location = pivot_host::pivot_host)]
fun commission_plafonnee() {
    let mut sc = ts::begin(OWNER);
    ph::create(10_000_001, sc.ctx());
    abort
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
fun programme_mal_forme_refuse() {
    let mut sc = start(0, ESCROW);
    let mut host = sc.take_shared<Host>();
    host.deploy(x"50563209", sc.ctx());
    abort
}

#[test]
fun depot_par_morceaux() {
    let mut sc = start(0, COUNCIL);
    let program = ESCROW;
    let mut at = 0;
    while (at < program.length()) {
        sc.next_tx(ALICE);
        let mut host = sc.take_shared<Host>();
        let mut part = vector[];
        let mut i = 0;
        while (i < 100 && at + i < program.length()) {
            part.push_back(program[at + i]);
            i = i + 1;
        };
        host.stage(part, sc.ctx());
        ts::return_shared(host);
        at = at + 100;
    };
    sc.next_tx(ALICE);
    let mut host = sc.take_shared<Host>();
    assert!(host.deploy_staged(sc.ctx()) == 2);
    // le programme déposé par morceaux s'exécute : un point d'entrée inconnu est refusé, pas le programme
    assert!(host.program_address(2) != host.program_address(1));
    let payment = sui(&mut sc, 30);
    host.invoke(2, 0, words(vector[BOB.to_u256(), 7, 1000]), vector[], payment, clock::borrow(), sc.ctx());
    assert!(host.native_balance(2) == 30 && host.native_balance(1) == 0);
    ts::return_shared(host);
    sc.end();
}

// ───────────────────────────── jetons

fun with_token(sc: &mut Scenario, from: address, entry: u64, args: vector<u8>, purse: &mut Coin<HOST_TESTS>): u256 {
    sc.next_tx(from);
    let mut host = sc.take_shared<Host>();
    let payment = sui(sc, 0);
    let r = host.invoke_with(1, entry, args, vector[], payment, purse, clock::borrow(), sc.ctx());
    ts::return_shared(host);
    r
}

#[test]
fun jetons_par_les_vraies_entrees() {
    let mut sc = start(0, VAULT);
    let token = ph::token_word<HOST_TESTS>();
    let mut purse = coin::mint_for_testing<HOST_TESTS>(500, sc.ctx());
    // dépôt : 200 passent de la pièce de l'appelant à la réserve de l'hôte, au compte du programme
    with_token(&mut sc, ALICE, 0, words(vector[token, 200]), &mut purse);
    assert!(purse.value() == 300);
    sc.next_tx(ALICE);
    {
        let host = sc.take_shared<Host>();
        assert!(host.vault_value<HOST_TESTS>() == 200 && host.token_balance(1, token) == 200);
        ts::return_shared(host);
    };
    // le solde du programme se lit (0x67), par son adresse
    sc.next_tx(CAROL);
    let this = {
        let host = sc.take_shared<Host>();
        let a = host.program_address(1);
        ts::return_shared(host);
        a
    };
    assert!(with_token(&mut sc, CAROL, 5, words(vector[token, this]), &mut purse) == 200);
    // retrait : une vraie pièce de 150 part vers l'appelant
    with_token(&mut sc, ALICE, 1, words(vector[token, 150]), &mut purse);
    sc.next_tx(ALICE);
    let back = sc.take_from_address<Coin<HOST_TESTS>>(ALICE);
    assert!(back.value() == 150 && purse.value() == 300);
    ts::return_to_address(ALICE, back);
    {
        let host = sc.take_shared<Host>();
        assert!(host.vault_value<HOST_TESTS>() == 50 && host.token_balance(1, token) == 50);
        ts::return_shared(host);
    };
    // les décimales de la monnaie native : 18, comme partout
    assert!(invoke(&mut sc, CAROL, 8, vector[], vector[], 0) == 18);
    purse.burn_for_testing();
    sc.end();
}

#[test, expected_failure(abort_code = 0xf4d678b8, location = pivot_host::pivot_host)]
fun depot_au_dela_de_la_piece_presentee_arrete_avec_insufficient_balance() {
    let mut sc = start(0, VAULT);
    let mut purse = coin::mint_for_testing<HOST_TESTS>(20, sc.ctx());
    with_token(&mut sc, ALICE, 0, words(vector[ph::token_word<HOST_TESTS>(), 21]), &mut purse);
    abort
}

#[test, expected_failure(abort_code = 0x48142e3c, location = pivot_host::pivot_host)]
fun jeton_sans_piece_jointe_arrete_avec_token_not_attached() {
    let mut sc = start(0, VAULT);
    invoke(&mut sc, ALICE, 0, words(vector[ph::token_word<HOST_TESTS>(), 1]), vector[], 0);
    abort
}

#[test, expected_failure(abort_code = 0x48142e3c, location = pivot_host::pivot_host)]
fun autre_jeton_que_celui_joint_arrete_avec_token_not_attached() {
    let mut sc = start(0, VAULT);
    let mut purse = coin::mint_for_testing<HOST_TESTS>(20, sc.ctx());
    // le programme demande le jeton « SUI », l'appel joint HOST_TESTS
    with_token(&mut sc, ALICE, 0, words(vector[ph::token_word<SUI>(), 1]), &mut purse);
    abort
}

#[test, expected_failure(abort_code = 0x664c6fdd, location = pivot_host::pivot_host)]
fun solde_en_jetons_d_un_compte_arrete_avec_not_ported() {
    let mut sc = start(0, VAULT);
    let mut purse = coin::mint_for_testing<HOST_TESTS>(20, sc.ctx());
    with_token(&mut sc, ALICE, 5, words(vector[ph::token_word<HOST_TESTS>(), ALICE.to_u256()]), &mut purse);
    abort
}

#[test]
#[allow(deprecated_usage)]
fun decimales_inscrites_depuis_les_metadonnees() {
    let mut sc = start(0, DECIMALS);
    let (cap, metadata) = coin::create_currency(sui::test_utils::create_one_time_witness<HOST_TESTS>(), 6, b"HT", b"jeton d'essai", b"", option::none(), sc.ctx());
    sc.next_tx(ALICE);
    let mut host = sc.take_shared<Host>();
    host.register_token(&metadata);
    ts::return_shared(host);
    assert!(invoke(&mut sc, ALICE, 0, w(ph::token_word<HOST_TESTS>()), vector[], 0) == 6);
    transfer::public_freeze_object(metadata);
    transfer::public_transfer(cap, OWNER);
    sc.end();
}

#[test, expected_failure(abort_code = 0x27f5ce6b, location = pivot_host::pivot_host)]
fun decimales_d_un_jeton_non_inscrit_arrete_avec_unknown_address() {
    let mut sc = start(0, DECIMALS);
    invoke(&mut sc, ALICE, 0, w(ph::token_word<HOST_TESTS>()), vector[], 0);
    abort
}

// ───────────────────────────── cosignataires

fun approve(sc: &mut Scenario, signer: address, caller: address, entry: u64, args: vector<u8>, attached: u64) {
    sc.next_tx(signer);
    let mut host = sc.take_shared<Host>();
    let digest = host.cosign_digest(1, entry, &args, caller, attached);
    host.approve(digest, sc.ctx());
    ts::return_shared(host);
}

#[test]
fun cosignataire_par_accord_prealable() {
    let mut sc = start(0, COUNCIL);
    let args = w(BOB.to_u256());
    // sans accord, bob n'a pas signé
    assert!(invoke(&mut sc, ALICE, 2, args, vector[], 0) == 0);
    approve(&mut sc, BOB, ALICE, 2, args, 0);
    assert!(invoke(&mut sc, ALICE, 2, args, vector[BOB], 0) == 1);
    // un nouvel accord reste valable tant qu'aucun appel ne le cite, même si d'autres appels passent entre-temps
    approve(&mut sc, BOB, ALICE, 2, args, 0);
    assert!(invoke(&mut sc, ALICE, 2, w(ALICE.to_u256()), vector[], 0) == 1);
    assert!(invoke(&mut sc, ALICE, 2, args, vector[BOB], 0) == 1);
    sc.end();
}

#[test, expected_failure(abort_code = 0x5cd5d233, location = pivot_host::pivot_host)]
fun cosignataire_sans_accord_arrete_avec_bad_signature() {
    let mut sc = start(0, COUNCIL);
    invoke(&mut sc, ALICE, 2, w(BOB.to_u256()), vector[BOB], 0);
    abort
}

#[test, expected_failure(abort_code = 0x5cd5d233, location = pivot_host::pivot_host)]
fun un_accord_ne_sert_qu_une_fois() {
    let mut sc = start(0, COUNCIL);
    let args = w(BOB.to_u256());
    approve(&mut sc, BOB, ALICE, 2, args, 0);
    assert!(invoke(&mut sc, ALICE, 2, args, vector[BOB], 0) == 1);
    invoke(&mut sc, ALICE, 2, args, vector[BOB], 0);
    abort
}

#[test, expected_failure(abort_code = 0x5cd5d233, location = pivot_host::pivot_host)]
fun un_accord_ne_vaut_pas_pour_un_autre_appelant() {
    let mut sc = start(0, COUNCIL);
    let args = w(BOB.to_u256());
    approve(&mut sc, BOB, ALICE, 2, args, 0);
    invoke(&mut sc, CAROL, 2, args, vector[BOB], 0);
    abort
}

#[test, expected_failure(abort_code = 0x5cd5d233, location = pivot_host::pivot_host)]
fun un_accord_ne_vaut_pas_pour_d_autres_arguments() {
    let mut sc = start(0, COUNCIL);
    approve(&mut sc, BOB, ALICE, 2, w(BOB.to_u256()), 0);
    invoke(&mut sc, ALICE, 2, w(CAROL.to_u256()), vector[BOB], 0);
    abort
}

#[test, expected_failure(abort_code = 0x5cd5d233, location = pivot_host::pivot_host)]
fun un_accord_retire_ne_vaut_plus() {
    let mut sc = start(0, COUNCIL);
    let args = w(BOB.to_u256());
    approve(&mut sc, BOB, ALICE, 2, args, 0);
    sc.next_tx(BOB);
    let mut host = sc.take_shared<Host>();
    let digest = host.cosign_digest(1, 2, &args, ALICE, 0);
    host.revoke(digest, sc.ctx());
    ts::return_shared(host);
    invoke(&mut sc, ALICE, 2, args, vector[BOB], 0);
    abort
}

// ───────────────────────────── code d'octets écrit à la main (hostile ou mal formé)

/// Programme d'un seul point d'entrée sans argument, dont le code est `body`.
fun handmade(body: vector<u8>): vector<u8> {
    let mut program = x"50563101000a00000000";
    program.append(body);
    program
}

/// Dépose le séquestre (programme 1, qui reçoit 30) puis le programme écrit à la main (programme 2).
fun beside_escrow(body: vector<u8>): Scenario {
    let mut sc = start(0, ESCROW);
    create_escrow(&mut sc, 30);
    sc.next_tx(CAROL);
    let mut host = sc.take_shared<Host>();
    assert!(host.deploy(handmade(body), sc.ctx()) == 2);
    ts::return_shared(host);
    sc
}

fun invoke2(sc: &mut Scenario) {
    sc.next_tx(CAROL);
    let mut host = sc.take_shared<Host>();
    let payment = sui(sc, 0);
    host.invoke(2, 0, vector[], vector[], payment, clock::borrow(), sc.ctx());
    ts::return_shared(host);
}

#[test, expected_failure(abort_code = 0xf4d678b8, location = pivot_host::pivot_host)]
/// Un programme qui écrit à la main à l'emplacement où l'hôte tient SON solde natif n'écrit que dans
/// son propre espace : il ne se crée pas d'argent, et le paiement qui suit est refusé.
fun un_programme_ne_peut_pas_ecrire_dans_les_comptes_de_l_hote() {
    // PUSH32 1000 ; PUSH32 emplacement du solde du programme 2 ; SSTORE ; SELF ; CALLER ; PUSH1 30 ; NATIVE ; RET0
    let mut body = x"01";
    body.append(w(1000));
    body.push_back(0x01);
    body.append(w(ph::native_slot_for_testing(2)));
    body.append(x"241312021e6045");
    let mut sc = beside_escrow(body);
    invoke2(&mut sc);
    abort
}

#[test]
/// … et l'écriture elle-même est sans effet sur les comptes : l'hôte doit toujours 30 au séquestre, 0 à l'autre.
fun ecriture_a_la_main_sans_effet_sur_les_comptes() {
    let mut body = x"01";
    body.append(w(1000));
    body.push_back(0x01);
    body.append(w(ph::native_slot_for_testing(1)));
    body.append(x"2445");
    let mut sc = beside_escrow(body);
    invoke2(&mut sc);
    sc.next_tx(CAROL);
    let host = sc.take_shared<Host>();
    assert!(host.native_balance(1) == 30 && host.native_balance(2) == 0 && host.treasury_value() == 30);
    // le séquestre du programme 1 est intact
    assert!(host.peek(1, 0, true, KEY_ALICE_7, 3) == 30);
    ts::return_shared(host);
    sc.end();
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
fun pile_vide_arrete_avec_bad_program() {
    let mut sc = beside_escrow(x"1645");
    invoke2(&mut sc);
    abort
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
fun instruction_tronquee_arrete_avec_bad_program() {
    let mut sc = beside_escrow(x"01ffff");
    invoke2(&mut sc);
    abort
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
fun opcode_inconnu_arrete_avec_bad_program() {
    let mut sc = beside_escrow(x"99");
    invoke2(&mut sc);
    abort
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
fun saut_hors_du_code_arrete_avec_bad_program() {
    let mut sc = beside_escrow(x"40ffff");
    invoke2(&mut sc);
    abort
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
fun variable_hors_bornes_arrete_avec_bad_program() {
    let mut sc = beside_escrow(x"100745");
    invoke2(&mut sc);
    abort
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
/// Une boucle qui empile sans fin est arrêtée à 64 mots.
fun pile_sans_fin_arrete_avec_bad_program() {
    let mut sc = beside_escrow(x"020140000a");
    invoke2(&mut sc);
    abort
}

#[test, expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)]
fun hachage_de_plus_de_mots_que_la_pile_arrete_avec_bad_program() {
    let mut sc = beside_escrow(x"02011909");
    invoke2(&mut sc);
    abort
}
