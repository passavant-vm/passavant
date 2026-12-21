// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
#[test_only]
/// Banc d'essai de l'interpréteur Aptos : de quoi rejouer un scénario entier dans UN test Move
/// (monde de départ, appels qui n'interrompent pas, lectures, soldes) en écrivant ce qui est observé
/// sur la sortie (`std::debug::print`), une ligne par fait. Le test lui-même est écrit par
/// src/run-aptos.ts, qui relit ces lignes :
///
///   D|numéro|adresse                 programme déposé
///   C|étape|réussite|code|mot        appel (code : sélecteur de l'erreur)
///   E|étape|programme|topic|mots     événement (mots séparés par des virgules)
///   T|mot|octets                     texte long rangé pendant l'appel
///   R|étape|décalage|mot             mot d'état lu
///   B|étape|actif|soldes             soldes des comptes puis du programme (actif 0 : APT)
///   V|étape|actif|coffre|dû          ce que le coffre détient et ce que l'hôte doit (programmes, commissions)
///   F|commissions perçues
module pivot_host::pivot_trace {
    use std::debug;
    use std::option;
    use std::string::{Self, String};
    use aptos_std::string_utils;
    use aptos_framework::account;
    use aptos_framework::aptos_coin;
    use aptos_framework::fungible_asset::Metadata;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use pivot_host::pivot_host as host;

    /// Compte qui crée les jetons de test (leur adresse en découle : sha3-256(créateur ‖ nom ‖ 0xFE)).
    const TOKEN_CREATOR: address = @0x70c;

    fun say(s: String) {
        debug::print(&s);
    }

    fun num<T>(v: &T): String {
        string_utils::to_string(v)
    }

    fun line(parts: vector<String>): String {
        let out = string::utf8(b"");
        let i = 0;
        let n = parts.length();
        while (i < n) {
            if (i != 0) out.append_utf8(b"|");
            out.append(parts[i]);
            i += 1;
        };
        out
    }

    fun list(words: &vector<u256>): String {
        let out = string::utf8(b"");
        let i = 0;
        let n = words.length();
        while (i < n) {
            if (i != 0) out.append_utf8(b",");
            out.append(num(words.borrow(i)));
            i += 1;
        };
        out
    }

    /// Horloge à 1 seconde, APT créé, hôte publié sous `@pivot_host` avec cette commission par appel.
    public fun setup(fee: u64) {
        let framework = account::create_signer_for_test(@aptos_framework);
        timestamp::set_time_has_started_for_testing(&framework);
        timestamp::update_global_time_for_test_secs(1);
        aptos_coin::ensure_initialized_with_apt_fa_metadata_for_test();
        let deployer = account::create_signer_for_test(@pivot_host);
        host::init_for_test(&deployer);
        if (fee != 0) host::set_fee(&deployer, fee);
    }

    /// Heure du bloc, en secondes (ne peut qu'avancer).
    public fun at(seconds: u64) {
        if (timestamp::now_seconds() != seconds) timestamp::update_global_time_for_test_secs(seconds);
    }

    /// Donne de l'APT à un compte (création de monnaie pour le scénario).
    public fun fund(who: address, amount: u64) {
        if (amount != 0) primary_fungible_store::deposit(who, aptos_coin::mint_apt_fa_for_test(amount));
    }

    /// Crée un actif fongible de test et le distribue ; son adresse doit être celle attendue.
    public fun token(name: vector<u8>, expected: address, holders: vector<address>, amounts: vector<u64>) {
        let creator = account::create_signer_for_test(TOKEN_CREATOR);
        let cref = object::create_named_object(&creator, name);
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&cref, option::none(), string::utf8(name), string::utf8(b"T"), 0, string::utf8(b""), string::utf8(b""));
        assert!(object::address_from_constructor_ref(&cref) == expected, 1);
        let mint = aptos_framework::fungible_asset::generate_mint_ref(&cref);
        while (!holders.is_empty()) primary_fungible_store::mint(&mint, holders.pop_back(), amounts.pop_back());
    }

    public fun deploy(code: vector<u8>) {
        let deployer = account::create_signer_for_test(@pivot_host);
        let id = host::deploy_program(&deployer, code);
        say(line(vector[string::utf8(b"D"), num(&id), num(&host::program_address(id))]));
    }

    /// Un appel ; `step` est le rang de l'étape dans le scénario.
    public fun call(step: u64, from: address, cosigners: vector<address>, id: u64, entry: u64, attached: u64, args: vector<u8>) {
        let caller = account::create_signer_for_test(from);
        let o = host::try_call(&caller, cosigners, id, entry, attached, args);
        let texts = host::outcome_texts(&o);
        while (!texts.is_empty()) {
            let w = texts.pop_back();
            say(line(vector[string::utf8(b"T"), num(&w), num(&host::text_bytes(w))]));
        };
        let i = 0;
        let n = host::outcome_events(&o);
        while (i < n) {
            let (program, topic, words) = host::outcome_event(&o, i);
            say(line(vector[string::utf8(b"E"), num(&step), num(&program), num(&topic), list(&words)]));
            i += 1;
        };
        say(line(vector[string::utf8(b"C"), num(&step), num(&host::outcome_ok(&o)), num(&host::outcome_code(&o)), num(&host::outcome_result(&o))]));
    }

    /// Mot d'état d'un programme.
    public fun peek(step: u64, id: u64, state: u64, keyed: bool, key: u256, offset: u256) {
        say(line(vector[string::utf8(b"R"), num(&step), num(&offset), num(&host::peek(id, state, keyed, key, offset))]));
    }

    /// Soldes après une étape : APT puis chaque jeton, pour chaque compte puis pour le programme `id` ;
    /// et, pour vérifier que l'hôte est solvable, ce que le coffre détient face à ce qu'il doit.
    public fun balances(step: u64, id: u64, accounts: vector<address>, tokens: vector<address>) {
        let apt = object::address_to_object<Metadata>(@aptos_fungible_asset);
        let vault = host::vault_address();
        let programs = host::program_count();
        let out = vector[];
        let i = 0;
        while (i < accounts.length()) {
            out.push_back((primary_fungible_store::balance(accounts[i], apt) as u256));
            i += 1;
        };
        out.push_back(host::native_balance(id));
        say(line(vector[string::utf8(b"B"), num(&step), string::utf8(b"0"), list(&out)]));
        let owed = (host::fees_accrued() as u256);
        let p = 1;
        while (p <= programs) {
            owed += host::native_balance(p);
            p += 1;
        };
        say(line(vector[string::utf8(b"V"), num(&step), string::utf8(b"0"), num(&primary_fungible_store::balance(vault, apt)), num(&owed)]));
        let k = 0;
        while (k < tokens.length()) {
            let meta = object::address_to_object<Metadata>(tokens[k]);
            out = vector[];
            i = 0;
            while (i < accounts.length()) {
                out.push_back((primary_fungible_store::balance(accounts[i], meta) as u256));
                i += 1;
            };
            out.push_back(host::token_balance(id, tokens[k]));
            let asset = k + 1;
            say(line(vector[string::utf8(b"B"), num(&step), num(&asset), list(&out)]));
            owed = 0;
            p = 1;
            while (p <= programs) {
                owed += host::token_balance(p, tokens[k]);
                p += 1;
            };
            say(line(vector[string::utf8(b"V"), num(&step), num(&asset), num(&primary_fungible_store::balance(vault, meta)), num(&owed)]));
            k += 1;
        }
    }

    /// Commissions perçues par l'hôte.
    public fun fees() {
        say(line(vector[string::utf8(b"F"), num(&host::fees_accrued())]));
    }
}
