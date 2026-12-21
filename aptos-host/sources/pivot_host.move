// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
/// PivotHost — interpréteur du format pivot pour Aptos (Move).
///
/// Un contrat pivot est compilé hors chaîne en un petit programme (src/bytecode.ts, format PV1),
/// déposé ici une fois (`deploy`), puis exécuté tel quel (`call`). C'est le même programme, octet
/// pour octet, que celui donné aux autres interpréteurs (contracts/PivotHostBase.sol sert de
/// description de chaque instruction). Chaque appel réussi paie une commission fixe à l'exploitant.
///
/// Ce qui est propre à Aptos :
/// - mots de 256 bits : `u256`. Move interrompt la transaction au moindre dépassement ; toute
///   l'arithmétique est donc faite ici sans jamais dépasser, et rend l'erreur que la machine de
///   référence attend (sélecteur de 4 octets) ;
/// - échec : un appel qui échoue interrompt la transaction avec pour code le sélecteur de l'erreur
///   (4 premiers octets de keccak("Nom()"), lus comme un entier) ; Aptos annule alors tout ;
/// - adresses : 32 octets, donc un mot entier (l'instruction 0x37 ne masque rien). L'appelant est
///   `signer::address_of`. L'adresse d'un programme est keccak("pivot-program" ‖ hôte ‖ numéro) :
///   personne n'en a la clé ;
/// - état : des `Table` dans la ressource `Host` rangée sous le compte qui publie le module ; chaque
///   mot d'état est une entrée de table dont la clé est (numéro du programme, emplacement). L'emplacement
///   est keccak(programme, état, clé), comme sur EVM, mais c'est le numéro du programme EN COURS qui
///   cloisonne : un programme écrit à la main qui empile l'emplacement d'un autre reste dans son espace.
///   Textes, comptes d'APT et de jetons, registres et commissions sont d'autres tables : aucun emplacement
///   fourni par un programme n'y mène ;
/// - monnaie native : l'APT est l'actif fongible d'adresse 0xa. Le montant joint (`attached`) et la
///   commission sont prélevés chez le signataire et gardés par un compte-ressource (`vault`) dont
///   seul ce module peut signer ; chaque programme a sa comptabilité et ne dépense que ce qu'il détient ;
/// - jetons : les actifs fongibles d'Aptos (`fungible_asset`), désignés par l'adresse de leur objet
///   `Metadata` — un mot. Prélevés seulement chez le SIGNATAIRE de la transaction, jamais chez un
///   tiers ni chez un cosignataire. Les anciens `Coin<T>` sans actif fongible associé demandent un
///   paramètre de type et ne sont pas atteignables : une adresse qui n'est pas un actif fongible
///   donne `UnknownAddress`. ATTENTION : signer un appel donne au programme appelé le droit de
///   prélever chez le signataire n'importe quel montant de n'importe quel actif fongible (il n'y a
///   pas d'« allowance » sur Aptos) — comme pour toute fonction Move qui reçoit un `&signer` ;
/// - plusieurs signataires : transaction multi-agents native d'Aptos (`call_2` … `call_5`). Chaque
///   cosignataire signe la transaction entière (appel, arguments, numéro de séquence) : son accord
///   ne vaut que pour cet appel-là, une fois. Les cosignatures jointes aux arguments (0xFF, pour les
///   chaînes sans signatures multiples) sont refusées (`BadArguments`) ;
/// - mouvements réels d'actifs : décidés pendant l'exécution, faits à la fin si l'appel réussit
///   (prélèvements chez le signataire et paiements par le coffre, dans l'ordre). Pendant l'exécution
///   les soldes lus en tiennent compte. Ainsi l'exécution elle-même ne touche que les tables, et la
///   même fonction sert en test à rejouer un scénario entier sans interrompre (`try_call`).
///
/// NON AUDITÉ. Ne pas y déposer de valeur réelle. Celui qui publie le module peut le remplacer tant
/// que la politique de mise à jour du paquet le permet.
module pivot_host::pivot_host {
    use std::bcs;
    use std::hash;
    use std::signer;
    use aptos_std::aptos_hash;
    use aptos_std::from_bcs;
    use aptos_std::table::{Self, Table};
    use aptos_framework::account::{Self, SignerCapability};
    use aptos_framework::event;
    use aptos_framework::fungible_asset::{Self, Metadata};
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;

    // erreurs de la machine de référence (mêmes noms que src/vm.ts) : code = sélecteur
    const E_NOT_PORTED: u64 = 0x664c6fdd; // NotPorted
    const E_NOT_PAYABLE: u64 = 0x1574f9f3; // NotPayable
    const E_RECORD_MISSING: u64 = 0x17d4863c; // RecordMissing
    const E_DIVISION_BY_ZERO: u64 = 0x23d359a3; // DivisionByZero
    const E_INCORRECT_NATIVE_AMOUNT: u64 = 0x5bf94aa4; // IncorrectNativeAmount
    const E_MISSING_AUTHORIZATION: u64 = 0x8deff50f; // MissingAuthorization
    const E_INSUFFICIENT_BALANCE: u64 = 0xf4d678b8; // InsufficientBalance
    // erreurs de l'hôte
    const E_BAD_PROGRAM: u64 = 0x763c9dd0; // BadProgram
    const E_UNKNOWN_PROGRAM: u64 = 0x821a62f5; // UnknownProgram
    const E_UNKNOWN_ENTRY: u64 = 0x363e9abc; // UnknownEntry
    const E_BAD_ARGUMENTS: u64 = 0x1739bb9a; // BadArguments
    const E_FEE_TOO_HIGH: u64 = 0xcd4e6167; // FeeTooHigh
    const E_NOT_OWNER: u64 = 0x30cd7471; // NotOwner
    const E_CALL_TOO_DEEP: u64 = 0xfee74968; // CallTooDeep
    const E_TEXT_TOO_LONG: u64 = 0xd88051b5; // TextTooLong
    const E_INDEX_OUT_OF_BOUNDS: u64 = 0x4e23d035; // IndexOutOfBounds
    const E_UNKNOWN_ADDRESS: u64 = 0x27f5ce6b; // UnknownAddress

    const MAX: u256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;
    const SIGN: u256 = 0x8000000000000000000000000000000000000000000000000000000000000000;
    const U64_MAX: u256 = 0xffffffffffffffff;

    /// Plafond de la commission par appel (0,01 APT) : l'exploitant ne peut pas la monter au-delà.
    const MAX_FEE: u64 = 1000000;
    /// Profondeur maximale des appels entre programmes, et des sous-programmes.
    const MAX_DEPTH: u64 = 8;
    const MAX_SUBCALLS: u64 = 16;
    const MAX_TEXT: u64 = 1024;
    const MAX_PROGRAM: u64 = 65535;

    const UNDO_STORE: u8 = 0;
    const UNDO_NATIVE: u8 = 1;
    const UNDO_TOKEN: u8 = 2;
    const UNDO_TEXT: u8 = 3;

    /// Clé d'un mot d'état : le programme auquel il appartient, et l'emplacement dans son espace.
    struct Cell has copy, drop, store {
        id: u64,
        slot: u256,
    }

    struct TokenKey has copy, drop, store {
        id: u64,
        token: u256,
    }

    struct Host has key {
        owner: address,
        /// commission par appel, en octas d'APT
        fee: u64,
        /// commissions perçues, pas encore retirées
        fees_accrued: u64,
        program_count: u64,
        /// compte-ressource qui garde l'APT et les jetons des programmes
        vault: address,
        vault_cap: SignerCapability,
        /// octets de chaque programme (immuables)
        programs: Table<u64, vector<u8>>,
        /// mot d'adresse d'un programme → son numéro
        program_of: Table<u256, u64>,
        /// APT détenu par chaque programme
        apt_of: Table<u64, u256>,
        /// jetons détenus par chaque programme
        tokens: Table<TokenKey, u256>,
        /// état de tous les programmes : un mot par entrée (absent = 0)
        store: Table<Cell, u256>,
        /// textes longs (plus de 31 octets), par leur mot ; communs à tous les programmes
        texts: Table<u256, vector<u8>>,
    }

    #[event]
    /// Événement d'un programme : `topic` est l'empreinte de sa signature (comme le topic0 d'EVM).
    struct PivotEvent has copy, drop, store {
        program: u64,
        topic: u256,
        words: vector<u256>,
    }

    #[event]
    struct ProgramDeployed has drop, store {
        id: u64,
        deployer: address,
        program_address: address,
    }

    #[event]
    /// Mot renvoyé par un appel réussi (une fonction `entry` ne renvoie rien à l'appelant hors chaîne).
    struct Returned has drop, store {
        program: u64,
        entry: u64,
        value: u256,
    }

    #[event]
    struct FeeChanged has drop, store {
        fee: u64,
    }

    /// Mouvement réel d'un actif fongible, fait à la fin d'un appel réussi.
    struct Movement has copy, drop {
        token: address,
        /// vrai : prélevé chez le signataire ; faux : payé par le coffre
        from_caller: bool,
        to: address,
        amount: u64,
    }

    /// Ce que les mouvements en attente changent au solde d'un compte (pour les soldes lus pendant l'appel).
    struct Delta has copy, drop {
        token: u256,
        who: u256,
        plus: u256,
        minus: u256,
    }

    struct Undo has copy, drop {
        kind: u8,
        id: u64,
        key: u256,
        old: u256,
    }

    /// Un appel de transaction en cours (commun au programme appelé et à ceux qu'il appelle).
    struct Vm has drop {
        failed: bool,
        code: u64,
        now: u256,
        undo: vector<Undo>,
        events: vector<PivotEvent>,
        moves: vector<Movement>,
        deltas: vector<Delta>,
        texts: vector<u256>,
    }

    struct Frame has drop {
        id: u64,
        /// adresse du programme en cours
        me: u256,
        /// qui l'appelle : un compte, ou le programme appelant
        caller: u256,
        attached: u256,
        depth: u64,
        pc: u64,
        stack: vector<u256>,
        locals: vector<u256>,
        /// listes passées en arguments, bout à bout ; l'argument vaut (début << 16) | longueur
        lists: vector<u256>,
        /// comptes qui ont cosigné l'appel (en plus de l'appelant)
        cosigners: vector<u256>,
        /// sous-programmes en cours : adresses de retour, variables mises de côté
        rets: vector<u64>,
        saved: vector<vector<u256>>,
    }

    /// Résultat d'un appel : réussite, sélecteur de l'erreur, mot renvoyé, événements, textes longs rangés.
    struct Outcome has drop {
        ok: bool,
        code: u64,
        result: u256,
        events: vector<PivotEvent>,
        texts: vector<u256>,
    }

    // ───────────────────────────── mise en place, exploitant

    fun init_module(deployer: &signer) {
        let (vault_signer, vault_cap) = account::create_resource_account(deployer, b"pivot-host-vault");
        move_to(
            deployer,
            Host {
                owner: signer::address_of(deployer),
                fee: 0,
                fees_accrued: 0,
                program_count: 0,
                vault: signer::address_of(&vault_signer),
                vault_cap,
                programs: table::new(),
                program_of: table::new(),
                apt_of: table::new(),
                tokens: table::new(),
                store: table::new(),
                texts: table::new(),
            }
        );
    }

    public entry fun set_fee(owner: &signer, fee: u64) acquires Host {
        let h = borrow_global_mut<Host>(@pivot_host);
        assert!(signer::address_of(owner) == h.owner, E_NOT_OWNER);
        assert!(fee <= MAX_FEE, E_FEE_TOO_HIGH);
        h.fee = fee;
        event::emit(FeeChanged { fee });
    }

    public entry fun withdraw_fees(owner: &signer, to: address) acquires Host {
        let h = borrow_global_mut<Host>(@pivot_host);
        assert!(signer::address_of(owner) == h.owner, E_NOT_OWNER);
        let amount = h.fees_accrued;
        h.fees_accrued = 0;
        if (amount != 0) {
            let vault = account::create_signer_with_capability(&h.vault_cap);
            primary_fungible_store::transfer(&vault, apt(), to, amount);
        }
    }

    public entry fun transfer_ownership(owner: &signer, new_owner: address) acquires Host {
        let h = borrow_global_mut<Host>(@pivot_host);
        assert!(signer::address_of(owner) == h.owner, E_NOT_OWNER);
        h.owner = new_owner;
    }

    // ───────────────────────────── programmes

    /// Dépose un programme pivot compilé. Il est immuable ; son numéro est dans l'événement `ProgramDeployed`.
    public entry fun deploy(deployer: &signer, program: vector<u8>) acquires Host {
        deploy_program(deployer, program);
    }

    public fun deploy_program(deployer: &signer, program: vector<u8>): u64 acquires Host {
        let n = program.length();
        assert!(n >= 4 && n <= MAX_PROGRAM && program[0] == 0x50 && program[1] == 0x56 && program[2] == 0x31, E_BAD_PROGRAM);
        assert!(4 + (program[3] as u64) * 6 <= n, E_BAD_PROGRAM);
        let h = borrow_global_mut<Host>(@pivot_host);
        let id = h.program_count + 1;
        h.program_count = id;
        h.programs.add(id, program);
        let word = program_word(id);
        h.program_of.add(word, id);
        event::emit(ProgramDeployed { id, deployer: signer::address_of(deployer), program_address: word_addr(word) });
        id
    }

    /// Appelle le point d'entrée `entry` du programme `id`. `args` : un mot de 32 octets par argument,
    /// puis les textes longs et les listes (même forme que sur EVM, voir src/bytecode.ts). `attached` :
    /// montant d'APT (octas) joint à l'appel ; la commission est prélevée en plus.
    public entry fun call(caller: &signer, id: u64, entry: u64, attached: u64, args: vector<u8>) acquires Host {
        finish(execute(caller, vector[], id, entry, attached, args), id, entry);
    }

    /// Avec un cosignataire (transaction multi-agents).
    public entry fun call_2(caller: &signer, s1: &signer, id: u64, entry: u64, attached: u64, args: vector<u8>) acquires Host {
        finish(execute(caller, vector[signer::address_of(s1)], id, entry, attached, args), id, entry);
    }

    public entry fun call_3(caller: &signer, s1: &signer, s2: &signer, id: u64, entry: u64, attached: u64, args: vector<u8>) acquires Host {
        finish(execute(caller, vector[signer::address_of(s1), signer::address_of(s2)], id, entry, attached, args), id, entry);
    }

    public entry fun call_4(caller: &signer, s1: &signer, s2: &signer, s3: &signer, id: u64, entry: u64, attached: u64, args: vector<u8>) acquires Host {
        finish(execute(caller, vector[signer::address_of(s1), signer::address_of(s2), signer::address_of(s3)], id, entry, attached, args), id, entry);
    }

    public entry fun call_5(caller: &signer, s1: &signer, s2: &signer, s3: &signer, s4: &signer, id: u64, entry: u64, attached: u64, args: vector<u8>) acquires Host {
        finish(execute(caller, vector[signer::address_of(s1), signer::address_of(s2), signer::address_of(s3), signer::address_of(s4)], id, entry, attached, args), id, entry);
    }

    /// Le même appel pour un autre module Move : rend le mot renvoyé.
    public fun invoke(caller: &signer, id: u64, entry: u64, attached: u64, args: vector<u8>): u256 acquires Host {
        finish(execute(caller, vector[], id, entry, attached, args), id, entry)
    }

    fun finish(o: Outcome, id: u64, entry: u64): u256 {
        if (!o.ok) abort o.code;
        event::emit(Returned { program: id, entry, value: o.result });
        o.result
    }

    // ───────────────────────────── lectures

    #[view]
    /// Lecture brute de l'état d'un programme.
    public fun peek(id: u64, state: u64, keyed: bool, key: u256, offset: u256): u256 acquires Host {
        let h = borrow_global<Host>(@pivot_host);
        let logical = wadd(slot_of(id, state, keyed, key), offset);
        *h.store.borrow_with_default(Cell { id, slot: logical }, &0)
    }

    #[view]
    public fun native_balance(id: u64): u256 acquires Host {
        *borrow_global<Host>(@pivot_host).apt_of.borrow_with_default(id, &0)
    }

    #[view]
    public fun token_balance(id: u64, token: address): u256 acquires Host {
        *borrow_global<Host>(@pivot_host).tokens.borrow_with_default(TokenKey { id, token: addr_word(token) }, &0)
    }

    #[view]
    /// Adresse d'un programme : ce qu'il voit comme `self`, ce qu'un programme appelé voit comme
    /// appelant, et ce qu'on vise pour l'appeler ou le payer.
    public fun program_address(id: u64): address {
        word_addr(program_word(id))
    }

    #[view]
    public fun program_count(): u64 acquires Host {
        borrow_global<Host>(@pivot_host).program_count
    }

    #[view]
    public fun fee(): u64 acquires Host {
        borrow_global<Host>(@pivot_host).fee
    }

    #[view]
    public fun fees_accrued(): u64 acquires Host {
        borrow_global<Host>(@pivot_host).fees_accrued
    }

    #[view]
    public fun vault_address(): address acquires Host {
        borrow_global<Host>(@pivot_host).vault
    }

    #[view]
    /// Octets d'un texte long, par son mot (vide s'il est inconnu).
    public fun text_bytes(handle: u256): vector<u8> acquires Host {
        let h = borrow_global<Host>(@pivot_host);
        if (h.texts.contains(handle)) *h.texts.borrow(handle) else vector[]
    }

    // ───────────────────────────── mots et octets

    fun be32(w: u256): vector<u8> {
        let b = bcs::to_bytes(&w);
        b.reverse();
        b
    }

    /// 32 octets, poids fort d'abord → mot.
    fun word_of(b: vector<u8>): u256 {
        b.reverse();
        from_bcs::to_u256(b)
    }

    fun addr_word(a: address): u256 {
        word_of(bcs::to_bytes(&a))
    }

    fun word_addr(w: u256): address {
        from_bcs::to_address(be32(w))
    }

    fun program_word(id: u64): u256 {
        let b = b"pivot-program";
        b.append(bcs::to_bytes(&@pivot_host));
        b.append(be32(id as u256));
        word_of(aptos_hash::keccak256(b))
    }

    inline fun u16at(c: &vector<u8>, p: u64): u64 {
        ((c[p] as u64) << 8) | (c[p + 1] as u64)
    }

    inline fun u32at(c: &vector<u8>, p: u64): u64 {
        ((c[p] as u64) << 24) | ((c[p + 1] as u64) << 16) | ((c[p + 2] as u64) << 8) | (c[p + 3] as u64)
    }

    fun wat(c: &vector<u8>, p: u64): u256 {
        let w: u256 = 0;
        let end = p + 32;
        while (p < end) {
            w = (w << 8) | (c[p] as u256);
            p += 1;
        };
        w
    }

    /// keccak-256 des mots mis bout à bout.
    fun keccak_words(ws: &vector<u256>): u256 {
        let b = vector[];
        let i = 0;
        let n = ws.length();
        while (i < n) {
            b.append(be32(ws[i]));
            i += 1;
        };
        word_of(aptos_hash::keccak256(b))
    }

    fun sha_words(ws: &vector<u256>): u256 {
        let b = vector[];
        let i = 0;
        let n = ws.length();
        while (i < n) {
            b.append(be32(ws[i]));
            i += 1;
        };
        word_of(hash::sha2_256(b))
    }

    fun slot_of(id: u64, state: u64, keyed: bool, key: u256): u256 {
        keccak_words(&vector[(id as u256), (state as u256), if (keyed) 1 else 0, key])
    }

    // ───────────────────────────── arithmétique sur 256 bits, sans dépassement Move

    inline fun wadd(l: u256, r: u256): u256 {
        if (l > MAX - r) l - (MAX - r) - 1 else l + r
    }

    inline fun wsub(l: u256, r: u256): u256 {
        if (l >= r) l - r else MAX - (r - l) + 1
    }

    inline fun negate(v: u256): u256 {
        if (v == 0) 0 else MAX - v + 1
    }

    inline fun is_neg(v: u256): bool {
        v >= SIGN
    }

    inline fun abs(v: u256): u256 {
        if (is_neg(v)) negate(v) else v
    }

    inline fun slt(a: u256, b: u256): bool {
        (a ^ SIGN) < (b ^ SIGN)
    }

    fun wrap(v: u256, ty: u64): u256 {
        let bytes = ty & 0x7f;
        if (bytes == 0 || bytes >= 32) return v;
        let bits = ((bytes * 8) as u8);
        let mask = ((1 as u256) << bits) - 1;
        if (ty & 0x80 == 0) return v & mask;
        if ((v >> (bits - 1)) & 1 == 1) v | (MAX ^ mask) else v & mask
    }

    fun cmp(op: u64, signed: bool, l: u256, r: u256): bool {
        if (op == 0) return l == r;
        if (op == 1) return l != r;
        if (signed) {
            l = l ^ SIGN;
            r = r ^ SIGN;
        };
        if (op == 2) return l < r;
        if (op == 3) return l <= r;
        if (op == 4) return l > r;
        l >= r
    }

    fun bit(op: u64, ty: u64, l: u256, r: u256): u256 {
        if (op == 0) return l & r;
        if (op == 1) return l | r;
        if (op == 2) return l ^ r;
        if (op == 3) return wrap(if (r >= 256) 0 else l << (r as u8), ty);
        if (ty & 0x80 != 0) {
            // décalage arithmétique : le signe se propage
            if (r >= 256) return if (is_neg(l)) MAX else 0;
            if (r == 0) return l;
            let v = l >> (r as u8);
            return if (is_neg(l)) v | (MAX << ((256 - r) as u8)) else v
        };
        if (r >= 256) 0 else l >> (r as u8)
    }

    fun pow(b: u256, e: u256): (u256, bool) {
        let r: u256 = 1;
        while (e != 0) {
            if (e & 1 != 0) {
                if (b != 0 && r > MAX / b) return (0, false);
                r = r * b;
            };
            e = e >> 1;
            if (e != 0) {
                if (b != 0 && b > MAX / b) return (0, false);
                b = b * b;
            };
        };
        (r, true)
    }

    /// Arithmétique vérifiée dans les bornes du type d'origine. Le diviseur n'est pas nul (vérifié avant).
    fun arith(op: u64, ty: u64, l: u256, r: u256): (u256, bool) {
        let bits = (ty & 0x7f) * 8;
        if (bits == 0 || bits > 256) bits = 256;
        if (ty & 0x80 == 0) {
            let v;
            if (op == 0) {
                if (l > MAX - r) return (0, false);
                v = l + r;
            } else if (op == 1) {
                if (l < r) return (0, false);
                v = l - r;
            } else if (op == 2) {
                if (l != 0 && r > MAX / l) return (0, false);
                v = l * r;
            } else if (op == 3) {
                v = l / r;
            } else if (op == 4) {
                v = l % r;
            } else {
                let (p, ok) = pow(l, r);
                if (!ok) return (0, false);
                v = p;
            };
            if (bits < 256 && (v >> (bits as u8)) != 0) return (0, false);
            return (v, true)
        };
        // entiers signés, en complément à deux
        let x;
        if (op == 0) {
            x = wadd(l, r);
            // pas de dépassement : ajouter un nombre positif ne fait pas baisser, et inversement
            if ((!is_neg(r)) != !slt(x, l)) return (0, false);
        } else if (op == 1) {
            x = wsub(l, r);
            if ((!is_neg(r)) != !slt(l, x)) return (0, false);
        } else if (op == 2) {
            let ma = abs(l);
            let mb = abs(r);
            if (mb != 0 && ma > MAX / mb) return (0, false);
            let mag = ma * mb;
            if (is_neg(l) != is_neg(r)) {
                if (mag > SIGN) return (0, false);
                x = negate(mag);
            } else {
                if (mag >= SIGN) return (0, false);
                x = mag;
            };
        } else if (op == 3) {
            if (l == SIGN && r == MAX) return (0, false);
            let q = abs(l) / abs(r);
            x = if (is_neg(l) != is_neg(r)) negate(q) else q;
        } else if (op == 4) {
            let m = abs(l) % abs(r);
            x = if (is_neg(l)) negate(m) else m;
        } else {
            return (0, false)
        };
        if (bits < 256) {
            let lim = (1 as u256) << ((bits - 1) as u8);
            if (slt(x, negate(lim)) || !slt(x, lim)) return (0, false);
        };
        (x, true)
    }

    // ───────────────────────────── état, avec de quoi tout défaire

    inline fun fail(vm: &mut Vm, code: u64) {
        if (!vm.failed) {
            vm.failed = true;
            vm.code = code;
        }
    }

    // Tout accès à l'état passe par ces trois fonctions, toujours avec le numéro du programme en cours.

    fun raw_store(h: &mut Host, id: u64, slot: u256, v: u256) {
        let cell = Cell { id, slot };
        if (v == 0) {
            if (h.store.contains(cell)) {
                h.store.remove(cell);
            }
        } else h.store.upsert(cell, v);
    }

    inline fun sload(h: &Host, id: u64, slot: u256): u256 {
        *h.store.borrow_with_default(Cell { id, slot }, &0)
    }

    fun sstore(h: &mut Host, vm: &mut Vm, id: u64, slot: u256, v: u256) {
        let old = sload(h, id, slot);
        if (old == v) return;
        vm.undo.push_back(Undo { kind: UNDO_STORE, id, key: slot, old });
        raw_store(h, id, slot, v);
    }

    inline fun native_of(h: &Host, id: u64): u256 {
        *h.apt_of.borrow_with_default(id, &0)
    }

    fun native_set(h: &mut Host, vm: &mut Vm, id: u64, v: u256) {
        vm.undo.push_back(Undo { kind: UNDO_NATIVE, id, key: 0, old: native_of(h, id) });
        h.apt_of.upsert(id, v);
    }

    inline fun token_of(h: &Host, id: u64, token: u256): u256 {
        *h.tokens.borrow_with_default(TokenKey { id, token }, &0)
    }

    fun token_set(h: &mut Host, vm: &mut Vm, id: u64, token: u256, v: u256) {
        vm.undo.push_back(Undo { kind: UNDO_TOKEN, id, key: token, old: token_of(h, id, token) });
        h.tokens.upsert(TokenKey { id, token }, v);
    }

    /// Défait, dans l'ordre inverse, tout ce que l'appel a écrit.
    fun rollback(h: &mut Host, vm: &mut Vm) {
        while (!vm.undo.is_empty()) {
            let u = vm.undo.pop_back();
            if (u.kind == UNDO_STORE) raw_store(h, u.id, u.key, u.old)
            else if (u.kind == UNDO_NATIVE) h.apt_of.upsert(u.id, u.old)
            else if (u.kind == UNDO_TOKEN) h.tokens.upsert(TokenKey { id: u.id, token: u.key }, u.old)
            else {
                h.texts.remove(u.key);
            }
        }
    }

    // ───────────────────────────── textes
    // Un texte tient dans un mot : jusqu'à 31 octets, ils sont à gauche et la longueur est dans le
    // dernier octet. Au-delà (1 024 au plus), le mot est l'empreinte keccak du contenu terminée par
    // 0xFF, et les octets sont rangés une fois pour toutes (commun à tous les programmes).

    fun intern(h: &mut Host, vm: &mut Vm, b: vector<u8>): u256 {
        let n = b.length();
        if (n == 0) return 0;
        if (n <= 31) {
            while (b.length() < 31) b.push_back(0);
            b.push_back(n as u8);
            return word_of(b)
        };
        if (n > MAX_TEXT) {
            fail(vm, E_TEXT_TOO_LONG);
            return 0
        };
        let w = word_of(aptos_hash::keccak256(b)) | 0xff;
        if (!h.texts.contains(w)) {
            h.texts.add(w, b);
            vm.undo.push_back(Undo { kind: UNDO_TEXT, id: 0, key: w, old: 0 });
            vm.texts.push_back(w);
        };
        w
    }

    fun bytes_of(h: &Host, vm: &mut Vm, w: u256): vector<u8> {
        let last = ((w & 0xff) as u64);
        if (last != 0xff) {
            let b = be32(w);
            b.trim(if (last > 31) 31 else last);
            return b
        };
        if (!h.texts.contains(w)) {
            fail(vm, E_BAD_ARGUMENTS);
            return vector[]
        };
        *h.texts.borrow(w)
    }

    /// Écriture décimale d'un entier non signé.
    fun decimal(v: u256): vector<u8> {
        let b = vector[];
        loop {
            b.push_back(48 + ((v % 10) as u8));
            v = v / 10;
            if (v == 0) break;
        };
        b.reverse();
        b
    }

    // ───────────────────────────── actifs (mêmes règles que la machine de référence)

    fun apt(): object::Object<Metadata> {
        object::address_to_object<Metadata>(@aptos_fungible_asset)
    }

    fun is_asset(token: u256): bool {
        object::object_exists<Metadata>(word_addr(token))
    }

    fun add_delta(vm: &mut Vm, token: u256, who: u256, plus: u256, minus: u256) {
        let i = 0;
        let n = vm.deltas.length();
        while (i < n) {
            let d = vm.deltas.borrow_mut(i);
            if (d.token == token && d.who == who) {
                d.plus = d.plus + plus;
                d.minus = d.minus + minus;
                return
            };
            i += 1;
        };
        vm.deltas.push_back(Delta { token, who, plus, minus });
    }

    /// Solde d'un compte auprès d'un actif fongible, mouvements en attente compris.
    fun balance_now(vm: &Vm, token: u256, who: u256): u256 {
        let v = (primary_fungible_store::balance(word_addr(who), object::address_to_object<Metadata>(word_addr(token))) as u256);
        let i = 0;
        let n = vm.deltas.length();
        while (i < n) {
            let d = vm.deltas.borrow(i);
            if (d.token == token && d.who == who) return v + d.plus - d.minus;
            i += 1;
        };
        v
    }

    /// Paie `to` en APT : un programme est crédité dans les comptes de l'hôte, un compte est payé réellement.
    fun pay_native(h: &mut Host, vm: &mut Vm, id: u64, to: u256, amount: u256) {
        let have = native_of(h, id);
        if (have < amount || amount > U64_MAX) return fail(vm, E_INSUFFICIENT_BALANCE);
        native_set(h, vm, id, have - amount);
        if (h.program_of.contains(to)) {
            let pid = *h.program_of.borrow(to);
            let theirs = native_of(h, pid);
            native_set(h, vm, pid, theirs + amount);
            return
        };
        if (amount == 0) return;
        vm.moves.push_back(Movement { token: @aptos_fungible_asset, from_caller: false, to: word_addr(to), amount: (amount as u64) });
        add_delta(vm, addr_word(@aptos_fungible_asset), to, amount, 0);
    }

    /// Pile : from, to, amount.
    fun op_native(h: &mut Host, vm: &mut Vm, f: &mut Frame) {
        let amount = f.stack.pop_back();
        let to = f.stack.pop_back();
        let from = f.stack.pop_back();
        if (from == f.caller && from != f.me) {
            // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
            if (f.attached != amount) return fail(vm, E_INCORRECT_NATIVE_AMOUNT);
            if (to != f.me) pay_native(h, vm, f.id, to, amount);
        } else if (from != f.me) {
            fail(vm, E_MISSING_AUTHORIZATION);
        } else if (to != f.me) {
            pay_native(h, vm, f.id, to, amount);
        }
    }

    /// Pile : token, from, to, amount.
    fun op_token(h: &mut Host, vm: &mut Vm, f: &mut Frame) {
        let amount = f.stack.pop_back();
        let to = f.stack.pop_back();
        let from = f.stack.pop_back();
        let token = f.stack.pop_back();
        let to_program = h.program_of.contains(to);
        if (from == f.me) {
            if (to == f.me) return;
            let have = token_of(h, f.id, token);
            if (have < amount || amount > U64_MAX) return fail(vm, E_INSUFFICIENT_BALANCE);
            token_set(h, vm, f.id, token, have - amount);
            if (to_program) {
                // vers un autre programme : les jetons restent au coffre, seul le compte change
                let pid = *h.program_of.borrow(to);
                let theirs = token_of(h, pid, token);
                token_set(h, vm, pid, token, theirs + amount);
            } else if (amount != 0) {
                vm.moves.push_back(Movement { token: word_addr(token), from_caller: false, to: word_addr(to), amount: (amount as u64) });
                add_delta(vm, token, to, amount, 0);
            }
        } else if (from == f.caller && f.depth == 0) {
            // chez le signataire de la transaction, et seulement lui
            if (!is_asset(token)) return fail(vm, E_UNKNOWN_ADDRESS);
            if (balance_now(vm, token, from) < amount) return fail(vm, E_INSUFFICIENT_BALANCE);
            if (amount == 0) return;
            add_delta(vm, token, from, 0, amount);
            if (to_program) {
                let pid = *h.program_of.borrow(to);
                let theirs = token_of(h, pid, token);
                token_set(h, vm, pid, token, theirs + amount);
                vm.moves.push_back(Movement { token: word_addr(token), from_caller: true, to: h.vault, amount: (amount as u64) });
            } else {
                vm.moves.push_back(Movement { token: word_addr(token), from_caller: true, to: word_addr(to), amount: (amount as u64) });
                add_delta(vm, token, to, amount, 0);
            }
        } else {
            // jamais chez un tiers ni chez un programme appelant : leur accord ne vaut pas pour ce programme
            fail(vm, E_MISSING_AUTHORIZATION);
        }
    }

    // ───────────────────────────── interpréteur

    fun top(f: &mut Frame): &mut u256 {
        let n = f.stack.length();
        f.stack.borrow_mut(n - 1)
    }

    /// Retire les `n` mots du haut de la pile, dans l'ordre où ils ont été empilés.
    inline fun take(f: &mut Frame, n: u64): vector<u256> {
        let len = f.stack.length();
        f.stack.trim(len - n)
    }

    fun zeros(n: u64): vector<u256> {
        let v = vector[];
        while (n > 0) {
            v.push_back(0);
            n -= 1;
        };
        v
    }

    fun new_frame(id: u64, me: u256, caller: u256, attached: u256, depth: u64): Frame {
        Frame { id, me, caller, attached, depth, pc: 0, stack: vector[], locals: vector[], lists: vector[], cosigners: vector[], rets: vector[], saved: vector[] }
    }

    fun run(h: &mut Host, vm: &mut Vm, f: &mut Frame, c: &vector<u8>): u256 {
        loop {
            if (vm.failed) return 0;
            let op = (c[f.pc] as u64);
            f.pc += 1;
            let g = op >> 4;
            if (g == 1) {
                if (op == 0x10) {
                    let v = f.locals[(c[f.pc] as u64)];
                    f.pc += 1;
                    f.stack.push_back(v);
                } else if (op == 0x11) {
                    let v = f.stack.pop_back();
                    *f.locals.borrow_mut((c[f.pc] as u64)) = v;
                    f.pc += 1;
                } else ops_frame(vm, f, c, op);
            } else if (g == 0) {
                if (op == 0x02) {
                    f.stack.push_back((c[f.pc] as u256));
                    f.pc += 1;
                } else if (op == 0x01) {
                    f.stack.push_back(wat(c, f.pc));
                    f.pc += 32;
                } else fail(vm, E_BAD_PROGRAM);
            } else if (g == 3) {
                // les deux instructions les plus fréquentes sont traitées ici (un appel de fonction Move coûte cher en gaz)
                if (op == 0x30) {
                    let r = f.stack.pop_back();
                    let l = f.stack.pop_back();
                    let o = (c[f.pc] as u64);
                    if ((o == 3 || o == 4) && r == 0) fail(vm, E_DIVISION_BY_ZERO)
                    else {
                        let (v, ok) = arith(o, (c[f.pc + 1] as u64), l, r);
                        if (ok) {
                            f.stack.push_back(v);
                            f.pc += 6;
                        } else fail(vm, u32at(c, f.pc + 2));
                    }
                } else if (op == 0x31) {
                    let r = f.stack.pop_back();
                    let l = f.stack.pop_back();
                    let yes = cmp((c[f.pc] as u64), c[f.pc + 1] != 0, l, r);
                    f.stack.push_back(if (yes) 1 else 0);
                    f.pc += 2;
                } else ops_compute(vm, f, c, op);
            } else if (g == 4) {
                if (op == 0x40) {
                    f.pc = u16at(c, f.pc);
                } else if (op == 0x41) {
                    f.pc = if (f.stack.pop_back() == 0) u16at(c, f.pc) else f.pc + 2;
                } else if (op == 0x42) {
                    f.pc = if (f.stack.pop_back() != 0) u16at(c, f.pc) else f.pc + 2;
                } else if (op == 0x43) {
                    fail(vm, u32at(c, f.pc));
                } else if (op == 0x44) {
                    let topic = wat(c, f.pc);
                    let n = (c[f.pc + 32] as u64);
                    f.pc += 33;
                    let words = take(f, n);
                    vm.events.push_back(PivotEvent { program: f.id, topic, words });
                } else if (op == 0x45 || op == 0x46) {
                    let v = if (op == 0x46) f.stack.pop_back() else 0;
                    if (f.rets.is_empty()) return v;
                    // fin d'un sous-programme : on reprend chez l'appelant, avec ses variables
                    f.pc = f.rets.pop_back();
                    f.locals = f.saved.pop_back();
                    f.stack.push_back(v);
                } else fail(vm, E_BAD_PROGRAM);
            } else if (g == 2) {
                ops_state(h, vm, f, c, op);
            } else if (g == 5 && op == 0x50) {
                let n = (c[f.pc] as u64);
                f.pc += 1;
                let words = take(f, n);
                f.stack.push_back(keccak_words(&words));
            } else if (g == 6) {
                ops_assets(h, vm, f, op);
            } else if (g == 7) {
                ops_text(h, vm, f, c, op);
            } else fail(vm, E_BAD_PROGRAM);
        }
    }

    /// 0x12 … 0x1a : contexte de l'appel, sous-programmes, hachage.
    fun ops_frame(vm: &mut Vm, f: &mut Frame, c: &vector<u8>, op: u64) {
        if (op == 0x12) f.stack.push_back(f.caller)
        else if (op == 0x13) f.stack.push_back(f.me)
        else if (op == 0x14) f.stack.push_back(vm.now)
        else if (op == 0x15) f.stack.push_back(f.attached)
        else if (op == 0x16) {
            f.stack.pop_back();
        } else if (op == 0x17) {
            // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire
            let who = f.stack.pop_back();
            let yes = who == f.caller || f.cosigners.contains(&who);
            f.stack.push_back(if (yes) 1 else 0);
        } else if (op == 0x18) {
            // sous-programme : adresse (2 octets), nombre d'arguments, nombre de variables
            if (f.rets.length() >= MAX_SUBCALLS) return fail(vm, E_CALL_TOO_DEEP);
            let n = (c[f.pc + 2] as u64);
            let total = (c[f.pc + 3] as u64);
            if (total < n) return fail(vm, E_BAD_PROGRAM);
            let locals = take(f, n);
            locals.append(zeros(total - n));
            f.rets.push_back(f.pc + 4);
            f.saved.push_back(f.locals);
            f.locals = locals;
            f.pc = u16at(c, f.pc);
        } else if (op == 0x19) {
            // SHA-256 des n mots du haut de la pile, mis bout à bout
            let n = (c[f.pc] as u64);
            f.pc += 1;
            let words = take(f, n);
            f.stack.push_back(sha_words(&words));
        } else if (op == 0x1a) {
            let sig = f.stack.pop_back();
            let digest = f.stack.pop_back();
            let key = f.stack.pop_back();
            let ok = ots(f, key, digest, sig);
            f.stack.push_back(if (ok) 1 else 0);
        } else fail(vm, E_BAD_PROGRAM);
    }

    /// Signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts.
    fun ots(f: &Frame, key: u256, digest: u256, l: u256): bool {
        let start = (((l >> 16) & U64_MAX) as u64);
        if ((l >> 80) != 0 || (l & 0xffff) != 67 || start + 67 > f.lists.length()) return false;
        let ends = vector[];
        let sum: u256 = 0;
        let i: u64 = 0;
        while (i < 67) {
            let d;
            if (i < 64) {
                d = (((digest >> ((252 - 4 * i) as u8)) & 15) as u64);
                sum += ((15 - d) as u256);
            } else d = (((sum >> ((4 * (66 - i)) as u8)) & 15) as u64);
            let x = be32(f.lists[start + i]);
            while (d < 15) {
                x.push_back(i as u8);
                x.push_back(d as u8);
                x = hash::sha2_256(x);
                d += 1;
            };
            ends.append(x);
            i += 1;
        };
        word_of(hash::sha2_256(ends)) == key
    }

    /// 0x20 … 0x27 : état.
    fun ops_state(h: &mut Host, vm: &mut Vm, f: &mut Frame, c: &vector<u8>, op: u64) {
        if (op == 0x20) {
            let state = (c[f.pc] as u64);
            f.pc += 1;
            let key = f.stack.pop_back();
            f.stack.push_back(slot_of(f.id, state, true, key));
        } else if (op == 0x21) {
            let state = (c[f.pc] as u64);
            f.pc += 1;
            f.stack.push_back(slot_of(f.id, state, false, 0));
        } else if (op == 0x22) {
            let k = (c[f.pc] as u256);
            f.pc += 1;
            let t = top(f);
            *t = wadd(*t, k);
        } else if (op == 0x23) {
            let id = f.id;
            let slot = f.stack.pop_back();
            f.stack.push_back(sload(h, id, slot));
        } else if (op == 0x24) {
            let id = f.id;
            let slot = f.stack.pop_back();
            let v = f.stack.pop_back();
            sstore(h, vm, id, slot, v);
        } else if (op == 0x25) {
            let id = f.id;
            if (sload(h, id, *top(f)) == 0) fail(vm, E_RECORD_MISSING);
        } else if (op == 0x26) {
            let id = f.id;
            let slot = f.stack.pop_back();
            if (sload(h, id, slot) != 0) return fail(vm, u32at(c, f.pc));
            sstore(h, vm, id, slot, 1);
            f.pc += 4;
        } else if (op == 0x27) {
            let id = f.id;
            let slot = f.stack.pop_back();
            let n = (c[f.pc] as u256);
            f.pc += 1;
            let i: u256 = 0;
            while (i <= n) {
                sstore(h, vm, id, wadd(slot, i), 0);
                i += 1;
            }
        } else fail(vm, E_BAD_PROGRAM);
    }

    /// 0x32 … 0x37 : calcul (0x30 et 0x31 sont dans `run`).
    fun ops_compute(vm: &mut Vm, f: &mut Frame, c: &vector<u8>, op: u64) {
        if (op == 0x32) {
            let t = top(f);
            *t = if (*t == 0) 1 else 0;
        } else if (op == 0x33) {
            let r = f.stack.pop_back();
            let l = f.stack.pop_back();
            f.stack.push_back(bit((c[f.pc] as u64), (c[f.pc + 1] as u64), l, r));
            f.pc += 2;
        } else if (op == 0x34) {
            let ty = (c[f.pc] as u64);
            f.pc += 1;
            let t = top(f);
            *t = wrap(*t ^ MAX, ty);
        } else if (op == 0x35) {
            let ty = (c[f.pc] as u64);
            f.pc += 1;
            let t = top(f);
            *t = wrap(*t, ty);
        } else if (op == 0x36) {
            let r = f.stack.pop_back();
            let l = f.stack.pop_back();
            let less = cmp(2, c[f.pc + 1] != 0, l, r);
            f.stack.push_back(if ((c[f.pc] == 0) == less) l else r);
            f.pc += 2;
        } else if (op == 0x37) {
            // adresse : 32 octets sur Aptos, rien à masquer
        } else fail(vm, E_BAD_PROGRAM);
    }

    /// 0x60 … 0x68 : actifs.
    fun ops_assets(h: &mut Host, vm: &mut Vm, f: &mut Frame, op: u64) {
        if (op == 0x60) op_native(h, vm, f)
        else if (op == 0x61) op_token(h, vm, f)
        else if (op == 0x65) f.stack.push_back(native_of(h, f.id))
        else if (op == 0x66) {
            let token = f.stack.pop_back();
            f.stack.push_back(token_of(h, f.id, token));
        } else if (op == 0x67) {
            let who = f.stack.pop_back();
            let token = f.stack.pop_back();
            if (h.program_of.contains(who)) {
                let pid = *h.program_of.borrow(who);
                f.stack.push_back(token_of(h, pid, token));
            } else {
                if (!is_asset(token)) return fail(vm, E_UNKNOWN_ADDRESS);
                f.stack.push_back(balance_now(vm, token, who));
            }
        } else if (op == 0x68) {
            let token = f.stack.pop_back();
            if (!is_asset(token)) return fail(vm, E_UNKNOWN_ADDRESS);
            f.stack.push_back((fungible_asset::decimals(object::address_to_object<Metadata>(word_addr(token))) as u256));
        } else fail(vm, E_BAD_PROGRAM);
    }

    /// 0x70 … 0x76 : appel d'un autre programme, textes, listes.
    fun ops_text(h: &mut Host, vm: &mut Vm, f: &mut Frame, c: &vector<u8>, op: u64) {
        if (op == 0x70) xcall(h, vm, f, c)
        else if (op == 0x71) {
            let len = u16at(c, f.pc);
            let from = f.pc + 2;
            f.pc = from + len;
            let w = intern(h, vm, c.slice(from, from + len));
            f.stack.push_back(w);
        } else if (op == 0x72) {
            let right = f.stack.pop_back();
            let left = f.stack.pop_back();
            let b = bytes_of(h, vm, left);
            b.append(bytes_of(h, vm, right));
            if (vm.failed) return;
            let w = intern(h, vm, b);
            f.stack.push_back(w);
        } else if (op == 0x73) {
            let v = f.stack.pop_back();
            let w = intern(h, vm, decimal(v));
            f.stack.push_back(w);
        } else if (op == 0x74) {
            let w = f.stack.pop_back();
            let last = w & 0xff;
            let n = if (last != 0xff) (if (last > 31) 31 else last)
            else if (h.texts.contains(w)) (h.texts.borrow(w).length() as u256)
            else 0;
            f.stack.push_back(n);
        } else if (op == 0x75) {
            let t = top(f);
            *t = *t & 0xffff;
        } else if (op == 0x76) {
            let i = f.stack.pop_back();
            let l = f.stack.pop_back();
            let n = l & 0xffff;
            let start = l >> 16;
            if (i >= n || start + i >= (f.lists.length() as u256)) return fail(vm, E_INDEX_OUT_OF_BOUNDS);
            f.stack.push_back(f.lists[((start + i) as u64)]);
        } else fail(vm, E_BAD_PROGRAM);
    }

    /// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
    /// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
    fun xcall(h: &mut Host, vm: &mut Vm, f: &mut Frame, c: &vector<u8>) {
        let entry = (c[f.pc] as u64);
        let n = (c[f.pc + 1] as u64);
        f.pc += 2;
        if (f.depth >= MAX_DEPTH) return fail(vm, E_CALL_TOO_DEEP);
        let args = take(f, n);
        let target = f.stack.pop_back();
        if (!h.program_of.contains(target)) return fail(vm, E_UNKNOWN_PROGRAM);
        let gid = *h.program_of.borrow(target);
        let code = *h.programs.borrow(gid);
        if (entry >= (code[3] as u64)) return fail(vm, E_UNKNOWN_ENTRY);
        let hd = 4 + entry * 6;
        if (code[hd + 4] & 2 != 0) return fail(vm, E_NOT_PORTED);
        if ((code[hd + 2] as u64) != n) return fail(vm, E_BAD_ARGUMENTS);
        let total = (code[hd + 3] as u64);
        if (total < n) return fail(vm, E_BAD_PROGRAM);
        let g = new_frame(gid, target, f.me, 0, f.depth + 1);
        args.append(zeros(total - n));
        g.locals = args;
        g.pc = u16at(&code, hd);
        let r = run(h, vm, &mut g, &code);
        f.stack.push_back(r);
    }

    /// Ce qui suit les arguments, dans cet ordre : textes longs et listes.
    ///   texte long : rang de l'argument (1 octet), longueur (2 octets), octets
    ///   liste      : 0xFE, rang de l'argument (1 octet), nombre d'éléments (2 octets), un mot par élément
    /// Une cosignature (0xFF) est refusée : sur Aptos les cosignataires signent la transaction.
    fun bind(h: &mut Host, vm: &mut Vm, f: &mut Frame, n_params: u64, args: &vector<u8>) {
        let p = n_params * 32;
        let len = args.length();
        while (p < len) {
            if (p + 3 > len) return fail(vm, E_BAD_ARGUMENTS);
            let index = (args[p] as u64);
            if (index == 0xff) return fail(vm, E_BAD_ARGUMENTS);
            if (index == 0xfe) {
                if (p + 4 > len) return fail(vm, E_BAD_ARGUMENTS);
                index = (args[p + 1] as u64);
                let n = u16at(args, p + 2);
                p += 4;
                if (index >= n_params || p + n * 32 > len) return fail(vm, E_BAD_ARGUMENTS);
                *f.locals.borrow_mut(index) = ((f.lists.length() as u256) << 16) | (n as u256);
                let i = 0;
                while (i < n) {
                    f.lists.push_back(wat(args, p));
                    p += 32;
                    i += 1;
                }
            } else {
                let l = u16at(args, p + 1);
                if (index >= n_params || p + 3 + l > len) return fail(vm, E_BAD_ARGUMENTS);
                let w = intern(h, vm, args.slice(p + 3, p + 3 + l));
                if (vm.failed) return;
                *f.locals.borrow_mut(index) = w;
                p += 3 + l;
            }
        }
    }

    /// Prépare et exécute l'appel ; rend le mot renvoyé. Tout échec est noté dans `vm`.
    fun start(h: &mut Host, vm: &mut Vm, caller: address, cosigners: vector<address>, id: u64, entry: u64, attached: u64, args: &vector<u8>): u256 {
        // d'abord les fonds : sans eux l'appel ne part même pas
        let need = (attached as u256) + (h.fee as u256);
        let caller_w = addr_word(caller);
        let apt_w = addr_word(@aptos_fungible_asset);
        if (need != 0) {
            if (!is_asset(apt_w) || (primary_fungible_store::balance(caller, apt()) as u256) < need) {
                fail(vm, E_INSUFFICIENT_BALANCE);
                return 0
            }
        };
        if (!h.programs.contains(id)) {
            fail(vm, E_UNKNOWN_PROGRAM);
            return 0
        };
        let code = *h.programs.borrow(id);
        if (entry >= (code[3] as u64)) {
            fail(vm, E_UNKNOWN_ENTRY);
            return 0
        };
        let hd = 4 + entry * 6;
        let flags = code[hd + 4];
        if (flags & 2 != 0) {
            fail(vm, E_NOT_PORTED);
            return 0
        };
        if (attached != 0) {
            if (flags & 1 == 0) {
                fail(vm, E_NOT_PAYABLE);
                return 0
            };
            let have = native_of(h, id);
            native_set(h, vm, id, have + (attached as u256));
        };
        if (need != 0) {
            vm.moves.push_back(Movement { token: @aptos_fungible_asset, from_caller: true, to: h.vault, amount: (need as u64) });
            add_delta(vm, apt_w, caller_w, 0, need);
        };
        let n_params = (code[hd + 2] as u64);
        let total = (code[hd + 3] as u64);
        if (args.length() < n_params * 32) {
            fail(vm, E_BAD_ARGUMENTS);
            return 0
        };
        if (total < n_params) {
            fail(vm, E_BAD_PROGRAM);
            return 0
        };
        let f = new_frame(id, program_word(id), caller_w, (attached as u256), 0);
        let i = 0;
        while (i < n_params) {
            f.locals.push_back(wat(args, i * 32));
            i += 1;
        };
        f.locals.append(zeros(total - n_params));
        while (!cosigners.is_empty()) f.cosigners.push_back(addr_word(cosigners.pop_back()));
        bind(h, vm, &mut f, n_params, args);
        if (vm.failed) return 0;
        f.pc = u16at(&code, hd);
        run(h, vm, &mut f, &code)
    }

    /// Un appel entier. S'il échoue, l'état est remis comme avant et rien ne bouge ; s'il réussit, les
    /// mouvements d'actifs sont faits, la commission comptée et les événements émis.
    fun execute(caller: &signer, cosigners: vector<address>, id: u64, entry: u64, attached: u64, args: vector<u8>): Outcome acquires Host {
        let h = borrow_global_mut<Host>(@pivot_host);
        let vm = Vm { failed: false, code: 0, now: (timestamp::now_seconds() as u256), undo: vector[], events: vector[], moves: vector[], deltas: vector[], texts: vector[] };
        let result = start(h, &mut vm, signer::address_of(caller), cosigners, id, entry, attached, &args);
        if (vm.failed) {
            rollback(h, &mut vm);
            return Outcome { ok: false, code: vm.code, result: 0, events: vector[], texts: vector[] }
        };
        let vault = account::create_signer_with_capability(&h.vault_cap);
        let i = 0;
        let n = vm.moves.length();
        while (i < n) {
            let m = vm.moves[i];
            primary_fungible_store::transfer(if (m.from_caller) caller else &vault, object::address_to_object<Metadata>(m.token), m.to, m.amount);
            i += 1;
        };
        h.fees_accrued = h.fees_accrued + h.fee;
        i = 0;
        n = vm.events.length();
        while (i < n) {
            event::emit(vm.events[i]);
            i += 1;
        };
        let Vm { events, texts, .. } = vm;
        Outcome { ok: true, code: 0, result, events, texts }
    }

    // ───────────────────────────── pour les tests (rejouer un scénario sans interrompre)

    #[test_only]
    public fun init_for_test(deployer: &signer) {
        init_module(deployer);
    }

    #[test_only]
    /// Comme `call`, mais rend le résultat au lieu d'interrompre : un échec laisse l'état intact.
    public fun try_call(caller: &signer, cosigners: vector<address>, id: u64, entry: u64, attached: u64, args: vector<u8>): Outcome acquires Host {
        execute(caller, cosigners, id, entry, attached, args)
    }

    #[test_only]
    public fun outcome_ok(o: &Outcome): bool {
        o.ok
    }

    #[test_only]
    public fun outcome_code(o: &Outcome): u64 {
        o.code
    }

    #[test_only]
    public fun outcome_result(o: &Outcome): u256 {
        o.result
    }

    #[test_only]
    public fun outcome_texts(o: &Outcome): vector<u256> {
        o.texts
    }

    #[test_only]
    public fun outcome_events(o: &Outcome): u64 {
        o.events.length()
    }

    #[test_only]
    /// Événement `i` d'un appel : programme, topic, mots.
    public fun outcome_event(o: &Outcome, i: u64): (u64, u256, vector<u256>) {
        let e = o.events.borrow(i);
        (e.program, e.topic, e.words)
    }
}
