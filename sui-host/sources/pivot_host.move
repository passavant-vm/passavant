// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// PivotHost — interpréteur du format pivot pour Sui (Sui Move, édition 2024).
//
// Exécute les MÊMES programmes que `contracts/PivotHostBase.sol` (compilés par `src/bytecode.ts`,
// format PV1), avec les mêmes règles : chaque programme a son espace de stockage et sa
// comptabilité, ne dépense que ce qu'il détient, et ne peut prélever des jetons que chez
// l'appelant. Commission fixe par appel pour l'exploitant.
//
// Ce qui est propre à Sui :
// - l'hôte est un objet partagé (`Host`) ; l'état des programmes est une table (champs dynamiques)
//   emplacement → mot de 256 bits. Un mot remis à zéro est retiré de la table ;
// - Move n'a pas d'exception rattrapable : une erreur est un `abort` avec un code u64, qui annule
//   toute la transaction. Le code est le sélecteur de 4 octets de l'erreur (les mêmes que sur
//   l'EVM). Pour cela l'exécution est en deux temps : `execute` ne touche à rien (il lit l'hôte et
//   écrit dans un journal en mémoire, `Tx`), puis `commit` applique le journal. `invoke` arrête la
//   transaction avec le code si le journal porte une erreur ;
// - l'appelant est `tx_context::sender` (32 octets : un mot). Une transaction Sui n'a qu'un
//   signataire : un cosignataire donne d'abord son accord par une transaction à lui (`approve`),
//   pour un appel précis d'un appelant précis ; l'accord sert une fois ;
// - monnaie native : le SUI arrive par un `Coin<SUI>` (commission + montant joint) et repart par
//   `transfer::public_transfer` ; les montants sont en MIST (u64) ;
// - jetons : un jeton est un TYPE (`Coin<T>`), pas une adresse. Son mot est le keccak-256 du nom
//   de son type. Un appel ne peut déplacer que le jeton dont le type est donné à `invoke_with<T>`,
//   et l'appelant présente la pièce (`&mut Coin<T>`) où le programme peut puiser : c'est son
//   autorisation, pour cet appel seulement. Un autre jeton que T ne peut pas bouger pendant
//   l'appel (`TokenNotAttached`), sauf d'un programme à un autre programme de l'hôte (écriture
//   comptable) ;
// - le solde en jetons d'un COMPTE ne se lit pas en Move (les pièces sont des objets de leur
//   propriétaire) : l'instruction 0x67 n'est servie que pour un programme, sinon `NotPorted` ;
// - les décimales d'un jeton (0x68) sont lues une fois dans `CoinMetadata<T>` par `register_token` ;
// - l'heure est celle de l'objet `Clock` (millisecondes), ramenée en secondes ;
// - les hachages : keccak-256 (`sui::hash`) pour les clés dérivées et les textes, SHA-256
//   (`std::hash`) pour l'instruction 0x19 et la signature à usage unique ;
// - les événements sont des `PivotEvent` (programme, sujet, mots).
//
// NON AUDITÉ. Ne pas y déposer de valeur réelle.
module pivot_host::pivot_host;

use std::hash::sha2_256;
use std::type_name;
use sui::bag::{Self, Bag};
use sui::balance::{Self, Balance};
use sui::clock::Clock;
use sui::coin::{Self, Coin, CoinMetadata};
use sui::event;
use sui::hash::keccak256;
use sui::sui::SUI;
use sui::table::{Self, Table};

// erreurs : le code d'arrêt est le sélecteur de 4 octets, keccak("Nom()") — voir src/bytecode.ts
const E_NOT_PORTED: u64 = 0x664c6fdd; // NotPorted
const E_NOT_PAYABLE: u64 = 0x1574f9f3; // NotPayable
const E_RECORD_MISSING: u64 = 0x17d4863c; // RecordMissing
const E_DIVISION_BY_ZERO: u64 = 0x23d359a3; // DivisionByZero
const E_INCORRECT_NATIVE_AMOUNT: u64 = 0x5bf94aa4; // IncorrectNativeAmount
const E_MISSING_AUTHORIZATION: u64 = 0x8deff50f; // MissingAuthorization
const E_INSUFFICIENT_BALANCE: u64 = 0xf4d678b8; // InsufficientBalance
const E_BAD_PROGRAM: u64 = 0x763c9dd0; // BadProgram
const E_UNKNOWN_PROGRAM: u64 = 0x821a62f5; // UnknownProgram
const E_UNKNOWN_ENTRY: u64 = 0x363e9abc; // UnknownEntry
const E_BAD_ARGUMENTS: u64 = 0x1739bb9a; // BadArguments
const E_FEE_REQUIRED: u64 = 0x6604042a; // FeeRequired
const E_FEE_TOO_HIGH: u64 = 0xcd4e6167; // FeeTooHigh
const E_NOT_OWNER: u64 = 0x30cd7471; // NotOwner
const E_UNKNOWN_ADDRESS: u64 = 0x27f5ce6b; // UnknownAddress
const E_CALL_TOO_DEEP: u64 = 0xfee74968; // CallTooDeep
const E_TEXT_TOO_LONG: u64 = 0xd88051b5; // TextTooLong
const E_INDEX_OUT_OF_BOUNDS: u64 = 0x4e23d035; // IndexOutOfBounds
const E_BAD_SIGNATURE: u64 = 0x5cd5d233; // BadSignature
const E_TOKEN_NOT_ATTACHED: u64 = 0x48142e3c; // TokenNotAttached

/// Plafond de la commission par appel, en MIST (0,01 SUI).
const MAX_FEE: u64 = 10_000_000;
/// Longueur maximale d'un texte, en octets.
const MAX_TEXT_LENGTH: u64 = 1024;
/// Profondeur maximale des appels entre programmes (la même sur tous les interpréteurs).
const MAX_CALL_DEPTH: u64 = 8;
/// Profondeur maximale des sous-programmes.
const MAX_SUB_DEPTH: u64 = 16;
/// Taille maximale d'un programme, en octets.
const MAX_PROGRAM: u64 = 65535;

/// Hauteur maximale de la pile d'un programme (celle de l'interpréteur EVM).
const MAX_STACK: u64 = 64;
/// Par opcode : octets qui le suivent dans le code (0xFF : opcode inconnu), et mots qu'il lui faut sur la pile.
const IMMEDIATES: vector<u8> = x"ff2001ffffffffffffffffffffffffff0101000000000000040100ffffffffff0101010000000401ffffffffffffffff0602000201010200ffffffffffffffff02020204210000ffffffffffffffffff01ffffffffffffffffffffffffffffff0000ffffff00000000ffffffffffffff02020000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const POPS: vector<u8> = x"00000000000000000000000000000000000100000000010100000300000000000100010102010101000000000000000002020102010102010000000000000000000101000000010000000000000000000000000000000000000000000000000003040000000001020100000000000000010002010101020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

const MAX: u256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;
const SIGN: u256 = 0x8000000000000000000000000000000000000000000000000000000000000000;

// « états » réservés de l'hôte (programme 0) dans la table commune
const TEXT_STATE: u64 = 255;
const NATIVE_STATE: u64 = 254;
const TOKEN_STATE: u64 = 253;
const DECIMALS_STATE: u64 = 252;

public struct Host has key {
    id: UID,
    owner: address,
    /// commission par appel, en MIST
    fee: u64,
    /// commissions perçues, pas encore retirées
    fees_accrued: u64,
    program_count: u64,
    /// tout le SUI détenu : ce que l'hôte doit aux programmes, plus les commissions
    treasury: Balance<SUI>,
    /// octets de chaque programme
    programs: Table<u64, vector<u8>>,
    /// adresse de programme (mot) → identifiant
    program_of: Table<u256, u64>,
    /// état de tous les programmes et comptabilité : emplacement → mot (zéro : absent)
    store: Table<Cell, u256>,
    /// jetons détenus, par type : TypeName → Balance<T>
    vaults: Bag,
    /// accords de cosignataires pas encore utilisés : keccak(empreinte de l'appel, signataire)
    approvals: Table<u256, bool>,
    /// programmes en cours d'envoi par morceaux, par expéditeur
    staged: Table<address, vector<u8>>,
}

/// Un mot de l'état : l'espace est l'identifiant du programme (0 : l'hôte lui-même — textes et
/// comptabilité). Un programme ne lit et n'écrit que dans SON espace, quel que soit l'emplacement
/// qu'il calcule ou qu'un code hostile empile à la main.
public struct Cell has copy, drop, store {
    space: u64,
    slot: u256,
}

/// Événement d'un programme.
public struct PivotEvent has copy, drop, store {
    program: u64,
    topic: u256,
    words: vector<u256>,
}

public struct ProgramDeployed has copy, drop {
    id: u64,
    deployer: address,
    program_address: u256,
    bytes: u64,
}

/// Fin d'un appel réussi (la valeur renvoyée est aussi le résultat de `invoke`).
public struct Called has copy, drop {
    program: u64,
    entry: u64,
    caller: address,
    has_return: bool,
    returned: u256,
}

public struct FeeChanged has copy, drop { fee: u64 }

/// Journal d'un appel : tout ce que l'exécution veut changer, appliqué seulement si elle réussit.
public struct Tx has drop {
    /// 0, ou le sélecteur de l'erreur
    err: u64,
    has_return: bool,
    ret: u256,
    /// nombre d'instructions pivot exécutées
    steps: u64,
    now: u64,
    /// mots lus ou écrits pendant l'appel
    spaces: vector<u64>,
    keys: vector<u256>,
    vals: vector<u256>,
    dirty: vector<bool>,
    events: vector<PivotEvent>,
    /// paiements natifs à faire à des comptes
    pay_to: vector<address>,
    pay_amount: vector<u64>,
    /// jeton joint à l'appel : son mot, et ce qui reste dans la pièce présentée
    has_token: bool,
    token: u256,
    purse: u64,
    /// jetons à faire passer de la pièce de l'appelant à la réserve de l'hôte
    token_in: u64,
    /// jetons à remettre à des comptes, depuis la pièce de l'appelant ou depuis la réserve
    token_to: vector<address>,
    token_amount: vector<u64>,
    token_from_purse: vector<bool>,
    /// tables des opcodes (copies de IMMEDIATES et POPS)
    immediates: vector<u8>,
    pops: vector<u8>,
    /// comptes qui ont cosigné l'appel, et accords consommés
    cosigners: vector<u256>,
    used: vector<u256>,
}

public struct Frame has drop {
    id: u64,
    attached: u256,
    pc: u64,
    stack: vector<u256>,
    locals: vector<u256>,
    /// adresse du programme en cours
    this: u256,
    /// qui l'appelle : un compte, ou le programme appelant
    caller: u256,
    /// profondeur des appels entre programmes
    depth: u64,
    /// listes passées en arguments, bout à bout ; l'argument vaut (début << 16) | longueur
    lists: vector<u256>,
    /// sous-programmes en cours : adresses de retour et variables de l'appelant
    rets: vector<u64>,
    saved: vector<vector<u256>>,
    returned: bool,
}

// ───────────────────────────── exploitant

/// Crée un hôte (objet partagé) ; l'expéditeur en est l'exploitant.
public fun create(fee: u64, ctx: &mut TxContext) {
    assert!(fee <= MAX_FEE, E_FEE_TOO_HIGH);
    transfer::share_object(Host {
        id: object::new(ctx),
        owner: ctx.sender(),
        fee,
        fees_accrued: 0,
        program_count: 0,
        treasury: balance::zero(),
        programs: table::new(ctx),
        program_of: table::new(ctx),
        store: table::new(ctx),
        vaults: bag::new(ctx),
        approvals: table::new(ctx),
        staged: table::new(ctx),
    });
    event::emit(FeeChanged { fee });
}

public fun set_fee(host: &mut Host, fee: u64, ctx: &mut TxContext) {
    assert!(ctx.sender() == host.owner, E_NOT_OWNER);
    assert!(fee <= MAX_FEE, E_FEE_TOO_HIGH);
    host.fee = fee;
    event::emit(FeeChanged { fee });
}

public fun withdraw_fees(host: &mut Host, to: address, ctx: &mut TxContext) {
    assert!(ctx.sender() == host.owner, E_NOT_OWNER);
    let amount = host.fees_accrued;
    host.fees_accrued = 0;
    transfer::public_transfer(coin::take(&mut host.treasury, amount, ctx), to);
}

public fun transfer_ownership(host: &mut Host, new_owner: address, ctx: &mut TxContext) {
    assert!(ctx.sender() == host.owner, E_NOT_OWNER);
    host.owner = new_owner;
}

// ───────────────────────────── programmes

/// Dépose un programme pivot compilé. Il est immuable ; son identifiant est renvoyé.
public fun deploy(host: &mut Host, program: vector<u8>, ctx: &mut TxContext): u64 {
    let n = program.length();
    assert!(n >= 4 && n <= MAX_PROGRAM && program[0] == 0x50 && program[1] == 0x56 && program[2] == 0x31, E_BAD_PROGRAM);
    assert!(4 + (program[3] as u64) * 6 <= n, E_BAD_PROGRAM);
    host.program_count = host.program_count + 1;
    let id = host.program_count;
    let addr = program_address(host, id);
    host.programs.add(id, program);
    host.program_of.add(addr, id);
    event::emit(ProgramDeployed { id, deployer: ctx.sender(), program_address: addr, bytes: n });
    id
}

/// Un argument de transaction Sui est limité en taille : un gros programme s'envoie par morceaux
/// (`stage`, autant de fois qu'il faut), puis `deploy_staged`.
public fun stage(host: &mut Host, chunk: vector<u8>, ctx: &mut TxContext) {
    let who = ctx.sender();
    if (!host.staged.contains(who)) host.staged.add(who, vector[]);
    let buffer = host.staged.borrow_mut(who);
    assert!(buffer.length() + chunk.length() <= MAX_PROGRAM, E_BAD_PROGRAM);
    buffer.append(chunk);
}

public fun deploy_staged(host: &mut Host, ctx: &mut TxContext): u64 {
    assert!(host.staged.contains(ctx.sender()), E_BAD_PROGRAM);
    let program = host.staged.remove(ctx.sender());
    deploy(host, program, ctx)
}

/// Adresse d'un programme : ce qu'il voit comme `self`, ce qu'un programme appelé voit comme
/// appelant, et ce qu'on vise pour l'appeler ou le payer. Personne n'en détient la clé.
public fun program_address(host: &Host, id: u64): u256 {
    let mut b = b"pivot-program";
    b.append(object::id(host).to_bytes());
    b.append(be(id as u256));
    word(keccak256(&b))
}

/// Inscrit les décimales d'un jeton (lues dans ses métadonnées), pour l'instruction 0x68.
public fun register_token<T>(host: &mut Host, metadata: &CoinMetadata<T>) {
    let k = Cell { space: 0, slot: slot(0, DECIMALS_STATE, true, token_word<T>()) };
    let v = (metadata.get_decimals() as u256) + 1;
    if (host.store.contains(k)) *host.store.borrow_mut(k) = v else host.store.add(k, v);
}

/// Mot qui désigne le jeton de type T dans un programme : keccak-256 du nom de son type.
public fun token_word<T>(): u256 {
    word(keccak256(type_name::with_defining_ids<T>().into_string().as_bytes()))
}

// ───────────────────────────── lectures (gratuites hors transaction)

public fun fee(host: &Host): u64 { host.fee }

public fun owner(host: &Host): address { host.owner }

public fun fees_accrued(host: &Host): u64 { host.fees_accrued }

public fun program_count(host: &Host): u64 { host.program_count }

public fun treasury_value(host: &Host): u64 { host.treasury.value() }

fun stored(host: &Host, space: u64, slot: u256): u256 {
    let k = Cell { space, slot };
    if (host.store.contains(k)) *host.store.borrow(k) else 0
}

/// Lecture brute de l'état d'un programme.
public fun peek(host: &Host, id: u64, state: u64, keyed: bool, key: u256, offset: u64): u256 {
    stored(host, id, wadd(slot(id, state, keyed, key), offset as u256))
}

/// Monnaie native détenue par un programme, selon les comptes de l'hôte.
public fun native_balance(host: &Host, id: u64): u64 {
    stored(host, 0, native_slot(id)) as u64
}

/// Jetons détenus par un programme, selon les comptes de l'hôte.
public fun token_balance(host: &Host, id: u64, token: u256): u64 {
    stored(host, 0, token_slot(id, token)) as u64
}

/// Jetons de type T réellement détenus par l'hôte, tous programmes confondus.
public fun vault_value<T>(host: &Host): u64 {
    let k = type_name::with_defining_ids<T>();
    if (host.vaults.contains(k)) host.vaults.borrow<_, Balance<T>>(k).value() else 0
}

/// Octets d'un texte long, par son mot (vide s'il est inconnu).
public fun text_bytes(host: &Host, w: u256): vector<u8> {
    let s = slot(0, TEXT_STATE, true, w);
    let len = stored(host, 0, s) as u64;
    let mut out = vector[];
    let mut i = 0;
    while (i * 32 < len) {
        let chunk = be(stored(host, 0, wadd(s, (1 + i) as u256)));
        let mut j = 0;
        while (j < 32 && i * 32 + j < len) {
            out.push_back(chunk[j]);
            j = j + 1;
        };
        i = i + 1;
    };
    out
}

// ───────────────────────────── cosignataires

/// Empreinte d'un appel, que les cosignataires approuvent : cet hôte, le programme, le point
/// d'entrée, les arguments (avec textes et listes), l'appelant et le montant joint.
public fun cosign_digest(host: &Host, id: u64, entry: u64, args: &vector<u8>, caller: address, attached: u64): vector<u8> {
    let mut b = b"PivotCosign";
    b.append(object::id(host).to_bytes());
    b.append(be(id as u256));
    b.append(be(entry as u256));
    b.append(keccak256(args));
    b.append(caller.to_bytes());
    b.append(be(attached as u256));
    keccak256(&b)
}

fun approval_key(digest: &vector<u8>, signer: address): u256 {
    let mut b = *digest;
    b.append(signer.to_bytes());
    word(keccak256(&b))
}

/// L'expéditeur approuve l'appel d'empreinte `digest` (voir `cosign_digest`). L'accord est
/// consommé par le premier appel réussi qui le cite.
public fun approve(host: &mut Host, digest: vector<u8>, ctx: &mut TxContext) {
    assert!(digest.length() == 32, E_BAD_ARGUMENTS);
    let k = approval_key(&digest, ctx.sender());
    if (!host.approvals.contains(k)) host.approvals.add(k, true);
}

/// Retire un accord donné et pas encore utilisé.
public fun revoke(host: &mut Host, digest: vector<u8>, ctx: &mut TxContext) {
    let k = approval_key(&digest, ctx.sender());
    if (host.approvals.contains(k)) {
        host.approvals.remove(k);
    };
}

// ───────────────────────────── appels

/// Appelle le point d'entrée `entry` du programme `id`. `args` : un mot de 32 octets par
/// argument, puis les textes longs et les listes (même format que sur l'EVM, sans cosignatures).
/// `payment` = commission + montant joint à l'appel. Renvoie le mot renvoyé par le programme.
public fun invoke(host: &mut Host, id: u64, entry: u64, args: vector<u8>, cosigners: vector<address>, payment: Coin<SUI>, clock: &Clock, ctx: &mut TxContext): u256 {
    let tx = execute(host, id, entry, &args, &cosigners, ctx.sender(), payment.value(), false, 0, 0, clock.timestamp_ms() / 1000);
    assert!(tx.err == 0, tx.err);
    commit(host, &tx, payment, ctx);
    event::emit(Called { program: id, entry, caller: ctx.sender(), has_return: tx.has_return, returned: tx.ret });
    tx.ret
}

/// Même appel, avec un jeton : `purse` est la pièce de l'appelant où le programme peut puiser
/// (et rien d'autre) ; ce qui n'est pas pris y reste.
public fun invoke_with<T>(host: &mut Host, id: u64, entry: u64, args: vector<u8>, cosigners: vector<address>, payment: Coin<SUI>, purse: &mut Coin<T>, clock: &Clock, ctx: &mut TxContext): u256 {
    let tx = execute(host, id, entry, &args, &cosigners, ctx.sender(), payment.value(), true, token_word<T>(), purse.value(), clock.timestamp_ms() / 1000);
    assert!(tx.err == 0, tx.err);
    commit(host, &tx, payment, ctx);
    commit_tokens(host, &tx, purse, ctx);
    event::emit(Called { program: id, entry, caller: ctx.sender(), has_return: tx.has_return, returned: tx.ret });
    tx.ret
}

fun fail(tx: &mut Tx, code: u64) {
    if (tx.err == 0) tx.err = code;
}

fun zeros(n: u64): vector<u256> {
    let mut v = vector[];
    let mut i = 0;
    while (i < n) {
        v.push_back(0);
        i = i + 1;
    };
    v
}

fun program_id(host: &Host, addr: u256): u64 {
    if (host.program_of.contains(addr)) *host.program_of.borrow(addr) else 0
}

/// Exécute l'appel sans rien changer à l'hôte : tout est dans le journal rendu.
fun execute(host: &Host, id: u64, entry: u64, args: &vector<u8>, cosigners: &vector<address>, sender: address, paid: u64, has_token: bool, token: u256, purse: u64, now: u64): Tx {
    let mut tx = Tx {
        err: 0,
        has_return: false,
        ret: 0,
        steps: 0,
        now,
        spaces: vector[],
        keys: vector[],
        vals: vector[],
        dirty: vector[],
        events: vector[],
        pay_to: vector[],
        pay_amount: vector[],
        has_token,
        token,
        purse,
        token_in: 0,
        token_to: vector[],
        token_amount: vector[],
        token_from_purse: vector[],
        immediates: IMMEDIATES,
        pops: POPS,
        cosigners: vector[],
        used: vector[],
    };
    if (paid < host.fee) {
        fail(&mut tx, E_FEE_REQUIRED);
        return tx
    };
    if (!host.programs.contains(id)) {
        fail(&mut tx, E_UNKNOWN_PROGRAM);
        return tx
    };
    let code = host.programs.borrow(id);
    if (entry >= u8at(code, 3)) {
        fail(&mut tx, E_UNKNOWN_ENTRY);
        return tx
    };
    let h = 4 + entry * 6;
    let flags = u8at(code, h + 4);
    if (flags & 2 != 0) {
        fail(&mut tx, E_NOT_PORTED);
        return tx
    };
    let attached = paid - host.fee;
    if (attached != 0) {
        if (flags & 1 == 0) {
            fail(&mut tx, E_NOT_PAYABLE);
            return tx
        };
        let k = native_slot(id);
        let have = sload(host, &mut tx, 0, k);
        sstore(&mut tx, 0, k, have + (attached as u256));
    };
    let n_params = u8at(code, h + 2);
    if (n_params > u8at(code, h + 3)) {
        fail(&mut tx, E_BAD_PROGRAM);
        return tx
    };
    if (args.length() < n_params * 32) {
        fail(&mut tx, E_BAD_ARGUMENTS);
        return tx
    };
    let mut f = Frame {
        id,
        attached: attached as u256,
        pc: u16at(code, h),
        stack: vector[],
        locals: zeros(u8at(code, h + 3)),
        this: program_address(host, id),
        caller: sender.to_u256(),
        depth: 0,
        lists: vector[],
        rets: vector[],
        saved: vector[],
        returned: false,
    };
    let mut i = 0;
    while (i < n_params) {
        *&mut f.locals[i] = wat(args, i * 32);
        i = i + 1;
    };
    bind(host, &mut tx, &mut f, n_params, args);
    if (tx.err != 0) return tx;
    // cosignataires : chacun doit avoir approuvé CET appel ; l'accord est consommé si l'appel réussit
    let digest = cosign_digest(host, id, entry, args, sender, attached);
    i = 0;
    while (i < cosigners.length()) {
        let k = approval_key(&digest, cosigners[i]);
        if (!host.approvals.contains(k) || tx.used.contains(&k)) {
            fail(&mut tx, E_BAD_SIGNATURE);
            return tx
        };
        tx.used.push_back(k);
        tx.cosigners.push_back(cosigners[i].to_u256());
        i = i + 1;
    };
    let ret = run(host, &mut tx, &mut f, code);
    tx.ret = ret;
    tx.has_return = f.returned;
    tx
}

/// Ce qui suit les arguments : textes longs et listes.
///   texte long : rang de l'argument (1 octet), longueur (2 octets), octets
///   liste      : 0xFE, rang de l'argument (1 octet), nombre d'éléments (2 octets), un mot par élément
/// Les cosignatures jointes (0xFF) n'existent pas sur Sui : voir `approve`.
fun bind(host: &Host, tx: &mut Tx, f: &mut Frame, n_params: u64, args: &vector<u8>) {
    let mut p = n_params * 32;
    let end = args.length();
    while (p < end) {
        if (p + 3 > end) return fail(tx, E_BAD_ARGUMENTS);
        let mut index = u8at(args, p);
        if (index == 0xff) return fail(tx, E_BAD_ARGUMENTS);
        if (index == 0xfe) {
            if (p + 4 > end) return fail(tx, E_BAD_ARGUMENTS);
            index = u8at(args, p + 1);
            let n = u16at(args, p + 2);
            p = p + 4;
            if (index >= n_params || p + n * 32 > end) return fail(tx, E_BAD_ARGUMENTS);
            *&mut f.locals[index] = ((f.lists.length() as u256) << 16) | (n as u256);
            let mut i = 0;
            while (i < n) {
                f.lists.push_back(wat(args, p + i * 32));
                i = i + 1;
            };
            p = p + n * 32;
        } else {
            let len = u16at(args, p + 1);
            if (index >= n_params || p + 3 + len > end) return fail(tx, E_BAD_ARGUMENTS);
            let mut b = vector[];
            let mut i = 0;
            while (i < len) {
                b.push_back(args[p + 3 + i]);
                i = i + 1;
            };
            let w = intern(host, tx, b);
            if (tx.err != 0) return;
            *&mut f.locals[index] = w;
            p = p + 3 + len;
        }
    }
}

/// Applique le journal d'un appel réussi : monnaie native, état, accords, événements.
fun commit(host: &mut Host, tx: &Tx, payment: Coin<SUI>, ctx: &mut TxContext) {
    host.treasury.join(payment.into_balance());
    host.fees_accrued = host.fees_accrued + host.fee;
    let mut i = 0;
    while (i < tx.keys.length()) {
        if (tx.dirty[i]) {
            let k = Cell { space: tx.spaces[i], slot: tx.keys[i] };
            let v = tx.vals[i];
            if (host.store.contains(k)) {
                if (v == 0) {
                    host.store.remove(k);
                } else *host.store.borrow_mut(k) = v;
            } else if (v != 0) host.store.add(k, v);
        };
        i = i + 1;
    };
    i = 0;
    while (i < tx.used.length()) {
        host.approvals.remove(tx.used[i]);
        i = i + 1;
    };
    i = 0;
    while (i < tx.pay_to.length()) {
        if (tx.pay_amount[i] != 0) transfer::public_transfer(coin::take(&mut host.treasury, tx.pay_amount[i], ctx), tx.pay_to[i]);
        i = i + 1;
    };
    i = 0;
    while (i < tx.events.length()) {
        event::emit(tx.events[i]);
        i = i + 1;
    };
}

/// Applique les mouvements de jetons du journal : de la pièce de l'appelant vers la réserve,
/// puis de la pièce ou de la réserve vers des comptes.
fun commit_tokens<T>(host: &mut Host, tx: &Tx, purse: &mut Coin<T>, ctx: &mut TxContext) {
    if (tx.token_in == 0 && tx.token_to.is_empty()) return;
    let k = type_name::with_defining_ids<T>();
    if (!host.vaults.contains(k)) host.vaults.add(k, balance::zero<T>());
    let vault = host.vaults.borrow_mut<_, Balance<T>>(k);
    if (tx.token_in != 0) {
        vault.join(purse.balance_mut().split(tx.token_in));
    };
    let mut i = 0;
    while (i < tx.token_to.length()) {
        let amount = tx.token_amount[i];
        if (amount != 0) {
            let c = if (tx.token_from_purse[i]) purse.split(amount, ctx) else coin::take(vault, amount, ctx);
            transfer::public_transfer(c, tx.token_to[i]);
        };
        i = i + 1;
    };
}

// ───────────────────────────── octets, mots, emplacements

/// Mot → 32 octets, gros-boutiste.
fun be(w: u256): vector<u8> {
    sui::address::from_u256(w).to_bytes()
}

/// 32 octets gros-boutistes → mot.
fun word(b: vector<u8>): u256 {
    sui::address::from_bytes(b).to_u256()
}

fun u8at(c: &vector<u8>, p: u64): u64 {
    c[p] as u64
}

fun u16at(c: &vector<u8>, p: u64): u64 {
    ((c[p] as u64) << 8) | (c[p + 1] as u64)
}

fun u32at(c: &vector<u8>, p: u64): u64 {
    ((c[p] as u64) << 24) | ((c[p + 1] as u64) << 16) | ((c[p + 2] as u64) << 8) | (c[p + 3] as u64)
}

fun wat(c: &vector<u8>, p: u64): u256 {
    let mut v: u256 = 0;
    let mut i = 0;
    while (i < 32) {
        v = (v << 8) | (c[p + i] as u256);
        i = i + 1;
    };
    v
}

fun slot(id: u64, state: u64, keyed: bool, key: u256): u256 {
    let mut b = be(id as u256);
    b.append(be(state as u256));
    b.append(be(if (keyed) 1 else 0));
    b.append(be(key));
    word(keccak256(&b))
}

fun native_slot(id: u64): u256 {
    slot(0, NATIVE_STATE, true, id as u256)
}

fun token_slot(id: u64, token: u256): u256 {
    let mut b = be(id as u256);
    b.append(be(token));
    slot(0, TOKEN_STATE, true, word(keccak256(&b)))
}

/// Lit un mot : dans le journal s'il y est, sinon dans la table (et il entre au journal).
fun sload(host: &Host, tx: &mut Tx, space: u64, k: u256): u256 {
    let n = tx.keys.length();
    let mut i = 0;
    while (i < n) {
        if (tx.keys[i] == k && tx.spaces[i] == space) return tx.vals[i];
        i = i + 1;
    };
    let v = stored(host, space, k);
    tx.spaces.push_back(space);
    tx.keys.push_back(k);
    tx.vals.push_back(v);
    tx.dirty.push_back(false);
    v
}

fun sstore(tx: &mut Tx, space: u64, k: u256, v: u256) {
    let n = tx.keys.length();
    let mut i = 0;
    while (i < n) {
        if (tx.keys[i] == k && tx.spaces[i] == space) {
            *&mut tx.vals[i] = v;
            *&mut tx.dirty[i] = true;
            return
        };
        i = i + 1;
    };
    tx.spaces.push_back(space);
    tx.keys.push_back(k);
    tx.vals.push_back(v);
    tx.dirty.push_back(true);
}

// ───────────────────────────── arithmétique sur 256 bits (Move arrête la transaction au dépassement : tout est vérifié avant)

fun wadd(a: u256, b: u256): u256 {
    if (a <= MAX - b) a + b else a - (MAX - b) - 1
}

fun wsub(a: u256, b: u256): u256 {
    if (a >= b) a - b else MAX - (b - a - 1)
}

fun neg(a: u256): u256 {
    wadd(a ^ MAX, 1)
}

fun is_neg(a: u256): bool {
    a >= SIGN
}

fun abs(a: u256): u256 {
    if (is_neg(a)) neg(a) else a
}

/// a < b pour des entiers signés en complément à deux.
fun slt(a: u256, b: u256): bool {
    (a ^ SIGN) < (b ^ SIGN)
}

fun wrap(v: u256, ty: u64): u256 {
    let bytes = ty & 0x7f;
    if (bytes == 0 || bytes >= 32) return v;
    let bits = (bytes * 8) as u8;
    let low = v & ((1u256 << bits) - 1);
    if (ty & 0x80 == 0) return low;
    // extension du signe
    if ((low >> (bits - 1)) & 1 == 1) low | (MAX << bits) else low
}

fun cmp(op: u64, signed: bool, l: u256, r: u256): bool {
    if (op == 0) return l == r;
    if (op == 1) return l != r;
    let (a, b) = if (signed) (l ^ SIGN, r ^ SIGN) else (l, r);
    if (op == 2) return a < b;
    if (op == 3) return a <= b;
    if (op == 4) return a > b;
    a >= b
}

fun bit(op: u64, ty: u64, l: u256, r: u256): u256 {
    if (op == 0) return l & r;
    if (op == 1) return l | r;
    if (op == 2) return l ^ r;
    if (op == 3) return wrap(if (r >= 256) 0 else l << (r as u8), ty);
    if (ty & 0x80 != 0) {
        // décalage arithmétique
        if (!is_neg(l)) return if (r >= 256) 0 else l >> (r as u8);
        return if (r >= 256) MAX else ((l ^ MAX) >> (r as u8)) ^ MAX
    };
    if (r >= 256) 0 else l >> (r as u8)
}

/// Puissance non signée ; faux au dépassement de 256 bits.
fun pow(base: u256, exp: u256): (u256, bool) {
    let mut b = base;
    let mut e = exp;
    let mut r: u256 = 1;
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

/// Arithmétique vérifiée dans les bornes du type d'origine ; sinon échec avec `selector`.
fun arith(tx: &mut Tx, op: u64, ty: u64, l: u256, r: u256, selector: u64): u256 {
    if ((op == 3 || op == 4) && r == 0) {
        fail(tx, E_DIVISION_BY_ZERO);
        return 0
    };
    let mut bits = (ty & 0x7f) * 8;
    if (bits == 0 || bits > 256) bits = 256;
    let mut ok = true;
    let mut v: u256 = 0;
    if (ty & 0x80 == 0) {
        if (op == 0) {
            ok = l <= MAX - r;
            if (ok) v = l + r;
        } else if (op == 1) {
            ok = l >= r;
            if (ok) v = l - r;
        } else if (op == 2) {
            ok = l == 0 || r <= MAX / l;
            if (ok) v = l * r;
        } else if (op == 3) {
            v = l / r;
        } else if (op == 4) {
            v = l % r;
        } else {
            (v, ok) = pow(l, r);
        };
        if (ok && bits < 256 && (v >> (bits as u8)) != 0) ok = false;
    } else {
        let (ma, mb) = (abs(l), abs(r));
        let differ = is_neg(l) != is_neg(r);
        if (op == 0) {
            v = wadd(l, r);
            ok = (!is_neg(r)) == (!slt(v, l));
        } else if (op == 1) {
            v = wsub(l, r);
            ok = (!is_neg(r)) == (!slt(l, v));
        } else if (op == 2) {
            if (ma != 0 && mb != 0) {
                ok = ma <= MAX / mb;
                if (ok) {
                    let p = ma * mb;
                    ok = if (differ) p <= SIGN else p < SIGN;
                    if (ok) v = if (differ) neg(p) else p;
                };
            };
        } else if (op == 3) {
            ok = !(l == SIGN && r == MAX);
            if (ok) {
                let q = ma / mb;
                v = if (differ) neg(q) else q;
            };
        } else if (op == 4) {
            let m = ma % mb;
            v = if (is_neg(l)) neg(m) else m;
        } else {
            ok = false;
        };
        if (ok && bits < 256) {
            let lim = 1u256 << ((bits - 1) as u8);
            ok = !slt(v, neg(lim)) && slt(v, lim);
        };
    };
    if (!ok) {
        fail(tx, selector);
        return 0
    };
    v
}

// ───────────────────────────── textes
// Un texte tient dans un mot : jusqu'à 31 octets, ils sont à gauche et la longueur est dans le
// dernier octet. Au-delà (1 024 au plus), le mot est l'empreinte du contenu terminée par 0xFF, et
// les octets sont rangés une fois pour toutes (commun à tous les programmes) : longueur, puis données.

fun intern(host: &Host, tx: &mut Tx, mut b: vector<u8>): u256 {
    let n = b.length();
    if (n == 0) return 0;
    if (n <= 31) {
        while (b.length() < 31) b.push_back(0);
        b.push_back(n as u8);
        return word(b)
    };
    if (n > MAX_TEXT_LENGTH) {
        fail(tx, E_TEXT_TOO_LONG);
        return 0
    };
    let w = word(keccak256(&b)) | 0xff;
    let s = slot(0, TEXT_STATE, true, w);
    if (sload(host, tx, 0, s) != 0) return w;
    sstore(tx, 0, s, n as u256);
    let mut i = 0;
    while (i * 32 < n) {
        let mut chunk = vector[];
        let mut j = 0;
        while (j < 32) {
            chunk.push_back(if (i * 32 + j < n) b[i * 32 + j] else 0);
            j = j + 1;
        };
        sstore(tx, 0, wadd(s, (1 + i) as u256), word(chunk));
        i = i + 1;
    };
    w
}

fun bytes_of(host: &Host, tx: &mut Tx, w: u256): vector<u8> {
    let last = (w & 0xff) as u64;
    let mut out = vector[];
    if (last != 0xff) {
        let n = if (last > 31) 31 else last;
        let all = be(w);
        let mut i = 0;
        while (i < n) {
            out.push_back(all[i]);
            i = i + 1;
        };
        return out
    };
    let s = slot(0, TEXT_STATE, true, w);
    let len = sload(host, tx, 0, s);
    if (len == 0 || len > (MAX_TEXT_LENGTH as u256)) {
        fail(tx, E_BAD_ARGUMENTS);
        return out
    };
    let len = len as u64;
    let mut i = 0;
    while (i * 32 < len) {
        let chunk = be(sload(host, tx, 0, wadd(s, (1 + i) as u256)));
        let mut j = 0;
        while (j < 32 && i * 32 + j < len) {
            out.push_back(chunk[j]);
            j = j + 1;
        };
        i = i + 1;
    };
    out
}

/// Écriture décimale d'un entier non signé.
fun decimal(v: u256): vector<u8> {
    let mut out = vector[];
    let mut t = v;
    loop {
        out.push_back(48 + ((t % 10) as u8));
        t = t / 10;
        if (t == 0) break
    };
    out.reverse();
    out
}

// ───────────────────────────── actifs (mêmes règles que la machine de référence)

/// Paie `to` en monnaie native : un programme est crédité dans les comptes de l'hôte, un compte est payé réellement.
fun pay_native(host: &Host, tx: &mut Tx, id: u64, to: u256, amount: u256) {
    let k = native_slot(id);
    let have = sload(host, tx, 0, k);
    if (have < amount) return fail(tx, E_INSUFFICIENT_BALANCE);
    sstore(tx, 0, k, have - amount);
    let pid = program_id(host, to);
    if (pid != 0) {
        let kk = native_slot(pid);
        let other = sload(host, tx, 0, kk);
        sstore(tx, 0, kk, other + amount);
        return
    };
    tx.pay_to.push_back(sui::address::from_u256(to));
    tx.pay_amount.push_back(amount as u64);
}

/// Pile : from, to, amount.
fun native_op(host: &Host, tx: &mut Tx, f: &mut Frame) {
    let amount = f.stack.pop_back();
    let to = f.stack.pop_back();
    let from = f.stack.pop_back();
    if (from == f.caller && from != f.this) {
        // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
        if (f.attached != amount) return fail(tx, E_INCORRECT_NATIVE_AMOUNT);
        if (to != f.this) pay_native(host, tx, f.id, to, amount);
    } else if (from != f.this) {
        fail(tx, E_MISSING_AUTHORIZATION);
    } else if (to != f.this) {
        pay_native(host, tx, f.id, to, amount);
    }
}

/// Pile : token, from, to, amount.
fun token_op(host: &Host, tx: &mut Tx, f: &mut Frame) {
    let amount = f.stack.pop_back();
    let to = f.stack.pop_back();
    let from = f.stack.pop_back();
    let token = f.stack.pop_back();
    let pid = program_id(host, to);
    if (from == f.this) {
        if (to == f.this) return;
        let k = token_slot(f.id, token);
        let have = sload(host, tx, 0, k);
        if (have < amount) return fail(tx, E_INSUFFICIENT_BALANCE);
        sstore(tx, 0, k, have - amount);
        if (pid != 0) {
            // vers un autre programme : les jetons restent chez l'hôte, seul le compte change
            let kk = token_slot(pid, token);
            let other = sload(host, tx, 0, kk);
            sstore(tx, 0, kk, other + amount);
        } else {
            // sortie réelle : seulement le jeton dont le type accompagne l'appel
            if (!tx.has_token || tx.token != token) return fail(tx, E_TOKEN_NOT_ATTACHED);
            tx.token_to.push_back(sui::address::from_u256(to));
            tx.token_amount.push_back(amount as u64);
            tx.token_from_purse.push_back(false);
        }
    } else if (from == f.caller && f.depth == 0) {
        // l'appelant ne paie qu'avec la pièce qu'il a présentée
        if (!tx.has_token || tx.token != token) return fail(tx, E_TOKEN_NOT_ATTACHED);
        if ((tx.purse as u256) < amount) return fail(tx, E_INSUFFICIENT_BALANCE);
        let amount = amount as u64;
        tx.purse = tx.purse - amount;
        if (pid != 0) {
            let kk = token_slot(pid, token);
            let other = sload(host, tx, 0, kk);
            sstore(tx, 0, kk, other + (amount as u256));
            tx.token_in = tx.token_in + amount;
        } else {
            tx.token_to.push_back(sui::address::from_u256(to));
            tx.token_amount.push_back(amount);
            tx.token_from_purse.push_back(true);
        }
    } else {
        // jamais chez un tiers ni chez un programme appelant : leur autorisation ne vaut pas pour ce programme
        fail(tx, E_MISSING_AUTHORIZATION);
    }
}

// ───────────────────────────── hachages

/// SHA-256 ou keccak-256 des n mots du haut de la pile, mis bout à bout.
fun hash_top(f: &mut Frame, n: u64, keccak: bool) {
    let len = f.stack.length();
    let mut b = vector[];
    let mut i = len - n;
    while (i < len) {
        b.append(be(f.stack[i]));
        i = i + 1;
    };
    i = 0;
    while (i < n) {
        f.stack.pop_back();
        i = i + 1;
    };
    f.stack.push_back(word(if (keccak) keccak256(&b) else sha2_256(b)));
}

/// Signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts.
fun ots(f: &Frame, key: u256, digest: u256, l: u256): bool {
    if ((l & 0xffff) != 67 || l >> 16 > 0xffffffff) return false;
    let start = (l >> 16) as u64;
    if (start + 67 > f.lists.length()) return false;
    let mut ends = vector[];
    let mut sum: u256 = 0;
    let mut i = 0;
    while (i < 67) {
        let mut d;
        if (i < 64) {
            d = ((digest >> ((252 - 4 * i) as u8)) & 15) as u64;
            sum = sum + ((15 - d) as u256);
        } else d = ((sum >> ((4 * (66 - i)) as u8)) & 15) as u64;
        let mut x = be(f.lists[start + i]);
        let mut j = d;
        while (j < 15) {
            x.push_back(i as u8);
            x.push_back(j as u8);
            x = sha2_256(x);
            j = j + 1;
        };
        ends.append(x);
        i = i + 1;
    };
    word(sha2_256(ends)) == key
}

// ───────────────────────────── interpréteur

fun set_top(f: &mut Frame, v: u256) {
    let n = f.stack.length();
    *&mut f.stack[n - 1] = v;
}

fun top(f: &Frame): u256 {
    f.stack[f.stack.length() - 1]
}

fun run(host: &Host, tx: &mut Tx, f: &mut Frame, c: &vector<u8>): u256 {
    loop {
        if (tx.err != 0) return 0;
        tx.steps = tx.steps + 1;
        // un code d'octets quelconque (écrit à la main, hostile) ne doit rien pouvoir faire d'autre qu'échouer :
        // opcode connu, octets qui le suivent présents, pile assez haute et pas trop
        if (f.pc >= c.length()) {
            fail(tx, E_BAD_PROGRAM);
            return 0
        };
        let op = u8at(c, f.pc);
        f.pc = f.pc + 1;
        let immediate = tx.immediates[op] as u64;
        let height = f.stack.length();
        if (immediate == 0xff || f.pc + immediate > c.length() || height < (tx.pops[op] as u64) || height > MAX_STACK) {
            fail(tx, E_BAD_PROGRAM);
            return 0
        };
        let hi = op >> 4;
        if (hi == 1) {
            if (op == 0x10) {
                let at = u8at(c, f.pc);
                if (at >= f.locals.length()) {
                    fail(tx, E_BAD_PROGRAM);
                    return 0
                };
                let v = f.locals[at];
                f.stack.push_back(v);
                f.pc = f.pc + 1;
            } else if (op == 0x11) {
                let at = u8at(c, f.pc);
                if (at >= f.locals.length()) {
                    fail(tx, E_BAD_PROGRAM);
                    return 0
                };
                let v = f.stack.pop_back();
                *&mut f.locals[at] = v;
                f.pc = f.pc + 1;
            } else if (op == 0x12) {
                f.stack.push_back(f.caller);
            } else if (op == 0x13) {
                f.stack.push_back(f.this);
            } else if (op == 0x14) {
                f.stack.push_back(tx.now as u256);
            } else if (op == 0x15) {
                f.stack.push_back(f.attached);
            } else if (op == 0x16) {
                f.stack.pop_back();
            } else if (op == 0x17) {
                // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire
                let who = top(f);
                let yes = who == f.caller || tx.cosigners.contains(&who);
                set_top(f, if (yes) 1 else 0);
            } else if (op == 0x18) {
                // sous-programme : adresse (2 octets), nombre d'arguments, nombre de variables
                if (f.rets.length() >= MAX_SUB_DEPTH) {
                    fail(tx, E_CALL_TOO_DEEP);
                    return 0
                };
                let n = u8at(c, f.pc + 2);
                if (n > u8at(c, f.pc + 3) || n > f.stack.length()) {
                    fail(tx, E_BAD_PROGRAM);
                    return 0
                };
                let mut locals = zeros(u8at(c, f.pc + 3));
                let mut i = n;
                while (i > 0) {
                    i = i - 1;
                    *&mut locals[i] = f.stack.pop_back();
                };
                f.rets.push_back(f.pc + 4);
                let old = f.locals;
                f.saved.push_back(old);
                f.locals = locals;
                f.pc = u16at(c, f.pc);
            } else if (op == 0x19) {
                let n = u8at(c, f.pc);
                f.pc = f.pc + 1;
                if (n > f.stack.length()) {
                    fail(tx, E_BAD_PROGRAM);
                    return 0
                };
                hash_top(f, n, false);
            } else if (op == 0x1a) {
                let sig = f.stack.pop_back();
                let digest = f.stack.pop_back();
                let yes = ots(f, top(f), digest, sig);
                set_top(f, if (yes) 1 else 0);
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else if (hi == 0) {
            if (op == 0x01) {
                f.stack.push_back(wat(c, f.pc));
                f.pc = f.pc + 32;
            } else if (op == 0x02) {
                f.stack.push_back(u8at(c, f.pc) as u256);
                f.pc = f.pc + 1;
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else if (hi == 2) {
            if (op == 0x20) {
                let key = f.stack.pop_back();
                f.stack.push_back(slot(f.id, u8at(c, f.pc), true, key));
                f.pc = f.pc + 1;
            } else if (op == 0x21) {
                f.stack.push_back(slot(f.id, u8at(c, f.pc), false, 0));
                f.pc = f.pc + 1;
            } else if (op == 0x22) {
                let v = wadd(top(f), u8at(c, f.pc) as u256);
                set_top(f, v);
                f.pc = f.pc + 1;
            } else if (op == 0x23) {
                let v = sload(host, tx, f.id, top(f));
                set_top(f, v);
            } else if (op == 0x24) {
                let k = f.stack.pop_back();
                let v = f.stack.pop_back();
                sstore(tx, f.id, k, v);
            } else if (op == 0x25) {
                if (sload(host, tx, f.id, top(f)) == 0) fail(tx, E_RECORD_MISSING);
            } else if (op == 0x26) {
                let k = f.stack.pop_back();
                if (sload(host, tx, f.id, k) != 0) {
                    fail(tx, u32at(c, f.pc));
                    return 0
                };
                sstore(tx, f.id, k, 1);
                f.pc = f.pc + 4;
            } else if (op == 0x27) {
                let k = f.stack.pop_back();
                let n = u8at(c, f.pc);
                f.pc = f.pc + 1;
                let mut i = 0;
                while (i <= n) {
                    sstore(tx, f.id, wadd(k, i as u256), 0);
                    i = i + 1;
                };
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else if (hi == 3) {
            if (op == 0x30) {
                let r = f.stack.pop_back();
                let v = arith(tx, u8at(c, f.pc), u8at(c, f.pc + 1), top(f), r, u32at(c, f.pc + 2));
                set_top(f, v);
                f.pc = f.pc + 6;
            } else if (op == 0x31) {
                let r = f.stack.pop_back();
                let yes = cmp(u8at(c, f.pc), u8at(c, f.pc + 1) != 0, top(f), r);
                set_top(f, if (yes) 1 else 0);
                f.pc = f.pc + 2;
            } else if (op == 0x32) {
                let v = top(f);
                set_top(f, if (v == 0) 1 else 0);
            } else if (op == 0x33) {
                let r = f.stack.pop_back();
                let v = bit(u8at(c, f.pc), u8at(c, f.pc + 1), top(f), r);
                set_top(f, v);
                f.pc = f.pc + 2;
            } else if (op == 0x34) {
                let v = wrap(top(f) ^ MAX, u8at(c, f.pc));
                set_top(f, v);
                f.pc = f.pc + 1;
            } else if (op == 0x35) {
                let v = wrap(top(f), u8at(c, f.pc));
                set_top(f, v);
                f.pc = f.pc + 1;
            } else if (op == 0x36) {
                let r = f.stack.pop_back();
                let l = top(f);
                let less = cmp(2, u8at(c, f.pc + 1) != 0, l, r);
                let pick_min = u8at(c, f.pc) == 0;
                set_top(f, if (pick_min == less) l else r);
                f.pc = f.pc + 2;
            } else if (op == 0x37) {
                // une adresse Sui occupe le mot entier : rien à masquer
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else if (hi == 4) {
            if (op == 0x40) {
                f.pc = u16at(c, f.pc);
            } else if (op == 0x41) {
                f.pc = if (f.stack.pop_back() == 0) u16at(c, f.pc) else f.pc + 2;
            } else if (op == 0x42) {
                f.pc = if (f.stack.pop_back() != 0) u16at(c, f.pc) else f.pc + 2;
            } else if (op == 0x43) {
                fail(tx, u32at(c, f.pc));
            } else if (op == 0x44) {
                let topic = wat(c, f.pc);
                let n = u8at(c, f.pc + 32);
                f.pc = f.pc + 33;
                if (n > f.stack.length()) {
                    fail(tx, E_BAD_PROGRAM);
                    return 0
                };
                let mut words = vector[];
                let mut i = 0;
                while (i < n) {
                    words.push_back(f.stack.pop_back());
                    i = i + 1;
                };
                words.reverse();
                tx.events.push_back(PivotEvent { program: f.id, topic, words });
            } else if (op == 0x45 || op == 0x46) {
                let v = if (op == 0x46) f.stack.pop_back() else 0;
                if (f.rets.is_empty()) {
                    f.returned = op == 0x46;
                    return v
                };
                // fin d'un sous-programme : on reprend chez l'appelant, avec ses variables
                f.pc = f.rets.pop_back();
                f.locals = f.saved.pop_back();
                f.stack.push_back(v);
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else if (hi == 5) {
            if (op == 0x50) {
                let n = u8at(c, f.pc);
                f.pc = f.pc + 1;
                if (n > f.stack.length()) {
                    fail(tx, E_BAD_PROGRAM);
                    return 0
                };
                hash_top(f, n, true);
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else if (hi == 6) {
            if (op == 0x60) {
                native_op(host, tx, f);
            } else if (op == 0x61) {
                token_op(host, tx, f);
            } else if (op == 0x65) {
                let v = sload(host, tx, 0, native_slot(f.id));
                f.stack.push_back(v);
            } else if (op == 0x66) {
                let v = sload(host, tx, 0, token_slot(f.id, top(f)));
                set_top(f, v);
            } else if (op == 0x67) {
                let who = f.stack.pop_back();
                let pid = program_id(host, who);
                // le solde d'un compte ne se lit pas en Move : seul celui d'un programme est servi
                if (pid == 0) {
                    fail(tx, E_NOT_PORTED);
                    return 0
                };
                let v = sload(host, tx, 0, token_slot(pid, top(f)));
                set_top(f, v);
            } else if (op == 0x68) {
                let v = sload(host, tx, 0, slot(0, DECIMALS_STATE, true, top(f)));
                if (v == 0) {
                    fail(tx, E_UNKNOWN_ADDRESS);
                    return 0
                };
                set_top(f, v - 1);
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else if (hi == 7) {
            if (op == 0x70) {
                xcall(host, tx, f, c);
            } else if (op == 0x71) {
                let len = u16at(c, f.pc);
                if (f.pc + 2 + len > c.length()) {
                    fail(tx, E_BAD_PROGRAM);
                    return 0
                };
                let mut b = vector[];
                let mut i = 0;
                while (i < len) {
                    b.push_back(c[f.pc + 2 + i]);
                    i = i + 1;
                };
                f.pc = f.pc + 2 + len;
                let w = intern(host, tx, b);
                f.stack.push_back(w);
            } else if (op == 0x72) {
                let right = f.stack.pop_back();
                let mut b = bytes_of(host, tx, top(f));
                b.append(bytes_of(host, tx, right));
                if (tx.err != 0) return 0;
                let w = intern(host, tx, b);
                set_top(f, w);
            } else if (op == 0x73) {
                let w = intern(host, tx, decimal(top(f)));
                set_top(f, w);
            } else if (op == 0x74) {
                let w = top(f);
                let last = w & 0xff;
                let v = if (last == 0xff) sload(host, tx, 0, slot(0, TEXT_STATE, true, w)) else if (last > 31) 31 else last;
                set_top(f, v);
            } else if (op == 0x75) {
                let v = top(f) & 0xffff;
                set_top(f, v);
            } else if (op == 0x76) {
                let i = f.stack.pop_back();
                let l = top(f);
                let at = wadd(l >> 16, i);
                if (i >= (l & 0xffff) || at >= (f.lists.length() as u256)) {
                    fail(tx, E_INDEX_OUT_OF_BOUNDS);
                    return 0
                };
                let v = f.lists[at as u64];
                set_top(f, v);
            } else {
                fail(tx, E_BAD_PROGRAM);
            }
        } else {
            fail(tx, E_BAD_PROGRAM);
        }
    }
}

/// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
/// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
fun xcall(host: &Host, tx: &mut Tx, f: &mut Frame, c: &vector<u8>) {
    let entry = u8at(c, f.pc);
    let n = u8at(c, f.pc + 1);
    f.pc = f.pc + 2;
    if (n + 1 > f.stack.length()) return fail(tx, E_BAD_PROGRAM);
    if (f.depth >= MAX_CALL_DEPTH) return fail(tx, E_CALL_TOO_DEEP);
    let mut args = zeros(n);
    let mut i = n;
    while (i > 0) {
        i = i - 1;
        *&mut args[i] = f.stack.pop_back();
    };
    let target = top(f);
    let gid = program_id(host, target);
    if (gid == 0) return fail(tx, E_UNKNOWN_PROGRAM);
    let code = host.programs.borrow(gid);
    if (entry >= u8at(code, 3)) return fail(tx, E_UNKNOWN_ENTRY);
    let h = 4 + entry * 6;
    if (u8at(code, h + 4) & 2 != 0) return fail(tx, E_NOT_PORTED);
    if (u8at(code, h + 2) != n) return fail(tx, E_BAD_ARGUMENTS);
    if (n > u8at(code, h + 3) || u16at(code, h) >= code.length()) return fail(tx, E_BAD_PROGRAM);
    let mut locals = zeros(u8at(code, h + 3));
    i = 0;
    while (i < n) {
        *&mut locals[i] = args[i];
        i = i + 1;
    };
    let mut g = Frame {
        id: gid,
        attached: 0,
        pc: u16at(code, h),
        stack: vector[],
        locals,
        this: target,
        caller: f.this,
        depth: f.depth + 1,
        lists: vector[],
        rets: vector[],
        saved: vector[],
        returned: false,
    };
    let r = run(host, tx, &mut g, code);
    set_top(f, r);
}

// ───────────────────────────── pour les essais : le même appel, sans arrêt de la transaction

#[test_only]
/// Comme `invoke`, mais un échec n'arrête pas l'essai : le journal est rendu avec son erreur,
/// rien n'est appliqué et le paiement retourne à l'appelant (ce que fait la chaîne en annulant).
/// `now` : l'heure en secondes (l'horloge du banc d'essai ne recule pas, un scénario si).
public fun try_invoke(
    host: &mut Host,
    id: u64,
    entry: u64,
    args: vector<u8>,
    cosigners: vector<address>,
    payment: Coin<SUI>,
    now: u64,
    ctx: &mut TxContext,
): Tx {
    let tx = execute(host, id, entry, &args, &cosigners, ctx.sender(), payment.value(), false, 0, 0, now);
    if (tx.err != 0) {
        transfer::public_transfer(payment, ctx.sender());
        return tx
    };
    commit(host, &tx, payment, ctx);
    event::emit(Called { program: id, entry, caller: ctx.sender(), has_return: tx.has_return, returned: tx.ret });
    tx
}

#[test_only]
public fun try_invoke_with<T>(
    host: &mut Host,
    id: u64,
    entry: u64,
    args: vector<u8>,
    cosigners: vector<address>,
    payment: Coin<SUI>,
    purse: &mut Coin<T>,
    now: u64,
    ctx: &mut TxContext,
): Tx {
    let tx = execute(host, id, entry, &args, &cosigners, ctx.sender(), payment.value(), true, token_word<T>(), purse.value(), now);
    if (tx.err != 0) {
        transfer::public_transfer(payment, ctx.sender());
        return tx
    };
    commit(host, &tx, payment, ctx);
    commit_tokens(host, &tx, purse, ctx);
    event::emit(Called { program: id, entry, caller: ctx.sender(), has_return: tx.has_return, returned: tx.ret });
    tx
}

#[test_only]
public fun tx_error(tx: &Tx): u64 { tx.err }

#[test_only]
public fun tx_has_return(tx: &Tx): bool { tx.has_return }

#[test_only]
public fun tx_return(tx: &Tx): u256 { tx.ret }

#[test_only]
public fun tx_steps(tx: &Tx): u64 { tx.steps }

#[test_only]
/// Nombre de mots de l'état lus ou écrits, et nombre de mots écrits.
public fun tx_touched(tx: &Tx): (u64, u64) {
    let mut written = 0;
    let mut i = 0;
    while (i < tx.dirty.length()) {
        if (tx.dirty[i]) written = written + 1;
        i = i + 1;
    };
    (tx.keys.length(), written)
}

#[test_only]
public fun tx_events(tx: &Tx): &vector<PivotEvent> { &tx.events }

#[test_only]
public fun event_parts(e: &PivotEvent): (u64, u256, vector<u256>) { (e.program, e.topic, e.words) }

#[test_only]
/// Mots écrits par l'appel : espaces, emplacements et valeurs.
public fun tx_writes(tx: &Tx): (vector<u64>, vector<u256>, vector<u256>) {
    let mut spaces = vector[];
    let mut keys = vector[];
    let mut vals = vector[];
    let mut i = 0;
    while (i < tx.dirty.length()) {
        if (tx.dirty[i]) {
            spaces.push_back(tx.spaces[i]);
            keys.push_back(tx.keys[i]);
            vals.push_back(tx.vals[i]);
        };
        i = i + 1;
    };
    (spaces, keys, vals)
}

// Un essai Move est compté comme UNE transaction (5 000 000 d'unités de calcul au plus) : un long
// scénario est rejoué en plusieurs essais, chacun repartant de l'état laissé par le précédent.

#[test_only]
/// Remet des mots dans l'état (reprise d'un scénario dans un nouvel essai).
public fun restore_for_testing(host: &mut Host, spaces: vector<u64>, keys: vector<u256>, vals: vector<u256>) {
    let mut i = 0;
    while (i < keys.length()) {
        let k = Cell { space: spaces[i], slot: keys[i] };
        if (host.store.contains(k)) *host.store.borrow_mut(k) = vals[i] else host.store.add(k, vals[i]);
        i = i + 1;
    };
}

#[test_only]
/// Remet les commissions perçues et le SUI détenu par l'hôte.
public fun restore_funds_for_testing(host: &mut Host, fees_accrued: u64, treasury: Coin<SUI>) {
    host.fees_accrued = fees_accrued;
    host.treasury.join(treasury.into_balance());
}

#[test_only]
/// Remet les jetons de type T détenus par l'hôte.
public fun restore_vault_for_testing<T>(host: &mut Host, held: Coin<T>) {
    let k = type_name::with_defining_ids<T>();
    if (!host.vaults.contains(k)) host.vaults.add(k, balance::zero<T>());
    host.vaults.borrow_mut<_, Balance<T>>(k).join(held.into_balance());
}

#[test_only]
/// Emplacement, dans l'espace de l'hôte, du solde natif d'un programme (pour les essais de cloisonnement).
public fun native_slot_for_testing(id: u64): u256 { native_slot(id) }
