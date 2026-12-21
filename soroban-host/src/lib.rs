// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! PivotHost — interpréteur du format pivot pour Stellar (Soroban).
//!
//! Exécute les MÊMES programmes que `contracts/PivotHost.sol` (compilés par
//! `src/bytecode.ts`), porté de `casper-host/src/pivot_host.rs`. Mêmes règles : chaque
//! programme a son espace de stockage et sa comptabilité, ne dépense que ce qu'il détient, et
//! ne peut prélever des jetons que chez l'appelant. Commission fixe par appel pour l'exploitant.
//!
//! Différences propres à Soroban :
//! - il n'y a pas de « montant joint » : l'appel annonce `value`, et l'hôte prélève lui-même
//!   `commission + value` chez l'appelant par le contrat de l'actif natif (Stellar Asset
//!   Contract), ce que l'autorisation de l'appelant couvre ;
//! - il n'y a pas d'« appelant » implicite : l'appelant est un argument, et l'hôte exige son
//!   autorisation (`require_auth`). Les cosignataires sont eux aussi des adresses passées en
//!   argument dont l'hôte exige l'autorisation : c'est le mécanisme natif de Soroban, qui lie
//!   la signature à cet hôte, à ce point d'entrée et à tous ses arguments, et interdit le
//!   rejeu. L'enregistrement 0xFF (cosignature vérifiée par l'hôte) des autres chaînes est refusé ;
//! - une adresse est un objet (compte G… ou contrat C…) : le mot d'une adresse est le SHA-256
//!   de son encodage XDR, et l'hôte garde la table mot → adresse (l'appelant et les
//!   cosignataires y sont inscrits à chaque appel ; les autres adresses citées en argument
//!   sont passées dans `addresses`) ;
//! - les erreurs sont des codes sur 32 bits : le sélecteur entier (`Error(Contract, #sélecteur)`) ;
//! - les clés dérivées et les emplacements sont hachés en keccak-256 (fonction de l'hôte Soroban) ;
//! - les montants des actifs sont des `i128` (plafond de l'interface des jetons Stellar) ;
//! - les jetons sont prélevés chez l'appelant par `transfer`, sans approbation préalable ;
//! - chaque entrée de l'état est une entrée persistante dont la durée de vie est prolongée à
//!   l'écriture (voir `TTL_BUMP`) ; un mot nul n'est pas conservé ;
//! - les événements sont tous du type `PivotEvent { program, topic, data }`.
//!
//! NON AUDITÉ. Ne pas y déposer de valeur réelle.
#![no_std]
extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use primitive_types::U256;
use soroban_sdk::token::TokenClient;
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{contract, contractevent, contractimpl, contracttype, panic_with_error, Address, Bytes, BytesN, Env, Error};

// codes d'erreur : sélecteur entier, 4 premiers octets de keccak("Nom()") — voir src/bytecode.ts
const NOT_PORTED: u32 = 0x664c6fdd;
const NOT_PAYABLE: u32 = 0x1574f9f3;
const RECORD_MISSING: u32 = 0x17d4863c;
const DIVISION_BY_ZERO: u32 = 0x23d359a3;
const INCORRECT_NATIVE_AMOUNT: u32 = 0x5bf94aa4;
const MISSING_AUTHORIZATION: u32 = 0x8deff50f;
const INSUFFICIENT_BALANCE: u32 = 0xf4d678b8;
const BAD_PROGRAM: u32 = 0x763c9dd0;
const UNKNOWN_PROGRAM: u32 = 0x821a62f5;
const UNKNOWN_ENTRY: u32 = 0x363e9abc;
const BAD_ARGUMENTS: u32 = 0x1739bb9a;
const FEE_TOO_HIGH: u32 = 0xcd4e6167;
const UNKNOWN_ADDRESS: u32 = 0x27f5ce6b;
const CALL_TOO_DEEP: u32 = 0xfee74968;
const TEXT_TOO_LONG: u32 = 0xd88051b5;
const INDEX_OUT_OF_BOUNDS: u32 = 0x4e23d035;
/// Longueur maximale d'un texte, en octets.
const MAX_TEXT_LENGTH: usize = 1024;
/// Profondeur maximale des appels entre programmes (la même sur tous les interpréteurs).
const MAX_CALL_DEPTH: u8 = 8;

/// Plafond de la commission par appel, en stroops (10 XLM).
pub const MAX_FEE: i128 = 100_000_000;

/// Durée de vie redonnée à une entrée quand on l'écrit, en registres (environ 30 jours à 5 s).
pub const TTL_BUMP: u32 = 30 * 17_280;
/// En dessous de ce reste, la durée de vie est prolongée (un jour de moins que `TTL_BUMP`).
pub const TTL_THRESHOLD: u32 = TTL_BUMP - 17_280;

/// Événement émis par un programme : `topic` identifie l'événement d'origine ; `data` : les
/// mots de 32 octets, bout à bout.
#[contractevent(topics = ["pivot"], data_format = "single-value")]
pub struct PivotEvent {
    #[topic]
    pub program: u32,
    #[topic]
    pub topic: BytesN<32>,
    pub data: Bytes,
}

#[contractevent(topics = ["deployed"], data_format = "single-value")]
pub struct ProgramDeployed {
    #[topic]
    pub id: u32,
    pub deployer: Address,
}

#[contracttype]
#[derive(Clone)]
pub enum Key {
    Owner,
    /// contrat de l'actif natif (Stellar Asset Contract de XLM)
    Native,
    Fee,
    FeesAccrued,
    ProgramCount,
    Program(u32),
    /// adresse de programme (mot) → identifiant
    ProgramOf(BytesN<32>),
    NativeBalance(u32),
    TokenBalance(u32, Address),
    /// État, cloisonné par programme : (programme, emplacement). Un emplacement calculé ou empilé à
    /// la main par un programme ne désigne jamais que SON espace. L'espace 0 est celui de l'hôte (textes).
    Store(u32, BytesN<32>),
    /// mot → adresse
    Known(BytesN<32>),
}

struct Frame {
    id: u32,
    attached: U256,
    caller: U256,
    this: U256,
    /// profondeur des appels entre programmes
    depth: u8,
    pc: usize,
    stack: Vec<U256>,
    locals: Vec<U256>,
    /// listes passées en arguments, bout à bout ; l'argument vaut (début << 16) | longueur
    lists: Vec<U256>,
    /// comptes qui ont cosigné l'appel (en plus de l'appelant)
    cosigners: Vec<U256>,
    /// sous-programmes en cours : adresse de retour et variables de l'appelant
    calls: Vec<(usize, Vec<U256>)>,
}

fn is_neg(v: U256) -> bool {
    v.bit(255)
}

fn neg(v: U256) -> U256 {
    (!v).overflowing_add(U256::one()).0
}

fn abs(v: U256) -> U256 {
    if is_neg(v) {
        neg(v)
    } else {
        v
    }
}

fn be32(v: U256) -> [u8; 32] {
    let mut b = [0u8; 32];
    v.to_big_endian(&mut b);
    b
}

fn truth(b: bool) -> U256 {
    if b {
        U256::one()
    } else {
        U256::zero()
    }
}

/// Montant d'un actif Stellar (`i128`, jamais négatif) vu comme un mot.
fn word_of_amount(v: i128) -> U256 {
    U256::from(v as u128)
}

/// Mot → montant d'actif ; `None` s'il dépasse ce qu'un jeton Stellar peut représenter.
fn amount_of(v: U256) -> Option<i128> {
    if v > U256::from(i128::MAX as u128) {
        None
    } else {
        Some(v.low_u128() as i128)
    }
}

/// Replie une valeur dans son type (octet de type : nombre d'octets, 0 = 32 ; 0x80 = signé).
fn wrap(v: U256, ty: u8) -> U256 {
    let bytes = (ty & 0x7f) as usize;
    if bytes == 0 || bytes >= 32 {
        return v;
    }
    let mask = (U256::one() << (bytes * 8)) - U256::one();
    let low = v & mask;
    if ty & 0x80 != 0 && low.bit(bytes * 8 - 1) {
        low | !mask
    } else {
        low
    }
}

fn cmp(op: u8, signed: bool, l: U256, r: U256) -> bool {
    if op == 0 {
        return l == r;
    }
    if op == 1 {
        return l != r;
    }
    // ordre signé : on inverse le bit de signe pour comparer en non signé
    let (a, b) = if signed {
        let top = U256::one() << 255;
        (l ^ top, r ^ top)
    } else {
        (l, r)
    };
    match op {
        2 => a < b,
        3 => a <= b,
        4 => a > b,
        _ => a >= b,
    }
}

/// Arithmétique vérifiée dans les bornes du type ; `None` = dépassement.
fn arith(op: u8, ty: u8, l: U256, r: U256) -> Option<U256> {
    let bytes = (ty & 0x7f) as usize;
    let bits = if bytes == 0 || bytes > 32 { 256 } else { bytes * 8 };
    if ty & 0x80 == 0 {
        let v = match op {
            0 => l.checked_add(r)?,
            1 => l.checked_sub(r)?,
            2 => l.checked_mul(r)?,
            3 => l / r,
            4 => l % r,
            _ => l.checked_pow(r)?,
        };
        if bits < 256 && !(v >> bits).is_zero() {
            return None;
        }
        return Some(v);
    }
    let x = match op {
        0 => {
            let x = l.overflowing_add(r).0;
            if is_neg(l) == is_neg(r) && is_neg(x) != is_neg(l) {
                return None;
            }
            x
        }
        1 => {
            let x = l.overflowing_sub(r).0;
            if is_neg(l) != is_neg(r) && is_neg(x) != is_neg(l) {
                return None;
            }
            x
        }
        2 | 3 | 4 => {
            let mag = match op {
                2 => abs(l).checked_mul(abs(r))?,
                3 => abs(l) / abs(r),
                _ => abs(l) % abs(r),
            };
            let negative = if op == 4 { is_neg(l) } else { is_neg(l) != is_neg(r) };
            let limit = U256::one() << 255;
            if negative && !mag.is_zero() {
                if mag > limit {
                    return None;
                }
                neg(mag)
            } else {
                if mag >= limit {
                    return None;
                }
                mag
            }
        }
        _ => return None,
    };
    if bits < 256 && wrap(x, ty) != x {
        return None;
    }
    Some(x)
}

/// Écriture décimale d'un mot non signé.
fn decimal(mut v: U256) -> Vec<u8> {
    if v.is_zero() {
        return vec![b'0'];
    }
    let ten = U256::from(10u8);
    let mut out = Vec::with_capacity(78);
    while !v.is_zero() {
        let (q, r) = v.div_mod(ten);
        out.push(b'0' + r.low_u32() as u8);
        v = q;
    }
    out.reverse();
    out
}

fn fail(env: &Env, code: u32) -> ! {
    panic_with_error!(env, Error::from_contract_error(code))
}

fn sha256(env: &Env, data: &[u8]) -> [u8; 32] {
    env.crypto().sha256(&Bytes::from_slice(env, data)).to_array()
}

fn keccak(env: &Env, data: &[u8]) -> [u8; 32] {
    env.crypto().keccak256(&Bytes::from_slice(env, data)).to_array()
}

fn n32(env: &Env, v: U256) -> BytesN<32> {
    BytesN::from_array(env, &be32(v))
}

fn word_of(env: &Env, a: &Address) -> U256 {
    U256::from_big_endian(&env.crypto().sha256(&a.to_xdr(env)).to_array())
}

fn hash_words(env: &Env, words: &[U256]) -> U256 {
    let mut data: Vec<u8> = Vec::with_capacity(words.len() * 32);
    for w in words {
        data.extend_from_slice(&be32(*w));
    }
    U256::from_big_endian(&keccak(env, &data))
}

fn slot(env: &Env, id: u32, state: u8, keyed: bool, key: U256) -> U256 {
    let mut data = [0u8; 38];
    data[..4].copy_from_slice(&id.to_be_bytes());
    data[4] = state;
    data[5] = keyed as u8;
    data[6..].copy_from_slice(&be32(key));
    U256::from_big_endian(&keccak(env, &data))
}

fn program_address(env: &Env, id: u32) -> U256 {
    let mut data = Bytes::from_slice(env, b"pivot-program");
    data.append(&env.current_contract_address().to_xdr(env));
    data.extend_from_array(&id.to_be_bytes());
    U256::from_big_endian(&env.crypto().keccak256(&data).to_array())
}

/// Lit une entrée persistante.
fn get<V: soroban_sdk::TryFromVal<Env, soroban_sdk::Val>>(env: &Env, key: &Key) -> Option<V> {
    env.storage().persistent().get(key)
}

/// Écrit une entrée persistante et prolonge sa durée de vie.
fn put<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(env: &Env, key: &Key, value: &V) {
    let s = env.storage().persistent();
    s.set(key, value);
    s.extend_ttl(key, TTL_THRESHOLD, TTL_BUMP);
}

/// Lit un mot dans l'espace du programme `id` (0 : l'hôte).
fn load(env: &Env, id: u32, slot: U256) -> U256 {
    match get::<BytesN<32>>(env, &Key::Store(id, n32(env, slot))) {
        Some(v) => U256::from_big_endian(&v.to_array()),
        None => U256::zero(),
    }
}

/// Un mot nul n'est pas conservé : l'entrée est retirée (une entrée absente se lit zéro).
fn save(env: &Env, id: u32, slot: U256, value: U256) {
    let key = Key::Store(id, n32(env, slot));
    if value.is_zero() {
        env.storage().persistent().remove(&key);
    } else {
        put(env, &key, &n32(env, value));
    }
}

fn balance(env: &Env, key: &Key) -> i128 {
    get::<i128>(env, key).unwrap_or(0)
}

fn program_of(env: &Env, word: U256) -> Option<u32> {
    get::<u32>(env, &Key::ProgramOf(n32(env, word)))
}

fn learn(env: &Env, a: &Address) -> U256 {
    let w = word_of(env, a);
    let key = Key::Known(n32(env, w));
    if !env.storage().persistent().has(&key) {
        put(env, &key, a);
    }
    w
}

fn address(env: &Env, word: U256) -> Address {
    match get::<Address>(env, &Key::Known(n32(env, word))) {
        Some(a) => a,
        None => fail(env, UNKNOWN_ADDRESS),
    }
}

fn native_token(env: &Env) -> TokenClient<'_> {
    let a: Address = env.storage().instance().get(&Key::Native).unwrap();
    TokenClient::new(env, &a)
}

fn only_owner(env: &Env) {
    let owner: Address = env.storage().instance().get(&Key::Owner).unwrap();
    owner.require_auth();
}

/// Code d'un programme, copié dans la mémoire du contrat.
fn code_of(env: &Env, id: u32) -> Vec<u8> {
    let key = Key::Program(id);
    let program: Bytes = match get(env, &key) {
        Some(p) => p,
        None => fail(env, UNKNOWN_PROGRAM),
    };
    env.storage().persistent().extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
    let mut code = vec![0u8; program.len() as usize];
    program.copy_into_slice(&mut code);
    code
}

/// Signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts.
fn ots_verify(env: &Env, key: U256, digest: U256, sig: &[U256]) -> bool {
    if sig.len() != 67 {
        return false;
    }
    let digest = be32(digest);
    let mut ends = Vec::with_capacity(67 * 32);
    let mut sum = 0u32;
    for (i, s) in sig.iter().enumerate() {
        let d = if i < 64 {
            let d = ((digest[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 15) as u32;
            sum += 15 - d;
            d
        } else {
            (sum >> (4 * (66 - i))) & 15
        };
        let mut x = [0u8; 34];
        x[..32].copy_from_slice(&be32(*s));
        x[32] = i as u8;
        for j in d..15 {
            x[33] = j as u8;
            let h = sha256(env, &x);
            x[..32].copy_from_slice(&h);
        }
        ends.extend_from_slice(&x[..32]);
    }
    U256::from_big_endian(&sha256(env, &ends)) == key
}

#[contract]
pub struct PivotHost;

#[contractimpl]
impl PivotHost {
    /// `native` : adresse du contrat de l'actif natif sur ce réseau ; `fee` : commission par appel.
    pub fn __constructor(env: Env, owner: Address, native: Address, fee: i128) {
        if !(0..=MAX_FEE).contains(&fee) {
            fail(&env, FEE_TOO_HIGH);
        }
        let s = env.storage().instance();
        s.set(&Key::Owner, &owner);
        s.set(&Key::Native, &native);
        s.set(&Key::Fee, &fee);
        learn(&env, &env.current_contract_address());
    }

    // ───────────────────────────── exploitant

    pub fn set_fee(env: Env, fee: i128) {
        only_owner(&env);
        if !(0..=MAX_FEE).contains(&fee) {
            fail(&env, FEE_TOO_HIGH);
        }
        env.storage().instance().set(&Key::Fee, &fee);
    }

    pub fn withdraw_fees(env: Env, to: Address) {
        only_owner(&env);
        let s = env.storage().instance();
        let amount: i128 = s.get(&Key::FeesAccrued).unwrap_or(0);
        s.set(&Key::FeesAccrued, &0i128);
        if amount > 0 {
            native_token(&env).transfer(&env.current_contract_address(), &to, &amount);
        }
    }

    pub fn transfer_ownership(env: Env, new_owner: Address) {
        only_owner(&env);
        env.storage().instance().set(&Key::Owner, &new_owner);
    }

    pub fn owner(env: Env) -> Address {
        env.storage().instance().get(&Key::Owner).unwrap()
    }

    pub fn fee(env: Env) -> i128 {
        env.storage().instance().get(&Key::Fee).unwrap_or(0)
    }

    pub fn fees_accrued(env: Env) -> i128 {
        env.storage().instance().get(&Key::FeesAccrued).unwrap_or(0)
    }

    // ───────────────────────────── programmes

    /// Dépose un programme pivot compilé (immuable) et renvoie son identifiant.
    pub fn add_program(env: Env, deployer: Address, program: Bytes) -> u32 {
        deployer.require_auth();
        let n = program.len() as usize;
        let mut head = [0u8; 4];
        if n >= 4 {
            program.slice(0..4).copy_into_slice(&mut head);
        }
        if n < 4 || n > 65535 || head[0] != b'P' || head[1] != b'V' || head[2] != b'1' || 4 + (head[3] as usize) * 6 > n {
            fail(&env, BAD_PROGRAM);
        }
        let s = env.storage().instance();
        let id = s.get::<_, u32>(&Key::ProgramCount).unwrap_or(0) + 1;
        s.set(&Key::ProgramCount, &id);
        s.extend_ttl(TTL_THRESHOLD, TTL_BUMP);
        put(&env, &Key::Program(id), &program);
        put(&env, &Key::ProgramOf(n32(&env, program_address(&env, id))), &id);
        ProgramDeployed { id, deployer }.publish(&env);
        id
    }

    /// Adresse d'un programme : ce qu'il voit comme `self`, ce qu'un programme appelé voit comme
    /// appelant, et ce qu'on vise pour l'appeler ou le payer. Ce n'est le mot d'aucun compte.
    pub fn program_address(env: Env, id: u32) -> BytesN<32> {
        n32(&env, program_address(&env, id))
    }

    pub fn program_count(env: Env) -> u32 {
        env.storage().instance().get(&Key::ProgramCount).unwrap_or(0)
    }

    pub fn native_balance(env: Env, id: u32) -> i128 {
        balance(&env, &Key::NativeBalance(id))
    }

    pub fn token_balance(env: Env, id: u32, token: Address) -> i128 {
        balance(&env, &Key::TokenBalance(id, token))
    }

    /// Lecture brute de l'état d'un programme.
    pub fn peek(env: Env, id: u32, state: u32, keyed: bool, key: BytesN<32>, offset: u32) -> BytesN<32> {
        let s = slot(&env, id, state as u8, keyed, U256::from_big_endian(&key.to_array())).overflowing_add(U256::from(offset)).0;
        n32(&env, load(&env, id, s))
    }

    /// Hachage de mots (32 octets chacun, bout à bout), tel que le calcule l'instruction de clé dérivée.
    pub fn hash_words(env: Env, words: Bytes) -> BytesN<32> {
        env.crypto().keccak256(&words).to_bytes()
    }

    /// Mot de 256 bits qui représente une adresse dans les programmes.
    pub fn word_of(env: Env, address: Address) -> BytesN<32> {
        n32(&env, word_of(&env, &address))
    }

    /// Appelle le point d'entrée `entry` du programme `id` au nom de `caller`, qui doit avoir
    /// autorisé l'appel. `value` : montant natif joint, que l'hôte prélève chez l'appelant avec
    /// la commission ; `args` : un mot de 32 octets par argument, bout à bout ; `addresses` : les
    /// adresses citées par ces mots ; `cosigners` : les comptes qui cosignent (leur autorisation
    /// est exigée) ; `blob` : textes longs et listes passés en arguments.
    pub fn invoke(env: Env, caller: Address, id: u32, entry: u32, value: i128, args: Bytes, addresses: soroban_sdk::Vec<Address>, cosigners: soroban_sdk::Vec<Address>, blob: Bytes) -> BytesN<32> {
        caller.require_auth();
        let caller_word = learn(&env, &caller);
        // une adresse n'autorise qu'une fois le même appel : doublons et appelant écartés
        let mut cosigned: Vec<U256> = Vec::new();
        for a in cosigners.iter() {
            let w = word_of(&env, &a);
            if w == caller_word || cosigned.contains(&w) {
                continue;
            }
            a.require_auth();
            learn(&env, &a);
            cosigned.push(w);
        }
        env.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_BUMP);

        let code = code_of(&env, id);
        let c = code.as_slice();
        if entry >= c[3] as u32 {
            fail(&env, UNKNOWN_ENTRY);
        }
        let h = 4 + (entry as usize) * 6;
        let flags = c[h + 4];
        if flags & 2 != 0 {
            fail(&env, NOT_PORTED);
        }
        if value < 0 {
            fail(&env, BAD_ARGUMENTS);
        }
        let fee = Self::fee(env.clone());
        let total = match fee.checked_add(value) {
            Some(t) => t,
            None => fail(&env, INSUFFICIENT_BALANCE),
        };
        if total > 0 {
            // d'abord les fonds (sans eux l'appel n'a pas lieu), ensuite le droit de joindre un montant
            let native = native_token(&env);
            if native.balance(&caller) < total {
                fail(&env, INSUFFICIENT_BALANCE);
            }
            if value != 0 && flags & 1 == 0 {
                fail(&env, NOT_PAYABLE);
            }
            native.transfer(&caller, &env.current_contract_address(), &total);
            if value != 0 {
                let key = Key::NativeBalance(id);
                put(&env, &key, &(balance(&env, &key) + value));
            }
            if fee != 0 {
                env.storage().instance().set(&Key::FeesAccrued, &(Self::fees_accrued(env.clone()) + fee));
            }
        }
        let n_params = c[h + 2] as usize;
        if args.len() as usize != n_params * 32 {
            fail(&env, BAD_ARGUMENTS);
        }
        for a in addresses.iter() {
            learn(&env, &a);
        }
        let mut raw = vec![0u8; n_params * 32];
        args.copy_into_slice(&mut raw);
        let mut locals = vec![U256::zero(); (c[h + 3] as usize).max(n_params)];
        for i in 0..n_params {
            locals[i] = U256::from_big_endian(&raw[i * 32..i * 32 + 32]);
        }
        // après les arguments : textes longs et listes
        //   texte long : rang de l'argument (1 octet), longueur (2 octets), octets
        //   liste      : 0xFE, rang de l'argument, nombre d'éléments (2 octets), un mot par élément
        // (0xFF, la cosignature vérifiée par l'hôte sur les autres chaînes, n'existe pas ici : voir `cosigners`)
        let mut b = vec![0u8; blob.len() as usize];
        blob.copy_into_slice(&mut b);
        let blob = b.as_slice();
        let host = Host { env: &env, caller: caller.clone() };
        let mut lists: Vec<U256> = Vec::new();
        let mut p = 0usize;
        while p < blob.len() {
            if p + 3 > blob.len() {
                fail(&env, BAD_ARGUMENTS);
            }
            let index = blob[p] as usize;
            if index == 0xff {
                fail(&env, BAD_ARGUMENTS);
            }
            if index == 0xfe {
                if p + 4 > blob.len() {
                    fail(&env, BAD_ARGUMENTS);
                }
                let index = blob[p + 1] as usize;
                let n = ((blob[p + 2] as usize) << 8) | blob[p + 3] as usize;
                p += 4;
                if index >= n_params || p + n * 32 > blob.len() {
                    fail(&env, BAD_ARGUMENTS);
                }
                locals[index] = U256::from((lists.len() << 16) | n);
                for i in 0..n {
                    lists.push(U256::from_big_endian(&blob[p + i * 32..p + i * 32 + 32]));
                }
                p += n * 32;
                continue;
            }
            let len = ((blob[p + 1] as usize) << 8) | blob[p + 2] as usize;
            if index >= n_params || p + 3 + len > blob.len() {
                fail(&env, BAD_ARGUMENTS);
            }
            locals[index] = host.intern(&blob[p + 3..p + 3 + len]);
            p += 3 + len;
        }
        let mut f = Frame {
            id,
            attached: word_of_amount(value),
            caller: caller_word,
            this: program_address(&env, id),
            depth: 0,
            pc: ((c[h] as usize) << 8) | c[h + 1] as usize,
            stack: Vec::with_capacity(64),
            locals,
            lists,
            cosigners: cosigned,
            calls: Vec::new(),
        };
        n32(&env, host.run(&mut f, c))
    }
}

/// L'appel en cours : l'environnement et l'adresse de l'appelant (pour les prélèvements de jetons).
struct Host<'a> {
    env: &'a Env,
    caller: Address,
}

impl Host<'_> {
    fn fail(&self, code: u32) -> ! {
        fail(self.env, code)
    }

    fn pop(&self, f: &mut Frame) -> U256 {
        match f.stack.pop() {
            Some(v) => v,
            None => self.fail(BAD_PROGRAM),
        }
    }

    fn u8_at(&self, c: &[u8], p: usize) -> u8 {
        match c.get(p) {
            Some(v) => *v,
            None => self.fail(BAD_PROGRAM),
        }
    }

    fn u16_at(&self, c: &[u8], p: usize) -> usize {
        ((self.u8_at(c, p) as usize) << 8) | self.u8_at(c, p + 1) as usize
    }

    /// Code d'erreur Soroban d'un sélecteur de 4 octets placé dans le programme : le sélecteur entier.
    fn code_at(&self, c: &[u8], p: usize) -> u32 {
        ((self.u16_at(c, p) as u32) << 16) | self.u16_at(c, p + 2) as u32
    }

    fn word_at(&self, c: &[u8], p: usize) -> U256 {
        if p + 32 > c.len() {
            self.fail(BAD_PROGRAM);
        }
        U256::from_big_endian(&c[p..p + 32])
    }

    fn local(&self, f: &Frame, i: usize) -> U256 {
        match f.locals.get(i) {
            Some(v) => *v,
            None => self.fail(BAD_PROGRAM),
        }
    }

    fn run(&self, f: &mut Frame, c: &[u8]) -> U256 {
        let env = self.env;
        loop {
            let op = self.u8_at(c, f.pc);
            f.pc += 1;
            match op {
                0x01 => {
                    f.stack.push(self.word_at(c, f.pc));
                    f.pc += 32;
                }
                0x02 => {
                    f.stack.push(U256::from(self.u8_at(c, f.pc)));
                    f.pc += 1;
                }
                0x10 => {
                    let i = self.u8_at(c, f.pc) as usize;
                    f.pc += 1;
                    f.stack.push(self.local(f, i));
                }
                0x11 => {
                    let i = self.u8_at(c, f.pc) as usize;
                    f.pc += 1;
                    let v = self.pop(f);
                    match f.locals.get_mut(i) {
                        Some(x) => *x = v,
                        None => self.fail(BAD_PROGRAM),
                    }
                }
                0x12 => f.stack.push(f.caller),
                0x13 => f.stack.push(f.this),
                0x14 => f.stack.push(U256::from(env.ledger().timestamp())),
                0x15 => f.stack.push(f.attached),
                0x16 => {
                    self.pop(f);
                }
                0x20 => {
                    let key = self.pop(f);
                    let s = slot(env, f.id, self.u8_at(c, f.pc), true, key);
                    f.pc += 1;
                    f.stack.push(s);
                }
                0x21 => {
                    let s = slot(env, f.id, self.u8_at(c, f.pc), false, U256::zero());
                    f.pc += 1;
                    f.stack.push(s);
                }
                0x22 => {
                    let v = self.pop(f).overflowing_add(U256::from(self.u8_at(c, f.pc))).0;
                    f.pc += 1;
                    f.stack.push(v);
                }
                0x23 => {
                    let slot = self.pop(f);
                    f.stack.push(load(env, f.id, slot));
                }
                0x24 => {
                    let slot = self.pop(f);
                    let v = self.pop(f);
                    save(env, f.id, slot, v);
                }
                0x25 => {
                    let slot = self.pop(f);
                    if load(env, f.id, slot).is_zero() {
                        self.fail(RECORD_MISSING);
                    }
                    f.stack.push(slot);
                }
                0x26 => {
                    let slot = self.pop(f);
                    if !load(env, f.id, slot).is_zero() {
                        self.fail(self.code_at(c, f.pc));
                    }
                    save(env, f.id, slot, U256::one());
                    f.pc += 4;
                }
                0x27 => {
                    let slot = self.pop(f);
                    let n = self.u8_at(c, f.pc) as u64;
                    f.pc += 1;
                    for i in 0..=n {
                        save(env, f.id, slot.overflowing_add(U256::from(i)).0, U256::zero());
                    }
                }
                0x30 => {
                    let r = self.pop(f);
                    let l = self.pop(f);
                    let o = self.u8_at(c, f.pc);
                    if (o == 3 || o == 4) && r.is_zero() {
                        self.fail(DIVISION_BY_ZERO);
                    }
                    match arith(o, self.u8_at(c, f.pc + 1), l, r) {
                        Some(v) => f.stack.push(v),
                        None => self.fail(self.code_at(c, f.pc + 2)),
                    }
                    f.pc += 6;
                }
                0x31 => {
                    let r = self.pop(f);
                    let l = self.pop(f);
                    f.stack.push(truth(cmp(self.u8_at(c, f.pc), self.u8_at(c, f.pc + 1) != 0, l, r)));
                    f.pc += 2;
                }
                0x32 => {
                    let v = self.pop(f);
                    f.stack.push(truth(v.is_zero()));
                }
                0x33 => {
                    let r = self.pop(f);
                    let l = self.pop(f);
                    let ty = self.u8_at(c, f.pc + 1);
                    let big = r >= U256::from(256u64);
                    let v = match self.u8_at(c, f.pc) {
                        0 => l & r,
                        1 => l | r,
                        2 => l ^ r,
                        3 => wrap(if big { U256::zero() } else { l << r.as_usize() }, ty),
                        _ => {
                            if ty & 0x80 != 0 && is_neg(l) {
                                // décalage arithmétique : le signe est propagé
                                if big {
                                    !U256::zero()
                                } else {
                                    !((!l) >> r.as_usize())
                                }
                            } else if big {
                                U256::zero()
                            } else {
                                l >> r.as_usize()
                            }
                        }
                    };
                    f.pc += 2;
                    f.stack.push(v);
                }
                0x34 => {
                    let v = self.pop(f);
                    f.stack.push(wrap(!v, self.u8_at(c, f.pc)));
                    f.pc += 1;
                }
                0x35 => {
                    let v = self.pop(f);
                    f.stack.push(wrap(v, self.u8_at(c, f.pc)));
                    f.pc += 1;
                }
                0x36 => {
                    let r = self.pop(f);
                    let l = self.pop(f);
                    let less = cmp(2, self.u8_at(c, f.pc + 1) != 0, l, r);
                    f.stack.push(if (self.u8_at(c, f.pc) == 0) == less { l } else { r });
                    f.pc += 2;
                }
                // adresse dérivée d'une clé : ici un mot d'adresse occupe déjà 256 bits, rien à tronquer
                0x37 => {}
                0x40 => f.pc = self.u16_at(c, f.pc),
                0x41 => {
                    let v = self.pop(f);
                    f.pc = if v.is_zero() { self.u16_at(c, f.pc) } else { f.pc + 2 };
                }
                0x42 => {
                    let v = self.pop(f);
                    f.pc = if !v.is_zero() { self.u16_at(c, f.pc) } else { f.pc + 2 };
                }
                0x43 => self.fail(self.code_at(c, f.pc)),
                0x44 => {
                    let topic = self.word_at(c, f.pc);
                    let n = self.u8_at(c, f.pc + 32) as usize;
                    f.pc += 33;
                    if n > f.stack.len() {
                        self.fail(BAD_PROGRAM);
                    }
                    let at = f.stack.len() - n;
                    let mut data = Bytes::new(env);
                    for w in &f.stack[at..] {
                        data.extend_from_array(&be32(*w));
                    }
                    f.stack.truncate(at);
                    PivotEvent { program: f.id, topic: n32(env, topic), data }.publish(env);
                }
                0x45 | 0x46 => {
                    let v = if op == 0x46 { self.pop(f) } else { U256::zero() };
                    // fin d'un sous-programme : on reprend chez l'appelant, avec ses variables
                    match f.calls.pop() {
                        None => return v,
                        Some((pc, locals)) => {
                            f.pc = pc;
                            f.locals = locals;
                            f.stack.push(v);
                        }
                    }
                }
                0x18 => {
                    // sous-programme : adresse (2 octets), nombre d'arguments, nombre de variables
                    if f.calls.len() >= 16 {
                        self.fail(CALL_TOO_DEEP);
                    }
                    let target = self.u16_at(c, f.pc);
                    let n = self.u8_at(c, f.pc + 2) as usize;
                    let mut locals = vec![U256::zero(); (self.u8_at(c, f.pc + 3) as usize).max(n)];
                    if f.stack.len() < n {
                        self.fail(BAD_PROGRAM);
                    }
                    let at = f.stack.len() - n;
                    locals[..n].copy_from_slice(&f.stack[at..]);
                    f.stack.truncate(at);
                    f.calls.push((f.pc + 4, core::mem::replace(&mut f.locals, locals)));
                    f.pc = target;
                }
                0x50 => {
                    let n = self.u8_at(c, f.pc) as usize;
                    f.pc += 1;
                    if n > f.stack.len() {
                        self.fail(BAD_PROGRAM);
                    }
                    let words = f.stack.split_off(f.stack.len() - n);
                    f.stack.push(hash_words(env, &words));
                }
                0x60 => self.native(f),
                0x61 => self.token(f),
                0x65 => f.stack.push(word_of_amount(balance(env, &Key::NativeBalance(f.id)))),
                0x66 => {
                    let token = address(env, self.pop(f));
                    f.stack.push(word_of_amount(balance(env, &Key::TokenBalance(f.id, token))));
                }
                0x67 => {
                    let who = self.pop(f);
                    let token = address(env, self.pop(f));
                    let v = if let Some(pid) = program_of(env, who) {
                        balance(env, &Key::TokenBalance(pid, token))
                    } else {
                        TokenClient::new(env, &token).balance(&address(env, who))
                    };
                    f.stack.push(word_of_amount(v));
                }
                0x68 => {
                    let token = address(env, self.pop(f));
                    f.stack.push(U256::from(TokenClient::new(env, &token).decimals()));
                }
                0x70 => self.xcall(f, c),
                0x71 => {
                    let len = self.u16_at(c, f.pc);
                    let from = f.pc + 2;
                    if from + len > c.len() {
                        self.fail(BAD_PROGRAM);
                    }
                    f.pc = from + len;
                    let w = self.intern(&c[from..from + len]);
                    f.stack.push(w);
                }
                0x72 => {
                    let right = self.pop(f);
                    let left = self.pop(f);
                    let mut b = self.bytes_of(left);
                    b.extend_from_slice(&self.bytes_of(right));
                    let w = self.intern(&b);
                    f.stack.push(w);
                }
                0x73 => {
                    let v = self.pop(f);
                    let w = self.intern(&decimal(v));
                    f.stack.push(w);
                }
                0x74 => {
                    let w = self.pop(f);
                    let last = w.low_u32() & 0xff;
                    let n = if last == 0xff { load(env, 0, slot(env, 0, 255, true, w)) } else { U256::from(last.min(31)) };
                    f.stack.push(n);
                }
                0x17 => {
                    // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire
                    let who = self.pop(f);
                    f.stack.push(truth(who == f.caller || f.cosigners.contains(&who)));
                }
                0x19 => {
                    // SHA-256 des n mots du haut de la pile, mis bout à bout
                    let n = self.u8_at(c, f.pc) as usize;
                    f.pc += 1;
                    if f.stack.len() < n {
                        self.fail(BAD_PROGRAM);
                    }
                    let at = f.stack.len() - n;
                    let mut data = Vec::with_capacity(n * 32);
                    for w in &f.stack[at..] {
                        data.extend_from_slice(&be32(*w));
                    }
                    f.stack.truncate(at);
                    f.stack.push(U256::from_big_endian(&sha256(env, &data)));
                }
                0x1a => {
                    let l = self.pop(f);
                    let digest = self.pop(f);
                    let key = self.pop(f);
                    let n = (l.low_u32() & 0xffff) as usize;
                    let start = l >> 16;
                    let ok = start <= U256::from(f.lists.len()) && start.as_usize() + n <= f.lists.len() && ots_verify(env, key, digest, &f.lists[start.as_usize()..start.as_usize() + n]);
                    f.stack.push(truth(ok));
                }
                0x75 => {
                    let l = self.pop(f);
                    f.stack.push(U256::from(l.low_u32() & 0xffff));
                }
                0x76 => {
                    let i = self.pop(f);
                    let l = self.pop(f);
                    let n = U256::from(l.low_u32() & 0xffff);
                    let at = (l >> 16).overflowing_add(i).0;
                    if i >= n || at >= U256::from(f.lists.len()) {
                        self.fail(INDEX_OUT_OF_BOUNDS);
                    }
                    f.stack.push(f.lists[at.as_usize()]);
                }
                _ => self.fail(BAD_PROGRAM),
            }
        }
    }

    // ───────────────────────────── textes
    // Jusqu'à 31 octets : dans le mot (octets à gauche, longueur dans le dernier octet). Au-delà
    // (1 024 au plus) : le mot est l'empreinte du contenu terminée par 0xFF, et les octets sont
    // rangés une fois pour toutes, communs à tous les programmes : longueur, puis données.

    fn intern(&self, b: &[u8]) -> U256 {
        let env = self.env;
        let n = b.len();
        if n == 0 {
            return U256::zero();
        }
        if n <= 31 {
            let mut w = [0u8; 32];
            w[..n].copy_from_slice(b);
            w[31] = n as u8;
            return U256::from_big_endian(&w);
        }
        if n > MAX_TEXT_LENGTH {
            self.fail(TEXT_TOO_LONG);
        }
        let mut h = keccak(env, b);
        h[31] = 0xff;
        let w = U256::from_big_endian(&h);
        let at = slot(env, 0, 255, true, w);
        if !load(env, 0, at).is_zero() {
            return w;
        }
        save(env, 0, at, U256::from(n));
        for (i, chunk) in b.chunks(32).enumerate() {
            let mut x = [0u8; 32];
            x[..chunk.len()].copy_from_slice(chunk);
            save(env, 0, at.overflowing_add(U256::from(1 + i)).0, U256::from_big_endian(&x));
        }
        w
    }

    fn bytes_of(&self, w: U256) -> Vec<u8> {
        let env = self.env;
        let b = be32(w);
        if b[31] != 0xff {
            return b[..(b[31] as usize).min(31)].to_vec();
        }
        let at = slot(env, 0, 255, true, w);
        let len = load(env, 0, at);
        if len.is_zero() || len > U256::from(MAX_TEXT_LENGTH) {
            self.fail(BAD_ARGUMENTS);
        }
        let n = len.as_usize();
        let mut out = Vec::with_capacity(n + 32);
        for i in 0..(n + 31) / 32 {
            out.extend_from_slice(&be32(load(env, 0, at.overflowing_add(U256::from(1 + i)).0)));
        }
        out.truncate(n);
        out
    }

    /// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
    /// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
    fn xcall(&self, f: &mut Frame, c: &[u8]) {
        let env = self.env;
        let entry = self.u8_at(c, f.pc);
        let n = self.u8_at(c, f.pc + 1) as usize;
        f.pc += 2;
        if f.depth >= MAX_CALL_DEPTH {
            self.fail(CALL_TOO_DEEP);
        }
        if f.stack.len() < n + 1 {
            self.fail(BAD_PROGRAM);
        }
        let args = f.stack.split_off(f.stack.len() - n);
        let target = self.pop(f);
        let id = match program_of(env, target) {
            Some(id) => id,
            None => self.fail(UNKNOWN_PROGRAM),
        };
        let program = code_of(env, id);
        let code = program.as_slice();
        if entry >= code[3] {
            self.fail(UNKNOWN_ENTRY);
        }
        let h = 4 + (entry as usize) * 6;
        if code[h + 4] & 2 != 0 {
            self.fail(NOT_PORTED);
        }
        if code[h + 2] as usize != n {
            self.fail(BAD_ARGUMENTS);
        }
        let mut locals = vec![U256::zero(); (code[h + 3] as usize).max(n)];
        locals[..n].copy_from_slice(&args);
        let mut g = Frame {
            id,
            attached: U256::zero(),
            caller: f.this,
            this: target,
            depth: f.depth + 1,
            pc: ((code[h] as usize) << 8) | code[h + 1] as usize,
            stack: Vec::with_capacity(64),
            locals,
            lists: Vec::new(),
            cosigners: Vec::new(),
            calls: Vec::new(),
        };
        let r = self.run(&mut g, code);
        f.stack.push(r);
    }

    // ───────────────────────────── actifs (mêmes règles que la machine de référence)

    fn pay_native(&self, id: u32, to: U256, amount: U256) {
        let env = self.env;
        let key = Key::NativeBalance(id);
        let have = balance(env, &key);
        let amount = match amount_of(amount) {
            Some(a) if a <= have => a,
            _ => self.fail(INSUFFICIENT_BALANCE),
        };
        put(env, &key, &(have - amount));
        // un programme est crédité dans les comptes de l'hôte, un compte est payé réellement
        if let Some(pid) = program_of(env, to) {
            let key = Key::NativeBalance(pid);
            put(env, &key, &(balance(env, &key) + amount));
            return;
        }
        let to = address(env, to);
        if amount > 0 {
            native_token(env).transfer(&env.current_contract_address(), &to, &amount);
        }
    }

    /// Pile : from, to, amount.
    fn native(&self, f: &mut Frame) {
        let amount = self.pop(f);
        let to = self.pop(f);
        let from = self.pop(f);
        if from == f.caller && from != f.this {
            // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
            if f.attached != amount {
                self.fail(INCORRECT_NATIVE_AMOUNT);
            }
            if to != f.this {
                self.pay_native(f.id, to, amount);
            }
        } else if from != f.this {
            self.fail(MISSING_AUTHORIZATION);
        } else if to != f.this {
            self.pay_native(f.id, to, amount);
        }
    }

    /// Pile : token, from, to, amount.
    fn token(&self, f: &mut Frame) {
        let env = self.env;
        let amount = self.pop(f);
        let to = self.pop(f);
        let from = self.pop(f);
        let token = address(env, self.pop(f));
        let me = env.current_contract_address();
        if from == f.this {
            if to == f.this {
                return;
            }
            let key = Key::TokenBalance(f.id, token.clone());
            let have = balance(env, &key);
            let amount = match amount_of(amount) {
                Some(a) if a <= have => a,
                _ => self.fail(INSUFFICIENT_BALANCE),
            };
            put(env, &key, &(have - amount));
            // vers un autre programme : les jetons restent chez l'hôte, seul le compte change
            if let Some(pid) = program_of(env, to) {
                let key = Key::TokenBalance(pid, token);
                put(env, &key, &(balance(env, &key) + amount));
                return;
            }
            let to = address(env, to);
            if amount > 0 {
                TokenClient::new(env, &token).transfer(&me, &to, &amount);
            }
        } else if from == f.caller && f.depth == 0 {
            // prélèvement chez l'appelant : son autorisation de l'appel couvre ce transfert
            let client = TokenClient::new(env, &token);
            let amount = match amount_of(amount) {
                Some(a) if a <= client.balance(&self.caller) => a,
                _ => self.fail(INSUFFICIENT_BALANCE),
            };
            if let Some(pid) = program_of(env, to) {
                let key = Key::TokenBalance(pid, token);
                put(env, &key, &(balance(env, &key) + amount));
                if amount > 0 {
                    client.transfer(&self.caller, &me, &amount);
                }
            } else {
                let to = address(env, to);
                if amount > 0 {
                    client.transfer(&self.caller, &to, &amount);
                }
            }
        } else {
            // jamais chez un tiers : son autorisation donnée à l'hôte ne vaut pas pour ce programme
            self.fail(MISSING_AUTHORIZATION);
        }
    }
}
