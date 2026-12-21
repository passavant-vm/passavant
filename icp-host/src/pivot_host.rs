// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! PivotHost — interpréteur du format pivot pour Internet Computer (canister, ic-cdk).
//!
//! Exécute les MÊMES programmes que `contracts/PivotHost.sol` (compilés par
//! `src/bytecode.ts`), avec les règles de `casper-host/src/pivot_host.rs` et de
//! `near-host/src/pivot_host.rs` dont ce fichier est le portage : chaque programme a son espace
//! de stockage et sa comptabilité, ne dépense que ce qu'il détient, et ne peut prélever des
//! jetons que chez l'appelant. Commission fixe par appel pour l'exploitant.
//!
//! Différences propres à Internet Computer :
//! - l'appelant est un « principal » (jusqu'à 29 octets), donné par le protocole (`msg_caller`) :
//!   le mot d'un compte est le SHA-256 des octets de son principal, et l'hôte garde la table
//!   mot → principal (l'appelant y est inscrit à chaque appel ; les autres comptes cités en
//!   argument sont passés dans `accounts`). Un mot que la table ne connaît pas ne peut pas être
//!   payé (`UnknownAddress`). Seul le sous-compte par défaut d'un principal est utilisé ;
//! - un appel ne transporte PAS de valeur : il n'y a pas de « montant joint ». La monnaie native
//!   est donc un grand livre ICRC-1/ICRC-2 désigné à l'installation (sur le réseau principal ce
//!   serait celui d'ICP), et tout passe par une BOURSE tenue par l'hôte : l'appelant autorise
//!   l'hôte auprès du grand livre (`icrc2_approve`), appelle `deposit` (l'hôte fait
//!   `icrc2_transfer_from`, appel asynchrone entre canisters, et crédite la bourse quand il a
//!   réussi), puis `invoke` avec `value` : commission et valeur sont prises dans sa bourse,
//!   pendant l'appel, sans aucun appel sortant ;
//! - les jetons (ICRC-1/ICRC-2) suivent la même voie : un programme ne prélève que dans la
//!   bourse de son appelant, jamais chez un tiers ;
//! - un appel entre canisters est asynchrone et ce qui précède le premier `await` est validé
//!   pour de bon : un programme ne peut donc pas payer « pendant » son exécution. Un paiement
//!   sortant (natif ou jeton) vers un compte est d'abord inscrit dans la bourse du bénéficiaire,
//!   dans le même message que le programme (tout ou rien : une erreur arrête le message par
//!   `trap` et le protocole annule tout l'état). Puis, le programme terminé, `invoke` pousse
//!   chaque paiement vers le grand livre (`icrc1_transfer`) ; si cet envoi échoue, le montant
//!   reste dans la bourse du bénéficiaire, qui le retire par `withdraw` ;
//! - un grand livre ICRC prélève ses frais à chaque transfert : ceux d'un dépôt sont payés par
//!   le déposant en plus du montant, ceux d'un paiement sortant sont retenus sur le montant
//!   (le bénéficiaire reçoit montant − frais). Un paiement qui ne dépasse pas les frais reste
//!   dans la bourse. Les frais et les décimales d'un jeton sont lus par `register_token` ;
//! - le solde d'un compte auprès d'un jeton ne se lit pas pendant l'appel (ce serait un appel
//!   asynchrone) : l'instruction 0x67 n'est servie que pour un programme, sinon `NotPorted` ;
//! - une erreur arrête le message avec le texte `pivot:xxxxxxxx` (les 4 octets du sélecteur,
//!   les mêmes que sur l'EVM), que l'appelant reçoit dans le rejet ;
//! - il n'y a pas de journal d'événements sur Internet Computer : les événements d'un appel sont
//!   rendus dans sa réponse ET gardés dans un journal de l'hôte (requête `events`) ;
//! - les montants sont des u128 (un grand livre ICRC n'a pas de borne, mais ICP tient sur 64 bits) ;
//! - les hachages (clés dérivées, textes, instruction 0x19) sont en SHA-256 ;
//! - un cosignataire signe en ed25519 et son compte est le principal « auto-authentifié » de sa
//!   clé (SHA-224 de la clé publique en DER, suivi de 0x02) : c'est le principal qu'il aurait en
//!   appelant lui-même. Un canister ne peut donc pas cosigner ;
//! - l'état est en mémoire stable (`ic-stable-structures`, un arbre B) : il survit aux mises à
//!   jour du code sans étape de sauvegarde (une sauvegarde du tas dans `pre_upgrade` échoue
//!   quand l'état dépasse ce qu'un seul message peut recopier, et le canister ne peut alors
//!   plus être mis à jour) ;
//! - c'est le canister qui paie l'exécution, en « cycles », pas l'appelant.
//!
//! NON AUDITÉ. Ne pas y déposer de valeur réelle.
use candid::{CandidType, Nat, Principal};
use ic_stable_structures::memory_manager::{MemoryId, MemoryManager, VirtualMemory};
use ic_stable_structures::{DefaultMemoryImpl, StableBTreeMap};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use uint::construct_uint;

construct_uint! {
    /// Mot de 256 bits de la machine pivot.
    pub struct U256(4);
}

/// Mot tel qu'il passe l'interface du canister : 32 octets, gros-boutiste.
pub type Word = [u8; 32];

// sélecteurs d'erreur : 4 premiers octets de keccak("Nom()") — voir src/bytecode.ts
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
const FEE_REQUIRED: u32 = 0x6604042a;
const FEE_TOO_HIGH: u32 = 0xcd4e6167;
const NOT_OWNER: u32 = 0x30cd7471;
const UNKNOWN_ADDRESS: u32 = 0x27f5ce6b;
const CALL_TOO_DEEP: u32 = 0xfee74968;
const TEXT_TOO_LONG: u32 = 0xd88051b5;
const INDEX_OUT_OF_BOUNDS: u32 = 0x4e23d035;
const BAD_SIGNATURE: u32 = 0x5cd5d233;
/// Longueur maximale d'un texte, en octets.
const MAX_TEXT_LENGTH: usize = 1024;
/// Profondeur maximale des appels entre programmes (la même sur tous les interpréteurs).
const MAX_CALL_DEPTH: u8 = 8;

/// Plafond de la commission par appel, dans la plus petite unité du grand livre natif (1 ICP = 10^8 e8s).
pub const MAX_FEE: u128 = 100_000_000;

// préfixes des clés de l'arbre en mémoire stable
const K_STORE: u8 = b's';
const K_PROGRAM: u8 = b'p';
const K_NATIVE: u8 = b'n';
const K_TOKEN: u8 = b't';
const K_KNOWN: u8 = b'k';
const K_PROGRAM_OF: u8 = b'o';
const K_COSIGN: u8 = b'c';
const K_PURSE: u8 = b'u';
const K_LEDGER: u8 = b'd';
const K_EVENT: u8 = b'e';
const K_CONFIG: u8 = b'C';

// ───────────────────────────── interface (Candid)

#[derive(CandidType, Deserialize)]
pub struct InitArgs {
    /// commission par appel, dans la plus petite unité du grand livre natif
    pub fee: Nat,
    /// grand livre ICRC-1/ICRC-2 qui tient lieu de monnaie native
    pub native_ledger: Principal,
    /// origine de l'heure vue par les programmes, en secondes Unix : ils lisent l'heure du protocole
    /// moins cette origine. 0 = l'heure Unix. Les essais s'en servent parce qu'un scénario commence à
    /// l'heure 1 alors que le protocole (et PocketIC) n'accepte pas d'heure antérieure à mai 2021.
    pub time_origin: u64,
}

#[derive(CandidType, Deserialize)]
pub struct InvokeArgs {
    pub id: u32,
    pub entry: u8,
    /// un mot de 32 octets par argument
    pub args: Vec<ByteBuf>,
    /// les comptes cités par ces mots (pour que l'hôte sache à qui payer)
    pub accounts: Vec<Principal>,
    /// textes longs, listes et cosignatures (voir `run_call`)
    pub texts: ByteBuf,
    /// valeur native passée au programme, prise dans la bourse de l'appelant (en plus de la commission)
    pub value: Nat,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Event {
    pub program: u32,
    pub topic: ByteBuf,
    pub data: Vec<ByteBuf>,
}

#[derive(CandidType, Deserialize, Debug)]
pub struct InvokeResult {
    /// mot renvoyé par le point d'entrée (nul s'il ne renvoie rien)
    pub ret: ByteBuf,
    pub events: Vec<Event>,
    /// instructions wasm exécutées pour cet appel, tous messages compris (compteur du protocole)
    pub instructions: u64,
    /// paiements sortants que le grand livre n'a pas acceptés : ils restent dans la bourse du bénéficiaire
    pub unpaid: u32,
}

#[derive(CandidType, Deserialize, Debug)]
pub struct LedgerInfo {
    pub decimals: u8,
    pub fee: Nat,
}

// ── ce que l'hôte utilise des normes ICRC-1 et ICRC-2

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Account {
    pub owner: Principal,
    pub subaccount: Option<ByteBuf>,
}

#[derive(CandidType, Deserialize, Debug)]
pub struct TransferArg {
    pub from_subaccount: Option<ByteBuf>,
    pub to: Account,
    pub amount: Nat,
    pub fee: Option<Nat>,
    pub memo: Option<ByteBuf>,
    pub created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize, Debug)]
pub enum TransferError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

#[derive(CandidType, Deserialize, Debug)]
pub struct TransferFromArgs {
    pub spender_subaccount: Option<ByteBuf>,
    pub from: Account,
    pub to: Account,
    pub amount: Nat,
    pub fee: Option<Nat>,
    pub memo: Option<ByteBuf>,
    pub created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize, Debug)]
pub enum TransferFromError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    InsufficientAllowance { allowance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

// ───────────────────────────── fonctions pures (aussi utilisées par le banc d'essai)

pub fn sha256(data: &[u8]) -> Word {
    Sha256::digest(data).into()
}

/// Mot de 256 bits qui représente un principal dans les programmes : le SHA-256 de ses octets.
pub fn principal_word(p: &Principal) -> Word {
    sha256(p.as_slice())
}

/// Principal « auto-authentifié » d'une clé ed25519 : SHA-224 de la clé publique en DER, puis 0x02.
/// C'est celui que le protocole attribue à qui signe ses appels avec cette clé.
pub fn principal_of_key(key: &[u8; 32]) -> Principal {
    // SubjectPublicKeyInfo d'une clé ed25519 (RFC 8410) : en-tête fixe de 12 octets, puis la clé
    let mut der = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    der.extend_from_slice(key);
    Principal::self_authenticating(der)
}

/// Ce qu'un cosignataire signe : cet interpréteur, le programme, le point d'entrée, l'appelant,
/// la valeur passée, un nonce de son choix, les arguments, puis les textes et les listes.
/// `host` et `caller` sont les mots (SHA-256 du principal) de l'hôte et de l'appelant.
pub fn cosign_message(host: &Word, id: u32, entry: u8, caller: &Word, value: u128, nonce: &[u8], args: &[Word], blob: &[u8]) -> Vec<u8> {
    let mut m = b"PivotCosign".to_vec();
    m.extend_from_slice(host);
    m.extend_from_slice(&id.to_be_bytes());
    m.push(entry);
    m.extend_from_slice(caller);
    m.extend_from_slice(&be32(U256::from(value)));
    m.extend_from_slice(nonce);
    for w in args {
        m.extend_from_slice(w);
    }
    m.extend_from_slice(blob);
    m
}

fn be32(v: U256) -> Word {
    v.to_big_endian()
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

/// Signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts.
fn ots_verify(key: U256, digest: U256, sig: &[U256]) -> bool {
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
            let h = sha256(&x);
            x[..32].copy_from_slice(&h);
        }
        ends.extend_from_slice(&x[..32]);
    }
    U256::from_big_endian(&sha256(&ends)) == key
}

fn truth(b: bool) -> U256 {
    if b {
        U256::one()
    } else {
        U256::zero()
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

fn fail(selector: u32) -> ! {
    ic_cdk::trap(format!("pivot:{selector:08x}"))
}

// ───────────────────────────── stockage brut
// Tout l'état est dans un arbre B en mémoire stable : clé = préfixe d'un octet puis la clé de la
// donnée. Un mot nul n'est pas rangé (l'entrée est retirée) : lire une entrée absente donne zéro.

type Memory = VirtualMemory<DefaultMemoryImpl>;

thread_local! {
    static MEMORY: RefCell<MemoryManager<DefaultMemoryImpl>> = RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));
    static STORE: RefCell<StableBTreeMap<Vec<u8>, Vec<u8>, Memory>> = RefCell::new(StableBTreeMap::init(MEMORY.with(|m| m.borrow().get(MemoryId::new(0)))));
}

fn storage_read(key: &[u8]) -> Option<Vec<u8>> {
    STORE.with(|s| s.borrow().get(&key.to_vec()))
}

fn storage_has(key: &[u8]) -> bool {
    STORE.with(|s| s.borrow().contains_key(&key.to_vec()))
}

fn storage_write(key: &[u8], value: &[u8]) {
    STORE.with(|s| s.borrow_mut().insert(key.to_vec(), value.to_vec()));
}

fn storage_remove(key: &[u8]) {
    STORE.with(|s| s.borrow_mut().remove(&key.to_vec()));
}

fn key1(prefix: u8, a: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + a.len());
    k.push(prefix);
    k.extend_from_slice(a);
    k
}

fn key2(prefix: u8, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut k = key1(prefix, a);
    k.extend_from_slice(b);
    k
}

fn get_word(key: &[u8]) -> U256 {
    match storage_read(key) {
        Some(v) => U256::from_big_endian(&v),
        None => U256::zero(),
    }
}

fn set_word(key: &[u8], v: U256) {
    if v.is_zero() {
        storage_remove(key);
    } else {
        storage_write(key, &be32(v));
    }
}

// L'état est cloisonné par programme : la clé d'un mot est (programme, emplacement). Un emplacement
// qu'un programme calcule ou empile lui-même (code écrit à la main, hors du compilateur) ne désigne
// donc jamais que SON espace. L'espace 0 n'appartient à aucun programme (ils sont numérotés à partir
// de 1) : c'est celui de l'hôte, où sont rangés les textes.
const HOST_SPACE: u32 = 0;

fn sload(id: u32, slot: U256) -> U256 {
    get_word(&key2(K_STORE, &id.to_be_bytes(), &be32(slot)))
}

fn sstore(id: u32, slot: U256, v: U256) {
    set_word(&key2(K_STORE, &id.to_be_bytes(), &be32(slot)), v)
}

fn native_of(id: u32) -> U256 {
    get_word(&key1(K_NATIVE, &id.to_be_bytes()))
}

fn set_native(id: u32, v: U256) {
    set_word(&key1(K_NATIVE, &id.to_be_bytes()), v)
}

fn token_of(id: u32, token: U256) -> U256 {
    get_word(&key2(K_TOKEN, &id.to_be_bytes(), &be32(token)))
}

fn set_token(id: u32, token: U256, v: U256) {
    set_word(&key2(K_TOKEN, &id.to_be_bytes(), &be32(token)), v)
}

fn purse_of(token: U256, who: U256) -> U256 {
    get_word(&key2(K_PURSE, &be32(token), &be32(who)))
}

fn set_purse(token: U256, who: U256, v: U256) {
    set_word(&key2(K_PURSE, &be32(token), &be32(who)), v)
}

fn program_of(word: U256) -> Option<u32> {
    storage_read(&key1(K_PROGRAM_OF, &be32(word))).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
}

fn program_code(id: u32) -> Option<Vec<u8>> {
    storage_read(&key1(K_PROGRAM, &id.to_be_bytes()))
}

// réglages de l'hôte : exploitant, commission, commissions perçues, nombre de programmes, grand livre natif, nombre d'événements
fn config(name: &[u8]) -> Option<Vec<u8>> {
    storage_read(&key1(K_CONFIG, name))
}

fn config_u128(name: &[u8]) -> u128 {
    config(name).map(|v| u128::from_be_bytes(v.try_into().unwrap_or([0u8; 16]))).unwrap_or(0)
}

fn set_config_u128(name: &[u8], v: u128) {
    storage_write(&key1(K_CONFIG, name), &v.to_be_bytes())
}

fn config_principal(name: &[u8]) -> Principal {
    Principal::from_slice(&config(name).unwrap_or_default())
}

fn learn(p: &Principal) -> U256 {
    let w = principal_word(p);
    let key = key1(K_KNOWN, &w);
    if !storage_has(&key) {
        storage_write(&key, p.as_slice());
    }
    U256::from_big_endian(&w)
}

fn known(word: U256) -> Option<Principal> {
    storage_read(&key1(K_KNOWN, &be32(word))).and_then(|v| Principal::try_from_slice(&v).ok())
}

/// Principal désigné par un mot ; `UnknownAddress` si la table ne le connaît pas.
fn address(word: U256) -> Principal {
    match known(word) {
        Some(p) => p,
        None => fail(UNKNOWN_ADDRESS),
    }
}

/// Décimales et frais de transfert d'un grand livre, lus par `register_token`.
fn ledger_info(token: U256) -> Option<(u8, u128)> {
    storage_read(&key1(K_LEDGER, &be32(token))).map(|v| (v[0], u128::from_be_bytes(v[1..17].try_into().unwrap())))
}

fn address_of_program(id: u32) -> U256 {
    let mut data = b"pivot-program".to_vec();
    data.extend_from_slice(&principal_word(&ic_cdk::api::canister_self()));
    data.extend_from_slice(&id.to_be_bytes());
    U256::from_big_endian(&sha256(&data))
}

fn hash(words: &[U256]) -> U256 {
    let mut data: Vec<u8> = Vec::with_capacity(words.len() * 32);
    for w in words {
        data.extend_from_slice(&be32(*w));
    }
    U256::from_big_endian(&sha256(&data))
}

fn slot(id: u32, state: u8, keyed: bool, key: U256) -> U256 {
    let mut data: Vec<u8> = Vec::with_capacity(38);
    data.extend_from_slice(&id.to_be_bytes());
    data.push(state);
    data.push(keyed as u8);
    data.extend_from_slice(&be32(key));
    U256::from_big_endian(&sha256(&data))
}

/// Montant d'un mot en unités du grand livre (u128) ; au-delà, personne ne le détient.
fn amount_of(v: U256) -> u128 {
    if !(v >> 128).is_zero() {
        fail(INSUFFICIENT_BALANCE);
    }
    v.as_u128()
}

fn nat_u128(n: &Nat) -> Option<u128> {
    u128::try_from(&n.0).ok()
}

fn word_of_blob(b: &[u8]) -> U256 {
    if b.len() != 32 {
        fail(BAD_ARGUMENTS);
    }
    U256::from_big_endian(b)
}

fn blob(w: U256) -> ByteBuf {
    ByteBuf::from(be32(w).to_vec())
}

fn only_owner() {
    if config_principal(b"owner") != ic_cdk::api::msg_caller() {
        fail(NOT_OWNER);
    }
}

// ───────────────────────────── installation et exploitant

#[ic_cdk::init]
fn init(args: InitArgs) {
    let fee = nat_u128(&args.fee).unwrap_or(u128::MAX);
    if fee > MAX_FEE {
        fail(FEE_TOO_HIGH);
    }
    storage_write(&key1(K_CONFIG, b"owner"), ic_cdk::api::msg_caller().as_slice());
    storage_write(&key1(K_CONFIG, b"native"), args.native_ledger.as_slice());
    set_config_u128(b"fee", fee);
    set_config_u128(b"origin", args.time_origin as u128);
    learn(&ic_cdk::api::canister_self());
    learn(&args.native_ledger);
}

#[ic_cdk::update]
fn set_fee(fee: Nat) {
    only_owner();
    let fee = nat_u128(&fee).unwrap_or(u128::MAX);
    if fee > MAX_FEE {
        fail(FEE_TOO_HIGH);
    }
    set_config_u128(b"fee", fee);
}

/// Verse les commissions perçues (moins les frais du grand livre). Si le transfert échoue, elles sont réinscrites.
#[ic_cdk::update]
async fn withdraw_fees(to: Principal) -> bool {
    only_owner();
    let amount = config_u128(b"fees");
    let native = config_principal(b"native");
    let Some((_, ledger_fee)) = ledger_info(U256::from_big_endian(&principal_word(&native))) else { fail(UNKNOWN_ADDRESS) };
    if amount <= ledger_fee {
        return false;
    }
    set_config_u128(b"fees", 0);
    let sent = send(native, to, amount - ledger_fee, ledger_fee).await;
    if !sent {
        set_config_u128(b"fees", config_u128(b"fees") + amount);
    }
    sent
}

#[ic_cdk::update]
fn transfer_ownership(new_owner: Principal) {
    only_owner();
    storage_write(&key1(K_CONFIG, b"owner"), new_owner.as_slice());
}

#[ic_cdk::query]
fn owner() -> Principal {
    config_principal(b"owner")
}

#[ic_cdk::query]
fn fee() -> Nat {
    Nat::from(config_u128(b"fee"))
}

#[ic_cdk::query]
fn fees_accrued() -> Nat {
    Nat::from(config_u128(b"fees"))
}

/// Origine de l'heure vue par les programmes (secondes Unix).
#[ic_cdk::query]
fn time_origin() -> u64 {
    config_u128(b"origin") as u64
}

/// Grand livre ICRC qui tient lieu de monnaie native.
#[ic_cdk::query]
fn native_ledger() -> Principal {
    config_principal(b"native")
}

// ───────────────────────────── programmes

/// Dépose un programme pivot compilé (immuable) et renvoie son identifiant.
#[ic_cdk::update]
fn add_program(program: ByteBuf) -> u32 {
    let p = program.as_slice();
    if p.len() < 4 || p.len() > 65535 || p[0] != b'P' || p[1] != b'V' || p[2] != b'1' || 4 + (p[3] as usize) * 6 > p.len() {
        fail(BAD_PROGRAM);
    }
    let id = config_u128(b"count") as u32 + 1;
    set_config_u128(b"count", id as u128);
    storage_write(&key1(K_PROGRAM, &id.to_be_bytes()), p);
    storage_write(&key1(K_PROGRAM_OF, &be32(address_of_program(id))), &id.to_be_bytes());
    id
}

/// Adresse d'un programme : ce qu'il voit comme `self`, ce qu'un programme appelé voit comme
/// appelant, et ce qu'on vise pour l'appeler ou le payer. Ce n'est le mot d'aucun principal.
#[ic_cdk::query]
fn program_address(id: u32) -> ByteBuf {
    blob(address_of_program(id))
}

#[ic_cdk::query]
fn program_count() -> u32 {
    config_u128(b"count") as u32
}

/// Monnaie native détenue par un programme.
#[ic_cdk::query]
fn native_balance(id: u32) -> Nat {
    Nat::from(native_of(id).as_u128())
}

/// Jetons détenus par un programme.
#[ic_cdk::query]
fn token_balance(id: u32, token: Principal) -> Nat {
    Nat::from(token_of(id, U256::from_big_endian(&principal_word(&token))).as_u128())
}

/// Ce qu'un compte a chez l'hôte auprès d'un grand livre (natif ou jeton) : déposé et pas encore
/// prélevé par un programme, ou reçu d'un programme et pas encore envoyé.
#[ic_cdk::query]
fn purse(token: Principal, account: Principal) -> Nat {
    Nat::from(purse_of(U256::from_big_endian(&principal_word(&token)), U256::from_big_endian(&principal_word(&account))).as_u128())
}

/// Lecture brute de l'état d'un programme.
#[ic_cdk::query]
fn peek(id: u32, state: u8, keyed: bool, key: ByteBuf, offset: u32) -> ByteBuf {
    let s = slot(id, state, keyed, word_of_blob(&key)).overflowing_add(U256::from(offset)).0;
    blob(sload(id, s))
}

/// Hachage de mots, tel que le calcule l'instruction de clé dérivée.
#[ic_cdk::query]
fn hash_words(words: Vec<ByteBuf>) -> ByteBuf {
    let words: Vec<U256> = words.iter().map(|w| word_of_blob(w)).collect();
    blob(hash(&words))
}

/// Mot de 256 bits qui représente un principal dans les programmes.
#[ic_cdk::query]
fn word_of(account: Principal) -> ByteBuf {
    ByteBuf::from(principal_word(&account).to_vec())
}

/// Événements gardés par l'hôte, du plus ancien au plus récent, à partir du rang `from` (500 au plus par requête).
#[ic_cdk::query]
fn events(from: u64, limit: u32) -> Vec<Event> {
    let count = config_u128(b"events") as u64;
    let mut out = vec![];
    let mut i = from;
    while i < count && out.len() < limit.min(500) as usize {
        if let Some(v) = storage_read(&key1(K_EVENT, &i.to_be_bytes())) {
            out.push(Event { program: u32::from_be_bytes(v[..4].try_into().unwrap()), topic: ByteBuf::from(v[4..36].to_vec()), data: v[36..].chunks(32).map(|c| ByteBuf::from(c.to_vec())).collect() });
        }
        i += 1;
    }
    out
}

#[ic_cdk::query]
fn event_count() -> u64 {
    config_u128(b"events") as u64
}

// ───────────────────────────── grands livres ICRC : inscription, dépôt, retrait

/// Lit les décimales et les frais d'un grand livre (deux appels asynchrones) et l'inscrit.
/// À refaire si le grand livre change ses frais. Nécessaire aussi pour le grand livre natif.
#[ic_cdk::update]
async fn register_token(token: Principal) -> LedgerInfo {
    let decimals: u8 = match ic_cdk::call::Call::unbounded_wait(token, "icrc1_decimals").await {
        Ok(r) => r.candid().unwrap_or_else(|_| fail(UNKNOWN_ADDRESS)),
        Err(_) => fail(UNKNOWN_ADDRESS),
    };
    let fee: Nat = match ic_cdk::call::Call::unbounded_wait(token, "icrc1_fee").await {
        Ok(r) => r.candid().unwrap_or_else(|_| fail(UNKNOWN_ADDRESS)),
        Err(_) => fail(UNKNOWN_ADDRESS),
    };
    let Some(fee128) = nat_u128(&fee) else { fail(UNKNOWN_ADDRESS) };
    let w = learn(&token);
    let mut v = vec![decimals];
    v.extend_from_slice(&fee128.to_be_bytes());
    storage_write(&key1(K_LEDGER, &be32(w)), &v);
    LedgerInfo { decimals, fee }
}

/// Dépôt dans la bourse de l'appelant : l'hôte prélève `amount` chez lui auprès du grand livre
/// (`icrc2_transfer_from` : l'appelant a d'abord autorisé l'hôte par `icrc2_approve`). La bourse
/// n'est créditée qu'une fois le transfert réussi. Rend le nouveau contenu de la bourse.
#[ic_cdk::update]
async fn deposit(token: Principal, amount: Nat) -> Result<Nat, String> {
    let me = ic_cdk::api::msg_caller();
    let t = U256::from_big_endian(&principal_word(&token));
    let Some((_, ledger_fee)) = ledger_info(t) else { return Err("grand livre non inscrit (register_token)".into()) };
    let Some(amount128) = nat_u128(&amount) else { return Err("montant hors bornes".into()) };
    let args = TransferFromArgs {
        spender_subaccount: None,
        from: Account { owner: me, subaccount: None },
        to: Account { owner: ic_cdk::api::canister_self(), subaccount: None },
        amount,
        fee: Some(Nat::from(ledger_fee)),
        memo: None,
        created_at_time: None,
    };
    let response = match ic_cdk::call::Call::unbounded_wait(token, "icrc2_transfer_from").with_arg(&args).await {
        Ok(r) => r,
        Err(e) => return Err(format!("appel du grand livre refusé : {e}")),
    };
    match response.candid::<Result<Nat, TransferFromError>>() {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(format!("icrc2_transfer_from : {e:?}")),
        Err(e) => return Err(format!("réponse du grand livre illisible : {e}")),
    }
    let who = learn(&me);
    let now = purse_of(t, who) + U256::from(amount128);
    set_purse(t, who, now);
    Ok(Nat::from(now.as_u128()))
}

/// Rend à l'appelant `amount` de sa bourse (il reçoit `amount` moins les frais du grand livre).
#[ic_cdk::update]
async fn withdraw(token: Principal, amount: Nat) -> Result<Nat, String> {
    let me = ic_cdk::api::msg_caller();
    let t = U256::from_big_endian(&principal_word(&token));
    let Some(amount) = nat_u128(&amount) else { return Err("montant hors bornes".into()) };
    if purse_of(t, U256::from_big_endian(&principal_word(&me))) < U256::from(amount) {
        return Err("bourse insuffisante".into());
    }
    if push(t, U256::from_big_endian(&principal_word(&me)), amount).await {
        Ok(Nat::from(amount))
    } else {
        Err("le grand livre a refusé le transfert (montant inférieur ou égal à ses frais ?) : la bourse est intacte".into())
    }
}

/// `icrc1_transfer` de l'hôte vers `to`. Vrai seulement si le grand livre a confirmé le transfert.
async fn send(ledger: Principal, to: Principal, amount: u128, ledger_fee: u128) -> bool {
    let args = TransferArg { from_subaccount: None, to: Account { owner: to, subaccount: None }, amount: Nat::from(amount), fee: Some(Nat::from(ledger_fee)), memo: None, created_at_time: None };
    match ic_cdk::call::Call::unbounded_wait(ledger, "icrc1_transfer").with_arg(&args).await {
        Ok(r) => matches!(r.candid::<Result<Nat, TransferError>>(), Ok(Ok(_))),
        Err(_) => false,
    }
}

/// Sort `amount` de la bourse de `who` et l'envoie par le grand livre. La bourse est débitée
/// AVANT l'appel (ce qui précède un `await` est validé) et recréditée si le transfert échoue.
/// Ne s'arrête jamais par `trap` : après un `await`, rien ne serait annulé.
async fn push(token: U256, who: U256, amount: u128) -> bool {
    let (Some(ledger), Some(to), Some((_, ledger_fee))) = (known(token), known(who), ledger_info(token)) else { return false };
    let have = purse_of(token, who);
    if amount <= ledger_fee || have < U256::from(amount) {
        return false;
    }
    set_purse(token, who, have - U256::from(amount));
    let sent = send(ledger, to, amount - ledger_fee, ledger_fee).await;
    if !sent {
        set_purse(token, who, purse_of(token, who) + U256::from(amount));
    }
    sent
}

// ───────────────────────────── appel d'un programme

/// Appelle le point d'entrée `entry` du programme `id`. `args` : un mot par argument ;
/// `accounts` : les principaux cités par ces mots ; `texts` : les textes longs passés en arguments
/// (rang de l'argument sur 1 octet, longueur sur 2, octets), puis listes et cosignatures.
/// `value` et la commission sont prises dans la bourse native de l'appelant.
///
/// Le programme s'exécute en entier dans le premier message : une erreur arrête ce message et le
/// protocole annule tout. Les paiements sortants, déjà inscrits dans les bourses, sont ensuite
/// poussés un à un vers les grands livres ; la réponse arrive après.
#[ic_cdk::update]
async fn invoke(a: InvokeArgs) -> InvokeResult {
    let args: Vec<U256> = a.args.iter().map(|w| word_of_blob(w)).collect();
    let Some(value) = nat_u128(&a.value) else { fail(INSUFFICIENT_BALANCE) };
    let mut host = Host { events: vec![], payouts: vec![], native: U256::from_big_endian(&principal_word(&config_principal(b"native"))), caller: U256::zero() };
    let ret = host.run_call(a.id, a.entry, args, a.accounts, a.texts.into_vec(), value);
    // les événements rejoignent le journal de l'hôte
    if !host.events.is_empty() {
        let mut n = config_u128(b"events") as u64;
        for e in host.events.iter() {
            let mut v = e.program.to_be_bytes().to_vec();
            v.extend_from_slice(&e.topic);
            for d in e.data.iter() {
                v.extend_from_slice(d);
            }
            storage_write(&key1(K_EVENT, &n.to_be_bytes()), &v);
            n += 1;
        }
        set_config_u128(b"events", n as u128);
    }
    // à partir d'ici l'état est validé à chaque `await` : plus aucun arrêt par `trap`
    let mut unpaid = 0u32;
    for (token, to, amount) in host.payouts.iter() {
        if !push(*token, *to, *amount).await {
            unpaid += 1;
        }
    }
    InvokeResult { ret: blob(ret), events: host.events, instructions: ic_cdk::api::call_context_instruction_counter(), unpaid }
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

/// Ce qu'un appel accumule en plus de l'état : événements émis et paiements à pousser.
struct Host {
    events: Vec<Event>,
    /// (grand livre, bénéficiaire, montant) : déjà inscrits dans la bourse du bénéficiaire
    payouts: Vec<(U256, U256, u128)>,
    /// mot du grand livre natif
    native: U256,
    /// mot du principal qui appelle l'hôte
    caller: U256,
}

impl Host {
    fn run_call(&mut self, id: u32, entry: u8, args: Vec<U256>, accounts: Vec<Principal>, texts: Vec<u8>, value: u128) -> U256 {
        let fee = config_u128(b"fee");
        let caller = learn(&ic_cdk::api::msg_caller());
        self.caller = caller;
        // commission et valeur : dans la bourse native de l'appelant (il n'y a pas de montant joint)
        let have = if fee == 0 && value == 0 { U256::zero() } else { purse_of(self.native, caller) };
        if have < U256::from(fee) {
            fail(FEE_REQUIRED);
        }
        let code = match program_code(id) {
            Some(p) => p,
            None => fail(UNKNOWN_PROGRAM),
        };
        let code = code.as_slice();
        if entry >= code[3] {
            fail(UNKNOWN_ENTRY);
        }
        let h = 4 + (entry as usize) * 6;
        let flags = code[h + 4];
        if flags & 2 != 0 {
            fail(NOT_PORTED);
        }
        let attached = U256::from(value);
        if value != 0 {
            if flags & 1 == 0 {
                fail(NOT_PAYABLE);
            }
            if have - U256::from(fee) < attached {
                fail(INSUFFICIENT_BALANCE);
            }
            set_native(id, native_of(id) + attached);
        }
        if fee != 0 || value != 0 {
            set_purse(self.native, caller, have - U256::from(fee) - attached);
            set_config_u128(b"fees", config_u128(b"fees") + fee);
        }
        let n_params = code[h + 2] as usize;
        if args.len() != n_params {
            fail(BAD_ARGUMENTS);
        }
        for a in accounts.iter() {
            learn(a);
        }
        let mut locals = vec![U256::zero(); (code[h + 3] as usize).max(n_params)];
        for (i, a) in args.iter().enumerate() {
            locals[i] = *a;
        }
        // après les arguments, dans cet ordre : textes longs et listes, puis cosignatures
        //   texte long  : rang de l'argument (1 octet), longueur (2 octets), octets
        //   liste       : 0xFE, rang de l'argument, nombre d'éléments (2 octets), un mot par élément
        //   cosignature : 0xFF, longueur (2 octets), nonce (32 octets), clé publique ed25519 (32), signature (64)
        let blob = texts.as_slice();
        let mut lists: Vec<U256> = Vec::new();
        let mut cosigners: Vec<U256> = Vec::new();
        let mut signed_end = blob.len();
        let mut p = 0usize;
        while p < blob.len() {
            if p + 3 > blob.len() {
                fail(BAD_ARGUMENTS);
            }
            let index = blob[p] as usize;
            if index == 0xff {
                let len = ((blob[p + 1] as usize) << 8) | blob[p + 2] as usize;
                if len < 33 || p + 3 + len > blob.len() {
                    fail(BAD_ARGUMENTS);
                }
                if cosigners.is_empty() {
                    signed_end = p;
                }
                let rec = &blob[p + 3..p + 3 + len];
                if rec.len() != 128 {
                    fail(BAD_SIGNATURE);
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&rec[32..64]);
                let mut sig = [0u8; 64];
                sig.copy_from_slice(&rec[64..]);
                let host = principal_word(&ic_cdk::api::canister_self());
                let wire: Vec<Word> = args.iter().map(|a| be32(*a)).collect();
                let message = cosign_message(&host, id, entry, &be32(caller), value, &rec[..32], &wire, &blob[..signed_end]);
                // le compte du signataire est le principal auto-authentifié de sa clé
                let signer = principal_of_key(&key);
                let mut once = message.clone();
                once.extend_from_slice(signer.as_slice());
                let once = key1(K_COSIGN, &sha256(&once));
                let valid = match ed25519_dalek::VerifyingKey::from_bytes(&key) {
                    Ok(k) => k.verify_strict(&message, &ed25519_dalek::Signature::from_bytes(&sig)).is_ok(),
                    Err(_) => false,
                };
                if storage_has(&once) || !valid {
                    fail(BAD_SIGNATURE);
                }
                storage_write(&once, &[1]);
                cosigners.push(learn(&signer));
                p += 3 + len;
                continue;
            }
            if !cosigners.is_empty() {
                fail(BAD_ARGUMENTS);
            }
            if index == 0xfe {
                if p + 4 > blob.len() {
                    fail(BAD_ARGUMENTS);
                }
                let index = blob[p + 1] as usize;
                let n = ((blob[p + 2] as usize) << 8) | blob[p + 3] as usize;
                p += 4;
                if index >= n_params || p + n * 32 > blob.len() {
                    fail(BAD_ARGUMENTS);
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
                fail(BAD_ARGUMENTS);
            }
            locals[index] = self.intern(&blob[p + 3..p + 3 + len]);
            p += 3 + len;
        }
        let mut f = Frame {
            id,
            attached,
            caller,
            this: address_of_program(id),
            depth: 0,
            pc: ((code[h] as usize) << 8) | code[h + 1] as usize,
            stack: Vec::with_capacity(64),
            locals,
            lists,
            cosigners,
            calls: Vec::new(),
        };
        self.run(&mut f, code)
    }

    fn pop(&self, f: &mut Frame) -> U256 {
        match f.stack.pop() {
            Some(v) => v,
            None => fail(BAD_PROGRAM),
        }
    }

    fn u8_at(&self, c: &[u8], p: usize) -> u8 {
        match c.get(p) {
            Some(v) => *v,
            None => fail(BAD_PROGRAM),
        }
    }

    fn u16_at(&self, c: &[u8], p: usize) -> usize {
        ((self.u8_at(c, p) as usize) << 8) | self.u8_at(c, p + 1) as usize
    }

    /// Sélecteur d'erreur de 4 octets placé dans le programme.
    fn code_at(&self, c: &[u8], p: usize) -> u32 {
        ((self.u16_at(c, p) as u32) << 16) | self.u16_at(c, p + 2) as u32
    }

    fn word_at(&self, c: &[u8], p: usize) -> U256 {
        if p + 32 > c.len() {
            fail(BAD_PROGRAM);
        }
        U256::from_big_endian(&c[p..p + 32])
    }

    fn local(&self, f: &Frame, i: usize) -> U256 {
        match f.locals.get(i) {
            Some(v) => *v,
            None => fail(BAD_PROGRAM),
        }
    }

    fn run(&mut self, f: &mut Frame, c: &[u8]) -> U256 {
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
                        None => fail(BAD_PROGRAM),
                    }
                }
                0x12 => f.stack.push(f.caller),
                0x13 => f.stack.push(f.this),
                // l'heure du protocole est en nanosecondes ; les programmes la voient en secondes depuis l'origine
                0x14 => f.stack.push(U256::from((ic_cdk::api::time() / 1_000_000_000).saturating_sub(config_u128(b"origin") as u64))),
                0x15 => f.stack.push(f.attached),
                0x16 => {
                    self.pop(f);
                }
                0x20 => {
                    let key = self.pop(f);
                    let s = slot(f.id, self.u8_at(c, f.pc), true, key);
                    f.pc += 1;
                    f.stack.push(s);
                }
                0x21 => {
                    let s = slot(f.id, self.u8_at(c, f.pc), false, U256::zero());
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
                    f.stack.push(sload(f.id, slot));
                }
                0x24 => {
                    let slot = self.pop(f);
                    let v = self.pop(f);
                    sstore(f.id, slot, v);
                }
                0x25 => {
                    let slot = self.pop(f);
                    if sload(f.id, slot).is_zero() {
                        fail(RECORD_MISSING);
                    }
                    f.stack.push(slot);
                }
                0x26 => {
                    let slot = self.pop(f);
                    if !sload(f.id, slot).is_zero() {
                        fail(self.code_at(c, f.pc));
                    }
                    sstore(f.id, slot, U256::one());
                    f.pc += 4;
                }
                0x27 => {
                    let slot = self.pop(f);
                    let n = self.u8_at(c, f.pc) as u64;
                    f.pc += 1;
                    for i in 0..=n {
                        sstore(f.id, slot.overflowing_add(U256::from(i)).0, U256::zero());
                    }
                }
                0x30 => {
                    let r = self.pop(f);
                    let l = self.pop(f);
                    let o = self.u8_at(c, f.pc);
                    if (o == 3 || o == 4) && r.is_zero() {
                        fail(DIVISION_BY_ZERO);
                    }
                    match arith(o, self.u8_at(c, f.pc + 1), l, r) {
                        Some(v) => f.stack.push(v),
                        None => fail(self.code_at(c, f.pc + 2)),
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
                // adresse dérivée d'une clé : ici le mot d'un compte occupe déjà 256 bits, rien à tronquer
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
                0x43 => fail(self.code_at(c, f.pc)),
                0x44 => {
                    let topic = self.word_at(c, f.pc);
                    let n = self.u8_at(c, f.pc + 32) as usize;
                    f.pc += 33;
                    if n > f.stack.len() {
                        fail(BAD_PROGRAM);
                    }
                    let data = f.stack.split_off(f.stack.len() - n);
                    self.events.push(Event { program: f.id, topic: blob(topic), data: data.iter().map(|w| blob(*w)).collect() });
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
                        fail(CALL_TOO_DEEP);
                    }
                    let target = self.u16_at(c, f.pc);
                    let n = self.u8_at(c, f.pc + 2) as usize;
                    let mut locals = vec![U256::zero(); (self.u8_at(c, f.pc + 3) as usize).max(n)];
                    if f.stack.len() < n {
                        fail(BAD_PROGRAM);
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
                        fail(BAD_PROGRAM);
                    }
                    let words = f.stack.split_off(f.stack.len() - n);
                    f.stack.push(hash(&words));
                }
                0x60 => self.native(f),
                0x61 => self.token(f),
                0x65 => f.stack.push(native_of(f.id)),
                0x66 => {
                    let token = self.pop(f);
                    address(token);
                    f.stack.push(token_of(f.id, token));
                }
                0x67 => {
                    let who = self.pop(f);
                    let token = self.pop(f);
                    address(token);
                    // le solde d'un compte auprès du grand livre ne se lit que par un appel asynchrone : hors de portée d'un programme
                    match program_of(who) {
                        Some(pid) => f.stack.push(token_of(pid, token)),
                        None => fail(NOT_PORTED),
                    }
                }
                0x68 => {
                    let token = self.pop(f);
                    // décimales lues une fois par `register_token`
                    match ledger_info(token) {
                        Some((d, _)) => f.stack.push(U256::from(d)),
                        None => fail(UNKNOWN_ADDRESS),
                    }
                }
                0x70 => self.xcall(f, c),
                0x71 => {
                    let len = self.u16_at(c, f.pc);
                    let from = f.pc + 2;
                    if from + len > c.len() {
                        fail(BAD_PROGRAM);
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
                    let w = self.intern(v.to_string().as_bytes());
                    f.stack.push(w);
                }
                0x74 => {
                    let w = self.pop(f);
                    let last = w.low_u32() & 0xff;
                    let n = if last == 0xff { sload(HOST_SPACE, slot(0, 255, true, w)) } else { U256::from(last.min(31)) };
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
                        fail(BAD_PROGRAM);
                    }
                    let words = f.stack.split_off(f.stack.len() - n);
                    f.stack.push(hash(&words));
                }
                0x1a => {
                    let l = self.pop(f);
                    let digest = self.pop(f);
                    let key = self.pop(f);
                    let n = (l.low_u32() & 0xffff) as usize;
                    let start = l >> 16;
                    let ok = start <= U256::from(f.lists.len()) && start.as_usize() + n <= f.lists.len() && ots_verify(key, digest, &f.lists[start.as_usize()..start.as_usize() + n]);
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
                        fail(INDEX_OUT_OF_BOUNDS);
                    }
                    f.stack.push(f.lists[at.as_usize()]);
                }
                _ => fail(BAD_PROGRAM),
            }
        }
    }

    // ───────────────────────────── textes
    // Jusqu'à 31 octets : dans le mot (octets à gauche, longueur dans le dernier octet). Au-delà
    // (1 024 au plus) : le mot est l'empreinte du contenu terminée par 0xFF, et les octets sont
    // rangés une fois pour toutes, communs à tous les programmes : longueur, puis données.

    fn intern(&mut self, b: &[u8]) -> U256 {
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
            fail(TEXT_TOO_LONG);
        }
        let mut h = sha256(b);
        h[31] = 0xff;
        let w = U256::from_big_endian(&h);
        let s = slot(0, 255, true, w);
        if !sload(HOST_SPACE, s).is_zero() {
            return w;
        }
        sstore(HOST_SPACE, s, U256::from(n));
        for (i, chunk) in b.chunks(32).enumerate() {
            let mut x = [0u8; 32];
            x[..chunk.len()].copy_from_slice(chunk);
            sstore(HOST_SPACE, s.overflowing_add(U256::from(1 + i)).0, U256::from_big_endian(&x));
        }
        w
    }

    fn bytes_of(&self, w: U256) -> Vec<u8> {
        let b = be32(w);
        if b[31] != 0xff {
            return b[..(b[31] as usize).min(31)].to_vec();
        }
        let s = slot(0, 255, true, w);
        let len = sload(HOST_SPACE, s);
        if len.is_zero() || len > U256::from(MAX_TEXT_LENGTH) {
            fail(BAD_ARGUMENTS);
        }
        let n = len.as_usize();
        let mut out = Vec::with_capacity(n + 32);
        for i in 0..(n + 31) / 32 {
            out.extend_from_slice(&be32(sload(HOST_SPACE, s.overflowing_add(U256::from(1 + i)).0)));
        }
        out.truncate(n);
        out
    }

    /// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
    /// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
    /// L'appel reste dans l'hôte : il est synchrone, contrairement à un appel entre canisters.
    fn xcall(&mut self, f: &mut Frame, c: &[u8]) {
        let entry = self.u8_at(c, f.pc);
        let n = self.u8_at(c, f.pc + 1) as usize;
        f.pc += 2;
        if f.depth >= MAX_CALL_DEPTH {
            fail(CALL_TOO_DEEP);
        }
        if f.stack.len() < n + 1 {
            fail(BAD_PROGRAM);
        }
        let args = f.stack.split_off(f.stack.len() - n);
        let target = self.pop(f);
        let id = match program_of(target) {
            Some(id) => id,
            None => fail(UNKNOWN_PROGRAM),
        };
        let code = match program_code(id) {
            Some(p) => p,
            None => fail(UNKNOWN_PROGRAM),
        };
        let code = code.as_slice();
        if entry >= code[3] {
            fail(UNKNOWN_ENTRY);
        }
        let h = 4 + (entry as usize) * 6;
        if code[h + 4] & 2 != 0 {
            fail(NOT_PORTED);
        }
        if code[h + 2] as usize != n {
            fail(BAD_ARGUMENTS);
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

    /// Paiement à un compte : inscrit dans sa bourse maintenant, poussé vers le grand livre après le programme.
    fn credit(&mut self, token: U256, to: U256, amount: U256) {
        address(to);
        if amount.is_zero() {
            return;
        }
        let amount128 = amount_of(amount);
        set_purse(token, to, purse_of(token, to) + amount);
        self.payouts.push((token, to, amount128));
    }

    fn pay_native(&mut self, id: u32, to: U256, amount: U256) {
        let have = native_of(id);
        if have < amount {
            fail(INSUFFICIENT_BALANCE);
        }
        set_native(id, have - amount);
        // un programme est crédité dans les comptes de l'hôte, un compte dans sa bourse
        if let Some(pid) = program_of(to) {
            set_native(pid, native_of(pid) + amount);
            return;
        }
        self.credit(self.native, to, amount);
    }

    /// Pile : from, to, amount.
    fn native(&mut self, f: &mut Frame) {
        let amount = self.pop(f);
        let to = self.pop(f);
        let from = self.pop(f);
        if from == f.caller && from != f.this {
            // l'appelant ne paie en natif que par la valeur passée, déjà créditée au programme
            if f.attached != amount {
                fail(INCORRECT_NATIVE_AMOUNT);
            }
            if to != f.this {
                self.pay_native(f.id, to, amount);
            }
        } else if from != f.this {
            fail(MISSING_AUTHORIZATION);
        } else if to != f.this {
            self.pay_native(f.id, to, amount);
        }
    }

    /// Pile : token, from, to, amount.
    fn token(&mut self, f: &mut Frame) {
        let amount = self.pop(f);
        let to = self.pop(f);
        let from = self.pop(f);
        let token = self.pop(f);
        address(token);
        if from == f.this {
            if to == f.this {
                return;
            }
            let have = token_of(f.id, token);
            if have < amount {
                fail(INSUFFICIENT_BALANCE);
            }
            set_token(f.id, token, have - amount);
            // vers un autre programme : les jetons restent chez l'hôte, seul le compte change
            if let Some(pid) = program_of(to) {
                set_token(pid, token, token_of(pid, token) + amount);
                return;
            }
            self.credit(token, to, amount);
        } else if from == f.caller && f.depth == 0 {
            // chez l'appelant : seulement ce qu'il a déposé chez l'hôte (sa bourse)
            let have = purse_of(token, from);
            if have < amount {
                fail(INSUFFICIENT_BALANCE);
            }
            if let Some(pid) = program_of(to) {
                set_purse(token, from, have - amount);
                set_token(pid, token, token_of(pid, token) + amount);
            } else {
                address(to);
                set_purse(token, from, have - amount);
                self.credit(token, to, amount);
            }
        } else {
            // jamais chez un tiers : ce qu'il a déposé chez l'hôte ne vaut pas pour ce programme
            fail(MISSING_AUTHORIZATION);
        }
    }
}

ic_cdk::export_candid!();

/// Interface Candid du canister, engendrée depuis les méthodes ci-dessus. Le fichier
/// `pivot_host.did` en est la copie (le test `candid_interface` vérifie qu'elle est à jour).
pub fn candid_interface() -> String {
    __export_service()
}
