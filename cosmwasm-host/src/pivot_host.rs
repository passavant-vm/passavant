// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! PivotHost — interpréteur du format pivot pour CosmWasm (chaînes Cosmos).
//!
//! Exécute les MÊMES programmes que `contracts/PivotHost.sol` (compilés par
//! `src/bytecode.ts`) ; porté de `casper-host/src/pivot_host.rs`. Mêmes règles : chaque
//! programme a son espace de stockage et sa comptabilité, ne dépense que ce qu'il détient,
//! et ne peut prélever des jetons que chez l'appelant. Commission fixe par appel pour
//! l'exploitant.
//!
//! Différences propres à CosmWasm :
//! - une adresse est un texte bech32 de longueur variable : le mot d'une adresse est le
//!   SHA-256 de ce texte, et l'hôte garde la table mot → adresse (l'appelant y est inscrit à
//!   chaque appel ; les autres adresses citées en argument sont passées dans `addresses`) ;
//! - une erreur est un texte : `pivot:` suivi du sélecteur de 4 octets en hexadécimal ;
//! - tous les hachages sont en SHA-256 (les clés dérivées diffèrent donc de celles de l'EVM) ;
//! - la monnaie native est UNE dénomination, fixée au déploiement (`denom`) ;
//! - un contrat n'appelle pas un autre contrat pendant son exécution : les paiements (natif
//!   et CW20) sont des messages émis à la fin de l'appel, dans l'ordre, et tout est annulé si
//!   l'un d'eux échoue. Pour refuser au même endroit et avec la même erreur que la machine de
//!   référence, l'hôte interroge d'abord le jeton (solde, autorisation) et tient compte des
//!   paiements déjà mis en attente dans le même appel ;
//! - les événements sont tous du type `wasm-pivot` (attributs `program`, `topic`, `data`) ;
//! - une cosignature est une signature secp256k1 (clé compressée de 33 octets, signature de
//!   64 octets) du SHA-256 du message ; l'adresse du signataire est celle d'un compte Cosmos
//!   ordinaire (RIPEMD-160 du SHA-256 de la clé).
//!
//! NON AUDITÉ. Ne pas y déposer de valeur réelle.
use cosmwasm_std::{to_json_binary, Addr, BankMsg, Binary, CanonicalAddr, Coin, CosmosMsg, Deps, DepsMut, Env, Event, HexBinary, MessageInfo, Response, StdError, StdResult, Storage, Uint128, WasmMsg};
use primitive_types::U256;
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
/// Longueur d'une cosignature : nonce (32), clé publique compressée (33), signature (64).
const COSIGN_LENGTH: usize = 32 + 33 + 64;

/// Plafond de la commission par appel, dans la plus petite unité de la dénomination
/// (10 unités pour une dénomination à 6 décimales).
pub const MAX_FEE: u128 = 10_000_000;

// ───────────────────────────── messages

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct InstantiateMsg {
    /// dénomination de la monnaie native que l'hôte accepte et paie (par exemple `uatom`)
    pub denom: String,
    /// commission par appel, dans cette dénomination
    pub fee: Uint128,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ExecuteMsg {
    SetFee { fee: Uint128 },
    WithdrawFees { to: String },
    TransferOwnership { new_owner: String },
    /// Dépose un programme pivot compilé (immuable) ; son identifiant est dans `data` (4 octets).
    AddProgram { program: HexBinary },
    /// Appelle le point d'entrée `entry` du programme `id`. `args` : un mot de 32 octets par
    /// argument, bout à bout ; `addresses` : les adresses citées par ces mots ; `texts` : textes
    /// longs, listes et cosignatures (voir `run_call`). Fonds joints = commission + montant
    /// pour le programme. Le mot renvoyé est dans `data` (32 octets).
    Invoke { id: u32, entry: u8, args: HexBinary, addresses: Vec<String>, texts: HexBinary },
}

/// Les mots sont rendus en hexadécimal (32 octets), les montants en décimal.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum QueryMsg {
    Owner {},
    Fee {},
    FeesAccrued {},
    Denom {},
    ProgramCount {},
    /// Adresse d'un programme (mot).
    ProgramAddress { id: u32 },
    NativeBalance { id: u32 },
    TokenBalance { id: u32, token: String },
    /// Lecture brute de l'état d'un programme.
    Peek { id: u32, state: u8, keyed: bool, key: HexBinary, offset: u32 },
    /// Hachage de mots, tel que le calcule l'instruction de clé dérivée.
    HashWords { words: HexBinary },
    /// Mot de 256 bits qui représente une adresse dans les programmes.
    WordOf { address: String },
    /// Identité de cet hôte dans les messages cosignés (32 octets).
    CosignHost {},
}

/// Interface minimale d'un jeton CW20.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Cw20Execute {
    Transfer { recipient: String, amount: Uint128 },
    TransferFrom { owner: String, recipient: String, amount: Uint128 },
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Cw20Query {
    Balance { address: String },
    TokenInfo {},
    Allowance { owner: String, spender: String },
}

#[derive(Deserialize)]
struct Cw20Balance {
    balance: Uint128,
}

#[derive(Deserialize)]
struct Cw20TokenInfo {
    decimals: u8,
}

#[derive(Deserialize)]
struct Cw20Allowance {
    allowance: Uint128,
}

// ───────────────────────────── erreurs, mots

type R<T> = Result<T, StdError>;

/// Erreur d'un sélecteur de 4 octets : `pivot:` + 8 chiffres hexadécimaux.
pub fn error_of(selector: u32) -> StdError {
    StdError::generic_err(format!("pivot:{selector:08x}"))
}

fn fail<T>(selector: u32) -> R<T> {
    Err(error_of(selector))
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn be32(v: U256) -> [u8; 32] {
    let mut b = [0u8; 32];
    v.to_big_endian(&mut b);
    b
}

fn word(b: &[u8]) -> U256 {
    U256::from_big_endian(b)
}

/// Mot d'une adresse : SHA-256 de son écriture bech32.
pub fn word_of(a: &str) -> U256 {
    word(&sha256(&[a.as_bytes()]))
}

/// Hachage de mots mis bout à bout.
pub fn hash_words(words: &[U256]) -> U256 {
    let mut data: Vec<u8> = Vec::with_capacity(words.len() * 32);
    for w in words {
        data.extend_from_slice(&be32(*w));
    }
    word(&sha256(&[&data]))
}

/// Découpe des octets en mots de 32 octets ; `None` si la longueur n'est pas un multiple de 32.
fn words_of(b: &[u8]) -> Option<Vec<U256>> {
    if b.len() % 32 != 0 {
        return None;
    }
    Some(b.chunks(32).map(word).collect())
}

/// Identité d'un hôte dans les messages cosignés : la chaîne ET le contrat (deux chaînes de
/// même préfixe peuvent donner la même adresse à deux contrats différents).
pub fn cosign_host(chain_id: &str, contract: &str) -> [u8; 32] {
    sha256(&[chain_id.as_bytes(), &[0], contract.as_bytes()])
}

/// Ce qu'un cosignataire signe : cet interpréteur, le programme, le point d'entrée, l'appelant,
/// le montant joint, un nonce de son choix, les arguments, puis les textes et les listes.
/// La signature porte sur le SHA-256 de ce message.
pub fn cosign_message(host: &[u8; 32], id: u32, entry: u8, caller: U256, attached: U256, nonce: &[u8], args: &[U256], blob: &[u8]) -> Vec<u8> {
    let mut m = b"PivotCosign".to_vec();
    m.extend_from_slice(host);
    m.extend_from_slice(&id.to_be_bytes());
    m.push(entry);
    for w in [caller, attached] {
        m.extend_from_slice(&be32(w));
    }
    m.extend_from_slice(nonce);
    for w in args {
        m.extend_from_slice(&be32(*w));
    }
    m.extend_from_slice(blob);
    m
}

/// Adresse canonique d'un compte Cosmos ordinaire : RIPEMD-160 du SHA-256 de sa clé secp256k1 compressée.
pub fn account_of_key(key: &[u8]) -> Vec<u8> {
    Ripemd160::digest(sha256(&[key])).to_vec()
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
        let mut x = be32(*s);
        for j in d..15 {
            x = sha256(&[&x, &[i as u8, j as u8]]);
        }
        ends.extend_from_slice(&x);
    }
    word(&sha256(&[&ends])) == key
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

// ───────────────────────────── stockage
// Clés : un octet de famille, puis la clé. Un mot nul n'est pas rangé (absent = 0).

const K_OWNER: &[u8] = b"owner";
const K_DENOM: &[u8] = b"denom";
const K_FEE: &[u8] = b"fee";
const K_FEES: &[u8] = b"fees";
const K_COUNT: &[u8] = b"count";

fn key(family: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = vec![family];
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}
fn k_program(id: u32) -> Vec<u8> {
    key(b'p', &[&id.to_be_bytes()])
}
fn k_native(id: u32) -> Vec<u8> {
    key(b'n', &[&id.to_be_bytes()])
}
fn k_token(id: u32, token: &Addr) -> Vec<u8> {
    key(b't', &[&id.to_be_bytes(), token.as_bytes()])
}
fn k_store(slot: U256) -> Vec<u8> {
    key(b's', &[&be32(slot)])
}
/// mot → adresse
fn k_known(w: U256) -> Vec<u8> {
    key(b'k', &[&be32(w)])
}
/// adresse de programme (mot) → identifiant
fn k_program_of(w: U256) -> Vec<u8> {
    key(b'a', &[&be32(w)])
}
/// cosignatures déjà utilisées : empreinte de (message signé, signataire)
fn k_cosign(h: &[u8; 32]) -> Vec<u8> {
    key(b'c', &[h])
}

fn get_word(s: &dyn Storage, k: &[u8]) -> U256 {
    s.get(k).map(|b| word(&b)).unwrap_or_default()
}

fn set_word(s: &mut dyn Storage, k: &[u8], v: U256) {
    if v.is_zero() {
        s.remove(k);
    } else {
        s.set(k, &be32(v));
    }
}

fn get_u32(s: &dyn Storage, k: &[u8]) -> Option<u32> {
    let b = s.get(k)?;
    Some(u32::from_be_bytes(b.as_slice().try_into().ok()?))
}

fn get_text(s: &dyn Storage, k: &[u8]) -> Option<String> {
    String::from_utf8(s.get(k)?).ok()
}

fn slot_of(id: u32, state: u8, keyed: bool, key: U256) -> U256 {
    word(&sha256(&[&id.to_be_bytes(), &[state, keyed as u8], &be32(key)]))
}

/// Case réelle : sha256(id || emplacement logique). Les textes (id 0) restent à leur clé brute,
/// hors de portée d'un SSTORE, qui n'écrit jamais que dans l'espace du programme en cours.
fn cell_of(id: u32, slot: U256) -> U256 {
    word(&sha256(&[&id.to_be_bytes(), &be32(slot)]))
}

/// Adresse d'un programme : ce qu'il voit comme `self`, ce qu'un programme appelé voit comme
/// appelant, et ce qu'on vise pour l'appeler ou le payer. Ce n'est le mot d'aucun compte.
pub fn program_address(host: &str, id: u32) -> U256 {
    word(&sha256(&[b"pivot-program", host.as_bytes(), &id.to_be_bytes()]))
}

fn to_u128(v: U256) -> Option<u128> {
    if (v >> 128).is_zero() {
        Some(v.low_u128())
    } else {
        None
    }
}

// ───────────────────────────── points d'entrée du contrat

#[cfg_attr(not(feature = "library"), cosmwasm_std::entry_point)]
pub fn instantiate(deps: DepsMut, env: Env, info: MessageInfo, msg: InstantiateMsg) -> StdResult<Response> {
    if msg.fee.u128() > MAX_FEE {
        return fail(FEE_TOO_HIGH);
    }
    if msg.denom.is_empty() || !info.funds.is_empty() {
        return fail(BAD_ARGUMENTS);
    }
    let me = env.contract.address.as_str();
    deps.storage.set(&k_known(word_of(me)), me.as_bytes());
    deps.storage.set(K_OWNER, info.sender.as_bytes());
    deps.storage.set(K_DENOM, msg.denom.as_bytes());
    set_word(deps.storage, K_FEE, U256::from(msg.fee.u128()));
    Ok(Response::new().add_attribute("action", "instantiate"))
}

#[cfg_attr(not(feature = "library"), cosmwasm_std::entry_point)]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> StdResult<Response> {
    let only_owner = |s: &dyn Storage| -> R<()> {
        // des fonds joints à un message d'exploitation resteraient bloqués
        if !info.funds.is_empty() {
            return fail(BAD_ARGUMENTS);
        }
        if get_text(s, K_OWNER).as_deref() != Some(info.sender.as_str()) {
            return fail(NOT_OWNER);
        }
        Ok(())
    };
    match msg {
        ExecuteMsg::SetFee { fee } => {
            only_owner(deps.storage)?;
            if fee.u128() > MAX_FEE {
                return fail(FEE_TOO_HIGH);
            }
            set_word(deps.storage, K_FEE, U256::from(fee.u128()));
            Ok(Response::new().add_attribute("action", "set_fee"))
        }
        ExecuteMsg::WithdrawFees { to } => {
            only_owner(deps.storage)?;
            let to = deps.api.addr_validate(&to)?;
            let amount = to_u128(get_word(deps.storage, K_FEES)).unwrap_or(0);
            set_word(deps.storage, K_FEES, U256::zero());
            let mut r = Response::new().add_attribute("action", "withdraw_fees");
            // la banque refuse un envoi nul
            if amount > 0 {
                let denom = get_text(deps.storage, K_DENOM).unwrap_or_default();
                r = r.add_message(BankMsg::Send { to_address: to.into_string(), amount: vec![Coin::new(amount, denom)] });
            }
            Ok(r)
        }
        ExecuteMsg::TransferOwnership { new_owner } => {
            only_owner(deps.storage)?;
            let new_owner = deps.api.addr_validate(&new_owner)?;
            deps.storage.set(K_OWNER, new_owner.as_bytes());
            Ok(Response::new().add_attribute("action", "transfer_ownership"))
        }
        ExecuteMsg::AddProgram { program } => {
            if !info.funds.is_empty() {
                return fail(BAD_ARGUMENTS);
            }
            let p = program.as_slice();
            if p.len() < 4 || p.len() > 65535 || p[0] != b'P' || p[1] != b'V' || p[2] != b'1' || 4 + (p[3] as usize) * 6 > p.len() {
                return fail(BAD_PROGRAM);
            }
            let id = get_u32(deps.storage, K_COUNT).unwrap_or(0) + 1;
            deps.storage.set(K_COUNT, &id.to_be_bytes());
            deps.storage.set(&k_program(id), p);
            deps.storage.set(&k_program_of(program_address(env.contract.address.as_str(), id)), &id.to_be_bytes());
            let event = Event::new("pivot-program").add_attribute("id", id.to_string()).add_attribute("deployer", info.sender.as_str());
            Ok(Response::new().add_event(event).set_data(Binary::from(id.to_be_bytes())))
        }
        ExecuteMsg::Invoke { id, entry, args, addresses, texts } => {
            let denom = get_text(deps.storage, K_DENOM).unwrap_or_default();
            let mut host = Host { deps, env, sender: info.sender, denom, msgs: Vec::new(), events: Vec::new(), pending: Vec::new(), spent: Vec::new() };
            let Some(args) = words_of(args.as_slice()) else { return fail(BAD_ARGUMENTS) };
            let ret = host.run_call(id, entry, args, addresses, texts.as_slice(), &info.funds)?;
            Ok(Response::new().add_messages(host.msgs).add_events(host.events).set_data(Binary::from(be32(ret))))
        }
    }
}

#[cfg_attr(not(feature = "library"), cosmwasm_std::entry_point)]
pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> StdResult<Binary> {
    let s = deps.storage;
    let hex = |w: U256| HexBinary::from(be32(w));
    match msg {
        QueryMsg::Owner {} => to_json_binary(&get_text(s, K_OWNER)),
        QueryMsg::Fee {} => to_json_binary(&get_word(s, K_FEE).to_string()),
        QueryMsg::FeesAccrued {} => to_json_binary(&get_word(s, K_FEES).to_string()),
        QueryMsg::Denom {} => to_json_binary(&get_text(s, K_DENOM)),
        QueryMsg::ProgramCount {} => to_json_binary(&get_u32(s, K_COUNT).unwrap_or(0)),
        QueryMsg::ProgramAddress { id } => to_json_binary(&hex(program_address(env.contract.address.as_str(), id))),
        QueryMsg::NativeBalance { id } => to_json_binary(&get_word(s, &k_native(id)).to_string()),
        QueryMsg::TokenBalance { id, token } => to_json_binary(&get_word(s, &k_token(id, &deps.api.addr_validate(&token)?)).to_string()),
        QueryMsg::Peek { id, state, keyed, key, offset } => {
            if key.len() != 32 {
                return fail(BAD_ARGUMENTS);
            }
            let logical = slot_of(id, state, keyed, word(key.as_slice())).overflowing_add(U256::from(offset)).0;
            let physical = if id == 0 { logical } else { cell_of(id, logical) };
            to_json_binary(&hex(get_word(s, &k_store(physical))))
        }
        QueryMsg::HashWords { words } => match words_of(words.as_slice()) {
            Some(w) => to_json_binary(&hex(hash_words(&w))),
            None => fail(BAD_ARGUMENTS),
        },
        QueryMsg::WordOf { address } => to_json_binary(&hex(word_of(&address))),
        QueryMsg::CosignHost {} => to_json_binary(&HexBinary::from(cosign_host(&env.block.chain_id, env.contract.address.as_str()))),
    }
}

// ───────────────────────────── exécution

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

/// Un appel en cours : l'état du contrat, et ce qui sera émis à la fin.
struct Host<'a> {
    deps: DepsMut<'a>,
    env: Env,
    sender: Addr,
    denom: String,
    /// paiements à faire après l'exécution, dans l'ordre
    msgs: Vec<CosmosMsg>,
    events: Vec<Event>,
    /// mouvements de jetons en attente dans `msgs` : (jeton, compte, crédit ?, montant)
    pending: Vec<(Addr, Addr, bool, U256)>,
    /// autorisations déjà consommées chez l'appelant dans cet appel : (jeton, montant)
    spent: Vec<(Addr, U256)>,
}

impl Host<'_> {
    fn sload(&self, slot: U256) -> U256 {
        get_word(self.deps.storage, &k_store(slot))
    }

    fn sstore(&mut self, slot: U256, v: U256) {
        set_word(self.deps.storage, &k_store(slot), v)
    }

    fn native_balance(&self, id: u32) -> U256 {
        get_word(self.deps.storage, &k_native(id))
    }

    fn token_balance(&self, id: u32, token: &Addr) -> U256 {
        get_word(self.deps.storage, &k_token(id, token))
    }

    fn program_of(&self, w: U256) -> Option<u32> {
        get_u32(self.deps.storage, &k_program_of(w))
    }

    fn program(&self, id: u32) -> R<Vec<u8>> {
        match self.deps.storage.get(&k_program(id)) {
            Some(p) => Ok(p),
            None => fail(UNKNOWN_PROGRAM),
        }
    }

    fn know(&mut self, a: &Addr) {
        self.deps.storage.set(&k_known(word_of(a.as_str())), a.as_bytes());
    }

    fn address(&self, w: U256) -> R<Addr> {
        match get_text(self.deps.storage, &k_known(w)) {
            Some(a) => Ok(Addr::unchecked(a)),
            None => fail(UNKNOWN_ADDRESS),
        }
    }

    fn this_address(&self, id: u32) -> U256 {
        program_address(self.env.contract.address.as_str(), id)
    }

    fn run_call(&mut self, id: u32, entry: u8, args: Vec<U256>, addresses: Vec<String>, blob: &[u8], funds: &[Coin]) -> R<U256> {
        let fee = get_word(self.deps.storage, K_FEE);
        // seule la dénomination de l'hôte est acceptée : toute autre resterait bloquée
        let mut sent = U256::zero();
        for c in funds {
            if c.denom != self.denom {
                return fail(BAD_ARGUMENTS);
            }
            sent += U256::from(c.amount.u128());
        }
        if sent < fee {
            return fail(FEE_REQUIRED);
        }
        let code = self.program(id)?;
        let code = code.as_slice();
        if entry >= code[3] {
            return fail(UNKNOWN_ENTRY);
        }
        let h = 4 + (entry as usize) * 6;
        let flags = code[h + 4];
        if flags & 2 != 0 {
            return fail(NOT_PORTED);
        }
        let attached = sent - fee;
        if !attached.is_zero() {
            if flags & 1 == 0 {
                return fail(NOT_PAYABLE);
            }
            let have = self.native_balance(id);
            set_word(self.deps.storage, &k_native(id), have + attached);
        }
        let fees = get_word(self.deps.storage, K_FEES);
        set_word(self.deps.storage, K_FEES, fees + fee);
        let n_params = code[h + 2] as usize;
        if args.len() != n_params {
            return fail(BAD_ARGUMENTS);
        }
        let caller = self.sender.clone();
        self.know(&caller);
        for a in addresses.iter() {
            let a = self.deps.api.addr_validate(a)?;
            self.know(&a);
        }
        let mut locals = vec![U256::zero(); (code[h + 3] as usize).max(n_params)];
        locals[..n_params].copy_from_slice(&args);
        // après les arguments, dans cet ordre : textes longs et listes, puis cosignatures
        //   texte long  : rang de l'argument (1 octet), longueur (2 octets), octets
        //   liste       : 0xFE, rang de l'argument, nombre d'éléments (2 octets), un mot par élément
        //   cosignature : 0xFF, longueur (2 octets), nonce (32 octets), clé publique (33), signature (64)
        let mut lists: Vec<U256> = Vec::new();
        let mut cosigners: Vec<U256> = Vec::new();
        let mut signed_end = blob.len();
        let mut p = 0usize;
        while p < blob.len() {
            if p + 3 > blob.len() {
                return fail(BAD_ARGUMENTS);
            }
            let index = blob[p] as usize;
            if index == 0xff {
                let len = ((blob[p + 1] as usize) << 8) | blob[p + 2] as usize;
                if len < 33 || p + 3 + len > blob.len() {
                    return fail(BAD_ARGUMENTS);
                }
                if cosigners.is_empty() {
                    signed_end = p;
                }
                let rec = &blob[p + 3..p + 3 + len];
                if len != COSIGN_LENGTH {
                    return fail(BAD_SIGNATURE);
                }
                let (nonce, key, sig) = (&rec[..32], &rec[32..65], &rec[65..]);
                let host = cosign_host(&self.env.block.chain_id, self.env.contract.address.as_str());
                let message = cosign_message(&host, id, entry, word_of(caller.as_str()), attached, nonce, &args, &blob[..signed_end]);
                let Ok(signer) = self.deps.api.addr_humanize(&CanonicalAddr::from(account_of_key(key))) else { return fail(BAD_SIGNATURE) };
                let once = k_cosign(&sha256(&[&message, signer.as_bytes()]));
                if self.deps.storage.get(&once).is_some() || !matches!(self.deps.api.secp256k1_verify(&sha256(&[&message]), sig, key), Ok(true)) {
                    return fail(BAD_SIGNATURE);
                }
                self.deps.storage.set(&once, &[1]);
                self.know(&signer);
                cosigners.push(word_of(signer.as_str()));
                p += 3 + len;
                continue;
            }
            if !cosigners.is_empty() {
                return fail(BAD_ARGUMENTS);
            }
            if index == 0xfe {
                if p + 4 > blob.len() {
                    return fail(BAD_ARGUMENTS);
                }
                let index = blob[p + 1] as usize;
                let n = ((blob[p + 2] as usize) << 8) | blob[p + 3] as usize;
                p += 4;
                if index >= n_params || p + n * 32 > blob.len() {
                    return fail(BAD_ARGUMENTS);
                }
                locals[index] = U256::from((lists.len() << 16) | n);
                for i in 0..n {
                    lists.push(word(&blob[p + i * 32..p + i * 32 + 32]));
                }
                p += n * 32;
                continue;
            }
            let len = ((blob[p + 1] as usize) << 8) | blob[p + 2] as usize;
            if index >= n_params || p + 3 + len > blob.len() {
                return fail(BAD_ARGUMENTS);
            }
            locals[index] = self.intern(&blob[p + 3..p + 3 + len])?;
            p += 3 + len;
        }
        let mut f = Frame {
            id,
            attached,
            caller: word_of(caller.as_str()),
            this: self.this_address(id),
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

    fn pop(&self, f: &mut Frame) -> R<U256> {
        match f.stack.pop() {
            Some(v) => Ok(v),
            None => fail(BAD_PROGRAM),
        }
    }

    /// Retire les `n` mots du haut de la pile, dans l'ordre où ils ont été empilés.
    fn take(&self, f: &mut Frame, n: usize) -> R<Vec<U256>> {
        if n > f.stack.len() {
            return fail(BAD_PROGRAM);
        }
        Ok(f.stack.split_off(f.stack.len() - n))
    }

    fn u8_at(&self, c: &[u8], p: usize) -> R<u8> {
        match c.get(p) {
            Some(v) => Ok(*v),
            None => fail(BAD_PROGRAM),
        }
    }

    fn u16_at(&self, c: &[u8], p: usize) -> R<usize> {
        Ok(((self.u8_at(c, p)? as usize) << 8) | self.u8_at(c, p + 1)? as usize)
    }

    /// Erreur d'un sélecteur de 4 octets placé dans le programme.
    fn revert_at<T>(&self, c: &[u8], p: usize) -> R<T> {
        fail(((self.u16_at(c, p)? as u32) << 16) | self.u16_at(c, p + 2)? as u32)
    }

    fn word_at(&self, c: &[u8], p: usize) -> R<U256> {
        if p + 32 > c.len() {
            return fail(BAD_PROGRAM);
        }
        Ok(word(&c[p..p + 32]))
    }

    fn run(&mut self, f: &mut Frame, c: &[u8]) -> R<U256> {
        loop {
            let op = self.u8_at(c, f.pc)?;
            f.pc += 1;
            match op {
                0x01 => {
                    f.stack.push(self.word_at(c, f.pc)?);
                    f.pc += 32;
                }
                0x02 => {
                    f.stack.push(U256::from(self.u8_at(c, f.pc)?));
                    f.pc += 1;
                }
                0x10 => {
                    let i = self.u8_at(c, f.pc)? as usize;
                    f.pc += 1;
                    let Some(v) = f.locals.get(i) else { return fail(BAD_PROGRAM) };
                    f.stack.push(*v);
                }
                0x11 => {
                    let i = self.u8_at(c, f.pc)? as usize;
                    f.pc += 1;
                    let v = self.pop(f)?;
                    let Some(l) = f.locals.get_mut(i) else { return fail(BAD_PROGRAM) };
                    *l = v;
                }
                0x12 => f.stack.push(f.caller),
                0x13 => f.stack.push(f.this),
                0x14 => f.stack.push(U256::from(self.env.block.time.seconds())),
                0x15 => f.stack.push(f.attached),
                0x16 => {
                    self.pop(f)?;
                }
                0x20 => {
                    let key = self.pop(f)?;
                    let s = slot_of(f.id, self.u8_at(c, f.pc)?, true, key);
                    f.pc += 1;
                    f.stack.push(s);
                }
                0x21 => {
                    let s = slot_of(f.id, self.u8_at(c, f.pc)?, false, U256::zero());
                    f.pc += 1;
                    f.stack.push(s);
                }
                0x22 => {
                    let v = self.pop(f)?.overflowing_add(U256::from(self.u8_at(c, f.pc)?)).0;
                    f.pc += 1;
                    f.stack.push(v);
                }
                0x23 => {
                    let slot = self.pop(f)?;
                    f.stack.push(self.sload(cell_of(f.id, slot)));
                }
                0x24 => {
                    let slot = self.pop(f)?;
                    let v = self.pop(f)?;
                    self.sstore(cell_of(f.id, slot), v);
                }
                0x25 => {
                    let slot = self.pop(f)?;
                    if self.sload(cell_of(f.id, slot)).is_zero() {
                        return fail(RECORD_MISSING);
                    }
                    f.stack.push(slot);
                }
                0x26 => {
                    let slot = self.pop(f)?;
                    if !self.sload(cell_of(f.id, slot)).is_zero() {
                        return self.revert_at(c, f.pc);
                    }
                    self.sstore(cell_of(f.id, slot), U256::one());
                    f.pc += 4;
                }
                0x27 => {
                    let slot = self.pop(f)?;
                    let n = self.u8_at(c, f.pc)? as u64;
                    f.pc += 1;
                    for i in 0..=n {
                        self.sstore(cell_of(f.id, slot.overflowing_add(U256::from(i)).0), U256::zero());
                    }
                }
                0x30 => {
                    let r = self.pop(f)?;
                    let l = self.pop(f)?;
                    let o = self.u8_at(c, f.pc)?;
                    if (o == 3 || o == 4) && r.is_zero() {
                        return fail(DIVISION_BY_ZERO);
                    }
                    match arith(o, self.u8_at(c, f.pc + 1)?, l, r) {
                        Some(v) => f.stack.push(v),
                        None => return self.revert_at(c, f.pc + 2),
                    }
                    f.pc += 6;
                }
                0x31 => {
                    let r = self.pop(f)?;
                    let l = self.pop(f)?;
                    f.stack.push(truth(cmp(self.u8_at(c, f.pc)?, self.u8_at(c, f.pc + 1)? != 0, l, r)));
                    f.pc += 2;
                }
                0x32 => {
                    let v = self.pop(f)?;
                    f.stack.push(truth(v.is_zero()));
                }
                0x33 => {
                    let r = self.pop(f)?;
                    let l = self.pop(f)?;
                    let ty = self.u8_at(c, f.pc + 1)?;
                    let big = r >= U256::from(256u64);
                    let v = match self.u8_at(c, f.pc)? {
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
                    let v = self.pop(f)?;
                    f.stack.push(wrap(!v, self.u8_at(c, f.pc)?));
                    f.pc += 1;
                }
                0x35 => {
                    let v = self.pop(f)?;
                    f.stack.push(wrap(v, self.u8_at(c, f.pc)?));
                    f.pc += 1;
                }
                0x36 => {
                    let r = self.pop(f)?;
                    let l = self.pop(f)?;
                    let less = cmp(2, self.u8_at(c, f.pc + 1)? != 0, l, r);
                    f.stack.push(if (self.u8_at(c, f.pc)? == 0) == less { l } else { r });
                    f.pc += 2;
                }
                // adresse dérivée d'une clé : ici un mot d'adresse occupe déjà 256 bits, rien à tronquer
                0x37 => {}
                0x40 => f.pc = self.u16_at(c, f.pc)?,
                0x41 => {
                    let v = self.pop(f)?;
                    f.pc = if v.is_zero() { self.u16_at(c, f.pc)? } else { f.pc + 2 };
                }
                0x42 => {
                    let v = self.pop(f)?;
                    f.pc = if !v.is_zero() { self.u16_at(c, f.pc)? } else { f.pc + 2 };
                }
                0x43 => return self.revert_at(c, f.pc),
                0x44 => {
                    let topic = self.word_at(c, f.pc)?;
                    let n = self.u8_at(c, f.pc + 32)? as usize;
                    f.pc += 33;
                    let data = self.take(f, n)?;
                    // « 0x » en tête : un attribut ne doit jamais être vide
                    let mut hex = String::with_capacity(2 + 64 * n);
                    hex.push_str("0x");
                    for w in &data {
                        hex.push_str(&HexBinary::from(be32(*w)).to_hex());
                    }
                    self.events.push(Event::new("pivot").add_attribute("program", f.id.to_string()).add_attribute("topic", HexBinary::from(be32(topic)).to_hex()).add_attribute("data", hex));
                }
                0x45 | 0x46 => {
                    let v = if op == 0x46 { self.pop(f)? } else { U256::zero() };
                    // fin d'un sous-programme : on reprend chez l'appelant, avec ses variables
                    match f.calls.pop() {
                        None => return Ok(v),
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
                        return fail(CALL_TOO_DEEP);
                    }
                    let target = self.u16_at(c, f.pc)?;
                    let n = self.u8_at(c, f.pc + 2)? as usize;
                    let mut locals = vec![U256::zero(); (self.u8_at(c, f.pc + 3)? as usize).max(n)];
                    let args = self.take(f, n)?;
                    locals[..n].copy_from_slice(&args);
                    f.calls.push((f.pc + 4, core::mem::replace(&mut f.locals, locals)));
                    f.pc = target;
                }
                0x50 => {
                    let n = self.u8_at(c, f.pc)? as usize;
                    f.pc += 1;
                    let words = self.take(f, n)?;
                    f.stack.push(hash_words(&words));
                }
                0x60 => self.native(f)?,
                0x61 => self.token(f)?,
                0x65 => f.stack.push(self.native_balance(f.id)),
                0x66 => {
                    let token = self.address(self.pop(f)?)?;
                    f.stack.push(self.token_balance(f.id, &token));
                }
                0x67 => {
                    let who = self.pop(f)?;
                    let token = self.address(self.pop(f)?)?;
                    let v = if let Some(pid) = self.program_of(who) {
                        self.token_balance(pid, &token)
                    } else {
                        let who = self.address(who)?;
                        self.cw20_balance(&token, &who)?
                    };
                    f.stack.push(v);
                }
                0x68 => {
                    let token = self.address(self.pop(f)?)?;
                    let info: Cw20TokenInfo = self.deps.querier.query_wasm_smart(token, &Cw20Query::TokenInfo {})?;
                    f.stack.push(U256::from(info.decimals));
                }
                0x70 => self.xcall(f, c)?,
                0x71 => {
                    let len = self.u16_at(c, f.pc)?;
                    let from = f.pc + 2;
                    if from + len > c.len() {
                        return fail(BAD_PROGRAM);
                    }
                    f.pc = from + len;
                    let w = self.intern(&c[from..from + len])?;
                    f.stack.push(w);
                }
                0x72 => {
                    let right = self.pop(f)?;
                    let left = self.pop(f)?;
                    let mut b = self.bytes_of(left)?;
                    b.extend_from_slice(&self.bytes_of(right)?);
                    let w = self.intern(&b)?;
                    f.stack.push(w);
                }
                0x73 => {
                    let v = self.pop(f)?;
                    let w = self.intern(v.to_string().as_bytes())?;
                    f.stack.push(w);
                }
                0x74 => {
                    let w = self.pop(f)?;
                    let last = w.low_u32() & 0xff;
                    let n = if last == 0xff { self.sload(slot_of(0, 255, true, w)) } else { U256::from(last.min(31)) };
                    f.stack.push(n);
                }
                0x17 => {
                    // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire
                    let who = self.pop(f)?;
                    f.stack.push(truth(who == f.caller || f.cosigners.contains(&who)));
                }
                0x19 => {
                    // SHA-256 des n mots du haut de la pile, mis bout à bout
                    let n = self.u8_at(c, f.pc)? as usize;
                    f.pc += 1;
                    let words = self.take(f, n)?;
                    f.stack.push(hash_words(&words));
                }
                0x1a => {
                    let l = self.pop(f)?;
                    let digest = self.pop(f)?;
                    let key = self.pop(f)?;
                    let n = (l.low_u32() & 0xffff) as usize;
                    let start = l >> 16;
                    let ok = start <= U256::from(f.lists.len()) && start.as_usize() + n <= f.lists.len() && ots_verify(key, digest, &f.lists[start.as_usize()..start.as_usize() + n]);
                    f.stack.push(truth(ok));
                }
                0x75 => {
                    let l = self.pop(f)?;
                    f.stack.push(U256::from(l.low_u32() & 0xffff));
                }
                0x76 => {
                    let i = self.pop(f)?;
                    let l = self.pop(f)?;
                    let n = U256::from(l.low_u32() & 0xffff);
                    if i >= n {
                        return fail(INDEX_OUT_OF_BOUNDS);
                    }
                    let at = (l >> 16) + i;
                    if at >= U256::from(f.lists.len()) {
                        return fail(INDEX_OUT_OF_BOUNDS);
                    }
                    f.stack.push(f.lists[at.as_usize()]);
                }
                _ => return fail(BAD_PROGRAM),
            }
        }
    }

    // ───────────────────────────── textes
    // Jusqu'à 31 octets : dans le mot (octets à gauche, longueur dans le dernier octet). Au-delà
    // (1 024 au plus) : le mot est l'empreinte du contenu terminée par 0xFF, et les octets sont
    // rangés une fois pour toutes, communs à tous les programmes : longueur, puis données.

    fn intern(&mut self, b: &[u8]) -> R<U256> {
        let n = b.len();
        if n == 0 {
            return Ok(U256::zero());
        }
        if n <= 31 {
            let mut w = [0u8; 32];
            w[..n].copy_from_slice(b);
            w[31] = n as u8;
            return Ok(word(&w));
        }
        if n > MAX_TEXT_LENGTH {
            return fail(TEXT_TOO_LONG);
        }
        let mut h = sha256(&[b]);
        h[31] = 0xff;
        let w = word(&h);
        let slot = slot_of(0, 255, true, w);
        if !self.sload(slot).is_zero() {
            return Ok(w);
        }
        self.sstore(slot, U256::from(n));
        for (i, chunk) in b.chunks(32).enumerate() {
            let mut x = [0u8; 32];
            x[..chunk.len()].copy_from_slice(chunk);
            self.sstore(slot.overflowing_add(U256::from(1 + i)).0, word(&x));
        }
        Ok(w)
    }

    fn bytes_of(&self, w: U256) -> R<Vec<u8>> {
        let b = be32(w);
        if b[31] != 0xff {
            return Ok(b[..(b[31] as usize).min(31)].to_vec());
        }
        let slot = slot_of(0, 255, true, w);
        let len = self.sload(slot);
        if len.is_zero() || len > U256::from(MAX_TEXT_LENGTH) {
            return fail(BAD_ARGUMENTS);
        }
        let n = len.as_usize();
        let mut out = Vec::with_capacity(n + 32);
        for i in 0..(n + 31) / 32 {
            out.extend_from_slice(&be32(self.sload(slot.overflowing_add(U256::from(1 + i)).0)));
        }
        out.truncate(n);
        Ok(out)
    }

    /// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
    /// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
    fn xcall(&mut self, f: &mut Frame, c: &[u8]) -> R<()> {
        let entry = self.u8_at(c, f.pc)?;
        let n = self.u8_at(c, f.pc + 1)? as usize;
        f.pc += 2;
        if f.depth >= MAX_CALL_DEPTH {
            return fail(CALL_TOO_DEEP);
        }
        let args = self.take(f, n)?;
        let target = self.pop(f)?;
        let id = match self.program_of(target) {
            Some(id) => id,
            None => return fail(UNKNOWN_PROGRAM),
        };
        let code = self.program(id)?;
        let code = code.as_slice();
        if entry >= code[3] {
            return fail(UNKNOWN_ENTRY);
        }
        let h = 4 + (entry as usize) * 6;
        if code[h + 4] & 2 != 0 {
            return fail(NOT_PORTED);
        }
        if code[h + 2] as usize != n {
            return fail(BAD_ARGUMENTS);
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
        let r = self.run(&mut g, code)?;
        f.stack.push(r);
        Ok(())
    }

    // ───────────────────────────── actifs (mêmes règles que la machine de référence)

    fn pay_native(&mut self, id: u32, to: U256, amount: U256) -> R<()> {
        let have = self.native_balance(id);
        if have < amount {
            return fail(INSUFFICIENT_BALANCE);
        }
        set_word(self.deps.storage, &k_native(id), have - amount);
        // un programme est crédité dans les comptes de l'hôte, un compte est payé réellement
        if let Some(pid) = self.program_of(to) {
            let theirs = self.native_balance(pid);
            set_word(self.deps.storage, &k_native(pid), theirs + amount);
            return Ok(());
        }
        let to = self.address(to)?;
        // ce que détient un programme vient de fonds joints : cela tient sur 128 bits
        let Some(amount) = to_u128(amount) else { return fail(INSUFFICIENT_BALANCE) };
        // la banque refuse un envoi nul
        if amount > 0 {
            self.msgs.push(BankMsg::Send { to_address: to.into_string(), amount: vec![Coin::new(amount, self.denom.clone())] }.into());
        }
        Ok(())
    }

    /// Pile : from, to, amount.
    fn native(&mut self, f: &mut Frame) -> R<()> {
        let amount = self.pop(f)?;
        let to = self.pop(f)?;
        let from = self.pop(f)?;
        if from == f.caller && from != f.this {
            // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
            if f.attached != amount {
                return fail(INCORRECT_NATIVE_AMOUNT);
            }
            if to != f.this {
                self.pay_native(f.id, to, amount)?;
            }
        } else if from != f.this {
            return fail(MISSING_AUTHORIZATION);
        } else if to != f.this {
            self.pay_native(f.id, to, amount)?;
        }
        Ok(())
    }

    /// Solde CW20 d'un compte, tel qu'il sera après les paiements déjà mis en attente dans cet appel.
    fn cw20_balance(&self, token: &Addr, who: &Addr) -> R<U256> {
        let r: Cw20Balance = self.deps.querier.query_wasm_smart(token, &Cw20Query::Balance { address: who.to_string() })?;
        let mut v = U256::from(r.balance.u128());
        for (t, a, credit, amount) in self.pending.iter() {
            if t == token && a == who {
                v = if *credit { v.saturating_add(*amount) } else { v.saturating_sub(*amount) };
            }
        }
        Ok(v)
    }

    /// Met en attente un paiement CW20 (rien si le montant est nul : un jeton CW20 le refuse).
    fn cw20_send(&mut self, token: &Addr, from: &Addr, to: &Addr, amount: u128, msg: Cw20Execute) -> R<()> {
        if amount == 0 {
            return Ok(());
        }
        self.pending.push((token.clone(), from.clone(), false, U256::from(amount)));
        self.pending.push((token.clone(), to.clone(), true, U256::from(amount)));
        self.msgs.push(WasmMsg::Execute { contract_addr: token.to_string(), msg: to_json_binary(&msg)?, funds: vec![] }.into());
        Ok(())
    }

    /// Pile : token, from, to, amount.
    fn token(&mut self, f: &mut Frame) -> R<()> {
        let amount = self.pop(f)?;
        let to = self.pop(f)?;
        let from = self.pop(f)?;
        let token = self.address(self.pop(f)?)?;
        let me = self.env.contract.address.clone();
        if from == f.this {
            if to == f.this {
                return Ok(());
            }
            let have = self.token_balance(f.id, &token);
            if have < amount {
                return fail(INSUFFICIENT_BALANCE);
            }
            set_word(self.deps.storage, &k_token(f.id, &token), have - amount);
            // vers un autre programme : les jetons restent chez l'hôte, seul le compte change
            if let Some(pid) = self.program_of(to) {
                let theirs = self.token_balance(pid, &token);
                set_word(self.deps.storage, &k_token(pid, &token), theirs + amount);
                return Ok(());
            }
            let to = self.address(to)?;
            let Some(amount) = to_u128(amount) else { return fail(INSUFFICIENT_BALANCE) };
            self.cw20_send(&token, &me, &to, amount, Cw20Execute::Transfer { recipient: to.to_string(), amount: amount.into() })
        } else if from == f.caller && f.depth == 0 {
            let owner = self.sender.clone();
            let pid = self.program_of(to);
            let to = if pid.is_some() { me.clone() } else { self.address(to)? };
            // mêmes refus, au même endroit, que la machine de référence : autorisation, puis solde
            let allowed: Cw20Allowance = self.deps.querier.query_wasm_smart(&token, &Cw20Query::Allowance { owner: owner.to_string(), spender: me.to_string() })?;
            let spent = self.spent.iter().filter(|(t, _)| *t == token).fold(U256::zero(), |s, (_, a)| s.saturating_add(*a));
            if U256::from(allowed.allowance.u128()).saturating_sub(spent) < amount {
                return fail(MISSING_AUTHORIZATION);
            }
            if self.cw20_balance(&token, &owner)? < amount {
                return fail(INSUFFICIENT_BALANCE);
            }
            if let Some(pid) = pid {
                let theirs = self.token_balance(pid, &token);
                set_word(self.deps.storage, &k_token(pid, &token), theirs + amount);
            }
            // au plus le solde de l'appelant, qui tient sur 128 bits
            let Some(amount) = to_u128(amount) else { return fail(INSUFFICIENT_BALANCE) };
            self.spent.push((token.clone(), U256::from(amount)));
            self.cw20_send(&token, &owner, &to, amount, Cw20Execute::TransferFrom { owner: owner.to_string(), recipient: to.to_string(), amount: amount.into() })
        } else {
            // jamais chez un tiers : son autorisation donnée à l'hôte ne vaut pas pour ce programme
            fail(MISSING_AUTHORIZATION)
        }
    }
}
