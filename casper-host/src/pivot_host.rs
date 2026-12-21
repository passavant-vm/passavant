// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! PivotHost — interpréteur du format pivot pour Casper (Odra).
//!
//! Exécute les MÊMES programmes que `contracts/PivotHost.sol` (compilés par
//! `src/bytecode.ts`). Mêmes règles : chaque programme a son espace de stockage et sa
//! comptabilité, ne dépense que ce qu'il détient, et ne peut prélever des jetons que
//! chez l'appelant. Commission fixe par appel pour l'exploitant.
//!
//! Différences propres à Casper :
//! - une adresse Casper fait 33 octets et ne tient pas dans un mot de 256 bits : le mot
//!   d'une adresse est son hash de 32 octets, et l'hôte garde la table mot → adresse
//!   (l'appelant y est inscrit à chaque appel ; les autres adresses citées en argument
//!   sont passées dans `addresses`) ;
//! - les erreurs sont des codes sur 16 bits : (2 premiers octets du sélecteur) mod 60000 ;
//! - les hachages sont en blake2b (les clés dérivées diffèrent donc de celles de l'EVM) ;
//! - les événements sont tous du type `PivotEvent { program, topic, data }`.
//!
//! NON AUDITÉ. Ne pas y déposer de valeur réelle.
use odra::casper_types::bytesrepr::{Bytes, FromBytes};
use odra::casper_types::{PublicKey, U256, U512};
use odra::prelude::*;
use odra::ContractRef;
use sha2::{Digest, Sha256};

// codes d'erreur : (2 premiers octets de keccak("Nom()")) mod 60000 — voir src/bytecode.ts
const NOT_PORTED: u16 = 26188;
const NOT_PAYABLE: u16 = 5492;
const RECORD_MISSING: u16 = 6100;
const DIVISION_BY_ZERO: u16 = 9171;
const INCORRECT_NATIVE_AMOUNT: u16 = 23545;
const MISSING_AUTHORIZATION: u16 = 36335;
const INSUFFICIENT_BALANCE: u16 = 2678;
const BAD_PROGRAM: u16 = 30268;
/// taille maximale du tampon d'arguments d'un appelant
const STAGED_MAX: usize = 70_000;
const UNKNOWN_PROGRAM: u16 = 33306;
const UNKNOWN_ENTRY: u16 = 13886;
const BAD_ARGUMENTS: u16 = 5945;
const FEE_REQUIRED: u16 = 26116;
const FEE_TOO_HIGH: u16 = 52558;
const NOT_OWNER: u16 = 12493;
const UNKNOWN_ADDRESS: u16 = 10229;
const CALL_TOO_DEEP: u16 = 5255;
const TEXT_TOO_LONG: u16 = 55424;
const INDEX_OUT_OF_BOUNDS: u16 = 20003;
const BAD_SIGNATURE: u16 = 23765;
/// Longueur maximale d'un texte, en octets.
const MAX_TEXT_LENGTH: usize = 1024;
/// Profondeur maximale des appels entre programmes (la même sur tous les interpréteurs).
const MAX_CALL_DEPTH: u8 = 8;

/// Plafond de la commission par appel, en motes (10 CSPR).
pub const MAX_FEE: u64 = 10_000_000_000;

/// Interface minimale d'un jeton CEP-18.
#[odra::external_contract]
pub trait Cep18 {
    fn transfer(&mut self, recipient: &Address, amount: &U256);
    fn transfer_from(&mut self, owner: &Address, recipient: &Address, amount: &U256);
    fn balance_of(&self, address: &Address) -> U256;
    fn decimals(&self) -> u8;
}

/// Événement émis par un programme : `topic` identifie l'événement d'origine.
#[odra::event]
pub struct PivotEvent {
    pub program: u32,
    pub topic: U256,
    pub data: Vec<U256>,
}

#[odra::event]
pub struct ProgramDeployed {
    pub id: u32,
    pub deployer: Address,
}

#[odra::module(events = [PivotEvent, ProgramDeployed])]
pub struct PivotHost {
    owner: Var<Address>,
    fee: Var<U512>,
    fees_accrued: Var<U512>,
    program_count: Var<u32>,
    programs: Mapping<u32, Bytes>,
    native_balance: Mapping<u32, U256>,
    token_balance: Mapping<(u32, Address), U256>,
    store: Mapping<U256, U256>,
    known: Mapping<U256, Address>,
    /// adresse de programme (mot) → identifiant
    program_of: Mapping<U256, u32>,
    /// cosignatures déjà utilisées : empreinte de (message signé, signataire)
    cosign_used: Mapping<U256, bool>,
    /// arguments déposés par morceaux, par appelant (voir `stage`)
    staged: Mapping<Address, Bytes>,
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

/// Ce qu'un cosignataire signe : cet interpréteur, le programme, le point d'entrée, l'appelant,
/// le montant joint, un nonce de son choix, les arguments, puis les textes et les listes.
pub fn cosign_message(host: &[u8; 32], id: u32, entry: u8, caller: U256, attached: U256, nonce: &[u8], args: &[U256], blob: &[u8]) -> Vec<u8> {
    let mut m = b"PivotCosign".to_vec();
    m.extend_from_slice(host);
    m.extend_from_slice(&id.to_be_bytes());
    m.push(entry);
    for w in [caller, attached] {
        let mut b = [0u8; 32];
        w.to_big_endian(&mut b);
        m.extend_from_slice(&b);
    }
    m.extend_from_slice(nonce);
    for w in args {
        let mut b = [0u8; 32];
        w.to_big_endian(&mut b);
        m.extend_from_slice(&b);
    }
    m.extend_from_slice(blob);
    m
}

fn word_of(a: &Address) -> U256 {
    U256::from_big_endian(&a.value())
}

fn to_512(v: U256) -> U512 {
    let mut b = [0u8; 32];
    v.to_big_endian(&mut b);
    U512::from_big_endian(&b)
}

fn to_256(v: U512) -> U256 {
    let mut b = [0u8; 64];
    v.to_big_endian(&mut b);
    U256::from_big_endian(&b[32..])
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
    U256::from_big_endian(&sha256(&[&ends])) == key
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

#[odra::module]
impl PivotHost {
    pub fn init(&mut self, fee: U512) {
        if fee > U512::from(MAX_FEE) {
            self.fail(FEE_TOO_HIGH);
        }
        let me = self.env().self_address();
        self.known.set(&word_of(&me), me);
        self.owner.set(self.env().caller());
        self.fee.set(fee);
    }

    // ───────────────────────────── exploitant

    pub fn set_fee(&mut self, fee: U512) {
        self.only_owner();
        if fee > U512::from(MAX_FEE) {
            self.fail(FEE_TOO_HIGH);
        }
        self.fee.set(fee);
    }

    #[odra(non_reentrant)]
    pub fn withdraw_fees(&mut self, to: Address) {
        self.only_owner();
        let amount = self.fees_accrued.get_or_default();
        self.fees_accrued.set(U512::zero());
        self.env().transfer_tokens(&to, &amount);
    }

    pub fn transfer_ownership(&mut self, new_owner: Address) {
        self.only_owner();
        self.owner.set(new_owner);
    }

    pub fn owner(&self) -> Option<Address> {
        self.owner.get()
    }

    pub fn fee(&self) -> U512 {
        self.fee.get_or_default()
    }

    pub fn fees_accrued(&self) -> U512 {
        self.fees_accrued.get_or_default()
    }

    // ───────────────────────────── programmes

    /// Dépose un programme pivot compilé (immuable) et renvoie son identifiant.
    pub fn add_program(&mut self, program: Bytes) -> u32 {
        let p = program.as_slice();
        if p.len() < 4 || p.len() > 65535 || p[0] != b'P' || p[1] != b'V' || p[2] != b'1' || 4 + (p[3] as usize) * 6 > p.len() {
            self.fail(BAD_PROGRAM);
        }
        let id = self.program_count.get_or_default() + 1;
        self.program_count.set(id);
        self.programs.set(&id, program);
        self.program_of.set(&self.program_address(id), id);
        self.env().emit_event(ProgramDeployed { id, deployer: self.env().caller() });
        id
    }

    /// Adresse d'un programme : ce qu'il voit comme `self`, ce qu'un programme appelé voit comme
    /// appelant, et ce qu'on vise pour l'appeler ou le payer. Ce n'est le hash d'aucun compte.
    pub fn program_address(&self, id: u32) -> U256 {
        let mut data = b"pivot-program".to_vec();
        data.extend_from_slice(&self.env().self_address().value());
        data.extend_from_slice(&id.to_be_bytes());
        U256::from_big_endian(&self.env().hash(data))
    }

    pub fn program_count(&self) -> u32 {
        self.program_count.get_or_default()
    }

    pub fn native_balance(&self, id: u32) -> U256 {
        self.native_balance.get_or_default(&id)
    }

    pub fn token_balance(&self, id: u32, token: Address) -> U256 {
        self.token_balance.get_or_default(&(id, token))
    }

    /// Lecture brute de l'état d'un programme.
    pub fn peek(&self, id: u32, state: u8, keyed: bool, key: U256, offset: u32) -> U256 {
        let logical = self.slot(id, state, keyed, key).overflowing_add(U256::from(offset)).0;
        // id 0 : textes de l'hôte, à la clé brute. Un programme ne voit que ses propres cases.
        let physical = if id == 0 { logical } else { self.cell(id, logical) };
        self.store.get_or_default(&physical)
    }

    /// Hachage de mots, tel que le calcule l'instruction de clé dérivée.
    pub fn hash_words(&self, words: Vec<U256>) -> U256 {
        self.hash(&words)
    }

    /// Mot de 256 bits qui représente une adresse dans les programmes.
    pub fn word_of(&self, address: Address) -> U256 {
        word_of(&address)
    }

    /// (`call` est un nom réservé par Casper, d'où `invoke`.)
    /// Appelle le point d'entrée `entry` du programme `id`. `args` : un mot par argument ;
    /// `addresses` : les adresses citées par ces mots ; `texts` : les textes longs passés en arguments
    /// (rang de l'argument sur 1 octet, longueur sur 2, octets). Montant joint = commission + montant pour le programme.
    #[odra(payable, non_reentrant)]
    pub fn invoke(&mut self, id: u32, entry: u8, args: Vec<U256>, addresses: Vec<Address>, texts: Bytes) -> U256 {
        self.run_call(id, entry, args, addresses, texts)
    }

    /// Dépose un morceau d'arguments dans le tampon de l'appelant (`reset` : repart de zéro).
    /// Un appel Casper ne porte que 2 048 octets d'arguments : au-delà, on dépose par morceaux
    /// puis on appelle `invoke_staged` ou `add_program_staged`, qui lisent et vident le tampon.
    pub fn stage(&mut self, reset: bool, chunk: Bytes) {
        let caller = self.env().caller();
        let mut buffer = if reset { Vec::new() } else { self.staged.get(&caller).map(|b| b.to_vec()).unwrap_or_default() };
        if buffer.len() + chunk.len() > STAGED_MAX {
            self.fail(BAD_ARGUMENTS);
        }
        buffer.extend_from_slice(chunk.as_slice());
        self.staged.set(&caller, Bytes::from(buffer));
    }

    /// `add_program` avec le programme lu dans le tampon de l'appelant.
    pub fn add_program_staged(&mut self) -> u32 {
        let program = self.take_staged();
        self.add_program(program)
    }

    /// `invoke` avec les arguments lus dans le tampon de l'appelant :
    /// nombre de mots (2 octets), les mots (32 octets chacun), puis textes, listes et cosignatures.
    #[odra(payable, non_reentrant)]
    pub fn invoke_staged(&mut self, id: u32, entry: u8, addresses: Vec<Address>) -> U256 {
        let buffer = self.take_staged();
        let b = buffer.as_slice();
        if b.len() < 2 {
            self.fail(BAD_ARGUMENTS);
        }
        let n = ((b[0] as usize) << 8) | b[1] as usize;
        if b.len() < 2 + 32 * n {
            self.fail(BAD_ARGUMENTS);
        }
        let args: Vec<U256> = (0..n).map(|i| U256::from_big_endian(&b[2 + 32 * i..34 + 32 * i])).collect();
        self.run_call(id, entry, args, addresses, Bytes::from(b[2 + 32 * n..].to_vec()))
    }
}

impl PivotHost {
    fn take_staged(&mut self) -> Bytes {
        let caller = self.env().caller();
        let buffer = self.staged.get(&caller).unwrap_or_default();
        self.staged.set(&caller, Bytes::new());
        buffer
    }

    fn run_call(&mut self, id: u32, entry: u8, args: Vec<U256>, addresses: Vec<Address>, texts: Bytes) -> U256 {
        let fee = self.fee.get_or_default();
        let sent = self.env().attached_value();
        if sent < fee {
            self.fail(FEE_REQUIRED);
        }
        let program = match self.programs.get(&id) {
            Some(p) => p,
            None => self.fail(UNKNOWN_PROGRAM),
        };
        let code = program.as_slice();
        if entry >= code[3] {
            self.fail(UNKNOWN_ENTRY);
        }
        let h = 4 + (entry as usize) * 6;
        let flags = code[h + 4];
        if flags & 2 != 0 {
            self.fail(NOT_PORTED);
        }
        let attached = to_256(sent - fee);
        if !attached.is_zero() {
            if flags & 1 == 0 {
                self.fail(NOT_PAYABLE);
            }
            self.native_balance.set(&id, self.native_balance.get_or_default(&id) + attached);
        }
        self.fees_accrued.set(self.fees_accrued.get_or_default() + fee);
        let n_params = code[h + 2] as usize;
        if args.len() != n_params {
            self.fail(BAD_ARGUMENTS);
        }
        let caller = self.env().caller();
        self.known.set(&word_of(&caller), caller);
        for a in addresses.iter() {
            self.known.set(&word_of(a), *a);
        }
        let mut locals = vec![U256::zero(); code[h + 3] as usize];
        for (i, a) in args.iter().enumerate() {
            locals[i] = *a;
        }
        // après les arguments, dans cet ordre : textes longs et listes, puis cosignatures
        //   texte long  : rang de l'argument (1 octet), longueur (2 octets), octets
        //   liste       : 0xFE, rang de l'argument, nombre d'éléments (2 octets), un mot par élément
        //   cosignature : 0xFF, longueur (2 octets), nonce (32 octets), clé publique, signature
        let blob = texts.as_slice();
        let mut lists: Vec<U256> = Vec::new();
        let mut cosigners: Vec<U256> = Vec::new();
        let mut signed_end = blob.len();
        let mut p = 0usize;
        while p < blob.len() {
            if p + 3 > blob.len() {
                self.fail(BAD_ARGUMENTS);
            }
            let index = blob[p] as usize;
            if index == 0xff {
                let len = ((blob[p + 1] as usize) << 8) | blob[p + 2] as usize;
                if len < 33 || p + 3 + len > blob.len() {
                    self.fail(BAD_ARGUMENTS);
                }
                if cosigners.is_empty() {
                    signed_end = p;
                }
                let rec = &blob[p + 3..p + 3 + len];
                let (key, sig) = match PublicKey::from_bytes(&rec[32..]) {
                    Ok(x) => x,
                    Err(_) => self.fail(BAD_SIGNATURE),
                };
                let host = self.env().self_address().value();
                let message = cosign_message(&host, id, entry, word_of(&caller), attached, &rec[..32], &args, &blob[..signed_end]);
                let signer = Address::from(key.clone());
                let mut once = message.clone();
                once.extend_from_slice(&signer.value());
                let once = U256::from_big_endian(&self.env().hash(&once));
                if self.cosign_used.get_or_default(&once) || !self.env().verify_signature(&Bytes::from(message), &Bytes::from(sig.to_vec()), &key) {
                    self.fail(BAD_SIGNATURE);
                }
                self.cosign_used.set(&once, true);
                self.known.set(&word_of(&signer), signer);
                cosigners.push(word_of(&signer));
                p += 3 + len;
                continue;
            }
            if !cosigners.is_empty() {
                self.fail(BAD_ARGUMENTS);
            }
            if index == 0xfe {
                if p + 4 > blob.len() {
                    self.fail(BAD_ARGUMENTS);
                }
                let index = blob[p + 1] as usize;
                let n = ((blob[p + 2] as usize) << 8) | blob[p + 3] as usize;
                p += 4;
                if index >= n_params || p + n * 32 > blob.len() {
                    self.fail(BAD_ARGUMENTS);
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
                self.fail(BAD_ARGUMENTS);
            }
            locals[index] = self.intern(&blob[p + 3..p + 3 + len]);
            p += 3 + len;
        }
        let mut f = Frame {
            id,
            attached,
            caller: word_of(&caller),
            this: self.program_address(id),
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
    fn fail(&self, code: u16) -> ! {
        #[cfg(target_arch = "wasm32")]
        let error = OdraError::user(code);
        #[cfg(not(target_arch = "wasm32"))]
        let error = OdraError::user(code, "pivot");
        self.env().revert(error)
    }

    fn only_owner(&self) {
        if self.owner.get() != Some(self.env().caller()) {
            self.fail(NOT_OWNER);
        }
    }

    fn hash(&self, words: &[U256]) -> U256 {
        let mut data: Vec<u8> = Vec::with_capacity(words.len() * 32);
        for w in words {
            let mut b = [0u8; 32];
            w.to_big_endian(&mut b);
            data.extend_from_slice(&b);
        }
        U256::from_big_endian(&self.env().hash(data))
    }

    fn slot(&self, id: u32, state: u8, keyed: bool, key: U256) -> U256 {
        let mut data: Vec<u8> = Vec::with_capacity(38);
        data.extend_from_slice(&id.to_be_bytes());
        data.push(state);
        data.push(keyed as u8);
        let mut b = [0u8; 32];
        key.to_big_endian(&mut b);
        data.extend_from_slice(&b);
        U256::from_big_endian(&self.env().hash(data))
    }

    /// Case réelle. L'emplacement logique vient de la pile ; la clé mêle l'identifiant du
    /// programme. Un code hostile ne peut donc pas nommer la case d'un autre, ni les textes (id 0).
    fn cell(&self, id: u32, slot: U256) -> U256 {
        let mut data: Vec<u8> = Vec::with_capacity(36);
        data.extend_from_slice(&id.to_be_bytes());
        let mut b = [0u8; 32];
        slot.to_big_endian(&mut b);
        data.extend_from_slice(&b);
        U256::from_big_endian(&self.env().hash(data))
    }

    fn address(&self, word: U256) -> Address {
        match self.known.get(&word) {
            Some(a) => a,
            None => self.fail(UNKNOWN_ADDRESS),
        }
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

    /// Code d'erreur Casper d'un sélecteur de 4 octets placé dans le programme.
    fn code_at(&self, c: &[u8], p: usize) -> u16 {
        (self.u16_at(c, p) % 60000) as u16
    }

    fn word_at(&self, c: &[u8], p: usize) -> U256 {
        if p + 32 > c.len() {
            self.fail(BAD_PROGRAM);
        }
        U256::from_big_endian(&c[p..p + 32])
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
                    f.stack.push(f.locals[i]);
                }
                0x11 => {
                    let i = self.u8_at(c, f.pc) as usize;
                    f.pc += 1;
                    f.locals[i] = self.pop(f);
                }
                0x12 => f.stack.push(f.caller),
                0x13 => f.stack.push(f.this),
                0x14 => f.stack.push(U256::from(self.env().get_block_time_secs())),
                0x15 => f.stack.push(f.attached),
                0x16 => {
                    self.pop(f);
                }
                0x20 => {
                    let key = self.pop(f);
                    let s = self.slot(f.id, self.u8_at(c, f.pc), true, key);
                    f.pc += 1;
                    f.stack.push(s);
                }
                0x21 => {
                    let s = self.slot(f.id, self.u8_at(c, f.pc), false, U256::zero());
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
                    f.stack.push(self.store.get_or_default(&self.cell(f.id, slot)));
                }
                0x24 => {
                    let slot = self.pop(f);
                    let v = self.pop(f);
                    self.store.set(&self.cell(f.id, slot), v);
                }
                0x25 => {
                    let slot = self.pop(f);
                    if self.store.get_or_default(&self.cell(f.id, slot)).is_zero() {
                        self.fail(RECORD_MISSING);
                    }
                    f.stack.push(slot);
                }
                0x26 => {
                    let slot = self.pop(f);
                    if !self.store.get_or_default(&self.cell(f.id, slot)).is_zero() {
                        self.fail(self.code_at(c, f.pc));
                    }
                    self.store.set(&self.cell(f.id, slot), U256::one());
                    f.pc += 4;
                }
                0x27 => {
                    let slot = self.pop(f);
                    let n = self.u8_at(c, f.pc) as u64;
                    f.pc += 1;
                    for i in 0..=n {
                        self.store.set(&self.cell(f.id, slot.overflowing_add(U256::from(i)).0), U256::zero());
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
                // adresse dérivée d'une clé : sur Casper un mot d'adresse occupe déjà 256 bits, rien à tronquer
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
                    let data = f.stack.split_off(f.stack.len() - n);
                    self.env().emit_event(PivotEvent { program: f.id, topic, data });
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
                    f.stack.push(self.hash(&words));
                }
                0x60 => self.native(f),
                0x61 => self.token(f),
                0x65 => f.stack.push(self.native_balance.get_or_default(&f.id)),
                0x66 => {
                    let token = self.address(self.pop(f));
                    f.stack.push(self.token_balance.get_or_default(&(f.id, token)));
                }
                0x67 => {
                    let who = self.pop(f);
                    let token = self.address(self.pop(f));
                    let v = if let Some(pid) = self.program_of.get(&who) {
                        self.token_balance.get_or_default(&(pid, token))
                    } else {
                        Cep18ContractRef::new(self.env(), token).balance_of(&self.address(who))
                    };
                    f.stack.push(v);
                }
                0x68 => {
                    let token = self.address(self.pop(f));
                    f.stack.push(U256::from(Cep18ContractRef::new(self.env(), token).decimals()));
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
                    let w = self.intern(v.to_string().as_bytes());
                    f.stack.push(w);
                }
                0x74 => {
                    let w = self.pop(f);
                    let last = w.low_u32() & 0xff;
                    let n = if last == 0xff { self.store.get_or_default(&self.slot(0, 255, true, w)) } else { U256::from(last.min(31)) };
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
                    f.stack.push(U256::from_big_endian(&sha256(&[&data])));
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
                    let at = (l >> 16) + i;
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
            self.fail(TEXT_TOO_LONG);
        }
        let mut h = self.env().hash(b.to_vec());
        h[31] = 0xff;
        let w = U256::from_big_endian(&h);
        let slot = self.slot(0, 255, true, w);
        if !self.store.get_or_default(&slot).is_zero() {
            return w;
        }
        self.store.set(&slot, U256::from(n));
        for (i, chunk) in b.chunks(32).enumerate() {
            let mut x = [0u8; 32];
            x[..chunk.len()].copy_from_slice(chunk);
            self.store.set(&slot.overflowing_add(U256::from(1 + i)).0, U256::from_big_endian(&x));
        }
        w
    }

    fn bytes_of(&self, w: U256) -> Vec<u8> {
        let mut b = [0u8; 32];
        w.to_big_endian(&mut b);
        if b[31] != 0xff {
            return b[..(b[31] as usize).min(31)].to_vec();
        }
        let slot = self.slot(0, 255, true, w);
        let len = self.store.get_or_default(&slot);
        if len.is_zero() || len > U256::from(MAX_TEXT_LENGTH) {
            self.fail(BAD_ARGUMENTS);
        }
        let n = len.as_usize();
        let mut out = Vec::with_capacity(n + 32);
        for i in 0..(n + 31) / 32 {
            let mut x = [0u8; 32];
            self.store.get_or_default(&slot.overflowing_add(U256::from(1 + i)).0).to_big_endian(&mut x);
            out.extend_from_slice(&x);
        }
        out.truncate(n);
        out
    }

    /// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
    /// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
    fn xcall(&mut self, f: &mut Frame, c: &[u8]) {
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
        let id = match self.program_of.get(&target) {
            Some(id) => id,
            None => self.fail(UNKNOWN_PROGRAM),
        };
        let program = match self.programs.get(&id) {
            Some(p) => p,
            None => self.fail(UNKNOWN_PROGRAM),
        };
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
        let mut locals = vec![U256::zero(); code[h + 3] as usize];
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

    fn pay_native(&mut self, id: u32, to: U256, amount: U256) {
        let have = self.native_balance.get_or_default(&id);
        if have < amount {
            self.fail(INSUFFICIENT_BALANCE);
        }
        self.native_balance.set(&id, have - amount);
        // un programme est crédité dans les comptes de l'hôte, un compte est payé réellement
        if let Some(pid) = self.program_of.get(&to) {
            self.native_balance.set(&pid, self.native_balance.get_or_default(&pid) + amount);
            return;
        }
        let to = self.address(to);
        self.env().transfer_tokens(&to, &to_512(amount));
    }

    /// Pile : from, to, amount.
    fn native(&mut self, f: &mut Frame) {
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
    fn token(&mut self, f: &mut Frame) {
        let amount = self.pop(f);
        let to = self.pop(f);
        let from = self.pop(f);
        let token = self.address(self.pop(f));
        let me = self.env().self_address();
        if from == f.this {
            if to == f.this {
                return;
            }
            let have = self.token_balance.get_or_default(&(f.id, token));
            if have < amount {
                self.fail(INSUFFICIENT_BALANCE);
            }
            self.token_balance.set(&(f.id, token), have - amount);
            // vers un autre programme : les jetons restent chez l'hôte, seul le compte change
            if let Some(pid) = self.program_of.get(&to) {
                self.token_balance.set(&(pid, token), self.token_balance.get_or_default(&(pid, token)) + amount);
                return;
            }
            let to = self.address(to);
            Cep18ContractRef::new(self.env(), token).transfer(&to, &amount);
        } else if from == f.caller && f.depth == 0 {
            let owner = self.env().caller();
            if let Some(pid) = self.program_of.get(&to) {
                self.token_balance.set(&(pid, token), self.token_balance.get_or_default(&(pid, token)) + amount);
                Cep18ContractRef::new(self.env(), token).transfer_from(&owner, &me, &amount);
            } else {
                let to = self.address(to);
                Cep18ContractRef::new(self.env(), token).transfer_from(&owner, &to, &amount);
            }
        } else {
            // jamais chez un tiers : son autorisation donnée à l'hôte ne vaut pas pour ce programme
            self.fail(MISSING_AUTHORIZATION);
        }
    }
}
