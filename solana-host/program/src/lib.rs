// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! PivotHost — interpréteur du format pivot pour Solana.
//!
//! Exécute les MÊMES programmes que `contracts/PivotHost.sol` (compilés par
//! `src/bytecode.ts`). Mêmes règles : chaque programme pivot a son état et sa comptabilité,
//! ne dépense que ce qu'il détient, et ne peut prélever des jetons que chez l'appelant.
//! Commission fixe par appel pour l'exploitant.
//!
//! Ce qui est propre à Solana :
//! - l'état d'un programme pivot tient dans UN compte (`state`) : une table triée
//!   emplacement → mot, agrandie à la demande (loyer payé par `payer`). Les opcodes
//!   n'y écrivent qu'à la clé `cell_of(id, emplacement)`, donc un programme écrit à la
//!   main ne nomme pas la case d'un autre calcul. Ce compte détient aussi les lamports
//!   du programme (en-tête), et sa clé publique est « l'adresse du contrat » ;
//! - tout compte payé ou lu doit être fourni dans la transaction (comptes restants) ;
//!   sinon `UnknownAddress` ;
//! - jetons SPL : les jetons de tous les programmes sont dans des comptes de jetons dont
//!   le propriétaire est le PDA `authority`. La part de chacun est dans une table à part,
//!   à la fin du compte d'état, que les opcodes ne peuvent pas atteindre ;
//! - erreurs : `ProgramError::Custom(sélecteur de 4 octets)` ; événements : `sol_log_data`
//!   (topic, identifiant du programme, données) ; valeur renvoyée : `set_return_data` ;
//! - hachage keccak, comme sur EVM : les clés dérivées ont la même valeur.
//!
//! NON AUDITÉ. Ne pas y déposer de valeur réelle.
use primitive_types::U256;
use solana_program::account_info::AccountInfo;
use solana_program::clock::Clock;
use solana_program::entrypoint::ProgramResult;
use solana_program::instruction::{AccountMeta, Instruction};
use solana_program::program::{invoke, invoke_signed, set_return_data};
use solana_program::program_error::ProgramError;
use solana_program::pubkey::Pubkey;
use solana_program::rent::Rent;
use solana_program::sysvar::Sysvar;
use solana_program::{hash as sha256, keccak, system_instruction};

solana_program::entrypoint!(process);

// erreurs : 4 premiers octets de keccak("Nom()") — voir src/bytecode.ts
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
const NOT_OWNER: u32 = 0x30cd7471;
const UNKNOWN_ADDRESS: u32 = 0x27f5ce6b;
const CALL_TOO_DEEP: u32 = 0xfee74968;
const TEXT_TOO_LONG: u32 = 0xd88051b5;
const INDEX_OUT_OF_BOUNDS: u32 = 0x4e23d035;
/// Longueur maximale d'un texte, en octets.
const MAX_TEXT_LENGTH: usize = 1024;
/// Profondeur maximale des appels entre programmes (la même sur tous les interpréteurs).
const MAX_CALL_DEPTH: u8 = 8;

/// Plafond de la commission par appel, en lamports (0,01 SOL).
pub const MAX_FEE: u64 = 10_000_000;
/// Programme SPL Token.
pub const TOKEN_PROGRAM: Pubkey = solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");

// comptes du programme : config = 'C' propriétaire(32) commission(8) perçu(8) nombre(4) bump(1)
const CONFIG_LEN: usize = 54;
// état = 'S' id(4) pad(3) solde natif(8) nombre d'états(4) nombre de jetons(4)
// puis entrées d'état de 64 octets, puis entrées de jetons de 64 octets (mint, montant)
const STATE_HEAD: usize = 24;
// code = 'U' (en cours de dépôt) ou 'P' (complet), id(4), déposant(32), octets reçus(2), taille totale(2), puis le programme
const CODE_HEAD: usize = 41;
/// Solana limite à 10 240 octets l'agrandissement d'un compte par instruction : un programme plus
/// long voit son compte grandir au fil des morceaux déposés.
const GROW_STEP: usize = 10_000;
const GROW: usize = 64 * 64;
// tampon d'arguments = 'A' appelant(32) octets déposés(2) puis les arguments
const ARGS_HEAD: usize = 35;
const ARGS_MAX: usize = 8192;

fn err(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

fn word(bytes: &[u8]) -> U256 {
    U256::from_big_endian(bytes)
}

fn be(v: U256) -> [u8; 32] {
    let mut b = [0u8; 32];
    v.to_big_endian(&mut b);
    b
}

fn u64_at(d: &[u8], p: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[p..p + 8]);
    u64::from_le_bytes(b)
}

fn u32_at(d: &[u8], p: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&d[p..p + 4]);
    u32::from_le_bytes(b)
}

fn to_u64(v: U256) -> Result<u64, ProgramError> {
    if v > U256::from(u64::MAX) {
        return Err(err(INSUFFICIENT_BALANCE));
    }
    Ok(v.low_u64())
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


/// Ce dont l'exécution d'un appel a besoin.
struct Ctx<'a, 'b> {
    host: &'a Pubkey,
    id: u32,
    state: &'a AccountInfo<'b>,
    caller: &'a AccountInfo<'b>,
    payer: &'a AccountInfo<'b>,
    system: &'a AccountInfo<'b>,
    token_program: &'a AccountInfo<'b>,
    authority: &'a AccountInfo<'b>,
    authority_bump: u8,
    rest: &'a [AccountInfo<'b>],
    attached: U256,
    caller_word: U256,
    this: U256,
    /// profondeur des appels entre programmes
    depth: u8,
    pc: usize,
    stack: Vec<U256>,
    locals: Vec<U256>,
    /// listes passées en arguments, bout à bout ; l'argument vaut (début << 16) | longueur
    lists: Vec<U256>,
    /// sous-programmes en cours : adresse de retour et variables de l'appelant
    calls: Vec<(usize, Vec<U256>)>,
}

/// Emplacement d'un état : keccak(id, état, à clé ?, clé).
pub fn slot_of(id: u32, state: u8, keyed: bool, key: U256) -> U256 {
    word(&keccak::hashv(&[&id.to_be_bytes(), &[state], &[keyed as u8], &be(key)]).0)
}

/// Case réelle d'un programme. L'opcode fournit l'emplacement logique ; la clé écrite est
/// keccak(id || emplacement). Un SSTORE ne peut donc pas viser la table des jetons ni un
/// texte, qui vivent à des clés que cette fonction ne produit pas.
pub fn cell_of(id: u32, slot: U256) -> U256 {
    word(&keccak::hashv(&[&id.to_be_bytes(), &be(slot)]).0)
}

impl<'a, 'b> Ctx<'a, 'b> {
    // ───────────────────────────── état : table triée emplacement → mot

    fn find(d: &[u8], slot: &[u8; 32]) -> Result<usize, usize> {
        let n = u32_at(d, 16) as usize;
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let at = STATE_HEAD + mid * 64;
            match d[at..at + 32].cmp(&slot[..]) {
                core::cmp::Ordering::Equal => return Ok(mid),
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        Err(lo)
    }

    fn load(&self, slot: U256) -> Result<U256, ProgramError> {
        let d = self.state.try_borrow_data()?;
        Ok(match Self::find(&d, &be(slot)) {
            Ok(i) => word(&d[STATE_HEAD + i * 64 + 32..STATE_HEAD + i * 64 + 64]),
            Err(_) => U256::zero(),
        })
    }

    /// Agrandit le compte d'état pour qu'il tienne au moins `need` octets. Le loyer ajouté
    /// ne compte pas dans le solde du programme.
    fn grow(&self, need: usize) -> ProgramResult {
        if self.state.data_len() >= need {
            return Ok(());
        }
        let mut new_len = self.state.data_len();
        while new_len < need {
            new_len += GROW;
        }
        let rent = Rent::get()?.minimum_balance(new_len);
        let have = self.state.lamports().saturating_sub(self.native()?);
        if rent > have {
            invoke(&system_instruction::transfer(self.payer.key, self.state.key, rent - have), &[self.payer.clone(), self.state.clone(), self.system.clone()])?;
        }
        self.state.realloc(new_len, true)?;
        Ok(())
    }

    fn store(&self, slot: U256, value: U256) -> ProgramResult {
        let key = be(slot);
        let found = Self::find(&self.state.try_borrow_data()?, &key);
        match found {
            Ok(i) => {
                let mut d = self.state.try_borrow_mut_data()?;
                if value.is_zero() {
                    // un mot remis à zéro libère sa place : la table ne garde que les mots non nuls.
                    // La table des jetons suit : on la décale avec le trou.
                    let n = u32_at(&d, 16) as usize;
                    let tn = u32_at(&d, 20) as usize;
                    let at = STATE_HEAD + i * 64;
                    let tail = STATE_HEAD + n * 64;
                    d.copy_within(at + 64..tail, at);
                    if tn > 0 {
                        d.copy_within(tail..tail + tn * 64, tail - 64);
                    }
                    d[16..20].copy_from_slice(&((n - 1) as u32).to_le_bytes());
                } else {
                    d[STATE_HEAD + i * 64 + 32..STATE_HEAD + i * 64 + 64].copy_from_slice(&be(value));
                }
            }
            Err(i) => {
                // un mot nul jamais écrit n'occupe pas de place
                if value.is_zero() {
                    return Ok(());
                }
                let borrowed = self.state.try_borrow_data()?;
                let n = u32_at(&borrowed, 16) as usize;
                let tn = u32_at(&borrowed, 20) as usize;
                drop(borrowed);
                self.grow(STATE_HEAD + (n + 1) * 64 + tn * 64)?;
                let mut d = self.state.try_borrow_mut_data()?;
                let at = STATE_HEAD + i * 64;
                let tail = STATE_HEAD + n * 64;
                // les jetons sont après la table d'état : on les pousse avant d'y ouvrir une place
                if tn > 0 {
                    d.copy_within(tail..tail + tn * 64, tail + 64);
                }
                d.copy_within(at..tail, at + 64);
                d[at..at + 32].copy_from_slice(&key);
                d[at + 32..at + 64].copy_from_slice(&be(value));
                d[16..20].copy_from_slice(&((n + 1) as u32).to_le_bytes());
            }
        }
        Ok(())
    }

    /// Début de l'entrée du jeton `mint` dans la table qui suit l'état, s'il y est.
    fn token_at(d: &[u8], mint: &[u8; 32]) -> Option<usize> {
        let n = u32_at(d, 16) as usize;
        let tn = u32_at(d, 20) as usize;
        let base = STATE_HEAD + n * 64;
        for i in 0..tn {
            let at = base + i * 64;
            if d.len() >= at + 32 && d[at..at + 32] == mint[..] {
                return Some(at);
            }
        }
        None
    }

    fn token_load(&self, mint: &[u8; 32]) -> Result<U256, ProgramError> {
        let d = self.state.try_borrow_data()?;
        Ok(match Self::token_at(&d, mint) {
            Some(at) => word(&d[at + 32..at + 64]),
            None => U256::zero(),
        })
    }

    fn token_store(&self, mint: &[u8; 32], value: U256) -> ProgramResult {
        let found = Self::token_at(&self.state.try_borrow_data()?, mint);
        match found {
            Some(at) => {
                let mut d = self.state.try_borrow_mut_data()?;
                if value.is_zero() {
                    let n = u32_at(&d, 16) as usize;
                    let tn = u32_at(&d, 20) as usize;
                    let end = STATE_HEAD + n * 64 + tn * 64;
                    d.copy_within(at + 64..end, at);
                    d[20..24].copy_from_slice(&((tn - 1) as u32).to_le_bytes());
                } else {
                    d[at + 32..at + 64].copy_from_slice(&be(value));
                }
            }
            None => {
                if value.is_zero() {
                    return Ok(());
                }
                let borrowed = self.state.try_borrow_data()?;
                let n = u32_at(&borrowed, 16) as usize;
                let tn = u32_at(&borrowed, 20) as usize;
                drop(borrowed);
                self.grow(STATE_HEAD + n * 64 + (tn + 1) * 64)?;
                let mut d = self.state.try_borrow_mut_data()?;
                let at = STATE_HEAD + n * 64 + tn * 64;
                d[at..at + 32].copy_from_slice(mint);
                d[at + 32..at + 64].copy_from_slice(&be(value));
                d[20..24].copy_from_slice(&((tn + 1) as u32).to_le_bytes());
            }
        }
        Ok(())
    }

    // ───────────────────────────── autres programmes pivot du même interpréteur

    /// Compte d'état du programme dont `w` est l'adresse (celui-ci, ou un autre fourni dans la transaction).
    fn program_state(&self, w: U256) -> Option<&'a AccountInfo<'b>> {
        if w == self.this {
            return Some(self.state);
        }
        let key = be(w);
        let is_state = |a: &AccountInfo| a.key.as_ref() == key && a.owner == self.host && matches!(a.try_borrow_data(), Ok(d) if d.len() >= STATE_HEAD && d[0] == b'S');
        // le programme appelant (son compte d'état tient lieu d'appelant), ou un compte fourni
        if is_state(self.caller) {
            return Some(self.caller);
        }
        self.rest.iter().find(|a| is_state(a))
    }

    /// Même environnement, vu depuis un autre programme (pour lire ou écrire son état, ou l'exécuter).
    fn peer(&self, state: &'a AccountInfo<'b>) -> Result<Ctx<'a, 'b>, ProgramError> {
        let id = u32_at(&state.try_borrow_data()?, 1);
        Ok(Ctx {
            host: self.host,
            id,
            state,
            caller: self.state,
            payer: self.payer,
            system: self.system,
            token_program: self.token_program,
            authority: self.authority,
            authority_bump: self.authority_bump,
            rest: self.rest,
            attached: U256::zero(),
            caller_word: self.this,
            this: word(state.key.as_ref()),
            depth: self.depth + 1,
            pc: 0,
            stack: Vec::new(),
            locals: Vec::new(),
            lists: Vec::new(),
            calls: Vec::new(),
        })
    }

    /// Crédite `amount` du jeton `mint` au programme dont l'état est `state`.
    /// Le solde est dans la table des jetons, pas dans la table que les opcodes adressent.
    fn credit_tokens(&self, state: &'a AccountInfo<'b>, mint: &[u8; 32], amount: U256) -> ProgramResult {
        if state.key == self.state.key {
            let have = self.token_load(mint)?;
            return self.token_store(mint, have + amount);
        }
        let p = self.peer(state)?;
        let have = p.token_load(mint)?;
        p.token_store(mint, have + amount)
    }

    // ───────────────────────────── textes
    // Jusqu'à 31 octets : dans le mot (octets à gauche, longueur dans le dernier octet). Au-delà
    // (1 024 au plus) : le mot est l'empreinte du contenu terminée par 0xFF, et les octets sont
    // rangés dans l'état du programme (longueur, puis données). Sur Solana chaque programme a son
    // compte d'état : un texte long passé à un autre programme y est recopié (voir `share`).

    fn intern(&self, b: &[u8]) -> Result<U256, ProgramError> {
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
            return Err(err(TEXT_TOO_LONG));
        }
        let mut h = keccak::hashv(&[b]).0;
        h[31] = 0xff;
        let w = word(&h);
        let slot = slot_of(0, 255, true, w);
        if !self.load(slot)?.is_zero() {
            return Ok(w);
        }
        self.store(slot, U256::from(n))?;
        for (i, chunk) in b.chunks(32).enumerate() {
            let mut x = [0u8; 32];
            x[..chunk.len()].copy_from_slice(chunk);
            self.store(slot.overflowing_add(U256::from(1 + i)).0, word(&x))?;
        }
        Ok(w)
    }

    fn bytes_of(&self, w: U256) -> Result<Vec<u8>, ProgramError> {
        let b = be(w);
        if b[31] != 0xff {
            return Ok(b[..(b[31] as usize).min(31)].to_vec());
        }
        let slot = slot_of(0, 255, true, w);
        let len = self.load(slot)?;
        if len.is_zero() || len > U256::from(MAX_TEXT_LENGTH) {
            return Err(err(BAD_ARGUMENTS));
        }
        let n = len.low_u64() as usize;
        let mut out = Vec::with_capacity(n + 32);
        for i in 0..(n + 31) / 32 {
            out.extend_from_slice(&be(self.load(slot.overflowing_add(U256::from(1 + i)).0)?));
        }
        out.truncate(n);
        Ok(out)
    }

    /// Si `w` désigne un texte long connu de ce programme, le recopie dans l'état de `other`.
    fn share(&self, other: &Ctx<'a, 'b>, w: U256) -> ProgramResult {
        if be(w)[31] != 0xff || other.state.key == self.state.key {
            return Ok(());
        }
        let len = self.load(slot_of(0, 255, true, w))?;
        if len.is_zero() || len > U256::from(MAX_TEXT_LENGTH) {
            return Ok(());
        }
        other.intern(&self.bytes_of(w)?)?;
        Ok(())
    }

    /// Appel d'un point d'entrée d'un autre programme (ou de celui-ci), sans montant joint.
    fn call_into(&self, state: &'a AccountInfo<'b>, code: &[u8], entry: u8, args: &[U256]) -> Result<U256, ProgramError> {
        if code.len() < 4 || entry >= code[3] {
            return Err(err(UNKNOWN_ENTRY));
        }
        let h = 4 + (entry as usize) * 6;
        if code.len() < h + 6 {
            return Err(err(BAD_PROGRAM));
        }
        if code[h + 4] & 2 != 0 {
            return Err(err(NOT_PORTED));
        }
        if code[h + 2] as usize != args.len() {
            return Err(err(BAD_ARGUMENTS));
        }
        let mut g = self.peer(state)?;
        g.locals = vec![U256::zero(); (code[h + 3] as usize).max(args.len())];
        g.locals[..args.len()].copy_from_slice(args);
        g.stack = Vec::with_capacity(64);
        g.pc = ((code[h] as usize) << 8) | code[h + 1] as usize;
        for a in args {
            self.share(&g, *a)?;
        }
        let r = g.run(code)?;
        g.share(self, r)?;
        Ok(r)
    }

    fn native(&self) -> Result<u64, ProgramError> {
        Ok(u64_at(&self.state.try_borrow_data()?, 8))
    }

    fn set_native(&self, v: u64) -> ProgramResult {
        self.state.try_borrow_mut_data()?[8..16].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    // ───────────────────────────── pile et lecture du programme

    fn pop(&mut self) -> Result<U256, ProgramError> {
        self.stack.pop().ok_or(err(BAD_PROGRAM))
    }

    fn top(&mut self) -> Result<&mut U256, ProgramError> {
        self.stack.last_mut().ok_or(err(BAD_PROGRAM))
    }

    fn account(&self, w: U256) -> Result<&'a AccountInfo<'b>, ProgramError> {
        let key = be(w);
        if self.caller.key.as_ref() == key {
            return Ok(self.caller);
        }
        self.rest.iter().find(|a| a.key.as_ref() == key).ok_or(err(UNKNOWN_ADDRESS))
    }

    /// Compte de jetons SPL de `owner` pour `mint`, parmi les comptes fournis.
    fn token_account(&self, mint: &[u8; 32], owner: &[u8]) -> Option<&'a AccountInfo<'b>> {
        self.rest.iter().find(|a| {
            if a.owner != &TOKEN_PROGRAM {
                return false;
            }
            match a.try_borrow_data() {
                Ok(d) => d.len() >= 72 && d[0..32] == mint[..] && d[32..64] == *owner,
                Err(_) => false,
            }
        })
    }

    fn token_amount(a: &AccountInfo) -> Result<u64, ProgramError> {
        Ok(u64_at(&a.try_borrow_data()?, 64))
    }

    fn spl_transfer(&self, src: &AccountInfo<'b>, dst: &AccountInfo<'b>, authority: &AccountInfo<'b>, amount: u64, signed: bool) -> ProgramResult {
        if self.token_program.key != &TOKEN_PROGRAM {
            return Err(ProgramError::IncorrectProgramId);
        }
        let mut data = Vec::with_capacity(9);
        data.push(3u8);
        data.extend_from_slice(&amount.to_le_bytes());
        let ix = Instruction { program_id: TOKEN_PROGRAM, accounts: vec![AccountMeta::new(*src.key, false), AccountMeta::new(*dst.key, false), AccountMeta::new_readonly(*authority.key, true)], data };
        let infos = [src.clone(), dst.clone(), authority.clone(), self.token_program.clone()];
        if signed {
            invoke_signed(&ix, &infos, &[&[b"authority", &[self.authority_bump]]])
        } else {
            invoke(&ix, &infos)
        }
    }

    // ───────────────────────────── actifs (mêmes règles que la machine de référence)

    fn pay_native(&mut self, to: U256, amount: U256) -> ProgramResult {
        let have = self.native()?;
        if U256::from(have) < amount {
            return Err(err(INSUFFICIENT_BALANCE));
        }
        let amount = amount.low_u64();
        // un autre programme : ses lamports sont dans son compte d'état, et son solde y est tenu
        let peer = self.program_state(to);
        let to = match peer {
            Some(p) => p,
            None => self.account(to)?,
        };
        self.set_native(have - amount)?;
        **self.state.try_borrow_mut_lamports()? -= amount;
        **to.try_borrow_mut_lamports()? += amount;
        if peer.is_some() {
            let theirs = u64_at(&to.try_borrow_data()?, 8);
            to.try_borrow_mut_data()?[8..16].copy_from_slice(&(theirs + amount).to_le_bytes());
        }
        Ok(())
    }

    /// Pile : from, to, amount.
    fn native_op(&mut self) -> ProgramResult {
        let amount = self.pop()?;
        let to = self.pop()?;
        let from = self.pop()?;
        if from == self.caller_word && from != self.this {
            // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
            if self.attached != amount {
                return Err(err(INCORRECT_NATIVE_AMOUNT));
            }
            if to != self.this {
                self.pay_native(to, amount)?;
            }
        } else if from != self.this {
            return Err(err(MISSING_AUTHORIZATION));
        } else if to != self.this {
            self.pay_native(to, amount)?;
        }
        Ok(())
    }

    /// Pile : token, from, to, amount.
    fn token_op(&mut self) -> ProgramResult {
        let amount = self.pop()?;
        let to = self.pop()?;
        let from = self.pop()?;
        let mint = be(self.pop()?);
        if from == self.this {
            if to == self.this {
                return Ok(());
            }
            let have = self.token_load(&mint)?;
            if have < amount {
                return Err(err(INSUFFICIENT_BALANCE));
            }
            self.token_store(&mint, have - amount)?;
            // vers un autre programme : les jetons restent chez l'interpréteur, seul le compte change
            if let Some(p) = self.program_state(to) {
                return self.credit_tokens(p, &mint, amount);
            }
            let src = self.token_account(&mint, self.authority.key.as_ref()).ok_or(err(UNKNOWN_ADDRESS))?;
            let dst = self.token_account(&mint, &be(to)).ok_or(err(UNKNOWN_ADDRESS))?;
            self.spl_transfer(src, dst, self.authority, amount.low_u64(), true)
        } else if from == self.caller_word && self.depth == 0 {
            let src = self.token_account(&mint, self.caller.key.as_ref()).ok_or(err(INSUFFICIENT_BALANCE))?;
            if U256::from(Self::token_amount(src)?) < amount {
                return Err(err(INSUFFICIENT_BALANCE));
            }
            let amount64 = to_u64(amount)?;
            if let Some(p) = self.program_state(to) {
                self.credit_tokens(p, &mint, amount)?;
                let dst = self.token_account(&mint, self.authority.key.as_ref()).ok_or(err(UNKNOWN_ADDRESS))?;
                self.spl_transfer(src, dst, self.caller, amount64, false)
            } else {
                let dst = self.token_account(&mint, &be(to)).ok_or(err(UNKNOWN_ADDRESS))?;
                self.spl_transfer(src, dst, self.caller, amount64, false)
            }
        } else {
            // jamais chez un tiers, même s'il a signé la transaction, ni chez un programme appelant
            Err(err(MISSING_AUTHORIZATION))
        }
    }

    // ───────────────────────────── boucle d'exécution

    fn run(&mut self, c: &[u8]) -> Result<U256, ProgramError> {
        let bad = || err(BAD_PROGRAM);
        let u8_at = |p: usize| -> Result<u8, ProgramError> { c.get(p).copied().ok_or(err(BAD_PROGRAM)) };
        let u16_at = |p: usize| -> Result<usize, ProgramError> { Ok(((u8_at(p)? as usize) << 8) | u8_at(p + 1)? as usize) };
        let sel_at = |p: usize| -> Result<u32, ProgramError> { Ok(((u16_at(p)? as u32) << 16) | u16_at(p + 2)? as u32) };
        let word_at = |p: usize| -> Result<U256, ProgramError> { c.get(p..p + 32).map(word).ok_or(err(BAD_PROGRAM)) };
        loop {
            let op = u8_at(self.pc)?;
            self.pc += 1;
            match op {
                0x01 => {
                    self.stack.push(word_at(self.pc)?);
                    self.pc += 32;
                }
                0x02 => {
                    self.stack.push(U256::from(u8_at(self.pc)?));
                    self.pc += 1;
                }
                0x10 => {
                    let v = *self.locals.get(u8_at(self.pc)? as usize).ok_or_else(bad)?;
                    self.pc += 1;
                    self.stack.push(v);
                }
                0x11 => {
                    let i = u8_at(self.pc)? as usize;
                    self.pc += 1;
                    let v = self.pop()?;
                    *self.locals.get_mut(i).ok_or_else(bad)? = v;
                }
                0x12 => self.stack.push(self.caller_word),
                0x13 => self.stack.push(self.this),
                0x14 => self.stack.push(U256::from(Clock::get()?.unix_timestamp.max(0) as u64)),
                0x15 => self.stack.push(self.attached),
                0x16 => {
                    self.pop()?;
                }
                0x20 => {
                    let key = self.pop()?;
                    self.stack.push(slot_of(self.id, u8_at(self.pc)?, true, key));
                    self.pc += 1;
                }
                0x21 => {
                    self.stack.push(slot_of(self.id, u8_at(self.pc)?, false, U256::zero()));
                    self.pc += 1;
                }
                0x22 => {
                    let k = U256::from(u8_at(self.pc)?);
                    self.pc += 1;
                    let t = self.top()?;
                    *t = t.overflowing_add(k).0;
                }
                0x23 => {
                    let slot = self.pop()?;
                    let v = self.load(cell_of(self.id, slot))?;
                    self.stack.push(v);
                }
                0x24 => {
                    let slot = self.pop()?;
                    let v = self.pop()?;
                    self.store(cell_of(self.id, slot), v)?;
                }
                0x25 => {
                    let slot = *self.top()?;
                    if self.load(cell_of(self.id, slot))?.is_zero() {
                        return Err(err(RECORD_MISSING));
                    }
                }
                0x26 => {
                    let slot = self.pop()?;
                    if !self.load(cell_of(self.id, slot))?.is_zero() {
                        return Err(err(sel_at(self.pc)?));
                    }
                    self.store(cell_of(self.id, slot), U256::one())?;
                    self.pc += 4;
                }
                0x27 => {
                    let slot = self.pop()?;
                    let n = u8_at(self.pc)? as u64;
                    self.pc += 1;
                    for i in 0..=n {
                        let logical = slot.overflowing_add(U256::from(i)).0;
                        self.store(cell_of(self.id, logical), U256::zero())?;
                    }
                }
                0x30 => {
                    let r = self.pop()?;
                    let l = self.pop()?;
                    let o = u8_at(self.pc)?;
                    if (o == 3 || o == 4) && r.is_zero() {
                        return Err(err(DIVISION_BY_ZERO));
                    }
                    let v = arith(o, u8_at(self.pc + 1)?, l, r).ok_or(err(sel_at(self.pc + 2)?))?;
                    self.stack.push(v);
                    self.pc += 6;
                }
                0x31 => {
                    let r = self.pop()?;
                    let l = self.pop()?;
                    self.stack.push(truth(cmp(u8_at(self.pc)?, u8_at(self.pc + 1)? != 0, l, r)));
                    self.pc += 2;
                }
                0x32 => {
                    let v = self.pop()?;
                    self.stack.push(truth(v.is_zero()));
                }
                0x33 => {
                    let r = self.pop()?;
                    let l = self.pop()?;
                    let ty = u8_at(self.pc + 1)?;
                    let big = r >= U256::from(256u64);
                    let v = match u8_at(self.pc)? {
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
                    self.pc += 2;
                    self.stack.push(v);
                }
                0x34 => {
                    let v = self.pop()?;
                    self.stack.push(wrap(!v, u8_at(self.pc)?));
                    self.pc += 1;
                }
                0x35 => {
                    let v = self.pop()?;
                    self.stack.push(wrap(v, u8_at(self.pc)?));
                    self.pc += 1;
                }
                0x36 => {
                    let r = self.pop()?;
                    let l = self.pop()?;
                    let less = cmp(2, u8_at(self.pc + 1)? != 0, l, r);
                    self.stack.push(if (u8_at(self.pc)? == 0) == less { l } else { r });
                    self.pc += 2;
                }
                // adresse dérivée d'une clé : sur Solana une adresse occupe déjà 256 bits, rien à tronquer
                0x37 => {}
                0x40 => self.pc = u16_at(self.pc)?,
                0x41 => {
                    let v = self.pop()?;
                    self.pc = if v.is_zero() { u16_at(self.pc)? } else { self.pc + 2 };
                }
                0x42 => {
                    let v = self.pop()?;
                    self.pc = if !v.is_zero() { u16_at(self.pc)? } else { self.pc + 2 };
                }
                0x43 => return Err(err(sel_at(self.pc)?)),
                0x44 => {
                    let topic = be(word_at(self.pc)?);
                    let n = u8_at(self.pc + 32)? as usize;
                    self.pc += 33;
                    if n > self.stack.len() {
                        return Err(bad());
                    }
                    let words = self.stack.split_off(self.stack.len() - n);
                    let mut data = Vec::with_capacity(n * 32);
                    for w in words.iter() {
                        data.extend_from_slice(&be(*w));
                    }
                    solana_program::log::sol_log_data(&[&topic, &self.id.to_le_bytes(), &data]);
                }
                0x45 | 0x46 => {
                    let v = if op == 0x46 { self.pop()? } else { U256::zero() };
                    // fin d'un sous-programme : on reprend chez l'appelant, avec ses variables
                    match self.calls.pop() {
                        None => return Ok(v),
                        Some((pc, locals)) => {
                            self.pc = pc;
                            self.locals = locals;
                            self.stack.push(v);
                        }
                    }
                }
                0x18 => {
                    // sous-programme : adresse (2 octets), nombre d'arguments, nombre de variables
                    if self.calls.len() >= 16 {
                        return Err(err(CALL_TOO_DEEP));
                    }
                    if self.pc + 4 > c.len() {
                        return Err(bad());
                    }
                    let target = ((c[self.pc] as usize) << 8) | c[self.pc + 1] as usize;
                    let n = c[self.pc + 2] as usize;
                    let mut locals = vec![U256::zero(); (c[self.pc + 3] as usize).max(n)];
                    if self.stack.len() < n {
                        return Err(bad());
                    }
                    let at = self.stack.len() - n;
                    locals[..n].copy_from_slice(&self.stack[at..]);
                    self.stack.truncate(at);
                    self.calls.push((self.pc + 4, core::mem::replace(&mut self.locals, locals)));
                    self.pc = target;
                }
                0x50 => {
                    let n = u8_at(self.pc)? as usize;
                    self.pc += 1;
                    if n > self.stack.len() {
                        return Err(bad());
                    }
                    let words = self.stack.split_off(self.stack.len() - n);
                    let mut data = Vec::with_capacity(n * 32);
                    for w in words.iter() {
                        data.extend_from_slice(&be(*w));
                    }
                    self.stack.push(word(&keccak::hash(&data).0));
                }
                0x60 => self.native_op()?,
                0x61 => self.token_op()?,
                0x65 => {
                    let v = self.native()?;
                    self.stack.push(U256::from(v));
                }
                0x66 => {
                    let mint = be(self.pop()?);
                    let v = self.token_load(&mint)?;
                    self.stack.push(v);
                }
                0x67 => {
                    let who = self.pop()?;
                    let mint = be(self.pop()?);
                    let v = if who == self.this {
                        self.token_load(&mint)?
                    } else if let Some(p) = self.program_state(who) {
                        self.peer(p)?.token_load(&mint)?
                    } else {
                        match self.token_account(&mint, &be(who)) {
                            Some(a) => U256::from(Self::token_amount(a)?),
                            None => U256::zero(),
                        }
                    };
                    self.stack.push(v);
                }
                0x68 => {
                    let mint = self.pop()?;
                    let a = self.account(mint)?;
                    let d = a.try_borrow_data()?;
                    if a.owner != &TOKEN_PROGRAM || d.len() < 45 {
                        return Err(err(UNKNOWN_ADDRESS));
                    }
                    self.stack.push(U256::from(d[44]));
                }
                0x70 => {
                    // appel d'un autre programme : entrée (1 octet), nombre d'arguments (1 octet) ;
                    // pile : adresse visée, arguments ; empile le mot renvoyé
                    let entry = u8_at(self.pc)?;
                    let n = u8_at(self.pc + 1)? as usize;
                    self.pc += 2;
                    if self.depth >= MAX_CALL_DEPTH {
                        return Err(err(CALL_TOO_DEEP));
                    }
                    if self.stack.len() < n + 1 {
                        return Err(bad());
                    }
                    let args = self.stack.split_off(self.stack.len() - n);
                    let target = self.pop()?;
                    let state = self.program_state(target).ok_or(err(UNKNOWN_PROGRAM))?;
                    let r = if target == self.this {
                        self.call_into(state, c, entry, &args)?
                    } else {
                        let id = u32_at(&state.try_borrow_data()?, 1);
                        let host = self.host;
                        let code = self
                            .rest
                            .iter()
                            .find(|a| a.owner == host && matches!(a.try_borrow_data(), Ok(d) if d.len() >= CODE_HEAD + 4 && d[0] == b'P' && u32_at(&d, 1) == id))
                            .ok_or(err(UNKNOWN_PROGRAM))?;
                        let d = code.try_borrow_data()?;
                        self.call_into(state, &d[CODE_HEAD..], entry, &args)?
                    };
                    self.stack.push(r);
                }
                0x71 => {
                    let len = u16_at(self.pc)?;
                    let from = self.pc + 2;
                    let lit = c.get(from..from + len).ok_or_else(bad)?;
                    self.pc = from + len;
                    let w = self.intern(lit)?;
                    self.stack.push(w);
                }
                0x72 => {
                    let right = self.pop()?;
                    let left = self.pop()?;
                    let mut b = self.bytes_of(left)?;
                    b.extend_from_slice(&self.bytes_of(right)?);
                    let w = self.intern(&b)?;
                    self.stack.push(w);
                }
                0x73 => {
                    let v = self.pop()?;
                    let w = self.intern(v.to_string().as_bytes())?;
                    self.stack.push(w);
                }
                0x74 => {
                    let w = self.pop()?;
                    let last = be(w)[31];
                    let n = if last == 0xff { self.load(slot_of(0, 255, true, w))? } else { U256::from(last.min(31)) };
                    self.stack.push(n);
                }
                0x17 => {
                    // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un compte cité qui a
                    // signé la transaction (jamais dans un appel entre programmes)
                    let who = self.pop()?;
                    let key = be(who);
                    let yes = who == self.caller_word || (self.depth == 0 && self.rest.iter().any(|a| a.is_signer && a.key.as_ref() == &key[..]));
                    self.stack.push(truth(yes));
                }
                0x19 => {
                    // SHA-256 des n mots du haut de la pile, mis bout à bout
                    let n = u8_at(self.pc)? as usize;
                    self.pc += 1;
                    if self.stack.len() < n {
                        return Err(bad());
                    }
                    let at = self.stack.len() - n;
                    let mut data = Vec::with_capacity(n * 32);
                    for w in &self.stack[at..] {
                        data.extend_from_slice(&be(*w));
                    }
                    self.stack.truncate(at);
                    self.stack.push(word(&sha256::hash(&data).to_bytes()));
                }
                0x1a => {
                    // signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts
                    let l = self.pop()?;
                    let digest = be(self.pop()?);
                    let key = self.pop()?;
                    let start = (l >> 16).low_u64() as usize;
                    let mut ok = l.low_u32() & 0xffff == 67 && (l >> 16) < U256::from(65536u32) && start + 67 <= self.lists.len();
                    if ok {
                        let mut ends = Vec::with_capacity(67 * 32);
                        let mut sum = 0u32;
                        for i in 0..67usize {
                            let d = if i < 64 {
                                let d = ((digest[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 15) as u32;
                                sum += 15 - d;
                                d
                            } else {
                                (sum >> (4 * (66 - i))) & 15
                            };
                            let mut x = be(self.lists[start + i]);
                            for j in d..15 {
                                x = sha256::hashv(&[&x, &[i as u8, j as u8]]).to_bytes();
                            }
                            ends.extend_from_slice(&x);
                        }
                        ok = word(&sha256::hash(&ends).to_bytes()) == key;
                    }
                    self.stack.push(truth(ok));
                }
                0x75 => {
                    let l = self.pop()?;
                    self.stack.push(U256::from(l.low_u32() & 0xffff));
                }
                0x76 => {
                    let i = self.pop()?;
                    let l = self.pop()?;
                    let at = (l >> 16) + i;
                    if i >= U256::from(l.low_u32() & 0xffff) || at >= U256::from(self.lists.len()) {
                        return Err(err(INDEX_OUT_OF_BOUNDS));
                    }
                    self.stack.push(self.lists[at.as_usize()]);
                }
                _ => return Err(bad()),
            }
        }
    }
}

// ───────────────────────────── instructions

fn owned<'a, 'b>(a: &'a AccountInfo<'b>, host: &Pubkey, tag: u8, min: usize) -> Result<&'a AccountInfo<'b>, ProgramError> {
    if a.owner != host || a.data_len() < min || a.try_borrow_data()?[0] != tag {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(a)
}

/// Crée un compte du programme à une adresse dérivée (PDA).
fn create<'b>(host: &Pubkey, payer: &AccountInfo<'b>, target: &AccountInfo<'b>, system: &AccountInfo<'b>, seeds: &[&[u8]], len: usize) -> Result<u8, ProgramError> {
    let (key, bump) = Pubkey::find_program_address(seeds, host);
    if &key != target.key {
        return Err(ProgramError::InvalidSeeds);
    }
    let bump_seed = [bump];
    let mut full: Vec<&[u8]> = seeds.to_vec();
    full.push(&bump_seed);
    // jamais zéro : un compte sans lamports est supprimé
    let lamports = Rent::get()?.minimum_balance(len).max(1);
    if target.lamports() == 0 {
        invoke_signed(&system_instruction::create_account(payer.key, target.key, lamports, len as u64, host), &[payer.clone(), target.clone(), system.clone()], &[&full])?;
    } else {
        // n'importe qui peut verser des lamports à cette adresse, connue d'avance, et `create_account`
        // refuse un compte qui en détient : plus aucun programme ne pourrait être déposé. On complète
        // donc le loyer, puis on alloue et on attribue le compte (refusé s'il existe déjà : il n'est
        // plus au programme système).
        let missing = lamports.saturating_sub(target.lamports());
        if missing > 0 {
            invoke(&system_instruction::transfer(payer.key, target.key, missing), &[payer.clone(), target.clone(), system.clone()])?;
        }
        invoke_signed(&system_instruction::allocate(target.key, len as u64), &[target.clone(), system.clone()], &[&full])?;
        invoke_signed(&system_instruction::assign(target.key, host), &[target.clone(), system.clone()], &[&full])?;
    }
    Ok(bump)
}

/// Ajoute un morceau au programme en cours de dépôt ; complet, il est vérifié et devient immuable.
fn append<'b>(code: &AccountInfo<'b>, chunk: &[u8], grow: Option<(&AccountInfo<'b>, &AccountInfo<'b>)>) -> ProgramResult {
    let (filled, total) = {
        let d = code.try_borrow_data()?;
        (((d[37] as usize) << 8) | d[38] as usize, ((d[39] as usize) << 8) | d[40] as usize)
    };
    if filled + chunk.len() > total {
        return Err(err(BAD_PROGRAM));
    }
    if CODE_HEAD + filled + chunk.len() > code.data_len() {
        // le compte grandit, et le déposant complète le dépôt de loyer
        let Some((payer, system)) = grow else { return Err(ProgramError::NotEnoughAccountKeys) };
        let new_len = (CODE_HEAD + total).min(code.data_len() + GROW_STEP);
        let missing = Rent::get()?.minimum_balance(new_len).saturating_sub(code.lamports());
        if missing > 0 {
            invoke(&system_instruction::transfer(payer.key, code.key, missing), &[payer.clone(), code.clone(), system.clone()])?;
        }
        code.realloc(new_len, true)?;
    }
    let mut d = code.try_borrow_mut_data()?;
    d[CODE_HEAD + filled..CODE_HEAD + filled + chunk.len()].copy_from_slice(chunk);
    let filled = filled + chunk.len();
    d[37] = (filled >> 8) as u8;
    d[38] = filled as u8;
    if filled == total {
        let c = &d[CODE_HEAD..];
        if &c[0..3] != b"PV1" || 4 + (c[3] as usize) * 6 > c.len() {
            return Err(err(BAD_PROGRAM));
        }
        d[0] = b'P';
    }
    Ok(())
}

fn only_owner(config: &AccountInfo, who: &AccountInfo) -> ProgramResult {
    if !who.is_signer || config.try_borrow_data()?[1..33] != *who.key.as_ref() {
        return Err(err(NOT_OWNER));
    }
    Ok(())
}

pub fn process(host: &Pubkey, accounts: &[AccountInfo], input: &[u8]) -> ProgramResult {
    let (tag, data) = input.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match *tag {
        // 0 — init(commission) : config, exploitant (signataire, payeur), système
        0 => {
            let [config, owner, system, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            if data.len() != 8 || !owner.is_signer {
                return Err(ProgramError::InvalidInstructionData);
            }
            let fee = u64_at(data, 0);
            if fee > MAX_FEE {
                return Err(err(FEE_TOO_HIGH));
            }
            create(host, owner, config, system, &[b"config"], CONFIG_LEN)?;
            let (_, authority_bump) = Pubkey::find_program_address(&[b"authority"], host);
            let mut d = config.try_borrow_mut_data()?;
            d[0] = b'C';
            d[1..33].copy_from_slice(owner.key.as_ref());
            d[33..41].copy_from_slice(&fee.to_le_bytes());
            d[53] = authority_bump;
            Ok(())
        }
        // 1 — add_program(longueur totale, premier morceau) : config, code, état, payeur (signataire), système
        //     Un programme ne tient pas toujours dans une transaction : la suite arrive par l'instruction 5.
        1 => {
            let [config, code, state, payer, system, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            owned(config, host, b'C', CONFIG_LEN)?;
            if data.len() < 2 || !payer.is_signer {
                return Err(ProgramError::InvalidInstructionData);
            }
            let total = ((data[0] as usize) << 8) | data[1] as usize;
            let chunk = &data[2..];
            if total < 4 || total > 65535 || chunk.len() > total {
                return Err(err(BAD_PROGRAM));
            }
            let id = u32_at(&config.try_borrow_data()?, 49) + 1;
            config.try_borrow_mut_data()?[49..53].copy_from_slice(&id.to_le_bytes());
            create(host, payer, code, system, &[b"program", &id.to_le_bytes()], CODE_HEAD + total.min(GROW_STEP))?;
            create(host, payer, state, system, &[b"state", &id.to_le_bytes()], STATE_HEAD)?;
            {
                let mut d = code.try_borrow_mut_data()?;
                d[0] = b'U';
                d[1..5].copy_from_slice(&id.to_le_bytes());
                d[5..37].copy_from_slice(payer.key.as_ref());
                d[39] = (total >> 8) as u8;
                d[40] = total as u8;
                let mut s = state.try_borrow_mut_data()?;
                s[0] = b'S';
                s[1..5].copy_from_slice(&id.to_le_bytes());
            }
            append(code, chunk, None)?;
            set_return_data(&id.to_le_bytes());
            Ok(())
        }
        // 5 — write(morceau suivant) : code, déposant (signataire), et le programme système si le compte doit grandir. Le programme devient appelable une fois complet.
        5 => {
            let [code, uploader, rest @ ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            owned(code, host, b'U', CODE_HEAD)?;
            if !uploader.is_signer || code.try_borrow_data()?[5..37] != *uploader.key.as_ref() {
                return Err(err(NOT_OWNER));
            }
            append(code, data, rest.first().map(|system| (uploader, system)))
        }
        // 2 — invoke(entrée, montant joint, arguments) : config, code, état, appelant (signataire),
        //     payeur (signataire), système, programme de jetons, authority, puis les comptes cités
        2 => {
            if data.len() < 10 {
                return Err(ProgramError::InvalidInstructionData);
            }
            invoke_entry(host, accounts, data[0], u64_at(data, 1), &data[9..])
        }
        // 6 — stage(remise à zéro ?, morceau) : tampon, appelant (signataire, payeur), système
        //     Une transaction Solana porte 1 232 octets : des arguments plus longs (une signature à
        //     usage unique en fait 2 144) sont déposés par morceaux dans le tampon de l'appelant,
        //     puis lus par l'instruction 7.
        6 => {
            let [buffer, caller, system, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            if data.is_empty() || !caller.is_signer {
                return Err(ProgramError::InvalidInstructionData);
            }
            if buffer.data_len() == 0 {
                create(host, caller, buffer, system, &[b"args", caller.key.as_ref()], ARGS_HEAD + ARGS_MAX)?;
                let mut d = buffer.try_borrow_mut_data()?;
                d[0] = b'A';
                d[1..33].copy_from_slice(caller.key.as_ref());
            }
            owned(buffer, host, b'A', ARGS_HEAD)?;
            let mut d = buffer.try_borrow_mut_data()?;
            if d[1..33] != *caller.key.as_ref() {
                return Err(err(NOT_OWNER));
            }
            let filled = if data[0] & 1 != 0 { 0 } else { ((d[33] as usize) << 8) | d[34] as usize };
            let chunk = &data[1..];
            if filled + chunk.len() > ARGS_MAX {
                return Err(err(BAD_ARGUMENTS));
            }
            d[ARGS_HEAD + filled..ARGS_HEAD + filled + chunk.len()].copy_from_slice(chunk);
            let filled = filled + chunk.len();
            d[33] = (filled >> 8) as u8;
            d[34] = filled as u8;
            Ok(())
        }
        // 7 — invoke_staged(entrée, montant joint) : tampon, puis les comptes de l'instruction 2.
        //     Les arguments sont ceux déposés dans le tampon de l'appelant ; il est vidé ensuite.
        7 => {
            let [buffer, rest @ ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            owned(buffer, host, b'A', ARGS_HEAD)?;
            if data.len() != 9 || rest.len() < 4 || buffer.try_borrow_data()?[1..33] != *rest[3].key.as_ref() {
                return Err(err(NOT_OWNER));
            }
            {
                let d = buffer.try_borrow_data()?;
                let filled = ((d[33] as usize) << 8) | d[34] as usize;
                invoke_entry(host, rest, data[0], u64_at(data, 1), &d[ARGS_HEAD..ARGS_HEAD + filled])?;
            }
            let mut d = buffer.try_borrow_mut_data()?;
            d[33] = 0;
            d[34] = 0;
            Ok(())
        }
        // 3 — set_fee(commission) : config, exploitant (signataire)
        3 => {
            let [config, owner, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            owned(config, host, b'C', CONFIG_LEN)?;
            only_owner(config, owner)?;
            if data.len() != 8 || u64_at(data, 0) > MAX_FEE {
                return Err(err(FEE_TOO_HIGH));
            }
            config.try_borrow_mut_data()?[33..41].copy_from_slice(&data[0..8]);
            Ok(())
        }
        // 4 — withdraw_fees : config, exploitant (signataire), destinataire
        4 => {
            let [config, owner, to, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            owned(config, host, b'C', CONFIG_LEN)?;
            only_owner(config, owner)?;
            let amount = u64_at(&config.try_borrow_data()?, 41);
            config.try_borrow_mut_data()?[41..49].copy_from_slice(&0u64.to_le_bytes());
            **config.try_borrow_mut_lamports()? -= amount;
            **to.try_borrow_mut_lamports()? += amount;
            Ok(())
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Un appel à un point d'entrée. `data` : nombre d'arguments (1 octet), un mot par argument, puis textes longs et listes.
fn invoke_entry(host: &Pubkey, accounts: &[AccountInfo], entry: u8, value: u64, data: &[u8]) -> ProgramResult {
            let [config, code, state, caller, payer, system, token_program, authority, rest @ ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
            owned(config, host, b'C', CONFIG_LEN)?;
            owned(code, host, b'P', CODE_HEAD + 4).map_err(|_| err(UNKNOWN_PROGRAM))?;
            owned(state, host, b'S', STATE_HEAD).map_err(|_| err(UNKNOWN_PROGRAM))?;
            if data.is_empty() || !caller.is_signer || !payer.is_signer {
                return Err(ProgramError::InvalidInstructionData);
            }
            let id = u32_at(&code.try_borrow_data()?, 1);
            if u32_at(&state.try_borrow_data()?, 1) != id {
                return Err(err(UNKNOWN_PROGRAM));
            }
            let n_args = data[0] as usize;
            if data.len() < 1 + n_args * 32 {
                return Err(err(BAD_ARGUMENTS));
            }
            let (fee, authority_bump) = {
                let d = config.try_borrow_data()?;
                (u64_at(&d, 33), d[53])
            };
            // `authority` doit être le PDA de l'hôte. Sinon un appelant fournirait son propre compte :
            // son dépôt irait dans un compte de jetons à lui (ou resterait sur place) tout en étant
            // crédité au programme, et un retrait le paierait ensuite avec les jetons des autres.
            if Pubkey::create_program_address(&[b"authority", &[authority_bump]], host).ok().as_ref() != Some(authority.key) {
                return Err(ProgramError::InvalidSeeds);
            }
            // les fonds d'abord : sans eux, l'appel n'a pas lieu
            if caller.lamports() < fee.checked_add(value).ok_or(err(INSUFFICIENT_BALANCE))? {
                return Err(err(INSUFFICIENT_BALANCE));
            }
            let program = code.try_borrow_data()?;
            let c = &program[CODE_HEAD..];
            if entry >= c[3] {
                return Err(err(UNKNOWN_ENTRY));
            }
            let h = 4 + (entry as usize) * 6;
            let flags = c[h + 4];
            if flags & 2 != 0 {
                return Err(err(NOT_PORTED));
            }
            if value != 0 && flags & 1 == 0 {
                return Err(err(NOT_PAYABLE));
            }
            if n_args != c[h + 2] as usize {
                return Err(err(BAD_ARGUMENTS));
            }
            if fee != 0 {
                invoke(&system_instruction::transfer(caller.key, config.key, fee), &[caller.clone(), config.clone(), system.clone()])?;
                let accrued = u64_at(&config.try_borrow_data()?, 41) + fee;
                config.try_borrow_mut_data()?[41..49].copy_from_slice(&accrued.to_le_bytes());
            }
            if value != 0 {
                invoke(&system_instruction::transfer(caller.key, state.key, value), &[caller.clone(), state.clone(), system.clone()])?;
                let have = u64_at(&state.try_borrow_data()?, 8);
                state.try_borrow_mut_data()?[8..16].copy_from_slice(&(have + value).to_le_bytes());
            }
            let mut locals = vec![U256::zero(); (c[h + 3] as usize).max(n_args)];
            for i in 0..n_args {
                locals[i] = word(&data[1 + i * 32..33 + i * 32]);
            }
            let mut ctx = Ctx {
                host,
                id,
                state,
                caller,
                payer,
                system,
                token_program,
                authority,
                authority_bump,
                rest,
                attached: U256::from(value),
                caller_word: word(caller.key.as_ref()),
                this: word(state.key.as_ref()),
                depth: 0,
                pc: ((c[h] as usize) << 8) | c[h + 1] as usize,
                stack: Vec::with_capacity(64),
                locals,
                lists: Vec::new(),
                calls: Vec::new(),
            };
            let _ = ctx.host;
            // textes longs passés en arguments : rang (1 octet), longueur (2 octets), octets
            let blob = &data[1 + n_args * 32..];
            let mut p = 0usize;
            while p < blob.len() {
                if p + 3 > blob.len() {
                    return Err(err(BAD_ARGUMENTS));
                }
                let index = blob[p] as usize;
                // liste : 0xFE, rang de l'argument, nombre d'éléments (2 octets), un mot par élément
                if index == 0xfe {
                    if p + 4 > blob.len() {
                        return Err(err(BAD_ARGUMENTS));
                    }
                    let index = blob[p + 1] as usize;
                    let n = ((blob[p + 2] as usize) << 8) | blob[p + 3] as usize;
                    p += 4;
                    if index >= n_args || p + n * 32 > blob.len() {
                        return Err(err(BAD_ARGUMENTS));
                    }
                    ctx.locals[index] = U256::from((ctx.lists.len() << 16) | n);
                    for i in 0..n {
                        ctx.lists.push(word(&blob[p + i * 32..p + i * 32 + 32]));
                    }
                    p += n * 32;
                    continue;
                }
                let len = ((blob[p + 1] as usize) << 8) | blob[p + 2] as usize;
                if index >= n_args || p + 3 + len > blob.len() {
                    return Err(err(BAD_ARGUMENTS));
                }
                ctx.locals[index] = ctx.intern(&blob[p + 3..p + 3 + len])?;
                p += 3 + len;
            }
            let ret = ctx.run(c)?;
            set_return_data(&be(ret));
            Ok(())
}
