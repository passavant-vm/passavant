// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! PivotHost — interpréteur du format pivot pour NEAR (near-sdk).
//!
//! Exécute les MÊMES programmes que `contracts/PivotHost.sol` (compilés par
//! `src/bytecode.ts`), avec les règles de `casper-host/src/pivot_host.rs` dont ce fichier
//! est le portage : chaque programme a son espace de stockage et sa comptabilité, ne dépense
//! que ce qu'il détient, et ne peut prélever des jetons que chez l'appelant. Commission fixe
//! par appel pour l'exploitant.
//!
//! Différences propres à NEAR :
//! - un compte est un nom lisible (2 à 64 caractères), pas une adresse de largeur fixe : le mot
//!   d'un compte est le SHA-256 de son nom, et l'hôte garde la table mot → compte (l'appelant
//!   y est inscrit à chaque appel ; les autres comptes cités en argument sont passés dans
//!   `accounts`). Un mot que la table ne connaît pas ne peut pas être payé (`UnknownAddress`) ;
//! - un paiement sortant (NEAR ou jeton) est une promesse : il part APRÈS la fin de l'appel,
//!   dans un autre reçu. Le programme est débité tout de suite ; si le paiement échoue (compte
//!   inexistant, compte non inscrit auprès du jeton), un rappel recrédite le payeur ;
//! - un jeton NEP-141 n'a ni autorisation ni `transfer_from` : l'appelant dépose d'abord ses
//!   jetons chez l'hôte (`ft_transfer_call` → `ft_on_transfer`), dans une bourse à son nom ;
//!   un programme ne prélève que dans la bourse de son appelant ; `withdraw` rend le reste ;
//! - le solde d'un compte auprès d'un jeton ne se lit pas pendant l'appel (ce serait une
//!   promesse) : l'instruction 0x67 n'est servie que pour un programme, sinon `NotPorted` ;
//!   les décimales (0x68) sont lues une fois par `register_token` ;
//! - une erreur arrête l'appel avec le message `pivot:xxxxxxxx` (les 4 octets du sélecteur,
//!   les mêmes que sur l'EVM) ; NEAR annule alors l'état et rend le montant joint ;
//! - les montants natifs sont en yoctoNEAR (u128) ;
//! - les hachages (clés dérivées, textes, instruction 0x19) sont en SHA-256 ;
//! - les événements sont des lignes de journal NEP-297 `EVENT_JSON:{"standard":"pivot",…}` ;
//! - un cosignataire signe en ed25519 et son compte est le compte implicite de sa clé
//!   (les 64 chiffres hexadécimaux de la clé publique) : un compte nommé ne peut pas cosigner.
//!
//! NON AUDITÉ. Ne pas y déposer de valeur réelle.
use near_sdk::json_types::U128;
use near_sdk::{env, ext_contract, near, AccountId, Gas, NearToken, PanicOnDefault, Promise, PromiseOrValue};
use uint::construct_uint;

construct_uint! {
    /// Mot de 256 bits de la machine pivot.
    pub struct U256(4);
}

/// Mot tel qu'il passe l'interface du contrat : 32 octets, gros-boutiste.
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

/// Plafond de la commission par appel, en yoctoNEAR (1 NEAR).
pub const MAX_FEE: u128 = 1_000_000_000_000_000_000_000_000;

/// Gaz réservé au rappel qui suit un paiement sortant.
const CALLBACK_GAS: Gas = Gas::from_tgas(5);
/// Gaz réservé à un appel du jeton (`ft_transfer`, `ft_metadata`).
const TOKEN_GAS: Gas = Gas::from_tgas(10);

// préfixes des clés de stockage (l'état du contrat lui-même est sous « STATE »)
const K_STORE: u8 = b's';
const K_PROGRAM: u8 = b'p';
const K_NATIVE: u8 = b'n';
const K_TOKEN: u8 = b't';
const K_KNOWN: u8 = b'k';
const K_PROGRAM_OF: u8 = b'o';
const K_COSIGN: u8 = b'c';
const K_PURSE: u8 = b'u';
const K_DECIMALS: u8 = b'd';

/// Interface minimale d'un jeton NEP-141.
#[ext_contract(ext_token)]
pub trait Nep141 {
    fn ft_transfer(&mut self, receiver_id: AccountId, amount: U128, memo: Option<String>);
    fn ft_metadata(&self) -> TokenMetadata;
}

/// Ce que l'hôte lit des métadonnées NEP-148 d'un jeton.
#[near(serializers = [json])]
pub struct TokenMetadata {
    pub decimals: u8,
}

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct PivotHost {
    owner: AccountId,
    fee: u128,
    fees_accrued: u128,
    program_count: u32,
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
/// `host` et `caller` sont les mots (SHA-256 du nom) de l'hôte et de l'appelant.
pub fn cosign_message(host: &Word, id: u32, entry: u8, caller: &Word, attached: u128, nonce: &[u8], args: &[Word], blob: &[u8]) -> Vec<u8> {
    let mut m = b"PivotCosign".to_vec();
    m.extend_from_slice(host);
    m.extend_from_slice(&id.to_be_bytes());
    m.push(entry);
    m.extend_from_slice(caller);
    m.extend_from_slice(&be32(U256::from(attached)));
    m.extend_from_slice(nonce);
    for w in args {
        m.extend_from_slice(w);
    }
    m.extend_from_slice(blob);
    m
}

/// Nom du compte implicite d'une clé ed25519 : ses 32 octets en hexadécimal.
pub fn implicit_account(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn fail(selector: u32) -> ! {
    env::panic_str(&format!("pivot:{selector:08x}"))
}

fn sha256(data: &[u8]) -> Word {
    env::sha256_array(data)
}

fn account_word(a: &AccountId) -> U256 {
    U256::from_big_endian(&sha256(a.as_bytes()))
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

// ───────────────────────────── stockage brut
// Chaque donnée est une entrée du stockage du contrat : préfixe d'un octet, puis la clé.
// Un mot nul n'est pas rangé (l'entrée est retirée) : lire une entrée absente donne zéro.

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
    match env::storage_read(key) {
        Some(v) => U256::from_big_endian(&v),
        None => U256::zero(),
    }
}

fn set_word(key: &[u8], v: U256) {
    if v.is_zero() {
        env::storage_remove(key);
    } else {
        env::storage_write(key, &be32(v));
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
    env::storage_read(&key1(K_PROGRAM_OF, &be32(word))).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
}

fn program_code(id: u32) -> Option<Vec<u8>> {
    env::storage_read(&key1(K_PROGRAM, &id.to_be_bytes()))
}

fn learn(account: &AccountId) -> U256 {
    let w = account_word(account);
    let key = key1(K_KNOWN, &be32(w));
    if !env::storage_has_key(&key) {
        env::storage_write(&key, account.as_bytes());
    }
    w
}

/// Compte désigné par un mot ; `UnknownAddress` si la table ne le connaît pas.
fn address(word: U256) -> AccountId {
    let name = env::storage_read(&key1(K_KNOWN, &be32(word))).and_then(|v| String::from_utf8(v).ok()).and_then(|s| s.parse::<AccountId>().ok());
    match name {
        Some(a) => a,
        None => fail(UNKNOWN_ADDRESS),
    }
}

fn address_of_program(id: u32) -> U256 {
    let mut data = b"pivot-program".to_vec();
    data.extend_from_slice(&sha256(env::current_account_id().as_bytes()));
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

/// Montant d'un mot en yoctoNEAR ou en unités de jeton (u128) ; au-delà, personne ne le détient.
fn amount_of(v: U256) -> u128 {
    if !(v >> 128).is_zero() {
        fail(INSUFFICIENT_BALANCE);
    }
    v.as_u128()
}

fn hex(w: &Word) -> String {
    let mut s = String::with_capacity(66);
    s.push_str("0x");
    for b in w {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[near]
impl PivotHost {
    #[init]
    pub fn new(fee: U128) -> Self {
        if fee.0 > MAX_FEE {
            fail(FEE_TOO_HIGH);
        }
        learn(&env::current_account_id());
        Self { owner: env::predecessor_account_id(), fee: fee.0, fees_accrued: 0, program_count: 0 }
    }

    // ───────────────────────────── exploitant

    pub fn set_fee(&mut self, fee: U128) {
        self.only_owner();
        if fee.0 > MAX_FEE {
            fail(FEE_TOO_HIGH);
        }
        self.fee = fee.0;
    }

    /// Verse les commissions perçues. Le virement est une promesse : s'il échoue, un rappel les réinscrit.
    pub fn withdraw_fees(&mut self, to: AccountId) -> Promise {
        self.only_owner();
        let amount = self.fees_accrued;
        self.fees_accrued = 0;
        Promise::new(to).transfer(NearToken::from_yoctonear(amount)).then(Self::ext(env::current_account_id()).with_static_gas(CALLBACK_GAS).on_fees_paid(U128(amount)))
    }

    pub fn transfer_ownership(&mut self, new_owner: AccountId) {
        self.only_owner();
        self.owner = new_owner;
    }

    pub fn owner(&self) -> AccountId {
        self.owner.clone()
    }

    pub fn fee(&self) -> U128 {
        U128(self.fee)
    }

    pub fn fees_accrued(&self) -> U128 {
        U128(self.fees_accrued)
    }

    // ───────────────────────────── programmes

    /// Dépose un programme pivot compilé (immuable) et renvoie son identifiant.
    pub fn add_program(&mut self, #[serializer(borsh)] program: Vec<u8>) -> u32 {
        let p = program.as_slice();
        if p.len() < 4 || p.len() > 65535 || p[0] != b'P' || p[1] != b'V' || p[2] != b'1' || 4 + (p[3] as usize) * 6 > p.len() {
            fail(BAD_PROGRAM);
        }
        let id = self.program_count + 1;
        self.program_count = id;
        env::storage_write(&key1(K_PROGRAM, &id.to_be_bytes()), p);
        env::storage_write(&key1(K_PROGRAM_OF, &be32(address_of_program(id))), &id.to_be_bytes());
        env::log_str(&format!("EVENT_JSON:{{\"standard\":\"pivot\",\"version\":\"1.0.0\",\"event\":\"program_deployed\",\"data\":[{{\"id\":{},\"deployer\":\"{}\"}}]}}", id, env::predecessor_account_id()));
        id
    }

    /// Adresse d'un programme : ce qu'il voit comme `self`, ce qu'un programme appelé voit comme
    /// appelant, et ce qu'on vise pour l'appeler ou le payer. Ce n'est le mot d'aucun compte.
    #[result_serializer(borsh)]
    pub fn program_address(&self, #[serializer(borsh)] id: u32) -> Word {
        be32(address_of_program(id))
    }

    pub fn program_count(&self) -> u32 {
        self.program_count
    }

    /// Monnaie native détenue par un programme, en yoctoNEAR.
    pub fn native_balance(&self, id: u32) -> U128 {
        U128(native_of(id).as_u128())
    }

    /// Jetons détenus par un programme.
    pub fn token_balance(&self, id: u32, token: AccountId) -> U128 {
        U128(token_of(id, account_word(&token)).as_u128())
    }

    /// Jetons déposés chez l'hôte par un compte, et pas encore prélevés par un programme.
    pub fn purse(&self, token: AccountId, account: AccountId) -> U128 {
        U128(purse_of(account_word(&token), account_word(&account)).as_u128())
    }

    /// Lecture brute de l'état d'un programme.
    #[result_serializer(borsh)]
    pub fn peek(&self, #[serializer(borsh)] id: u32, #[serializer(borsh)] state: u8, #[serializer(borsh)] keyed: bool, #[serializer(borsh)] key: Word, #[serializer(borsh)] offset: u32) -> Word {
        let s = slot(id, state, keyed, U256::from_big_endian(&key)).overflowing_add(U256::from(offset)).0;
        be32(sload(id, s))
    }

    /// Hachage de mots, tel que le calcule l'instruction de clé dérivée.
    #[result_serializer(borsh)]
    pub fn hash_words(&self, #[serializer(borsh)] words: Vec<Word>) -> Word {
        let words: Vec<U256> = words.iter().map(|w| U256::from_big_endian(w)).collect();
        be32(hash(&words))
    }

    /// Mot de 256 bits qui représente un compte dans les programmes (SHA-256 de son nom), en hexadécimal.
    pub fn word_of(&self, account: AccountId) -> String {
        hex(&be32(account_word(&account)))
    }

    /// Appelle le point d'entrée `entry` du programme `id`. `args` : un mot par argument ;
    /// `accounts` : les comptes cités par ces mots ; `texts` : les textes longs passés en arguments
    /// (rang de l'argument sur 1 octet, longueur sur 2, octets), puis listes et cosignatures.
    /// Montant joint = commission + montant pour le programme. Arguments et résultat en borsh.
    #[payable]
    #[result_serializer(borsh)]
    pub fn invoke(&mut self, #[serializer(borsh)] id: u32, #[serializer(borsh)] entry: u8, #[serializer(borsh)] args: Vec<Word>, #[serializer(borsh)] accounts: Vec<AccountId>, #[serializer(borsh)] texts: Vec<u8>) -> Word {
        let args: Vec<U256> = args.iter().map(|w| U256::from_big_endian(w)).collect();
        be32(self.run_call(id, entry, args, accounts, texts))
    }

    // ───────────────────────────── jetons NEP-141

    /// Lit une fois les décimales d'un jeton (instruction 0x68) et l'inscrit dans la table des comptes.
    pub fn register_token(&mut self, token: AccountId) -> Promise {
        ext_token::ext(token.clone()).with_static_gas(TOKEN_GAS).ft_metadata().then(Self::ext(env::current_account_id()).with_static_gas(CALLBACK_GAS).on_token_metadata(token))
    }

    #[private]
    pub fn on_token_metadata(&mut self, token: AccountId, #[callback_result] metadata: Result<TokenMetadata, near_sdk::PromiseError>) -> bool {
        let Ok(m) = metadata else { return false };
        let w = learn(&token);
        env::storage_write(&key1(K_DECIMALS, &be32(w)), &[m.decimals]);
        true
    }

    /// Dépôt de jetons (appelé par le jeton à la suite d'un `ft_transfer_call`) : tout est gardé,
    /// au nom de l'expéditeur, jusqu'à ce qu'un programme qu'il appelle le prélève ou qu'il le retire.
    pub fn ft_on_transfer(&mut self, sender_id: AccountId, amount: U128, msg: String) -> PromiseOrValue<U128> {
        let _ = msg;
        let token = learn(&env::predecessor_account_id());
        let who = learn(&sender_id);
        set_purse(token, who, purse_of(token, who) + U256::from(amount.0));
        PromiseOrValue::Value(U128(0))
    }

    /// Rend à l'appelant des jetons de sa bourse.
    pub fn withdraw(&mut self, token: AccountId, amount: U128) -> Promise {
        let me = env::predecessor_account_id();
        let (t, who) = (account_word(&token), account_word(&me));
        let have = purse_of(t, who);
        if have < U256::from(amount.0) {
            fail(INSUFFICIENT_BALANCE);
        }
        set_purse(t, who, have - U256::from(amount.0));
        self.send_token(token, me.clone(), amount.0, None, Some(me))
    }

    // ───────────────────────────── rappels des paiements sortants

    /// Après un paiement natif d'un programme : s'il a échoué, le montant (rendu à l'hôte par NEAR) lui est recrédité.
    #[private]
    pub fn on_native_paid(&mut self, id: u32, amount: U128) -> bool {
        let ok = near_sdk::is_promise_success();
        if !ok {
            set_native(id, native_of(id) + U256::from(amount.0));
        }
        ok
    }

    /// Après un paiement en jetons : s'il a échoué, le programme ou la bourse d'origine est recrédité.
    #[private]
    pub fn on_token_paid(&mut self, token: AccountId, program: Option<u32>, account: Option<AccountId>, amount: U128) -> bool {
        let ok = near_sdk::is_promise_success();
        if !ok {
            let t = account_word(&token);
            if let Some(id) = program {
                set_token(id, t, token_of(id, t) + U256::from(amount.0));
            } else if let Some(a) = account {
                let who = account_word(&a);
                set_purse(t, who, purse_of(t, who) + U256::from(amount.0));
            }
        }
        ok
    }

    #[private]
    pub fn on_fees_paid(&mut self, amount: U128) -> bool {
        let ok = near_sdk::is_promise_success();
        if !ok {
            self.fees_accrued += amount.0;
        }
        ok
    }
}

impl PivotHost {
    fn only_owner(&self) {
        if self.owner != env::predecessor_account_id() {
            fail(NOT_OWNER);
        }
    }

    /// `ft_transfer` vers `to`, puis le rappel qui recrédite `program` ou la bourse d'`account` en cas d'échec.
    /// Le jeton exige 1 yoctoNEAR joint : il est pris sur le solde propre de l'hôte.
    fn send_token(&self, token: AccountId, to: AccountId, amount: u128, program: Option<u32>, account: Option<AccountId>) -> Promise {
        ext_token::ext(token.clone())
            .with_attached_deposit(NearToken::from_yoctonear(1))
            .with_static_gas(TOKEN_GAS)
            .ft_transfer(to, U128(amount), None)
            .then(Self::ext(env::current_account_id()).with_static_gas(CALLBACK_GAS).on_token_paid(token, program, account, U128(amount)))
    }

    fn run_call(&mut self, id: u32, entry: u8, args: Vec<U256>, accounts: Vec<AccountId>, texts: Vec<u8>) -> U256 {
        let fee = self.fee;
        let sent = env::attached_deposit().as_yoctonear();
        if sent < fee {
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
        let attached = U256::from(sent - fee);
        if !attached.is_zero() {
            if flags & 1 == 0 {
                fail(NOT_PAYABLE);
            }
            set_native(id, native_of(id) + attached);
        }
        self.fees_accrued += fee;
        let n_params = code[h + 2] as usize;
        if args.len() != n_params {
            fail(BAD_ARGUMENTS);
        }
        let caller_id = env::predecessor_account_id();
        let caller = learn(&caller_id);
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
                let host = sha256(env::current_account_id().as_bytes());
                let wire: Vec<Word> = args.iter().map(|a| be32(*a)).collect();
                let message = cosign_message(&host, id, entry, &be32(caller), sent - fee, &rec[..32], &wire, &blob[..signed_end]);
                // le compte du signataire est le compte implicite de sa clé
                let signer: AccountId = match implicit_account(&key).parse() {
                    Ok(a) => a,
                    Err(_) => fail(BAD_SIGNATURE),
                };
                let mut once = message.clone();
                once.extend_from_slice(signer.as_bytes());
                let once = key1(K_COSIGN, &sha256(&once));
                if env::storage_has_key(&once) || !env::ed25519_verify(&sig, &message, &key) {
                    fail(BAD_SIGNATURE);
                }
                env::storage_write(&once, &[1]);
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
                // l'heure du bloc est en nanosecondes sur NEAR
                0x14 => f.stack.push(U256::from(env::block_timestamp() / 1_000_000_000)),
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
                // adresse dérivée d'une clé : sur NEAR le mot d'un compte occupe déjà 256 bits, rien à tronquer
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
                    let words: Vec<String> = data.iter().map(|w| format!("\"{}\"", hex(&be32(*w)))).collect();
                    env::log_str(&format!("EVENT_JSON:{{\"standard\":\"pivot\",\"version\":\"1.0.0\",\"event\":\"pivot_event\",\"data\":[{{\"program\":{},\"topic\":\"{}\",\"data\":[{}]}}]}}", f.id, hex(&be32(topic)), words.join(",")));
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
                    // le solde d'un compte auprès du jeton ne se lit que par une promesse : hors de portée d'un appel
                    match program_of(who) {
                        Some(pid) => f.stack.push(token_of(pid, token)),
                        None => fail(NOT_PORTED),
                    }
                }
                0x68 => {
                    let token = self.pop(f);
                    // décimales lues une fois par `register_token`
                    match env::storage_read(&key1(K_DECIMALS, &be32(token))) {
                        Some(d) => f.stack.push(U256::from(d[0])),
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
    /// L'appel reste dans l'hôte : il est synchrone, contrairement à un appel entre contrats NEAR.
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

    fn pay_native(&mut self, id: u32, to: U256, amount: U256) {
        let have = native_of(id);
        if have < amount {
            fail(INSUFFICIENT_BALANCE);
        }
        set_native(id, have - amount);
        // un programme est crédité dans les comptes de l'hôte, un compte est payé réellement
        if let Some(pid) = program_of(to) {
            set_native(pid, native_of(pid) + amount);
            return;
        }
        let to = address(to);
        if amount.is_zero() {
            return;
        }
        // le virement part après l'appel ; s'il échoue, le rappel recrédite le programme
        let amount = amount_of(amount);
        let _ = Promise::new(to).transfer(NearToken::from_yoctonear(amount)).then(Self::ext(env::current_account_id()).with_static_gas(CALLBACK_GAS).on_native_paid(id, U128(amount)));
    }

    /// Pile : from, to, amount.
    fn native(&mut self, f: &mut Frame) {
        let amount = self.pop(f);
        let to = self.pop(f);
        let from = self.pop(f);
        if from == f.caller && from != f.this {
            // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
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
        let token_id = address(token);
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
            let to = address(to);
            if !amount.is_zero() {
                let _ = self.send_token(token_id, to, amount_of(amount), Some(f.id), None);
            }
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
                let to = address(to);
                set_purse(token, from, have - amount);
                if !amount.is_zero() {
                    let _ = self.send_token(token_id, to, amount_of(amount), None, Some(env::predecessor_account_id()));
                }
            }
        } else {
            // jamais chez un tiers : ce qu'il a déposé chez l'hôte ne vaut pas pour ce programme
            fail(MISSING_AUTHORIZATION);
        }
    }
}
