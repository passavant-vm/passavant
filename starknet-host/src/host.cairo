// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// PivotHost — interpréteur du format pivot pour StarkNet (Cairo).
//
// Le même programme que celui donné aux autres interpréteurs (format PV1, src/bytecode.ts) est
// déposé ici une fois, puis exécuté tel quel : mêmes instructions, mêmes mots de 256 bits, mêmes
// erreurs que contracts/PivotHostBase.sol. Ce qui est propre à StarkNet :
//
// - MONNAIE NATIVE. Un appel StarkNet ne transporte pas de valeur : STRK et ETH sont des contrats
//   ERC-20. Le « montant joint » est donc un paramètre de `call`, et l'hôte le prélève lui-même
//   chez l'appelant (`transfer_from`, avec la commission) sur le jeton désigné à la construction.
//   L'appelant doit l'avoir autorisé avant (`approve`), en pratique dans la même transaction : un
//   compte StarkNet enchaîne plusieurs appels. Sans autorisation suffisante : `FeeRequired`.
// - ADRESSES. Une adresse est un élément du corps (moins de 2^251) ; elle est mise telle quelle
//   dans un mot de 256 bits. « Masquer en adresse » garde donc 251 bits (et non 160).
// - JETONS. Les ERC-20 de StarkNet s'appellent de façon synchrone : transferts, soldes et
//   décimales sont servis pendant l'exécution, comme sur EVM.
// - COSIGNATAIRES. Un compte StarkNet est un contrat, sans clé publique imposée : un cosignataire
//   donne son accord par un appel (`approve_call`) à l'empreinte d'un appel précis d'un appelant
//   précis ; l'accord sert une fois.
// - STOCKAGE. La case d'un état est poseidon(état, clé) ; la case réelle est
//   poseidon(programme, case) : un programme, même écrit à la main, n'atteint que ses cases.
// - HACHAGES. KEY : keccak-256 (comme les autres interpréteurs, les clés se calculent hors chaîne) ;
//   HASH et la signature à usage unique : SHA-256 ; l'empreinte d'un texte long : keccak-256.
//
// NON AUDITÉ. Ne pas y déposer de valeur réelle.
use starknet::ContractAddress;

/// Texte de plus de 31 octets passé en argument : rang du paramètre, octets.
#[derive(Drop, Serde)]
pub struct TextArg {
    pub index: u32,
    pub text: ByteArray,
}

/// Ce que l'hôte attend d'un jeton (noms des ERC-20 de StarkNet).
#[starknet::interface]
pub trait IERC20<T> {
    fn balance_of(self: @T, account: ContractAddress) -> u256;
    fn allowance(self: @T, owner: ContractAddress, spender: ContractAddress) -> u256;
    fn decimals(self: @T) -> u8;
    fn transfer(ref self: T, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(ref self: T, sender: ContractAddress, recipient: ContractAddress, amount: u256) -> bool;
    fn approve(ref self: T, spender: ContractAddress, amount: u256) -> bool;
}

#[starknet::interface]
pub trait IPivotHost<T> {
    /// Dépose un programme : `length` octets, rangés par mots de 31 octets (poids fort d'abord,
    /// le dernier complété de zéros à droite). Immuable ; renvoie son identifiant.
    fn deploy(ref self: T, length: u32, words: Span<felt252>) -> u32;
    /// Appelle le point d'entrée `entry` du programme `id`.
    /// `attached` : montant natif joint, prélevé chez l'appelant avec la commission.
    /// `args` : un mot par paramètre ; pour une liste, (début << 16) | longueur dans `lists` ;
    /// pour un texte long, zéro (le texte est dans `texts`).
    /// `cosigners` : comptes qui ont approuvé cet appel (`approve_call`).
    fn call(
        ref self: T,
        id: u32,
        entry: u32,
        attached: u256,
        args: Span<u256>,
        lists: Span<u256>,
        texts: Span<TextArg>,
        cosigners: Span<ContractAddress>,
    ) -> u256;
    /// Empreinte d'un appel : ce qu'un cosignataire approuve.
    fn call_digest(
        self: @T, caller: ContractAddress, id: u32, entry: u32, attached: u256, args: Span<u256>, lists: Span<u256>, texts: Span<TextArg>,
    ) -> felt252;
    /// L'appelant approuve l'appel d'empreinte `digest` ; l'accord sert une fois.
    fn approve_call(ref self: T, digest: felt252);
    /// Lecture brute de l'état d'un programme.
    fn peek(self: @T, id: u32, state: u32, keyed: bool, key: u256, offset: u32) -> u256;
    /// Octets d'un texte long désigné par son mot (vide s'il est inconnu).
    fn text(self: @T, word: u256) -> ByteArray;
    fn program_address(self: @T, id: u32) -> u256;
    fn program_of(self: @T, address: u256) -> u32;
    fn program_count(self: @T) -> u32;
    fn program_length(self: @T, id: u32) -> u32;
    fn native_balance(self: @T, id: u32) -> u256;
    fn token_balance(self: @T, id: u32, token: ContractAddress) -> u256;
    fn native_token(self: @T) -> ContractAddress;
    fn owner(self: @T) -> ContractAddress;
    fn fee(self: @T) -> u256;
    fn fees_accrued(self: @T) -> u256;
    fn set_fee(ref self: T, fee: u256);
    fn withdraw_fees(ref self: T, to: ContractAddress);
    fn transfer_ownership(ref self: T, new_owner: ContractAddress);
}

/// Sélecteurs des erreurs : 4 premiers octets de keccak("Nom()"), comme sur EVM. Un échec est une
/// panique dont les données sont ['PIVOT', sélecteur].
pub mod errors {
    pub const NOT_PORTED: u32 = 0x664c6fdd; // NotPorted
    pub const NOT_PAYABLE: u32 = 0x1574f9f3; // NotPayable
    pub const RECORD_MISSING: u32 = 0x17d4863c; // RecordMissing
    pub const ARITHMETIC_OVERFLOW: u32 = 0xe47ec074; // ArithmeticOverflow
    pub const DIVISION_BY_ZERO: u32 = 0x23d359a3; // DivisionByZero
    pub const INCORRECT_NATIVE_AMOUNT: u32 = 0x5bf94aa4; // IncorrectNativeAmount
    pub const MISSING_AUTHORIZATION: u32 = 0x8deff50f; // MissingAuthorization
    pub const INSUFFICIENT_BALANCE: u32 = 0xf4d678b8; // InsufficientBalance
    pub const NATIVE_TRANSFER_FAILED: u32 = 0xf4b3b1bc; // NativeTransferFailed
    pub const BAD_PROGRAM: u32 = 0x763c9dd0; // BadProgram
    pub const UNKNOWN_PROGRAM: u32 = 0x821a62f5; // UnknownProgram
    pub const UNKNOWN_ENTRY: u32 = 0x363e9abc; // UnknownEntry
    pub const BAD_ARGUMENTS: u32 = 0x1739bb9a; // BadArguments
    pub const FEE_REQUIRED: u32 = 0x6604042a; // FeeRequired
    pub const FEE_TOO_HIGH: u32 = 0xcd4e6167; // FeeTooHigh
    pub const NOT_OWNER: u32 = 0x30cd7471; // NotOwner
    pub const REENTRANCY: u32 = 0xab143c06; // Reentrancy
    pub const CALL_TOO_DEEP: u32 = 0xfee74968; // CallTooDeep
    pub const TEXT_TOO_LONG: u32 = 0xd88051b5; // TextTooLong
    pub const INDEX_OUT_OF_BOUNDS: u32 = 0x4e23d035; // IndexOutOfBounds
    pub const BAD_SIGNATURE: u32 = 0x5cd5d233; // BadSignature
    pub const TOKEN_TRANSFER_FAILED: u32 = 0x045c4b02; // TokenTransferFailed
}

#[starknet::contract]
pub mod PivotHost {
    use core::dict::Felt252Dict;
    use core::keccak::{compute_keccak_byte_array, keccak_u256s_be_inputs};
    use core::nullable::{FromNullableResult, NullableTrait, match_nullable};
    use core::num::traits::{WrappingAdd, Zero};
    use core::poseidon::poseidon_hash_span;
    use core::sha256::compute_sha256_u32_array;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::emit_event_syscall;
    use starknet::{ContractAddress, SyscallResultTrait, get_block_timestamp, get_caller_address, get_contract_address};
    use crate::words;
    use super::{IERC20Dispatcher, IERC20DispatcherTrait, TextArg, errors};

    /// Plafond de la commission par appel (unités du jeton natif) : l'exploitant ne peut pas la monter au-delà.
    pub const MAX_FEE: u256 = 10000000000000000;
    /// Taille maximale d'un programme (adresses de saut sur 16 bits).
    const MAX_PROGRAM: u32 = 65535;
    const MAX_TEXT: u32 = 1024;
    const MAX_STACK: u32 = 64;
    const MAX_SUBCALLS: u32 = 16;
    const MAX_DEPTH: u32 = 8;
    /// État réservé aux textes longs (TEXT_STATE de src/bytecode.ts), rangés sous le programme 0.
    const TEXT_STATE: u32 = 255;
    /// 2^123 − 1 : garde 251 bits d'un mot (une adresse StarkNet).
    const ADDRESS_HIGH_MASK: u128 = 0x07ffffffffffffffffffffffffffffff;

    #[storage]
    struct Storage {
        owner: ContractAddress,
        /// Jeton ERC-20 qui tient lieu de monnaie native (STRK).
        native_token: ContractAddress,
        /// Commission par appel, en unités du jeton natif.
        fee: u256,
        /// Commissions perçues, pas encore retirées.
        fees_accrued: u256,
        program_count: u32,
        program_len: Map<u32, u32>,
        /// Octets des programmes : (programme, rang) → 31 octets.
        program_words: Map<(u32, u32), felt252>,
        /// Programme désigné par une adresse de programme (0 : aucun).
        program_of: Map<u256, u32>,
        /// Monnaie native détenue par chaque programme.
        native_balance: Map<u32, u256>,
        /// Jetons détenus par chaque programme.
        token_balance: Map<(u32, ContractAddress), u256>,
        /// État des programmes : poseidon(programme, case) → mot.
        store: Map<felt252, u256>,
        /// Accords des cosignataires : (empreinte de l'appel, cosignataire).
        approvals: Map<(felt252, ContractAddress), bool>,
        lock: bool,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        ProgramDeployed: ProgramDeployed,
        FeeChanged: FeeChanged,
        FeesWithdrawn: FeesWithdrawn,
        OwnershipTransferred: OwnershipTransferred,
        CallApproved: CallApproved,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProgramDeployed {
        #[key]
        pub id: u32,
        #[key]
        pub deployer: ContractAddress,
        pub length: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct FeeChanged {
        pub fee: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct FeesWithdrawn {
        #[key]
        pub to: ContractAddress,
        pub amount: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OwnershipTransferred {
        #[key]
        pub previous_owner: ContractAddress,
        #[key]
        pub new_owner: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct CallApproved {
        #[key]
        pub digest: felt252,
        #[key]
        pub cosigner: ContractAddress,
    }

    #[constructor]
    fn constructor(ref self: ContractState, owner: ContractAddress, native_token: ContractAddress, fee: u256) {
        if fee > MAX_FEE {
            fail(errors::FEE_TOO_HIGH);
        }
        self.owner.write(owner);
        self.native_token.write(native_token);
        self.fee.write(fee);
        self.emit(OwnershipTransferred { previous_owner: Zero::zero(), new_owner: owner });
        self.emit(FeeChanged { fee });
    }

    // ───────────────────────────── machine

    /// Pile : une liste chaînée (empiler et dépiler coûtent quelques pas, sans dictionnaire).
    #[derive(Copy, Drop)]
    enum Stack {
        Nil,
        Cons: Box<Node>,
    }

    #[derive(Copy, Drop)]
    struct Node {
        v: u256,
        next: Stack,
    }

    /// Sous-programmes en cours : adresse de retour et base des variables de l'appelant.
    #[derive(Copy, Drop)]
    enum Calls {
        Nil,
        Cons: Box<Ret>,
    }

    #[derive(Copy, Drop)]
    struct Ret {
        pc: u32,
        base: felt252,
        next: Calls,
    }

    #[derive(Destruct)]
    struct Frame {
        id: u32,
        /// adresse du programme en cours (voir program_address)
        me: u256,
        /// qui l'appelle : un compte, ou le programme appelant
        caller: u256,
        attached: u256,
        /// profondeur des appels entre programmes
        depth: u32,
        pc: u32,
        sp: u32,
        stack: Stack,
        /// variables : base du sous-programme en cours + rang (chaque sous-programme a sa plage, jamais réutilisée)
        locals: Felt252Dict<Nullable<u256>>,
        base: felt252,
        next_base: felt252,
        /// listes passées en arguments, bout à bout
        lists: Span<u256>,
        /// comptes qui ont approuvé l'appel (en plus de l'appelant)
        cosigners: Span<u256>,
        calls: Calls,
        csp: u32,
    }

    fn fail(selector: u32) -> core::never {
        core::panics::panic(array!['PIVOT', selector.into()])
    }

    fn u8at(code: Span<u8>, p: u32) -> u32 {
        match code.get(p) {
            Some(b) => (*b.unbox()).into(),
            None => fail(errors::BAD_PROGRAM),
        }
    }

    fn u16at(code: Span<u8>, p: u32) -> u32 {
        u8at(code, p) * 256 + u8at(code, p + 1)
    }

    fn u32at(code: Span<u8>, p: u32) -> u32 {
        // (les trois premiers octets tiennent sur 24 bits : pas de dépassement avant le dernier)
        (u16at(code, p) * 256 + u8at(code, p + 2)) * 256 + u8at(code, p + 3)
    }

    /// 16 octets du code, poids fort d'abord.
    fn u128at(code: Span<u8>, p: u32) -> u128 {
        if p + 16 > code.len() {
            fail(errors::BAD_PROGRAM);
        }
        let mut bytes = code.slice(p, 16);
        let mut acc: felt252 = 0;
        while let Some(b) = bytes.pop_front() {
            acc = acc * 256 + (*b).into();
        }
        acc.try_into().unwrap()
    }

    fn wordat(code: Span<u8>, p: u32) -> u256 {
        u256 { high: u128at(code, p), low: u128at(code, p + 16) }
    }

    fn push(ref f: Frame, v: u256) {
        if f.sp >= MAX_STACK {
            fail(errors::BAD_PROGRAM);
        }
        f.stack = Stack::Cons(BoxTrait::new(Node { v, next: f.stack }));
        f.sp += 1;
    }

    fn pop(ref f: Frame) -> u256 {
        match f.stack {
            Stack::Nil => fail(errors::BAD_PROGRAM),
            Stack::Cons(b) => {
                let n = b.unbox();
                f.stack = n.next;
                f.sp -= 1;
                n.v
            },
        }
    }

    /// Dépile n mots et les rend dans l'ordre où ils ont été empilés.
    fn pop_n(ref f: Frame, n: u32) -> Array<u256> {
        let mut rev: Array<u256> = array![];
        let mut i = n;
        while i != 0 {
            rev.append(pop(ref f));
            i -= 1;
        }
        let mut rev = rev.span();
        let mut out: Array<u256> = array![];
        while let Some(v) = rev.pop_back() {
            out.append(*v);
        }
        out
    }

    fn local(ref f: Frame, index: u32) -> u256 {
        match match_nullable(f.locals.get(f.base + index.into())) {
            FromNullableResult::Null => 0,
            FromNullableResult::NotNull(b) => b.unbox(),
        }
    }

    fn set_local(ref f: Frame, index: u32, v: u256) {
        f.locals.insert(f.base + index.into(), NullableTrait::new(v));
    }

    fn flag(b: bool) -> u256 {
        if b {
            1
        } else {
            0
        }
    }

    /// Case d'un état, vue du programme (sans son identifiant).
    fn slot(state: u32, keyed: bool, key: u256) -> u256 {
        let k: felt252 = if keyed {
            1
        } else {
            0
        };
        poseidon_hash_span([state.into(), k, key.low.into(), key.high.into()].span()).into()
    }

    /// Case réelle : celle d'un programme donné. Un programme ne fournit jamais que la seconde partie.
    fn skey(id: u32, s: u256) -> felt252 {
        poseidon_hash_span([id.into(), s.low.into(), s.high.into()].span())
    }

    /// keccak-256 de mots mis bout à bout (gros-boutiste, comme sur EVM).
    fn keccak_words(input: Span<u256>) -> u256 {
        words::reverse(keccak_u256s_be_inputs(input))
    }

    /// SHA-256 de mots mis bout à bout.
    fn sha256_words(mut input: Span<u256>) -> u256 {
        let mut data: Array<u32> = array![];
        while let Some(w) = input.pop_front() {
            words::append_word_u32s(ref data, *w);
        }
        words::word_of_u32s(compute_sha256_u32_array(data, 0, 0))
    }

    /// Signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts.
    fn ots(lists: Span<u256>, key: u256, digest: u256, l: u256) -> bool {
        if l.high != 0 {
            return false;
        }
        let (start, n) = DivRem::div_rem(l.low, 65536);
        if n != 67 || start + 67 > lists.len().into() {
            return false;
        }
        let start: u32 = start.try_into().unwrap();
        // les 64 chiffres hexadécimaux du message, poids faible d'abord
        let mut digits: Array<u32> = array![];
        let mut half = digest.low;
        let mut i: u32 = 0;
        while i != 64 {
            if i == 32 {
                half = digest.high;
            }
            let (q, r) = DivRem::div_rem(half, 16);
            digits.append(r.try_into().unwrap());
            half = q;
            i += 1;
        }
        let digits = digits.span();
        let mut ends: Array<u32> = array![];
        let mut sum: u32 = 0;
        let mut i: u32 = 0;
        while i != 67 {
            let d = if i < 64 {
                let d = *digits.at(63 - i);
                sum += 15 - d;
                d
            } else if i == 64 {
                sum / 256
            } else if i == 65 {
                (sum / 16) % 16
            } else {
                sum % 16
            };
            let mut x: Array<u32> = array![];
            words::append_word_u32s(ref x, *lists.at(start + i));
            let mut j = d;
            while j != 15 {
                // x = SHA-256(x ‖ rang de la chaîne ‖ rang du maillon)
                let [a, b, c, e, g, h, k, m] = compute_sha256_u32_array(x, i * 256 + j, 2);
                x = array![a, b, c, e, g, h, k, m];
                j += 1;
            }
            ends.append_span(x.span());
            i += 1;
        }
        words::word_of_u32s(compute_sha256_u32_array(ends, 0, 0)) == key
    }

    /// Ajoute à `b` les `n` premiers octets (n ≤ 32) du mot `w`.
    fn append_left(ref b: ByteArray, w: u256, n: u32) {
        if n >= 16 {
            b.append_word(w.high.into(), 16);
            let rest = n - 16;
            if rest == 16 {
                b.append_word(w.low.into(), 16);
            } else if rest != 0 {
                b.append_word((w.low / words::pow2_128((16 - rest) * 8)).into(), rest);
            }
        } else if n != 0 {
            b.append_word((w.high / words::pow2_128((16 - n) * 8)).into(), n);
        }
    }

    /// Les octets `from`… de `b` (16 au plus, complétés de zéros à droite) en un demi-mot.
    fn half_at(b: @ByteArray, from: u32) -> u128 {
        let mut acc: felt252 = 0;
        let mut i: u32 = 0;
        while i != 16 {
            let byte: felt252 = match b.at(from + i) {
                Some(x) => x.into(),
                None => 0,
            };
            acc = acc * 256 + byte;
            i += 1;
        }
        acc.try_into().unwrap()
    }

    /// Écriture décimale d'un entier non signé.
    fn decimal(v: u256) -> ByteArray {
        let mut digits: Array<u8> = array![];
        let mut v = v;
        loop {
            let (q, r) = DivRem::div_rem(v, 10);
            digits.append(48 + r.low.try_into().unwrap());
            v = q;
            if v == 0 {
                break;
            }
        }
        let mut digits = digits.span();
        let mut b: ByteArray = "";
        while let Some(d) = digits.pop_back() {
            b.append_byte(*d);
        }
        b
    }

    /// Mot → adresse StarkNet ; un mot qui n'en est pas une est refusé.
    fn address_of(w: u256) -> ContractAddress {
        let f: Option<felt252> = w.try_into();
        match f {
            Some(f) => match f.try_into() {
                Some(a) => a,
                None => fail(errors::BAD_ARGUMENTS),
            },
            None => fail(errors::BAD_ARGUMENTS),
        }
    }

    fn word_of(a: ContractAddress) -> u256 {
        let f: felt252 = a.into();
        f.into()
    }

    fn digest_of(
        caller: ContractAddress, id: u32, entry: u32, attached: u256, args: Span<u256>, lists: Span<u256>, texts: Span<TextArg>,
    ) -> felt252 {
        let mut d: Array<felt252> = array!['pivot-cosign', caller.into(), id.into(), entry.into()];
        attached.serialize(ref d);
        args.serialize(ref d);
        lists.serialize(ref d);
        texts.serialize(ref d);
        poseidon_hash_span(d.span())
    }

    #[generate_trait]
    impl Machine of MachineTrait {
        fn address_of_program(self: @ContractState, id: u32) -> u256 {
            let h = keccak_words(['pivot-program', word_of(get_contract_address()), id.into()].span());
            u256 { low: h.low, high: h.high & ADDRESS_HIGH_MASK }
        }

        /// Relit les octets d'un programme ; `UnknownProgram` s'il n'existe pas.
        fn load(self: @ContractState, id: u32) -> Span<u8> {
            let n = self.program_len.read(id);
            if n == 0 {
                fail(errors::UNKNOWN_PROGRAM);
            }
            let mut out: Array<u8> = array![];
            let mut left = n;
            let mut i: u32 = 0;
            while left != 0 {
                let w: u256 = self.program_words.read((id, i)).into();
                let take = if left < 31 {
                    left
                } else {
                    31
                };
                // 31 octets : 15 dans le demi-mot fort (calé à gauche d'un octet), 16 dans le faible
                if take <= 15 {
                    words::append_be(ref out, w.high * 256, take);
                } else {
                    words::append_be(ref out, w.high * 256, 15);
                    words::append_be(ref out, w.low, take - 15);
                }
                left -= take;
                i += 1;
            }
            out.span()
        }

        fn sload(self: @ContractState, id: u32, s: u256) -> u256 {
            self.store.read(skey(id, s))
        }

        fn sstore(ref self: ContractState, id: u32, s: u256, v: u256) {
            self.store.write(skey(id, s), v);
        }

        // ── textes
        // Un texte tient dans un mot : jusqu'à 31 octets, ils sont à gauche et la longueur est dans le
        // dernier octet. Au-delà (1 024 au plus), le mot est l'empreinte du contenu terminée par 0xFF, et
        // les octets sont rangés une fois pour toutes (commun à tous les programmes) : longueur, puis données.

        fn intern(ref self: ContractState, b: @ByteArray) -> u256 {
            let n = b.len();
            if n == 0 {
                return 0;
            }
            if n <= 31 {
                return u256 { high: half_at(b, 0), low: half_at(b, 16) } + n.into();
            }
            if n > MAX_TEXT {
                fail(errors::TEXT_TOO_LONG);
            }
            let h = words::reverse(compute_keccak_byte_array(b));
            let w = u256 { high: h.high, low: h.low | 0xff };
            let s = slot(TEXT_STATE, true, w);
            if self.sload(0, s) != 0 {
                return w;
            }
            self.sstore(0, s, n.into());
            let mut at: u32 = 0;
            let mut s = s;
            while at < n {
                s = s.wrapping_add(1);
                self.sstore(0, s, u256 { high: half_at(b, at), low: half_at(b, at + 16) });
                at += 32;
            }
            w
        }

        fn bytes_of(self: @ContractState, w: u256) -> ByteArray {
            let mut b: ByteArray = "";
            let last = w.low % 256;
            if last != 0xff {
                let n: u32 = if last > 31 {
                    31
                } else {
                    last.try_into().unwrap()
                };
                append_left(ref b, w, n);
                return b;
            }
            let mut s = slot(TEXT_STATE, true, w);
            let len = self.sload(0, s);
            if len == 0 || len > MAX_TEXT.into() {
                fail(errors::BAD_ARGUMENTS);
            }
            let mut left: u32 = len.low.try_into().unwrap();
            while left != 0 {
                s = s.wrapping_add(1);
                let take = if left < 32 {
                    left
                } else {
                    32
                };
                append_left(ref b, self.sload(0, s), take);
                left -= take;
            }
            b
        }

        // ── actifs (mêmes règles que la machine de référence)

        fn pay_token(self: @ContractState, token: ContractAddress, to: u256, amount: u256, selector: u32) {
            if amount == 0 {
                return;
            }
            // (les ERC-20 de StarkNet refusent l'adresse nulle comme destinataire)
            if to == 0 || !(IERC20Dispatcher { contract_address: token }).transfer(address_of(to), amount) {
                fail(selector);
            }
        }

        /// Paie `to` en monnaie native : un programme est crédité dans les comptes de l'hôte, un compte est payé réellement.
        fn pay_native(ref self: ContractState, id: u32, to: u256, amount: u256) {
            let have = self.native_balance.read(id);
            if have < amount {
                fail(errors::INSUFFICIENT_BALANCE);
            }
            self.native_balance.write(id, have - amount);
            let pid = self.program_of.read(to);
            if pid != 0 {
                self.native_balance.write(pid, self.native_balance.read(pid) + amount);
                return;
            }
            self.pay_token(self.native_token.read(), to, amount, errors::NATIVE_TRANSFER_FAILED);
        }

        /// Pile : from, to, amount.
        fn native(ref self: ContractState, ref f: Frame) {
            let amount = pop(ref f);
            let to = pop(ref f);
            let from = pop(ref f);
            if from == f.caller && from != f.me {
                // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
                if f.attached != amount {
                    fail(errors::INCORRECT_NATIVE_AMOUNT);
                }
                if to != f.me {
                    self.pay_native(f.id, to, amount);
                }
            } else if from != f.me {
                fail(errors::MISSING_AUTHORIZATION);
            } else if to != f.me {
                self.pay_native(f.id, to, amount);
            }
        }

        /// Pile : token, from, to, amount.
        fn token(ref self: ContractState, ref f: Frame) {
            let amount = pop(ref f);
            let to = pop(ref f);
            let from = pop(ref f);
            let token = address_of(pop(ref f));
            let pid = self.program_of.read(to);
            if from == f.me {
                if to == f.me {
                    return;
                }
                let have = self.token_balance.read((f.id, token));
                if have < amount {
                    fail(errors::INSUFFICIENT_BALANCE);
                }
                self.token_balance.write((f.id, token), have - amount);
                // vers un autre programme : les jetons restent chez l'hôte, seul le compte change
                if pid != 0 {
                    self.token_balance.write((pid, token), self.token_balance.read((pid, token)) + amount);
                } else {
                    self.pay_token(token, to, amount, errors::TOKEN_TRANSFER_FAILED);
                }
            } else if from == f.caller && f.depth == 0 {
                let erc20 = IERC20Dispatcher { contract_address: token };
                let owner = address_of(from);
                let host = get_contract_address();
                if erc20.balance_of(owner) < amount {
                    fail(errors::INSUFFICIENT_BALANCE);
                }
                if erc20.allowance(owner, host) < amount {
                    fail(errors::MISSING_AUTHORIZATION);
                }
                let dest = if pid != 0 {
                    self.token_balance.write((pid, token), self.token_balance.read((pid, token)) + amount);
                    host
                } else {
                    if to == 0 && amount != 0 {
                        fail(errors::TOKEN_TRANSFER_FAILED);
                    }
                    address_of(to)
                };
                if amount != 0 && !erc20.transfer_from(owner, dest, amount) {
                    fail(errors::TOKEN_TRANSFER_FAILED);
                }
            } else {
                // jamais chez un tiers ni chez un programme appelant : leur autorisation ne vaut pas pour ce programme
                fail(errors::MISSING_AUTHORIZATION);
            }
        }

        /// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
        /// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
        fn xcall(ref self: ContractState, ref f: Frame, code: Span<u8>) {
            let entry = u8at(code, f.pc);
            let n = u8at(code, f.pc + 1);
            f.pc += 2;
            if f.depth >= MAX_DEPTH {
                fail(errors::CALL_TOO_DEEP);
            }
            let args = pop_n(ref f, n);
            let target = pop(ref f);
            let id = self.program_of.read(target);
            if id == 0 {
                fail(errors::UNKNOWN_PROGRAM);
            }
            let callee = self.load(id);
            if entry >= u8at(callee, 3) {
                fail(errors::UNKNOWN_ENTRY);
            }
            let h = 4 + entry * 6;
            if (u8at(callee, h + 4) / 2) % 2 == 1 {
                fail(errors::NOT_PORTED);
            }
            if u8at(callee, h + 2) != n {
                fail(errors::BAD_ARGUMENTS);
            }
            let mut g = frame(id, target, f.me, 0, f.depth + 1, u16at(callee, h), array![].span(), array![].span());
            let mut args = args.span();
            let mut i: u32 = 0;
            while let Some(a) = args.pop_front() {
                set_local(ref g, i, *a);
                i += 1;
            }
            let r = self.run(ref g, callee);
            push(ref f, r);
        }

        fn run(ref self: ContractState, ref f: Frame, code: Span<u8>) -> u256 {
            loop {
                let op = u8at(code, f.pc);
                f.pc += 1;
                if op < 0x20 {
                    if op == 0x10 {
                        let v = local(ref f, u8at(code, f.pc));
                        f.pc += 1;
                        push(ref f, v);
                    } else if op == 0x11 {
                        let v = pop(ref f);
                        set_local(ref f, u8at(code, f.pc), v);
                        f.pc += 1;
                    } else if op == 0x02 {
                        push(ref f, u8at(code, f.pc).into());
                        f.pc += 1;
                    } else if op == 0x01 {
                        push(ref f, wordat(code, f.pc));
                        f.pc += 32;
                    } else if op == 0x12 {
                        push(ref f, f.caller);
                    } else if op == 0x13 {
                        push(ref f, f.me);
                    } else if op == 0x14 {
                        push(ref f, get_block_timestamp().into());
                    } else if op == 0x15 {
                        push(ref f, f.attached);
                    } else if op == 0x16 {
                        pop(ref f);
                    } else if op == 0x17 {
                        // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire
                        let who = pop(ref f);
                        let mut yes = who == f.caller;
                        let mut cs = f.cosigners;
                        while let Some(c) = cs.pop_front() {
                            if *c == who {
                                yes = true;
                            }
                        }
                        push(ref f, flag(yes));
                    } else if op == 0x18 {
                        // sous-programme : adresse (2 octets), nombre d'arguments, nombre de variables
                        if f.csp >= MAX_SUBCALLS {
                            fail(errors::CALL_TOO_DEEP);
                        }
                        let to = u16at(code, f.pc);
                        let n = u8at(code, f.pc + 2);
                        f.calls = Calls::Cons(BoxTrait::new(Ret { pc: f.pc + 4, base: f.base, next: f.calls }));
                        f.csp += 1;
                        // les arguments sont dépilés du dernier au premier, dans une plage de variables neuve
                        let base = f.next_base;
                        f.next_base += 256;
                        let mut i = n;
                        while i != 0 {
                            i -= 1;
                            let v = pop(ref f);
                            f.locals.insert(base + i.into(), NullableTrait::new(v));
                        }
                        f.base = base;
                        f.pc = to;
                    } else if op == 0x19 {
                        let n = u8at(code, f.pc);
                        f.pc += 1;
                        let ws = pop_n(ref f, n);
                        push(ref f, sha256_words(ws.span()));
                    } else if op == 0x1a {
                        let sig = pop(ref f);
                        let digest = pop(ref f);
                        let key = pop(ref f);
                        push(ref f, flag(ots(f.lists, key, digest, sig)));
                    } else {
                        fail(errors::BAD_PROGRAM);
                    }
                } else if op < 0x30 {
                    if op == 0x20 {
                        let key = pop(ref f);
                        push(ref f, slot(u8at(code, f.pc), true, key));
                        f.pc += 1;
                    } else if op == 0x21 {
                        push(ref f, slot(u8at(code, f.pc), false, 0));
                        f.pc += 1;
                    } else if op == 0x22 {
                        let s = pop(ref f);
                        push(ref f, s.wrapping_add(u8at(code, f.pc).into()));
                        f.pc += 1;
                    } else if op == 0x23 {
                        let s = pop(ref f);
                        push(ref f, self.sload(f.id, s));
                    } else if op == 0x24 {
                        let s = pop(ref f);
                        let v = pop(ref f);
                        self.sstore(f.id, s, v);
                    } else if op == 0x25 {
                        let s = pop(ref f);
                        if self.sload(f.id, s) == 0 {
                            fail(errors::RECORD_MISSING);
                        }
                        push(ref f, s);
                    } else if op == 0x26 {
                        let s = pop(ref f);
                        if self.sload(f.id, s) != 0 {
                            fail(u32at(code, f.pc));
                        }
                        self.sstore(f.id, s, 1);
                        f.pc += 4;
                    } else if op == 0x27 {
                        let mut s = pop(ref f);
                        let mut n = u8at(code, f.pc) + 1;
                        f.pc += 1;
                        while n != 0 {
                            self.sstore(f.id, s, 0);
                            s = s.wrapping_add(1);
                            n -= 1;
                        }
                    } else {
                        fail(errors::BAD_PROGRAM);
                    }
                } else if op < 0x40 {
                    if op == 0x30 {
                        let r = pop(ref f);
                        let l = pop(ref f);
                        let kind = u8at(code, f.pc);
                        if (kind == 3 || kind == 4) && r == 0 {
                            fail(errors::DIVISION_BY_ZERO);
                        }
                        match words::arith(kind, u8at(code, f.pc + 1), l, r) {
                            Some(v) => push(ref f, v),
                            None => fail(u32at(code, f.pc + 2)),
                        }
                        f.pc += 6;
                    } else if op == 0x31 {
                        let r = pop(ref f);
                        let l = pop(ref f);
                        push(ref f, flag(words::cmp(u8at(code, f.pc), u8at(code, f.pc + 1) != 0, l, r)));
                        f.pc += 2;
                    } else if op == 0x32 {
                        let v = pop(ref f);
                        push(ref f, flag(v == 0));
                    } else if op == 0x33 {
                        let r = pop(ref f);
                        let l = pop(ref f);
                        push(ref f, words::bit(u8at(code, f.pc), u8at(code, f.pc + 1), l, r));
                        f.pc += 2;
                    } else if op == 0x34 {
                        let v = pop(ref f);
                        push(ref f, words::wrap(~v, u8at(code, f.pc)));
                        f.pc += 1;
                    } else if op == 0x35 {
                        let v = pop(ref f);
                        push(ref f, words::wrap(v, u8at(code, f.pc)));
                        f.pc += 1;
                    } else if op == 0x36 {
                        let r = pop(ref f);
                        let l = pop(ref f);
                        let less = words::cmp(2, u8at(code, f.pc + 1) != 0, l, r);
                        push(ref f, if (u8at(code, f.pc) == 0) == less {
                            l
                        } else {
                            r
                        });
                        f.pc += 2;
                    } else if op == 0x37 {
                        // adresse : un élément du corps de StarkNet, 251 bits
                        let v = pop(ref f);
                        push(ref f, u256 { low: v.low, high: v.high & ADDRESS_HIGH_MASK });
                    } else {
                        fail(errors::BAD_PROGRAM);
                    }
                } else if op < 0x50 {
                    if op == 0x40 {
                        f.pc = u16at(code, f.pc);
                    } else if op == 0x41 {
                        f.pc = if pop(ref f) == 0 {
                            u16at(code, f.pc)
                        } else {
                            f.pc + 2
                        };
                    } else if op == 0x42 {
                        f.pc = if pop(ref f) != 0 {
                            u16at(code, f.pc)
                        } else {
                            f.pc + 2
                        };
                    } else if op == 0x43 {
                        fail(u32at(code, f.pc));
                    } else if op == 0x44 {
                        // événement : clés = le sujet (deux moitiés) et le programme ; données = les mots (deux moitiés chacun)
                        let topic = wordat(code, f.pc);
                        let n = u8at(code, f.pc + 32);
                        f.pc += 33;
                        let ws = pop_n(ref f, n);
                        let mut data: Array<felt252> = array![];
                        let mut ws = ws.span();
                        while let Some(w) = ws.pop_front() {
                            data.append((*w.low).into());
                            data.append((*w.high).into());
                        }
                        emit_event_syscall([topic.low.into(), topic.high.into(), f.id.into()].span(), data.span()).unwrap_syscall();
                    } else if op == 0x45 || op == 0x46 {
                        let v = if op == 0x46 {
                            pop(ref f)
                        } else {
                            0
                        };
                        match f.calls {
                            Calls::Nil => { break v; },
                            Calls::Cons(b) => {
                                // fin d'un sous-programme : on reprend chez l'appelant, avec ses variables
                                let r = b.unbox();
                                f.calls = r.next;
                                f.csp -= 1;
                                f.pc = r.pc;
                                f.base = r.base;
                                push(ref f, v);
                            },
                        }
                    } else {
                        fail(errors::BAD_PROGRAM);
                    }
                } else if op == 0x50 {
                    let n = u8at(code, f.pc);
                    f.pc += 1;
                    let ws = pop_n(ref f, n);
                    push(ref f, keccak_words(ws.span()));
                } else if op < 0x70 {
                    if op == 0x60 {
                        self.native(ref f);
                    } else if op == 0x61 {
                        self.token(ref f);
                    } else if op == 0x65 {
                        push(ref f, self.native_balance.read(f.id));
                    } else if op == 0x66 {
                        let token = address_of(pop(ref f));
                        push(ref f, self.token_balance.read((f.id, token)));
                    } else if op == 0x67 {
                        let who = pop(ref f);
                        let token = address_of(pop(ref f));
                        let pid = self.program_of.read(who);
                        push(
                            ref f,
                            if pid != 0 {
                                self.token_balance.read((pid, token))
                            } else {
                                (IERC20Dispatcher { contract_address: token }).balance_of(address_of(who))
                            },
                        );
                    } else if op == 0x68 {
                        let token = address_of(pop(ref f));
                        push(ref f, (IERC20Dispatcher { contract_address: token }).decimals().into());
                    } else {
                        fail(errors::BAD_PROGRAM);
                    }
                } else if op == 0x70 {
                    self.xcall(ref f, code);
                } else if op == 0x71 {
                    let len = u16at(code, f.pc);
                    let from = f.pc + 2;
                    if from + len > code.len() {
                        fail(errors::BAD_PROGRAM);
                    }
                    let mut bytes = code.slice(from, len);
                    let mut b: ByteArray = "";
                    while let Some(x) = bytes.pop_front() {
                        b.append_byte(*x);
                    }
                    f.pc = from + len;
                    push(ref f, self.intern(@b));
                } else if op == 0x72 {
                    let right = pop(ref f);
                    let left = pop(ref f);
                    let mut b = self.bytes_of(left);
                    b.append(@self.bytes_of(right));
                    push(ref f, self.intern(@b));
                } else if op == 0x73 {
                    let v = pop(ref f);
                    push(ref f, self.intern(@decimal(v)));
                } else if op == 0x74 {
                    let w = pop(ref f);
                    let last = w.low % 256;
                    push(
                        ref f,
                        if last == 0xff {
                            self.sload(0, slot(TEXT_STATE, true, w))
                        } else if last > 31 {
                            31
                        } else {
                            last.into()
                        },
                    );
                } else if op == 0x75 {
                    let l = pop(ref f);
                    push(ref f, (l.low % 65536).into());
                } else if op == 0x76 {
                    let i = pop(ref f);
                    let l = pop(ref f);
                    let (start, n) = DivRem::div_rem(l.low, 65536);
                    if l.high != 0 || i.high != 0 || i.low >= n || start + i.low >= f.lists.len().into() {
                        fail(errors::INDEX_OUT_OF_BOUNDS);
                    }
                    push(ref f, *f.lists.at((start + i.low).try_into().unwrap()));
                } else {
                    fail(errors::BAD_PROGRAM);
                }
            }
        }
    }

    fn frame(id: u32, me: u256, caller: u256, attached: u256, depth: u32, pc: u32, lists: Span<u256>, cosigners: Span<u256>) -> Frame {
        Frame {
            id,
            me,
            caller,
            attached,
            depth,
            pc,
            sp: 0,
            stack: Stack::Nil,
            locals: Default::default(),
            base: 0,
            next_base: 256,
            lists,
            cosigners,
            calls: Calls::Nil,
            csp: 0,
        }
    }

    // ───────────────────────────── points d'entrée du contrat

    #[abi(embed_v0)]
    impl PivotHostImpl of super::IPivotHost<ContractState> {
        fn deploy(ref self: ContractState, length: u32, words: Span<felt252>) -> u32 {
            if length < 4 || length > MAX_PROGRAM || words.len() != (length + 30) / 31 {
                fail(errors::BAD_PROGRAM);
            }
            let id = self.program_count.read() + 1;
            self.program_count.write(id);
            self.program_len.write(id, length);
            let mut rest = words;
            let mut i: u32 = 0;
            while let Some(w) = rest.pop_front() {
                // chaque mot tient sur 31 octets
                let x: u256 = (*w).into();
                if x.high >= 0x1000000000000000000000000000000 {
                    fail(errors::BAD_PROGRAM);
                }
                self.program_words.write((id, i), *w);
                i += 1;
            }
            // en-tête : "PV1", nombre de points d'entrée, puis 6 octets par point d'entrée
            let first: u256 = (*words.at(0)).into();
            let mut head: Array<u8> = array![];
            words::append_be(ref head, first.high * 256, 4);
            let head = head.span();
            if *head.at(0) != 0x50 || *head.at(1) != 0x56 || *head.at(2) != 0x31 || 4 + (*head.at(3)).into() * 6_u32 > length {
                fail(errors::BAD_PROGRAM);
            }
            self.program_of.write(self.address_of_program(id), id);
            self.emit(ProgramDeployed { id, deployer: get_caller_address(), length });
            id
        }

        fn call(
            ref self: ContractState,
            id: u32,
            entry: u32,
            attached: u256,
            args: Span<u256>,
            lists: Span<u256>,
            texts: Span<TextArg>,
            cosigners: Span<ContractAddress>,
        ) -> u256 {
            if self.lock.read() {
                fail(errors::REENTRANCY);
            }
            self.lock.write(true);
            let code = self.load(id);
            if entry >= u8at(code, 3) {
                fail(errors::UNKNOWN_ENTRY);
            }
            let h = 4 + entry * 6;
            let flags = u8at(code, h + 4);
            if (flags / 2) % 2 == 1 {
                fail(errors::NOT_PORTED);
            }
            let caller = get_caller_address();
            let fee = self.fee.read();
            let due = fee + attached;
            if due != 0 {
                // d'abord les fonds, ensuite le droit de joindre un montant (ordre de la machine de référence)
                let native = IERC20Dispatcher { contract_address: self.native_token.read() };
                if native.balance_of(caller) < due {
                    fail(if attached != 0 {
                        errors::INSUFFICIENT_BALANCE
                    } else {
                        errors::FEE_REQUIRED
                    });
                }
                if attached != 0 && flags % 2 == 0 {
                    fail(errors::NOT_PAYABLE);
                }
                let host = get_contract_address();
                if native.allowance(caller, host) < due || !native.transfer_from(caller, host, due) {
                    fail(errors::FEE_REQUIRED);
                }
                self.native_balance.write(id, self.native_balance.read(id) + attached);
                self.fees_accrued.write(self.fees_accrued.read() + fee);
            }
            let n_params = u8at(code, h + 2);
            if args.len() != n_params {
                fail(errors::BAD_ARGUMENTS);
            }
            // chaque cosignataire a approuvé exactement cet appel ; son accord est consommé
            let digest = if cosigners.len() == 0 {
                0
            } else {
                digest_of(caller, id, entry, attached, args, lists, texts)
            };
            let mut signed: Array<u256> = array![];
            let mut cs = cosigners;
            while let Some(c) = cs.pop_front() {
                if !self.approvals.read((digest, *c)) {
                    fail(errors::BAD_SIGNATURE);
                }
                self.approvals.write((digest, *c), false);
                signed.append(word_of(*c));
            }
            let mut f = frame(id, self.address_of_program(id), word_of(caller), attached, 0, u16at(code, h), lists, signed.span());
            let mut i: u32 = 0;
            let mut a = args;
            while let Some(w) = a.pop_front() {
                set_local(ref f, i, *w);
                i += 1;
            }
            // un texte long accompagne les arguments : il est rangé, et son mot prend la place de l'argument
            let mut ts = texts;
            while let Some(t) = ts.pop_front() {
                if *t.index >= n_params {
                    fail(errors::BAD_ARGUMENTS);
                }
                let w = self.intern(t.text);
                set_local(ref f, *t.index, w);
            }
            let result = self.run(ref f, code);
            self.lock.write(false);
            result
        }

        fn call_digest(
            self: @ContractState,
            caller: ContractAddress,
            id: u32,
            entry: u32,
            attached: u256,
            args: Span<u256>,
            lists: Span<u256>,
            texts: Span<TextArg>,
        ) -> felt252 {
            digest_of(caller, id, entry, attached, args, lists, texts)
        }

        fn approve_call(ref self: ContractState, digest: felt252) {
            let cosigner = get_caller_address();
            self.approvals.write((digest, cosigner), true);
            self.emit(CallApproved { digest, cosigner });
        }

        fn peek(self: @ContractState, id: u32, state: u32, keyed: bool, key: u256, offset: u32) -> u256 {
            self.sload(id, slot(state, keyed, key).wrapping_add(offset.into()))
        }

        fn text(self: @ContractState, word: u256) -> ByteArray {
            if word.low % 256 == 0xff && self.sload(0, slot(TEXT_STATE, true, word)) == 0 {
                return "";
            }
            self.bytes_of(word)
        }

        fn program_address(self: @ContractState, id: u32) -> u256 {
            self.address_of_program(id)
        }

        fn program_of(self: @ContractState, address: u256) -> u32 {
            self.program_of.read(address)
        }

        fn program_count(self: @ContractState) -> u32 {
            self.program_count.read()
        }

        fn program_length(self: @ContractState, id: u32) -> u32 {
            self.program_len.read(id)
        }

        fn native_balance(self: @ContractState, id: u32) -> u256 {
            self.native_balance.read(id)
        }

        fn token_balance(self: @ContractState, id: u32, token: ContractAddress) -> u256 {
            self.token_balance.read((id, token))
        }

        fn native_token(self: @ContractState) -> ContractAddress {
            self.native_token.read()
        }

        fn owner(self: @ContractState) -> ContractAddress {
            self.owner.read()
        }

        fn fee(self: @ContractState) -> u256 {
            self.fee.read()
        }

        fn fees_accrued(self: @ContractState) -> u256 {
            self.fees_accrued.read()
        }

        fn set_fee(ref self: ContractState, fee: u256) {
            if get_caller_address() != self.owner.read() {
                fail(errors::NOT_OWNER);
            }
            if fee > MAX_FEE {
                fail(errors::FEE_TOO_HIGH);
            }
            self.fee.write(fee);
            self.emit(FeeChanged { fee });
        }

        fn withdraw_fees(ref self: ContractState, to: ContractAddress) {
            if get_caller_address() != self.owner.read() {
                fail(errors::NOT_OWNER);
            }
            if self.lock.read() {
                fail(errors::REENTRANCY);
            }
            let amount = self.fees_accrued.read();
            self.fees_accrued.write(0);
            self.pay_token(self.native_token.read(), word_of(to), amount, errors::NATIVE_TRANSFER_FAILED);
            self.emit(FeesWithdrawn { to, amount });
        }

        fn transfer_ownership(ref self: ContractState, new_owner: ContractAddress) {
            let previous_owner = self.owner.read();
            if get_caller_address() != previous_owner {
                fail(errors::NOT_OWNER);
            }
            self.owner.write(new_owner);
            self.emit(OwnershipTransferred { previous_owner, new_owner });
        }
    }
}
