// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! Grand livre ICRC-1 / ICRC-2 minimal, POUR LES ESSAIS de `pivot_host_icp` seulement.
//!
//! Il répond aux méthodes que l'hôte et le banc d'essai appellent (`icrc1_balance_of`,
//! `icrc1_transfer`, `icrc1_fee`, `icrc1_decimals`, `icrc2_approve`, `icrc2_transfer_from`,
//! `icrc2_allowance`) avec les types Candid de ces normes et leurs règles de frais : les frais
//! d'un transfert sont pris à l'expéditeur en plus du montant, et détruits. Ce n'est pas le grand
//! livre de DFINITY : pas de blocs, pas de sous-comptes (ils sont ignorés), pas de déduplication,
//! pas d'échéance d'autorisation ; état sur le tas, perdu à la mise à jour.
//!
//! `test_set_down` (réservé à qui l'a installé) le fait refuser tout transfert, pour essayer ce
//! que fait l'hôte quand un paiement sortant échoue.
use candid::{CandidType, Nat, Principal};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(CandidType, Deserialize)]
struct InitArgs {
    decimals: u8,
    fee: Nat,
    balances: Vec<(Principal, Nat)>,
}

#[derive(CandidType, Deserialize, Clone)]
struct Account {
    owner: Principal,
    subaccount: Option<ByteBuf>,
}

#[derive(CandidType, Deserialize)]
struct TransferArg {
    from_subaccount: Option<ByteBuf>,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<ByteBuf>,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize)]
enum TransferError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

#[derive(CandidType, Deserialize)]
struct ApproveArgs {
    from_subaccount: Option<ByteBuf>,
    spender: Account,
    amount: Nat,
    expected_allowance: Option<Nat>,
    expires_at: Option<u64>,
    fee: Option<Nat>,
    memo: Option<ByteBuf>,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize)]
enum ApproveError {
    BadFee { expected_fee: Nat },
    InsufficientFunds { balance: Nat },
    AllowanceChanged { current_allowance: Nat },
    Expired { ledger_time: u64 },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

#[derive(CandidType, Deserialize)]
struct TransferFromArgs {
    spender_subaccount: Option<ByteBuf>,
    from: Account,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<ByteBuf>,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize)]
enum TransferFromError {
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

#[derive(CandidType, Deserialize)]
struct AllowanceArgs {
    account: Account,
    spender: Account,
}

#[derive(CandidType, Deserialize)]
struct Allowance {
    allowance: Nat,
    expires_at: Option<u64>,
}

#[derive(Default)]
struct Ledger {
    installer: Option<Principal>,
    decimals: u8,
    fee: u128,
    down: bool,
    blocks: u64,
    balances: BTreeMap<Principal, u128>,
    allowances: BTreeMap<(Principal, Principal), u128>,
}

thread_local! {
    static LEDGER: RefCell<Ledger> = RefCell::new(Ledger::default());
}

fn amount(n: &Nat) -> u128 {
    u128::try_from(&n.0).unwrap_or(u128::MAX)
}

#[ic_cdk::init]
fn init(args: InitArgs) {
    LEDGER.with(|l| {
        let mut l = l.borrow_mut();
        l.installer = Some(ic_cdk::api::msg_caller());
        l.decimals = args.decimals;
        l.fee = amount(&args.fee);
        for (who, n) in args.balances.iter() {
            l.balances.insert(*who, amount(n));
        }
    })
}

#[ic_cdk::query]
fn icrc1_decimals() -> u8 {
    LEDGER.with(|l| l.borrow().decimals)
}

#[ic_cdk::query]
fn icrc1_fee() -> Nat {
    LEDGER.with(|l| Nat::from(l.borrow().fee))
}

#[ic_cdk::query]
fn icrc1_balance_of(account: Account) -> Nat {
    LEDGER.with(|l| Nat::from(l.borrow().balances.get(&account.owner).copied().unwrap_or(0)))
}

#[ic_cdk::update]
fn icrc1_transfer(a: TransferArg) -> Result<Nat, TransferError> {
    let from = ic_cdk::api::msg_caller();
    LEDGER.with(|l| {
        let mut l = l.borrow_mut();
        if l.down {
            return Err(TransferError::TemporarilyUnavailable);
        }
        if let Some(f) = &a.fee {
            if amount(f) != l.fee {
                return Err(TransferError::BadFee { expected_fee: Nat::from(l.fee) });
            }
        }
        let n = amount(&a.amount);
        let have = l.balances.get(&from).copied().unwrap_or(0);
        let Some(total) = n.checked_add(l.fee).filter(|t| *t <= have) else { return Err(TransferError::InsufficientFunds { balance: Nat::from(have) }) };
        l.balances.insert(from, have - total);
        *l.balances.entry(a.to.owner).or_insert(0) += n;
        l.blocks += 1;
        Ok(Nat::from(l.blocks))
    })
}

#[ic_cdk::update]
fn icrc2_approve(a: ApproveArgs) -> Result<Nat, ApproveError> {
    let from = ic_cdk::api::msg_caller();
    LEDGER.with(|l| {
        let mut l = l.borrow_mut();
        if let Some(f) = &a.fee {
            if amount(f) != l.fee {
                return Err(ApproveError::BadFee { expected_fee: Nat::from(l.fee) });
            }
        }
        // une autorisation coûte les frais du grand livre, comme un transfert
        let have = l.balances.get(&from).copied().unwrap_or(0);
        if have < l.fee {
            return Err(ApproveError::InsufficientFunds { balance: Nat::from(have) });
        }
        let fee = l.fee;
        l.balances.insert(from, have - fee);
        l.allowances.insert((from, a.spender.owner), amount(&a.amount));
        l.blocks += 1;
        Ok(Nat::from(l.blocks))
    })
}

#[ic_cdk::query]
fn icrc2_allowance(a: AllowanceArgs) -> Allowance {
    LEDGER.with(|l| Allowance { allowance: Nat::from(l.borrow().allowances.get(&(a.account.owner, a.spender.owner)).copied().unwrap_or(0)), expires_at: None })
}

#[ic_cdk::update]
fn icrc2_transfer_from(a: TransferFromArgs) -> Result<Nat, TransferFromError> {
    let spender = ic_cdk::api::msg_caller();
    LEDGER.with(|l| {
        let mut l = l.borrow_mut();
        if l.down {
            return Err(TransferFromError::TemporarilyUnavailable);
        }
        if let Some(f) = &a.fee {
            if amount(f) != l.fee {
                return Err(TransferFromError::BadFee { expected_fee: Nat::from(l.fee) });
            }
        }
        let n = amount(&a.amount);
        let Some(total) = n.checked_add(l.fee) else { return Err(TransferFromError::InsufficientFunds { balance: Nat::from(0u8) }) };
        let key = (a.from.owner, spender);
        let allowed = l.allowances.get(&key).copied().unwrap_or(0);
        if allowed < total {
            return Err(TransferFromError::InsufficientAllowance { allowance: Nat::from(allowed) });
        }
        let have = l.balances.get(&a.from.owner).copied().unwrap_or(0);
        if have < total {
            return Err(TransferFromError::InsufficientFunds { balance: Nat::from(have) });
        }
        l.allowances.insert(key, allowed - total);
        l.balances.insert(a.from.owner, have - total);
        *l.balances.entry(a.to.owner).or_insert(0) += n;
        l.blocks += 1;
        Ok(Nat::from(l.blocks))
    })
}

/// Essais seulement : fait refuser (`TemporarilyUnavailable`) ou accepter de nouveau les transferts.
#[ic_cdk::update]
fn test_set_down(down: bool) {
    LEDGER.with(|l| {
        let mut l = l.borrow_mut();
        if l.installer != Some(ic_cdk::api::msg_caller()) {
            ic_cdk::trap("réservé à l'installateur");
        }
        l.down = down;
    })
}
