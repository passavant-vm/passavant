// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Solana (Anchor) `vault` → pivot → Casper (Odra) : dépôt et retrait de jetons CEP-18 sur la VM de test Odra.
use odra::casper_types::U256;
use odra::host::{Deployer, HostRef, NoArgs};
use odra::prelude::*;
use vault_casper::vault::{Error, VaultContract};

/// Jeton CEP-18 minimal pour le test (soldes, autorisations).
#[odra::module]
pub struct TestToken {
    balances: Mapping<Address, U256>,
    allowances: Mapping<(Address, Address), U256>,
}

#[odra::module]
impl TestToken {
    pub fn mint(&mut self, to: Address, amount: U256) {
        self.balances.add(&to, amount);
    }
    pub fn approve(&mut self, spender: Address, amount: U256) {
        let owner = self.env().caller();
        self.allowances.set(&(owner, spender), amount);
    }
    pub fn transfer(&mut self, recipient: Address, amount: U256) {
        let from = self.env().caller();
        self.balances.subtract(&from, amount);
        self.balances.add(&recipient, amount);
    }
    pub fn transfer_from(&mut self, owner: Address, recipient: Address, amount: U256) {
        let spender = self.env().caller();
        self.allowances.subtract(&(owner, spender), amount);
        self.balances.subtract(&owner, amount);
        self.balances.add(&recipient, amount);
    }
    pub fn balance_of(&self, address: Address) -> U256 {
        self.balances.get_or_default(&address)
    }
    pub fn decimals(&self) -> u8 {
        9
    }
}

#[test]
fn vault_deposit_withdraw_close() {
    let env = odra_test::env();
    let mut token = TestToken::deploy(&env, NoArgs);
    let mut vault = VaultContract::deploy(&env, NoArgs);
    let owner = env.get_account(0);
    let stranger = env.get_account(1);
    let mint = token.address().clone();
    let vault_addr = vault.address().clone();

    env.set_caller(owner);
    token.mint(owner, U256::from(1_000u64));
    vault.initialize_vault(mint);
    assert_eq!(vault.try_initialize_vault(mint).unwrap_err(), Error::AccountAlreadyInitialized.into());
    let key = vault.derive_vault_key(owner, mint);
    assert_eq!(vault.get_vault(key).unwrap().owner, owner);

    // sans autorisation préalable, le dépôt échoue (comme ERC-20)
    assert!(vault.try_deposit(mint, 400).is_err());
    assert_eq!(vault.try_deposit(mint, 0).unwrap_err(), Error::ZeroAmount.into());
    token.approve(vault_addr, U256::from(400u64));
    vault.deposit(mint, 400);
    assert_eq!(token.balance_of(owner), U256::from(600u64));
    assert_eq!(token.balance_of(vault_addr), U256::from(400u64));
    assert_eq!(vault.get_vault(key).unwrap().total_deposited, 400);

    // un tiers n'a pas de coffre : il ne retire rien
    env.set_caller(stranger);
    assert!(vault.try_withdraw(mint, 1).is_err());

    env.set_caller(owner);
    assert_eq!(vault.try_withdraw(mint, 401).unwrap_err(), Error::InsufficientFunds.into());
    assert_eq!(vault.try_close_vault(mint).unwrap_err(), Error::NotEmpty.into());
    vault.withdraw(mint, 400);
    assert_eq!(token.balance_of(owner), U256::from(1_000u64));
    assert_eq!(token.balance_of(vault_addr), U256::zero());
    vault.close_vault(mint);
    assert!(vault.get_vault(key).is_none());
}
