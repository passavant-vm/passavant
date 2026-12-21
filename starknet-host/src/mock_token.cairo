// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Jeton ERC-20 d'ESSAI : n'importe qui peut en créer (`mint`). Il sert de monnaie native (à la
// place de STRK) et de jeton aux scénarios rejoués par snforge. Mêmes points d'entrée et mêmes
// refus qu'un ERC-20 de StarkNet (solde ou autorisation insuffisants, adresse nulle).
use starknet::ContractAddress;

#[starknet::interface]
pub trait IMockToken<T> {
    fn mint(ref self: T, to: ContractAddress, amount: u256);
}

#[starknet::contract]
pub mod MockToken {
    use core::num::traits::Zero;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_caller_address};

    #[storage]
    struct Storage {
        decimals: u8,
        balances: Map<ContractAddress, u256>,
        allowances: Map<(ContractAddress, ContractAddress), u256>,
    }

    #[constructor]
    fn constructor(ref self: ContractState, decimals: u8) {
        self.decimals.write(decimals);
    }

    fn move(ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256) {
        assert(!to.is_zero(), 'ERC20: transfer to 0');
        let have = self.balances.read(from);
        assert(have >= amount, 'ERC20: insufficient balance');
        self.balances.write(from, have - amount);
        self.balances.write(to, self.balances.read(to) + amount);
    }

    #[abi(embed_v0)]
    impl Mint of super::IMockToken<ContractState> {
        fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
            self.balances.write(to, self.balances.read(to) + amount);
        }
    }

    #[abi(embed_v0)]
    impl Token of crate::host::IERC20<ContractState> {
        fn balance_of(self: @ContractState, account: ContractAddress) -> u256 {
            self.balances.read(account)
        }

        fn allowance(self: @ContractState, owner: ContractAddress, spender: ContractAddress) -> u256 {
            self.allowances.read((owner, spender))
        }

        fn decimals(self: @ContractState) -> u8 {
            self.decimals.read()
        }

        fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
            move(ref self, get_caller_address(), recipient, amount);
            true
        }

        fn transfer_from(ref self: ContractState, sender: ContractAddress, recipient: ContractAddress, amount: u256) -> bool {
            let spender = get_caller_address();
            let allowed = self.allowances.read((sender, spender));
            assert(allowed >= amount, 'ERC20: insufficient allowance');
            self.allowances.write((sender, spender), allowed - amount);
            move(ref self, sender, recipient, amount);
            true
        }

        fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
            self.allowances.write((get_caller_address(), spender), amount);
            true
        }
    }
}
