// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Note Aelora : ne stocke rien, ne détient rien. noter(texte) émet seulement un événement Note { auteur (clé), texte }.
#[starknet::interface]
pub trait INote<T> {
    fn noter(ref self: T, texte: ByteArray);
}

#[starknet::contract]
pub mod NoteAelora {
    use starknet::{ContractAddress, get_caller_address};

    #[storage]
    struct Storage {}

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Note: Note,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Note {
        #[key]
        pub auteur: ContractAddress,
        pub texte: ByteArray,
    }

    #[abi(embed_v0)]
    impl NoteImpl of super::INote<ContractState> {
        fn noter(ref self: ContractState, texte: ByteArray) {
            self.emit(Note { auteur: get_caller_address(), texte });
        }
    }
}
