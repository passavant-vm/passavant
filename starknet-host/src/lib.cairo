// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur pivot pour StarkNet : voir host.cairo.
pub mod host;
// Jeton ERC-20 d'essai (monnaie native et jetons des scénarios) : jamais à déployer pour de bon.
pub mod mock_token;
pub mod words;
// Rejeu des scénarios (tests seulement) : voir src/run-starknet.ts.
#[cfg(test)]
pub mod replay;

#[cfg(test)]
mod tests {
    // Le plus petit programme : "PV1", un point d'entrée sans paramètre qui renvoie 7 (PUSH1 7, RET1).
    #[test]
    #[available_gas(1000000000)]
    fn programme_minimal() {
        // 50 56 31 01 | 00 0a 00 00 04 00 | 02 07 46
        let program: felt252 = 0x50563101000a00000400020746000000000000000000000000000000000000;
        // hôte sans commission ; programme ; appel de l'entrée 0 par 0xa11ce à l'heure 1
        crate::replay::run([1, 0, 0, 0xb055, 4, 13, 1, program, 5, 1, 0, 0xa11ce, 1, 0, 0, 0, 0, 0, 0, 0, 0].span());
    }
}
