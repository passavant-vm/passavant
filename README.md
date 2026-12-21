# Passavant

**Français** · [English below](#english)

> **Statut : expérimental.** Non audité. Aucune garantie. À ne pas utiliser pour garder des valeurs réelles.
> Ce dépôt ne propose ni jeton, ni placement, ni rendement. Il ne contient que du code.

## Ce que c'est

*Passavant* : le passage qui relie les deux bords d'un navire. Ici, celui qui relie les chaînes.


**Passavant** est une **machine virtuelle multichaîne** : on écrit un programme une seule fois, au **format pivot** (du JSON qui décrit
un contrat : état, points d'entrée, erreurs, événements). Ensuite :

1. **la machine de référence** (`src/vm.ts`) l'exécute en mémoire, et c'est elle qui définit le comportement attendu ;
2. **le compilateur** (`src/bytecode.ts`) le traduit en un petit code d'octets (machine à pile, mots de 256 bits) ;
3. **un interpréteur par famille de chaînes** (`contracts/PivotHost*.sol`, `*-host/`) exécute ce même code d'octets
   sur sa chaîne ;
4. **le banc de conformité** (`src/conformance.ts`, `test/corpus.ts`, `CONFORMANCE.md`) rejoue un corpus de programmes sur
   chaque interpréteur et compare chaque trace, étape par étape, à celle de la machine de référence.

Les générateurs `src/gen-*.ts` offrent une autre voie : au lieu de passer par un interpréteur, ils **traduisent** un
module pivot dans le langage natif d'une chaîne (Solidity, Anchor, Odra, Hook Xahau, Aiken, Move, Cairo, FunC, TEAL…).

Exemple fourni : **le registre de sauvegardes** (`registre/`). Un programme pivot où chaque utilisateur inscrit
l'empreinte (SHA-256) d'une sauvegarde sous sa propre adresse, puis peut vérifier plus tard qu'elle n'a pas changé. La
sauvegarde elle-même ne quitte pas l'appareil. `navigateur/` contient les modules qui font signer ces inscriptions par
le portefeuille de l'utilisateur, ou les écrivent dans une simple « note » (mémo de transaction) sur les chaînes sans
interpréteur déposé.

## Familles de chaînes

| Famille | Interpréteur | Vérifié où |
|---|---|---|
| EVM (Ethereum, Avalanche, Polygon, BNB, XRPL EVM, Rootstock, Hedera, Telcoin, Tron) | `contracts/PivotHost.sol` | EVM locale (`@ethereumjs/vm`), 19/19 cas du corpus |
| Polkadot (PolkaVM) | `contracts/PivotHostStorage.sol` | nœud local |
| Solana | `solana-host/` | LiteSVM / validateur local |
| Casper | `casper-host/` (Odra) | VM de test Odra |
| Cardano | `cardano-host/` (Aiken) | `aiken check` |
| CosmWasm, NEAR, Stellar Soroban, Internet Computer | `cosmwasm-host/`, `near-host/`, `soroban-host/`, `icp-host/` | machines de test locales |
| TON, Aptos, Sui, Algorand, Tezos, StarkNet | `ton-host/`, `aptos-host/`, `sui-host/`, `algorand-host/`, `tezos-host/`, `starknet-host/` | machines de test locales |

Le détail cas par cas, avec les écarts connus, se trouve dans `CONFORMANCE.md`. Les interpréteurs **ne sont pas
audités**. Hors EVM, ils n'ont été exécutés que sur des machines de test locales.

**Réseaux de test** (fichier `registre/reseaux.json`) :

- interpréteur EVM + registre déposés sur **Avalanche Fuji**, **BNB Smart Chain testnet** et **Polygon Amoy** ;
- un petit contrat « journal » (sans interpréteur) sur **Ethereum Sepolia**, **NEAR testnet** et **TRON Nile** ;
- des notes de sauvegarde (mémos, sans interpréteur) configurées pour **Solana devnet, Cardano preprod, Casper testnet,
  TON testnet, Bitcoin signet, XRPL testnet, Tezos Shadownet, StarkNet Sepolia, Osmosis testnet, Aptos testnet, Sui
  testnet, Algorand testnet, Stellar testnet**.

Les essais automatiques de ce dépôt ne contactent **aucun** réseau : ils remplacent portefeuilles et nœuds par des faux.

## Lancer les essais

Il faut Node.js 23.6 ou plus récent (le TypeScript est exécuté directement).

```bash
npm install
(cd ton-host && npm install) && (cd algorand-host && npm install)
node --test --test-force-exit test/*.test.ts
```

Sans outil supplémentaire, les essais passent sur la machine de référence, l'EVM en mémoire, le registre, les modules
navigateur et les générateurs. Les autres interpréteurs s'activent chacun avec sa variable d'environnement et sa
chaîne d'outils (Rust, Aiken, Move, Scarb, LIGO…), par exemple `PIVOT_SOLANA=1`, `PIVOT_CARGO=1`, `PIVOT_AIKEN=1`,
`PIVOT_NEAR=1`, `PIVOT_TON=1`. Un essai qui n'est pas activé est **sauté**, jamais compté comme réussi.

- `npm run conformance` : la matrice de conformité ;
- `node registre/service.ts` : le service local du registre (127.0.0.1:8094 seulement) ;
- `test/*.externe-test.ts` : essais qui ont besoin des dépôts lecteurs voisins (non inclus) ;
- `navigateur/assemblage/*` : `npm install && npm run assembler` pour reconstruire les bibliothèques Cardano (Emurgo)
  et NEAR (Meteor), qui ne sont pas versionnées.

## Vitrine

`vitrine/index.html` : une page statique qui explique le principe et exécute une petite machine pivot dans le
navigateur, sans portefeuille.

## Documentation

- `docs/FORMAT-PIVOT.md` : le format, les interpréteurs, les générateurs (document technique complet) ;
- `registre/SAUVEGARDE-CHAINE.md` : le registre de sauvegardes ;
- `AUDIT.md` : les mesures de réduction de risque. **Ce n'est pas un audit** ;
- `CONTRIBUTING.md`, `SECURITY.md`, `NOTICE`.

## Licence

Apache-2.0 : voir le fichier `LICENSE`.

---

## English

> **Status: experimental.** Not audited. No warranty. Do not use it to hold real value.
> This repository offers no token, no investment and no yield. It contains code only.

### What it is

*Passavant*: the gangway joining the two sides of a ship. Here, the passage between chains.


**Passavant** is a **multichain virtual machine**. You write a program once in the **pivot format** (JSON describing a contract: state,
entry points, errors, events). Then:

1. the **reference machine** (`src/vm.ts`) runs it in memory and defines the expected behaviour;
2. the **compiler** (`src/bytecode.ts`) turns it into a small bytecode (stack machine, 256-bit words);
3. **one interpreter per chain family** (`contracts/PivotHost*.sol`, `*-host/`) runs that same bytecode on its chain;
4. the **conformance bench** (`src/conformance.ts`, `test/corpus.ts`, `CONFORMANCE.md`) replays a corpus of programs on
   every interpreter and compares each trace, step by step, with the reference machine.

The `src/gen-*.ts` generators take a different route. They **translate** a pivot module into a chain's native language
(Solidity, Anchor, Odra, Xahau Hooks, Aiken, Move, Cairo, FunC, TEAL…) instead of running it on an interpreter.

Included example: the **save registry** (`registre/`). It is a pivot program where each user records the SHA-256
fingerprint of a save file under their own address, then checks later that the file has not changed. The save itself
never leaves the device. `navigateur/` holds the browser modules: they have the user's own wallet sign these records,
or write them as a plain transaction memo on chains that have no deployed interpreter.

### Chain families and testing

See the French table above, and `CONFORMANCE.md` for per-case results. Outside the EVM family, the interpreters have
only been run on **local test machines**. On public **testnets**, the EVM interpreter and the registry are deployed on
Avalanche Fuji, BNB testnet and Polygon Amoy. A "journal" contract is on Sepolia, NEAR testnet and TRON Nile, and memo
notes are configured on 13 more testnets (`registre/reseaux.json`). Automated tests never contact a network.

### Running the tests

You need Node.js 23.6 or newer.

```bash
npm install
(cd ton-host && npm install) && (cd algorand-host && npm install)
node --test --test-force-exit test/*.test.ts
```

Other interpreters are enabled one at a time with an environment variable plus their toolchain (`PIVOT_SOLANA=1`,
`PIVOT_CARGO=1`, `PIVOT_AIKEN=1`, …). A disabled test is reported as skipped, never as passed.

### License

Apache-2.0: see the `LICENSE` file.
