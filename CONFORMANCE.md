# Conformité des interpréteurs pivot

Rapport écrit par `node src/conformance.ts --write` le 2026-12-08. Ne pas le modifier à la main.

Chaque cas du corpus (`test/corpus.ts`) est un programme pivot et un scénario. Il est joué sur la machine de référence (`src/vm.ts`) puis sur chaque interpréteur, dans la machine de test locale de sa chaîne, et les deux traces sont comparées étape par étape (réussite, erreur, valeur renvoyée, événements, lectures d'état, soldes). Rien n'est déployé sur un réseau.

- **identique** : même trace que la machine de référence, à chaque étape.
- **DIFFÉRENT** : au moins un écart (détaillé plus bas) : c'est un défaut. « limite déclarée » : l'écart tient à la chaîne de cet interpréteur, et le cas le dit.
- **bloqué** : le compilateur ou l'interpréteur refuse le programme ; la raison est donnée plus bas. « limite déclarée » : le cas nomme cette limite.
- **non joué** : l'interpréteur n'a pas été exécuté pour ce rapport. Cela ne dit rien de sa conformité.
- **ERREUR** : l'exécution n'a pas abouti.

## Résumé par interpréteur

| Interpréteur | Famille | Identiques | Différents | Bloqués | Erreurs | Non joués | Joué le |
|---|---|---:|---:|---:|---:|---:|---|
| EVM en mémoire (Ethereum) (`evm`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Avalanche C-Chain (`avalanche`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Polygon PoS (`polygon`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| XRPL EVM Sidechain (`xrplevm`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Rootstock (Bitcoin) (`rootstock`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| BNB Smart Chain (`bnb`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Hedera (`hedera`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Telcoin Network (Adiri) (`telcoin`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Tron (TVM) (`tron`) | evm | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Casper (casper-host, VM de test Odra) (`casper`) | casper | 18 | 1 | 0 | 0 | 0 | 2026-12-07 |
| Solana (solana-host, LiteSVM) (`solana`) | solana | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Cardano (cardano-host, aiken check) (`cardano`) | cardano | 14 | 2 | 3 | 0 | 0 | 2026-12-08 |
| CosmWasm (cosmwasm-host) (`cosmwasm`) | cosmwasm | 18 | 1 | 0 | 0 | 0 | 2026-12-07 |
| NEAR (near-host) (`near`) | near | 15 | 4 | 0 | 0 | 0 | 2026-12-07 |
| Stellar Soroban (soroban-host) (`soroban`) | soroban | 18 | 1 | 0 | 0 | 0 | 2026-12-07 |
| TON (ton-host) (`ton`) | ton | 13 | 2 | 4 | 0 | 0 | 2026-12-08 |
| Internet Computer (icp-host, PocketIC) (`icp`) | icp | 15 | 4 | 0 | 0 | 0 | 2026-12-07 |
| Aptos (aptos-host, machine Move locale) (`aptos`) | aptos | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Sui (sui-host, sui move test) (`sui`) | sui | 15 | 4 | 0 | 0 | 0 | 2026-12-07 |
| Algorand (algorand-host, nœud algod privé) (`algorand`) | algorand | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| Tezos (tezos-host, octez-client mockup) (`tezos`) | tezos | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |
| StarkNet (starknet-host, scarb cairo-test) (`starknet`) | starknet | 19 | 0 | 0 | 0 | 0 | 2026-12-07 |

## Matrice

| Cas | `evm` | `avalanche` | `polygon` | `xrplevm` | `rootstock` | `bnb` | `hedera` | `telcoin` | `tron` | `casper` | `solana` | `cardano` | `cosmwasm` | `near` | `soroban` | `ton` | `icp` | `aptos` | `sui` | `algorand` | `tezos` | `starknet` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sequestre` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `commission` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | bloqué (limite déclarée) | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `appel-entre-programmes` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | bloqué (limite déclarée) | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `recursion` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | bloqué (limite déclarée) | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `textes` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `signataires` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `sous-programmes` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `signature-usage-unique` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `calculs` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `jetons` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | DIFFÉRENT (limite déclarée) | identique | bloqué (limite déclarée) | DIFFÉRENT (limite déclarée) | identique | DIFFÉRENT (limite déclarée) | identique | identique | identique |
| `solde-jeton-tiers` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | DIFFÉRENT (limite déclarée) | identique | DIFFÉRENT (limite déclarée) | identique | bloqué (limite déclarée) | DIFFÉRENT (limite déclarée) | identique | DIFFÉRENT (limite déclarée) | identique | identique | identique |
| `solde-jeton-adresse-nulle` | identique | identique | identique | identique | identique | identique | identique | identique | identique | DIFFÉRENT (limite déclarée) | identique | DIFFÉRENT (limite déclarée) | DIFFÉRENT (limite déclarée) | DIFFÉRENT (limite déclarée) | DIFFÉRENT (limite déclarée) | bloqué (limite déclarée) | DIFFÉRENT (limite déclarée) | identique | DIFFÉRENT (limite déclarée) | identique | identique | identique |
| `formes` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `breche` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `rempart-trois-styles` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | DIFFÉRENT (limite déclarée) | identique | identique | identique | identique | identique | identique |
| `rempart-dix-niveaux` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | DIFFÉRENT (limite déclarée) | identique | identique | identique | identique | identique | identique |
| `prelevement-tiers-signataire` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | DIFFÉRENT (limite déclarée) | identique | bloqué (limite déclarée) | DIFFÉRENT (limite déclarée) | identique | DIFFÉRENT (limite déclarée) | identique | identique | identique |
| `structs-locales` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |
| `octets` | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique | identique |

### Cas

- `sequestre` — Séquestre natif : création, refus, libération ; un point d'entrée non traduit est refusé (11 étapes)
- `commission` — Commission par appel : perçue sur les appels réussis seulement (11 étapes)
- `appel-entre-programmes` — Appel entre programmes : valeur renvoyée, appelant vu par l'appelé, échec propagé, paiement d'un programme à l'autre (10 étapes)
- `recursion` — Un programme qui se rappelle sans fin : profondeur d'appel bornée (1 étape)
- `textes` — Textes longs : littéral, argument, concaténation, nombre en texte, longueur, égalité, plafond de 1 024 octets (20 étapes)
- `signataires` — Plusieurs signataires par appel, listes en paramètre (16 étapes)
- `sous-programmes` — Sous-programmes : appels imbriqués, retour anticipé, variables propres, listes transmises (6 étapes)
- `signature-usage-unique` — Signature à usage unique à base de hachage et coup caché puis révélé (16 étapes)
- `calculs` — Opérateurs : puissance, bits, entiers signés, conversions, min/max, constantes, affectations composées, bornes et division par zéro (47 étapes)
- `jetons` — Jetons : dépôt, retrait, don, prélèvement chez un tiers refusé sans sa signature, soldes ; monnaie native versée au programme (21 étapes)
- `solde-jeton-tiers` — Solde en jetons d'un compte tiers (ni l'appelant ni le programme) (3 étapes)
- `solde-jeton-adresse-nulle` — Solde en jetons de l'adresse nulle : zéro (1 étape)
- `formes` — Enum, octets de taille fixe, struct écrite d'un coup dans une table et dans une variable, adresse d'une clé dérivée ; expression non traduite refusée (24 étapes)
- `breche` — Brèche (examples/breche) : une soirée de parties, tricheries refusées, délais (125 étapes)
- `rempart-trois-styles` — Rempart (examples/rempart) : trois joueurs, trois styles (62 étapes)
- `rempart-dix-niveaux` — Rempart (examples/rempart) : les dix niveaux l'un après l'autre (106 étapes)
- `prelevement-tiers-signataire` — Jetons prélevés chez un tiers qui a cosigné l'appel : refusé — un cosignataire approuve, il ne paie pas (3 étapes)
- `structs-locales` — Structs dans des variables locales, en paramètre et renvoyées par un sous-programme, copies état ↔ variables, égalité de structs, struct d'un mot à l'entrée et à la sortie (57 étapes)
- `octets` — Octets de longueur variable : en paramètre, dans l'état, dans une struct et un événement, longueur, égalité (49 étapes)

## Écarts, blocages et erreurs

### `solde-jeton-adresse-nulle` — DIFFÉRENT sur `casper`

Limite déclarée de l'interpréteur : l'interpréteur Casper ne connaît que les adresses qu'il a déjà vues (table mot → adresse) ; l'adresse nulle n'en fait pas partie et la machine répond `UnknownAddress` (casper-host/src/pivot_host.rs, `address`).

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | réussite | `true` | `false` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | erreur | `(rien)` | `"UnknownAddress"` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | valeur renvoyée | `"0"` | `(rien)` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | événements | `[]` | `(rien)` |

### `commission` — bloqué sur `cardano`

Limite déclarée de l'interpréteur : l'interpréteur Cardano (cardano-host) n'a pas de commission par appel : le cas demande l'option `fee`, et il est refusé avant d'être joué. C'est un manque de cet interpréteur ; rien ici ne montre que la chaîne l'empêche.

cet interpréteur n'a pas de commission par appel (option `fee`)

### `appel-entre-programmes` — bloqué sur `cardano`

Limite déclarée de l'interpréteur : l'interpréteur Cardano (cardano-host) ne lie pas les programmes entre eux : `pull`, `who_read` et `take` appellent l'interface IOracle, qui n'est pas liée, et le compilateur les refuse. C'est un manque de cet interpréteur ; rien ici ne montre que la chaîne l'empêche.

`pull` : appel à un autre programme : interface IOracle non liée ; `who_read` : appel à un autre programme : interface IOracle non liée ; `take` : appel à un autre programme : interface IOracle non liée (cet interpréteur ne lie pas les programmes entre eux)

### `recursion` — bloqué sur `cardano`

Limite déclarée de l'interpréteur : l'interpréteur Cardano (cardano-host) ne lie pas les programmes entre eux : `again` appelle l'interface ISelf, qui n'est pas liée, et le compilateur le refuse. C'est un manque de cet interpréteur ; rien ici ne montre que la chaîne l'empêche.

`again` : appel à un autre programme : interface ISelf non liée (cet interpréteur ne lie pas les programmes entre eux)

### `solde-jeton-tiers` — DIFFÉRENT sur `cardano`

Limite déclarée de l'interpréteur : un validateur Cardano ne voit pas le solde d'un tiers : la machine répond `UnknownAddress` (cardano-host/lib/pivot_host/vm.ak, instruction 0x67). Le solde de l'appelant et celui du programme sont exercés par `jetons`.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | réussite | `true` | `false` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | erreur | `(rien)` | `"UnknownAddress"` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | valeur renvoyée | `"300"` | `(rien)` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | événements | `[]` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | réussite | `true` | `false` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | erreur | `(rien)` | `"UnknownAddress"` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | valeur renvoyée | `"20"` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | événements | `[]` | `(rien)` |

### `solde-jeton-adresse-nulle` — DIFFÉRENT sur `cardano`

Limite déclarée de l'interpréteur : un validateur Cardano ne voit pas le solde d'un tiers : `UnknownAddress` (cardano-host/lib/pivot_host/vm.ak, instruction 0x67).

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | réussite | `true` | `false` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | erreur | `(rien)` | `"UnknownAddress"` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | valeur renvoyée | `"0"` | `(rien)` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | événements | `[]` | `(rien)` |

### `solde-jeton-adresse-nulle` — DIFFÉRENT sur `cosmwasm`

Limite déclarée de l'interpréteur : l'interpréteur CosmWasm ne connaît que les adresses déjà vues (table empreinte → adresse) ; l'adresse nulle n'en fait pas partie : `UnknownAddress`.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | réussite | `true` | `false` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | erreur | `(rien)` | `"UnknownAddress"` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | valeur renvoyée | `"0"` | `(rien)` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | événements | `[]` | `(rien)` |

### `jetons` — DIFFÉRENT sur `near`

Limite déclarée de l'interpréteur : sur NEAR le solde en jetons d'un compte tiers se lit par un appel asynchrone : l'interpréteur répond `NotPorted` (near-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | réussite | `true` | `false` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | erreur | `(rien)` | `"NotPorted"` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | valeur renvoyée | `"300"` | `(rien)` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | événements | `[]` | `(rien)` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | réussite | `true` | `false` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | erreur | `(rien)` | `"NotPorted"` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | valeur renvoyée | `"0"` | `(rien)` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | événements | `[]` | `(rien)` |

### `solde-jeton-tiers` — DIFFÉRENT sur `near`

Limite déclarée de l'interpréteur : sur NEAR le solde en jetons d'un compte tiers se lit par un appel asynchrone : l'interpréteur répond `NotPorted` (near-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | réussite | `true` | `false` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | erreur | `(rien)` | `"NotPorted"` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | valeur renvoyée | `"300"` | `(rien)` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | événements | `[]` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | réussite | `true` | `false` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | erreur | `(rien)` | `"NotPorted"` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | valeur renvoyée | `"20"` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | événements | `[]` | `(rien)` |

### `solde-jeton-adresse-nulle` — DIFFÉRENT sur `near`

Limite déclarée de l'interpréteur : sur NEAR le solde en jetons d'un compte tiers se lit par un appel asynchrone : l'interpréteur répond `NotPorted` (near-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | réussite | `true` | `false` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | erreur | `(rien)` | `"NotPorted"` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | valeur renvoyée | `"0"` | `(rien)` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | événements | `[]` | `(rien)` |

### `prelevement-tiers-signataire` — DIFFÉRENT sur `near`

Limite déclarée de l'interpréteur : sur NEAR le solde en jetons d'un compte se lit par un appel asynchrone : `of` répond `NotPorted` (near-host, instruction 0x67). Les refus de prélèvement, eux, sont identiques.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | réussite | `true` | `false` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | erreur | `(rien)` | `"NotPorted"` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | valeur renvoyée | `"0"` | `(rien)` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | événements | `[]` | `(rien)` |

### `solde-jeton-adresse-nulle` — DIFFÉRENT sur `soroban`

Limite déclarée de l'interpréteur : l'interpréteur Soroban ne connaît que les adresses déjà vues (table empreinte → adresse) ; l'adresse nulle n'en fait pas partie : `UnknownAddress`.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | réussite | `true` | `false` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | erreur | `(rien)` | `"UnknownAddress"` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | valeur renvoyée | `"0"` | `(rien)` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | événements | `[]` | `(rien)` |

### `jetons` — bloqué sur `ton`

Limite déclarée de l'interpréteur : les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario.

interpréteur TON : les jetons ne sont pas pris en charge (scénario avec `tokens`)

### `solde-jeton-tiers` — bloqué sur `ton`

Limite déclarée de l'interpréteur : les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario.

interpréteur TON : les jetons ne sont pas pris en charge (scénario avec `tokens`)

### `solde-jeton-adresse-nulle` — bloqué sur `ton`

Limite déclarée de l'interpréteur : les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario.

interpréteur TON : les jetons ne sont pas pris en charge (scénario avec `tokens`)

### `rempart-trois-styles` — DIFFÉRENT sur `ton`

Limite déclarée de l'interpréteur : une transaction TON a 1 000 000 de gaz, soit une centaine de tours de petite boucle : `shoot` s'arrête sur `OutOfGas`. Plafond levé (impossible sur un réseau), la trace est identique.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 8 : `alice → shoot({"angle":1,"power":10,"kind":0})` | réussite | `true` | `false` |
| 8 : `alice → shoot({"angle":1,"power":10,"kind":0})` | erreur | `(rien)` | `"OutOfGas"` |
| 8 : `alice → shoot({"angle":1,"power":10,"kind":0})` | valeur renvoyée | `"3"` | `(rien)` |
| 8 : `alice → shoot({"angle":1,"power":10,"kind":0})` | événements | `[]` | `(rien)` |
| 10 : `alice → shoot({"angle":1,"power":10,"kind":0})` | réussite | `true` | `false` |
| 10 : `alice → shoot({"angle":1,"power":10,"kind":0})` | erreur | `(rien)` | `"OutOfGas"` |
| 10 : `alice → shoot({"angle":1,"power":10,"kind":0})` | valeur renvoyée | `"1"` | `(rien)` |
| 10 : `alice → shoot({"angle":1,"power":10,"kind":0})` | événements | `[]` | `(rien)` |
| 11 : `alice → shoot({"angle":0,"power":9,"kind":0})` | valeur renvoyée | `"1"` | `"0"` |
| 12 : `alice → shoot({"angle":1,"power":10,"kind":0})` | valeur renvoyée | `"4"` | `"1"` |
| 14 : `read hp_0["@alice"]` | lecture | `"2"` | `"1"` |
| 15 : `read height_0["@alice"]` | lecture | `"5"` | `"4"` |

… et 64 autres écarts.

### `rempart-dix-niveaux` — DIFFÉRENT sur `ton`

Limite déclarée de l'interpréteur : une transaction TON a 1 000 000 de gaz, soit une centaine de tours de petite boucle : `shoot` s'arrête sur `OutOfGas`. Plafond levé (impossible sur un réseau), la trace est identique.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 4 : `alice → shoot({"angle":2,"power":9,"kind":1})` | réussite | `true` | `false` |
| 4 : `alice → shoot({"angle":2,"power":9,"kind":1})` | erreur | `(rien)` | `"OutOfGas"` |
| 4 : `alice → shoot({"angle":2,"power":9,"kind":1})` | valeur renvoyée | `"4"` | `(rien)` |
| 4 : `alice → shoot({"angle":2,"power":9,"kind":1})` | événements | `[]` | `(rien)` |
| 5 : `alice → shoot({"angle":4,"power":9,"kind":0})` | réussite | `true` | `false` |
| 5 : `alice → shoot({"angle":4,"power":9,"kind":0})` | erreur | `(rien)` | `"OutOfGas"` |
| 5 : `alice → shoot({"angle":4,"power":9,"kind":0})` | valeur renvoyée | `"4"` | `(rien)` |
| 5 : `alice → shoot({"angle":4,"power":9,"kind":0})` | événements | `[]` | `(rien)` |
| 6 : `alice → shoot({"angle":3,"power":9,"kind":1})` | réussite | `true` | `false` |
| 6 : `alice → shoot({"angle":3,"power":9,"kind":1})` | erreur | `(rien)` | `"OutOfGas"` |
| 6 : `alice → shoot({"angle":3,"power":9,"kind":1})` | valeur renvoyée | `"4"` | `(rien)` |
| 6 : `alice → shoot({"angle":3,"power":9,"kind":1})` | événements | `[]` | `(rien)` |

… et 265 autres écarts.

### `prelevement-tiers-signataire` — bloqué sur `ton`

Limite déclarée de l'interpréteur : les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario.

interpréteur TON : les jetons ne sont pas pris en charge (scénario avec `tokens`)

### `jetons` — DIFFÉRENT sur `icp`

Limite déclarée de l'interpréteur : sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | réussite | `true` | `false` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | erreur | `(rien)` | `"NotPorted"` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | valeur renvoyée | `"300"` | `(rien)` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | événements | `[]` | `(rien)` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | réussite | `true` | `false` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | erreur | `(rien)` | `"NotPorted"` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | valeur renvoyée | `"0"` | `(rien)` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | événements | `[]` | `(rien)` |

### `solde-jeton-tiers` — DIFFÉRENT sur `icp`

Limite déclarée de l'interpréteur : sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | réussite | `true` | `false` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | erreur | `(rien)` | `"NotPorted"` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | valeur renvoyée | `"300"` | `(rien)` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | événements | `[]` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | réussite | `true` | `false` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | erreur | `(rien)` | `"NotPorted"` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | valeur renvoyée | `"20"` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | événements | `[]` | `(rien)` |

### `solde-jeton-adresse-nulle` — DIFFÉRENT sur `icp`

Limite déclarée de l'interpréteur : sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | réussite | `true` | `false` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | erreur | `(rien)` | `"NotPorted"` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | valeur renvoyée | `"0"` | `(rien)` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | événements | `[]` | `(rien)` |

### `prelevement-tiers-signataire` — DIFFÉRENT sur `icp`

Limite déclarée de l'interpréteur : sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | réussite | `true` | `false` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | erreur | `(rien)` | `"NotPorted"` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | valeur renvoyée | `"0"` | `(rien)` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | événements | `[]` | `(rien)` |

### `jetons` — DIFFÉRENT sur `sui`

Limite déclarée de l'interpréteur : sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | réussite | `true` | `false` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | erreur | `(rien)` | `"NotPorted"` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | valeur renvoyée | `"300"` | `(rien)` |
| 2 : `alice → of({"token":"$TOK","who":"@alice"})` | événements | `[]` | `(rien)` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | réussite | `true` | `false` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | erreur | `(rien)` | `"NotPorted"` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | valeur renvoyée | `"0"` | `(rien)` |
| 11 : `carol → of({"token":"$TOK","who":"@carol"})` | événements | `[]` | `(rien)` |

### `solde-jeton-tiers` — DIFFÉRENT sur `sui`

Limite déclarée de l'interpréteur : sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | réussite | `true` | `false` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | erreur | `(rien)` | `"NotPorted"` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | valeur renvoyée | `"300"` | `(rien)` |
| 1 : `carol → of({"token":"$TOK","who":"@alice"})` | événements | `[]` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | réussite | `true` | `false` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | erreur | `(rien)` | `"NotPorted"` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | valeur renvoyée | `"20"` | `(rien)` |
| 2 : `carol → of({"token":"$TOK","who":"@bob"})` | événements | `[]` | `(rien)` |

### `solde-jeton-adresse-nulle` — DIFFÉRENT sur `sui`

Limite déclarée de l'interpréteur : sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | réussite | `true` | `false` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | erreur | `(rien)` | `"NotPorted"` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | valeur renvoyée | `"0"` | `(rien)` |
| 0 : `carol → of({"token":"$TOK","who":"@0"})` | événements | `[]` | `(rien)` |

### `prelevement-tiers-signataire` — DIFFÉRENT sur `sui`

Limite déclarée de l'interpréteur : sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte

| Étape | Quoi | Référence | Interpréteur |
|---|---|---|---|
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | réussite | `true` | `false` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | erreur | `(rien)` | `"NotPorted"` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | valeur renvoyée | `"0"` | `(rien)` |
| 1 : `carol → of({"token":"$TOK","who":"@carol"})` | événements | `[]` | `(rien)` |

## Couverture du format

L'univers est lu dans les définitions de types de `src/ir.ts` : 100 constructions. Le corpus en exerce **96** (96.0 %) ; 4 ne le sont par aucun cas. Une construction est dite exercée quand elle figure dans du code que le scénario d'un cas atteint (point d'entrée appelé, sous-programmes, programme voisin) et que le compilateur accepte.

| Catégorie | Exercées | Total | Non couvertes |
|---|---:|---:|---|
| Instructions (`stmt`) | 13 | 14 | `opaque` |
| Affectations composées (`assign`) | 4 | 4 |  |
| Expressions (`expr`) | 24 | 25 | `opaque` |
| Opérateurs binaires (`bin`) | 19 | 19 |  |
| Opérateurs unaires (`un`) | 3 | 3 |  |
| Fonctions intégrées (`call`) | 9 | 9 |  |
| Solde, par actif (`balance`) | 2 | 2 |  |
| Décimales, par actif (`decimals`) | 1 | 2 | `fungible` |
| Transferts, par actif (`transfer`) | 2 | 2 |  |
| Origine d'un transfert (`from`) | 2 | 2 |  |
| Destination d'un transfert (`to`) | 2 | 2 |  |
| Formes d'état (`layout`) | 3 | 3 |  |
| Types déclarés (`typedef`) | 2 | 2 |  |
| Types de valeurs (`type`) | 10 | 11 | `opaque` |

### Constructions non couvertes

| Construction | Raison | Message du compilateur |
|---|---|---|
| `stmt:opaque` | Un élément `opaque` est ce que le lecteur n'a pas su traduire : il n'a pas de comportement à comparer. Le compilateur bloque le point d'entrée et tous les interpréteurs le refusent avec `NotPorted`. Le refus est comparé dans : `sequestre`, `commission`. | « élément non traduit par le lecteur » |
| `expr:opaque` | Même raison que l'instruction `opaque` : rien à exécuter, seul le refus (`NotPorted`) est comparé. Le refus est comparé dans : `formes`. | « élément non traduit par le lecteur » |
| `decimals:fungible` | Les décimales d'un jeton sont une information de la chaîne, que le format de scénario ne fixe pas : la machine de référence répond 0, le jeton d'essai EVM 18, celui de Casper 9, et l'interpréteur Cardano n'a pas l'information (`UnknownAddress`). Il n'y a pas de trace commune à comparer. Les décimales de la monnaie native (18 partout) sont exercées. |  |
| `type:opaque` | Type source non traduit : le compilateur bloque tout point d'entrée qui l'emploie. La machine de référence, elle, exécuterait le corps : les traces ne seraient pas comparables. | « type opaque : pas un mot de 256 bits » |

### Où chaque construction est exercée

| Construction | Cas |
|---|---|
| `stmt:let` | `sequestre`, `commission`, `appel-entre-programmes`, `recursion`, `textes`, `signataires`, `sous-programmes`, `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `stmt:assign` | `appel-entre-programmes`, `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `calculs`, `jetons`, `solde-jeton-tiers`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `stmt:require` | `sequestre`, `commission`, `appel-entre-programmes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `jetons`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `stmt:revert` | `calculs`, `structs-locales` |
| `stmt:emit` | `sequestre`, `commission`, `appel-entre-programmes`, `textes`, `calculs`, `jetons`, `solde-jeton-tiers`, `formes`, `structs-locales`, `octets` |
| `stmt:transfer` | `sequestre`, `commission`, `appel-entre-programmes`, `jetons`, `solde-jeton-tiers`, `breche`, `prelevement-tiers-signataire` |
| `stmt:create` | `sequestre`, `commission`, `structs-locales`, `octets` |
| `stmt:delete` | `sequestre`, `commission`, `octets` |
| `stmt:if` | `signataires`, `sous-programmes`, `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `stmt:while` | `signataires`, `sous-programmes`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `stmt:return` | `appel-entre-programmes`, `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `calculs`, `jetons`, `solde-jeton-tiers`, `solde-jeton-adresse-nulle`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `prelevement-tiers-signataire`, `structs-locales`, `octets` |
| `stmt:icall` | `sous-programmes`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `stmt:note` | `calculs` |
| `assign:+=` | `calculs`, `jetons`, `solde-jeton-tiers`, `formes`, `structs-locales` |
| `assign:-=` | `calculs`, `jetons` |
| `assign:*=` | `calculs` |
| `assign:/=` | `calculs` |
| `expr:lit` | `appel-entre-programmes`, `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `calculs`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `expr:var` | `sequestre`, `commission`, `appel-entre-programmes`, `recursion`, `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `calculs`, `jetons`, `solde-jeton-tiers`, `solde-jeton-adresse-nulle`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `prelevement-tiers-signataire`, `structs-locales`, `octets` |
| `expr:const` | `calculs`, `structs-locales`, `octets` |
| `expr:caller` | `sequestre`, `commission`, `appel-entre-programmes`, `signature-usage-unique`, `jetons`, `solde-jeton-tiers`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `prelevement-tiers-signataire`, `structs-locales`, `octets` |
| `expr:signed` | `signataires`, `sous-programmes` |
| `expr:self` | `appel-entre-programmes` |
| `expr:now` | `sequestre`, `commission`, `breche` |
| `expr:value` | `sequestre`, `commission`, `jetons`, `breche` |
| `expr:record` | `sequestre`, `commission`, `structs-locales`, `octets` |
| `expr:exists` | `sequestre`, `commission` |
| `expr:mapGet` | `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `jetons`, `solde-jeton-tiers`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `expr:stateVal` | `appel-entre-programmes`, `textes`, `calculs`, `jetons`, `formes`, `structs-locales`, `octets` |
| `expr:field` | `sequestre`, `commission`, `formes`, `structs-locales`, `octets` |
| `expr:index` | `signataires`, `sous-programmes` |
| `expr:key` | `sequestre`, `commission`, `formes`, `structs-locales`, `octets` |
| `expr:keyAddr` | `formes` |
| `expr:bin` | `sequestre`, `commission`, `appel-entre-programmes`, `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `calculs`, `jetons`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `expr:un` | `calculs`, `formes` |
| `expr:cast` | `calculs` |
| `expr:cond` | `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `expr:call` | `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `calculs`, `jetons`, `solde-jeton-tiers`, `solde-jeton-adresse-nulle`, `breche`, `prelevement-tiers-signataire`, `octets` |
| `expr:struct` | `formes`, `structs-locales`, `octets` |
| `expr:xcall` | `appel-entre-programmes`, `recursion` |
| `expr:icall` | `sous-programmes`, `breche`, `structs-locales`, `octets` |
| `bin:+` | `signataires`, `sous-programmes`, `signature-usage-unique`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `bin:-` | `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `bin:*` | `appel-entre-programmes`, `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `bin:/` | `calculs`, `rempart-trois-styles`, `rempart-dix-niveaux` |
| `bin:%` | `calculs`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `bin:**` | `calculs` |
| `bin:==` | `textes`, `signataires`, `signature-usage-unique`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `bin:!=` | `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `bin:<` | `signataires`, `sous-programmes`, `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales` |
| `bin:<=` | `appel-entre-programmes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux` |
| `bin:>` | `sous-programmes`, `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `bin:>=` | `sequestre`, `commission`, `signataires`, `sous-programmes`, `jetons`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `bin:&&` | `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `octets` |
| `bin:\|\|` | `calculs`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux` |
| `bin:&` | `calculs` |
| `bin:\|` | `calculs` |
| `bin:^` | `calculs` |
| `bin:<<` | `calculs` |
| `bin:>>` | `calculs` |
| `un:!` | `calculs` |
| `un:-` | `calculs`, `formes` |
| `un:~` | `calculs` |
| `call:min` | `calculs` |
| `call:max` | `calculs` |
| `call:len` | `textes`, `signataires`, `sous-programmes`, `octets` |
| `call:balance` | `jetons`, `solde-jeton-tiers`, `solde-jeton-adresse-nulle`, `prelevement-tiers-signataire` |
| `call:decimals` | `jetons` |
| `call:concat` | `textes` |
| `call:text` | `textes` |
| `call:hash` | `signature-usage-unique`, `breche` |
| `call:ots_verify` | `signature-usage-unique` |
| `balance:native` | `jetons` |
| `balance:fungible` | `jetons`, `solde-jeton-tiers`, `solde-jeton-adresse-nulle`, `prelevement-tiers-signataire` |
| `decimals:native` | `jetons` |
| `transfer:native` | `sequestre`, `commission`, `appel-entre-programmes`, `jetons`, `breche` |
| `transfer:fungible` | `jetons`, `solde-jeton-tiers`, `prelevement-tiers-signataire` |
| `from:contract` | `sequestre`, `commission`, `appel-entre-programmes`, `jetons`, `breche` |
| `from:address` | `jetons`, `solde-jeton-tiers`, `prelevement-tiers-signataire` |
| `to:contract` | `jetons`, `solde-jeton-tiers` |
| `to:address` | `sequestre`, `commission`, `appel-entre-programmes`, `jetons`, `breche`, `prelevement-tiers-signataire` |
| `layout:value` | `appel-entre-programmes`, `textes`, `calculs`, `jetons`, `formes`, `structs-locales`, `octets` |
| `layout:map` | `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `jetons`, `solde-jeton-tiers`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `structs-locales`, `octets` |
| `layout:records` | `sequestre`, `commission`, `structs-locales`, `octets` |
| `typedef:struct` | `sequestre`, `commission`, `formes`, `structs-locales`, `octets` |
| `typedef:enum` | `formes`, `structs-locales` |
| `type:uint` | `sequestre`, `commission`, `appel-entre-programmes`, `textes`, `signataires`, `sous-programmes`, `signature-usage-unique`, `calculs`, `jetons`, `solde-jeton-tiers`, `solde-jeton-adresse-nulle`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `prelevement-tiers-signataire`, `structs-locales`, `octets` |
| `type:int` | `calculs`, `formes`, `structs-locales` |
| `type:bool` | `textes`, `signataires`, `calculs`, `formes`, `breche`, `structs-locales`, `octets` |
| `type:address` | `sequestre`, `commission`, `appel-entre-programmes`, `recursion`, `signataires`, `sous-programmes`, `signature-usage-unique`, `jetons`, `solde-jeton-tiers`, `solde-jeton-adresse-nulle`, `formes`, `breche`, `rempart-trois-styles`, `rempart-dix-niveaux`, `prelevement-tiers-signataire`, `structs-locales`, `octets` |
| `type:bytes32` | `sequestre`, `commission`, `signature-usage-unique`, `breche` |
| `type:fbytes` | `formes` |
| `type:bytes` | `octets` |
| `type:string` | `textes`, `structs-locales` |
| `type:array` | `signataires`, `sous-programmes`, `signature-usage-unique` |
| `type:named` | `sequestre`, `commission`, `formes`, `structs-locales`, `octets` |

## Rejouer

```
node src/conformance.ts                      # EVM en mémoire (toutes les chaînes de la famille)
node src/conformance.ts --hosts evm          # un seul interpréteur
PIVOT_CARGO=1 node src/conformance.ts --hosts casper --save casper.json
PIVOT_SOLANA=1 PIVOT_SBF_ARCH=v3 node src/conformance.ts --hosts solana --save solana.json
PIVOT_AIKEN=1 PIVOT_AIKEN_BIN=…/aiken node src/conformance.ts --hosts cardano --save cardano.json
node src/conformance.ts --load evm.json,casper.json,solana.json,cardano.json --write
node --test --test-force-exit test/conformance.test.ts
```
