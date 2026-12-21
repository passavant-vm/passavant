> Passavant — document technique d'origine du format pivot (en français). Dans cet extrait, certains renvois visent des éléments
> **non inclus** : les dépôts lecteurs voisins (`05-solana-to-evm-porter`, `08-evm-reader`, `10`…`18-*-reader`), et les
> démonstrations de jeux. Les commandes `node src/cli.ts …`, `src/vm.ts`, les interpréteurs et `npm run conformance` fonctionnent ici.

# Format pivot (`pivot` 0.1)

Description neutre d'un smart contract, commune à tous les outils de portage (Solana, Casper, XRPL, EVM).

Sans pivot, porter « dans tous les sens » entre N chaînes demande N×(N−1) outils. Avec lui, il suffit d'**un lecteur par chaîne source** et d'**un générateur par chaîne cible** :

```
Anchor (Solana) ─┐                ┌─► Solidity (EVM)        ✅ disponible
Odra (Casper)   ─┼─► pivot JSON ──┼─► Odra (Casper)         ✅ disponible
XRPL natif      ─┤                ├─► Anchor (Solana)       ✅ disponible
Solidity (EVM)  ─┘                └─► Hook Xahau (XRPL)     ✅ disponible
```

## Principes

1. **Ne jamais deviner.** Tout ce qu'un lecteur ne comprend pas devient un élément `opaque` (texte d'origine + raison). Le générateur en fait un `TODO`, et la fonction concernée fait `revert NotPorted("…")`. Une logique incomplète ne peut donc pas être déployée par mégarde.
2. **Des enregistrements, pas des comptes.** Comptes PDA Solana, objets XRPL et dictionnaires Casper deviennent des **records** : des structs indexés par une clé, qui ont une existence (`create`, `delete`, `exists`). Les clés sont produites par des **fonctions de clé** (`keyFns`) : une suite ordonnée de littéraux et de paramètres, hachée par la cible (`keccak256(abi.encode(...))` sur EVM).
3. **Des actifs explicites.** `transfer` distingue la monnaie native (`native`) d'un jeton fongible (`fungible`, adresse du jeton), avec une source et une destination (`contract` ou une adresse).
4. **Du JSON pur.** Un module se sérialise tel quel, se versionne, se compare et s'échange entre outils écrits dans n'importe quel langage.
5. **Validé avant usage.** `validate()` vérifie la cohérence : noms, types, variables en portée, états, clés, erreurs, events et nombre d'arguments.

## Contenu d'un module (`src/ir.ts`)

| Champ | Contenu |
|---|---|
| `pivot`, `name`, `source` | version du format, nom snake_case, chaîne/framework/fichiers/licence d'origine |
| `types` | structs et enums (`role: "token-account"` pour les soldes de jetons modélisés) |
| `state` | variables d'état : `value`, `map` (clé → valeur) ou `records` (clé → struct avec existence) |
| `keyFns` | fonctions de dérivation de clés (seeds PDA, identifiants d'objets…) |
| `events`, `errors`, `consts` | déclarations |
| `entrypoints` | fonctions publiques : paramètres, `payable`, `view`, retours, corps |
| `notes`, `warnings` | informations pour le rapport de portage |

Types : `uint`/`int` (bits), `bool`, `address`, `bytes32`, `fbytes` (1–31 octets), `bytes`, `string`, `array`, `named`, `opaque`.

Instructions : `let`, `assign` (avec opérateur et erreur de débordement), `require`, `revert`, `emit`, `transfer`, `create`, `delete`, `if`, `return`, `opaque`, `note`.

Expressions : littéraux, variables, constantes, `caller`, `self`, `now`, `value`, accès aux records/maps/états, champs, index, clés, opérations, conversions, conditions, `min`/`max`/`len`/`balance`/`decimals`, structs, `opaque`.

## Utilisation

```bash
# 1. Produire un pivot (lecteurs : 05 Solana, 06 Casper, 07 XRPL, 08 Solidity)
node ../05-solana-to-evm-porter/src/cli.ts pivot chemin/programme -o prog.pivot.json

# 2. Valider
node src/cli.ts validate prog.pivot.json

# 3. Générer une cible
node src/cli.ts gen evm prog.pivot.json -o Prog.sol --contract-name ProgProgram

# 4. Ou générer un projet Casper (Odra/Rust) : -o est un dossier
node src/cli.ts gen casper prog.pivot.json -o prog-casper

# 5. Ou un projet Solana (Anchor), ou un Hook Xahau (famille XRPL)
node src/cli.ts gen solana prog.pivot.json -o prog-solana
node src/cli.ts gen xrpl prog.pivot.json -o prog-xrpl
```

Une cible pas encore disponible renvoie le code de sortie 2.

## Écrire un lecteur (nouvelle chaîne source)

1. Construire un `PivotModule` (types de `src/ir.ts`). Pour du Rust (Anchor, Odra…), réutiliser l'analyseur `src/rust-ast.ts` (`parseBody`, `parseExpr`) et `Lowerer` de `src/lower.ts`. Les particularités de la chaîne passent par des `Hooks` : `expr`, `stmt`, `error` (résolution des erreurs) et `type` (types Rust → pivot).
2. Lever `Unsupported` (ou produire `opaque`) dès qu'une construction n'a pas d'équivalent sûr.
3. Appeler `validate(module)`, qui doit renvoyer `[]`.
4. Référence complète : `../05-solana-to-evm-porter/src/to-pivot.ts`.

## Écrire un générateur (nouvelle chaîne cible)

Partir de `src/gen-solidity.ts` :

- parcourir les déclarations ;
- traduire chaque instruction ;
- transformer tout `opaque` en TODO bloquant ;
- compiler le résultat dans les tests.

Ne pas modifier le format pour une seule cible. Une extension du format se discute, puis entraîne un incrément de `PIVOT_VERSION`.

## Machine de référence et scénarios (`src/vm.ts`, `src/scenario.ts`)

`src/vm.ts` exécute un module pivot en mémoire. C'est la **définition** du comportement d'un contrat pivot : un générateur est correct si son code, exécuté sur sa chaîne, donne la même trace que cette machine. Elle tranche les points que les chaînes traitent différemment :

- un appel est atomique (échec = rien n'est modifié) ;
- `+ - * **` hors des bornes du type → `ArithmeticOverflow` ; division par zéro → `DivisionByZero` ; `cast` d'entier replié en complément à deux ;
- élément de `map` jamais écrit → valeur nulle ; enregistrement absent lu ou modifié → `RecordMissing` ;
- le montant natif joint passe de l'appelant au contrat avant le corps ; fonds insuffisants → `InsufficientBalance`, point d'entrée non payable → `NotPayable` ;
- débiter un tiers en jetons exige son accord (`signers`), sinon `MissingAuthorization` ;
- un point d'entrée qui contient un élément `opaque` → `NotPorted`.

Un **scénario** (JSON) décrit des comptes, des jetons et une suite d'étapes (appels, lectures d'état) avec des noms symboliques (`"@alice"`, `"$TOK"`, `{ "key": ["escrow", "@alice", 7] }`). Il est joué sur la machine de référence puis sur une chaîne ; les traces (réussite, erreur, valeur renvoyée, événements, lectures, soldes après chaque étape) sont comparées.

```
pivot run x.pivot.json scenario.json          # trace de la machine de référence
pivot run x.pivot.json scenario.json --evm    # + même scénario sur une EVM locale, et comparaison
```

Chaîne branchée aujourd'hui : **EVM seulement** (`src/run-evm.ts` : Solidity généré → solc → `@ethereumjs/vm`, vraies transactions signées, jetons ERC-20 de test). Casper, Solana, XRPL et Cardano ne sont pas encore comparés à la machine de référence.

Résultats (traces identiques, 0 différence) : séquestre natif (11 étapes), Solidity Counter (13), TimeLock (12), TokenVault (24), Solana vault → EVM (16), Casper odra-tlw → EVM (13). Sur EVM, lire ou modifier un enregistrement absent s'arrête avec `RecordMissing`, comme la machine de référence.

## Interpréteur en chaîne (`contracts/PivotHost.sol`, `src/bytecode.ts`)

Deuxième façon d'exécuter un pivot : au lieu de le **traduire** dans le langage de la chaîne, on le **compile** en un petit programme (machine à pile, mots de 256 bits) qu'un contrat interpréteur exécute tel quel. Le même programme pourra tourner sur toute chaîne qui a son interpréteur. **Il existe quatre interpréteurs : EVM (`contracts/PivotHost.sol`, et sa variante `PivotHostStorage.sol` pour Polkadot), Casper (`casper-host/`, Odra), Solana (`solana-host/`) et Cardano (`cardano-host/`, Aiken). Ils ne sont exécutés que sur cet ordinateur (machines de test, et un nœud local pour Polkadot) ; rien n'est déployé sur un réseau, rien n'est audité.**

```
pivot compile x.pivot.json -o programme.json     # programme + table des points d'entrée, événements, erreurs
pivot run x.pivot.json scenario.json --host      # joué par l'interpréteur EVM, comparé à la machine de référence
pivot run x.pivot.json scenario.json --casper-host   # idem sur l'interpréteur Casper (demande Rust ; long la première fois)
pivot run x.pivot.json scenario.json --solana-host   # idem sur l'interpréteur Solana (demande cargo-build-sbf)
```

- `host.deploy(programme)` dépose un programme (immuable) et renvoie son identifiant ; `host.call(id, entrée, arguments)` l'exécute ; `host.peek(…)` lit son état gratuitement.
- **Cloisonnement** : tous les programmes partagent le contrat hôte. Chacun a son espace de stockage et sa comptabilité (natif et jetons) et ne dépense que ce qu'il détient. Un programme ne peut prélever des jetons que chez l'appelant de la transaction, jamais chez un tiers qui aurait approuvé l'hôte.
- **Commission par appel** : `fee` (monnaie native), réglée par l'exploitant, plafonnée par `MAX_FEE`, perçue seulement sur les appels réussis, retirée par `withdrawFees`. Elle vaut 0 par défaut dans les tests de comparaison.
- **Types** : seuls les types d'un mot (entiers, booléens, adresses, octets fixes, enums) et les structs qui en sont faites. Le texte a sa propre représentation (voir « Texte »). Octets dynamiques, tableaux, lecture d'une struct entière → point d'entrée bloqué (`NotPorted`).

Résultats (`test/host.test.ts` et suites des lecteurs) : traces identiques à la machine de référence sur les six contrats — séquestre (programme de 222 octets), Counter (383), TimeLock (275), TokenVault (885), Solana vault (1106), Casper odra-tlw (362). Coût mesuré : 57 000 à 118 000 gaz par appel en moyenne selon le contrat ; la comparaison avec le Solidity traduit n'a pas été mesurée.

### Famille EVM : Avalanche, Polygon, BNB Chain, XRPL EVM, Rootstock, Hedera, Telcoin, Tron

Ces chaînes exécutent le même contrat `PivotHost.sol`, sans une ligne de différence. Ce qui est vérifié (`EVM_CHAINS` dans `src/run-evm.ts`, `pivot run … --host --chain avalanche`) : le contrat, compilé sans aucune instruction postérieure à « paris », donne des traces identiques à la machine de référence sur les six contrats sous l'identifiant de chaque chaîne (Avalanche C-Chain 43114, Polygon PoS 137, XRPL EVM Sidechain 1440000, Rootstock 30, BNB Smart Chain 56, Hedera 295, Telcoin Network Adiri 2017). Le contrat déployé pèse environ 9 200 octets, pour une limite de 24 576 sur ces chaînes. Le gaz mesuré est le même partout (0,2 % de plus qu'en « cancun »).

Ce qui n'est PAS vérifié : la machine locale applique les règles d'Ethereum avec un autre identifiant de chaîne. Les particularités réelles de chaque réseau (prix et plafonds de gaz, précompilés, règles propres à Rootstock) ne sont pas simulées ; seul un déploiement sur leur réseau de test le confirmerait. Tron n'est pas couvert : sa machine ressemble à l'EVM mais demande son propre compilateur et son propre nœud. Ondo et Morpho ne sont pas des chaînes mais des protocoles déployés sur Ethereum : ils relèvent de l'interpréteur EVM.

Tron (`tron` dans `EVM_CHAINS`) est rejoué de la même façon : le même binaire « paris » sous les règles Ethereum locales. Ni le compilateur de Tron, ni son énergie, ni ses adresses (préfixe 0x41, base58) ne sont essayés.

### Limites déclarées par chaîne (`src/limits.ts`)

Chaque chaîne a ses plafonds : taille d'une transaction, budget de calcul, forme des adresses, ce qu'un appel peut porter. Ils étaient éparpillés dans les clients et les pilotes, et ne se découvraient qu'à l'exécution. `CHAIN_LIMITS` les **déclare**, chaîne par chaîne, avec l'origine de chaque chiffre (`protocole`, `outil` : la marge que prennent les clients de ce dépôt, `mesuré`) et, en toutes lettres, ce qui n'est PAS déclaré faute d'avoir été vérifié (le plafond de gaz d'un bloc EVM, la taille d'une transaction Cardano, tout ce qui concerne Casper et Polkadot).

- `checkLimits(module, chaîne)` contrôle un programme **avant** tout dépôt : par point d'entrée, les octets d'arguments, ce qui passe tel quel, ce qui demande un dépôt des arguments par morceaux (`morceaux` : Solana, quand l'appel ne tient pas dans un paquet), ce qui est refusé (`refusé` : bloqué par le compilateur, ou construction que la chaîne ne sait pas faire — une signature à usage unique sur un Hook Xahau). `checkEverywhere(module)` le fait pour toutes les chaînes.
- `headroom(chaîne, coûts)` : après exécution, la part du budget de calcul consommée par l'appel le plus cher (unités de calcul Solana, mémoire et temps Cardano) ; rien si la chaîne ne déclare pas de budget.

Ce contrôle est statique : un point d'entrée « sans remarque » peut encore dépasser le budget à l'exécution, d'où `headroom`. Essais : `test/limits.test.ts` (dont : ce que le contrôle refuse sur un Hook est bien ce que le générateur de Hooks bloque).

### Constructions dépliées par le compilateur

Deux constructions que le compilateur refusait sont maintenant traduites en instructions existantes — aucun interpréteur n'a changé :

- **copie d'une struct entière** d'un emplacement de l'état vers un autre de même type (table → table, table → valeur, champ struct → valeur…), dépliée champ par champ, structs imbriquées comprises ;
- **puissance d'un entier signé** (exposant non signé), dépliée en exponentiation rapide avec les multiplications signées et leur contrôle de dépassement.

`test/language.test.ts` : même trace que la machine de référence sur les interpréteurs EVM, Casper, Solana et Cardano (bornes exactes des entiers signés comprises). Depuis le 2026-12-07, toujours sans toucher aux interpréteurs : **struct en variable locale** (un local par champ scalaire, structs imbriquées comprises), copies entières dans tous les sens, struct en paramètre ou en retour d'un sous-programme, égalité de structs ; **`bytes`** portés comme le texte de leur écriture hexadécimale (511 octets au plus, `len` compris). Une struct d'un seul mot entier passe aussi en paramètre ou en retour d'un point d'entrée. Deux cas du corpus (`structs-locales`, `octets`) les font rejouer par tous les interpréteurs. Restent refusés, avec leur raison : struct de plusieurs mots en paramètre ou en retour d'un point d'entrée (chaque pilote devrait la décoder), indexation d'octets, tableaux en état, affectation à un élément de liste, solde natif d'un tiers, exposant signé, et le hachage d'une adresse (elle n'a pas la même forme d'une chaîne à l'autre).

### Conformité : un corpus, tous les interpréteurs (`test/corpus.ts`, `src/conformance.ts`, `CONFORMANCE.md`)

Ce que chaque interpréteur doit réussir est une seule liste : `CORPUS` (16 cas : séquestre, commission, appels entre programmes, récursion bornée, textes, signataires et listes, sous-programmes, signature à usage unique, calculs aux bornes, jetons, formes d'état, et les jeux Brèche et Rempart). `npm run conformance` rejoue chaque cas sur chaque interpréteur activé, compare sa trace à celle de la machine de référence et, avec `--write`, écrit `CONFORMANCE.md` : la matrice cas × interpréteur, la couverture des constructions du format (lue dans `src/ir.ts`), ce qu'aucun cas n'exerce et pourquoi. Un interpréteur non activé est dit « non joué », jamais « conforme ».

« Prouvée » veut dire ici : **rejouée et comparée**, étape par étape, sur ce corpus — pas une preuve formelle. Trois garde-fous dans `test/conformance.test.ts` : une construction du format sans cas d'essai fait échouer l'essai ; un écart doit être déclaré dans le cas (`hostLimits`, avec sa raison) et l'essai échoue aussi s'il disparaît ; un écart de la référence elle-même est gardé à part (`KNOWN_GAPS`).

### Interpréteurs CosmWasm, Stellar/Soroban, NEAR, TON

Quatre familles de plus exécutent le même code d'octets :

| Famille | Dossier | Essayé dans | Activer |
|---|---|---|---|
| CosmWasm (chaînes Cosmos) | `cosmwasm-host/` (Rust) | cw-multi-test, en Rust natif ; binaire wasm seulement validé | `PIVOT_COSMWASM=1` |
| Stellar / Soroban | `soroban-host/` (Rust) | machine du SDK, en natif et en wasm compté contre les limites du réseau principal | `PIVOT_SOROBAN=1` (`PIVOT_SOROBAN_WASM=1 PIVOT_SOROBAN_TOOLCHAIN=nightly-2026-01-01`) |
| NEAR | `near-host/` (Rust) | machine wasm de nearcore, avec un banc qui joue la chaîne | `PIVOT_NEAR=1` (`PIVOT_NEAR_WASM=1`) |
| TON | `ton-host/` (FunC, `npm install --ignore-scripts` dans le dossier) | bac à sable `@ton/sandbox` | `PIVOT_TON=1` |

Aucun n'a tourné sur un vrai nœud ni sur un réseau. Écarts avec la référence, tous déclarés dans le corpus et dans `src/limits.ts` :

- **adresses** : sur ces quatre chaînes une adresse ne tient pas dans un mot ; la machine porte son empreinte et l'interpréteur garde la table empreinte → adresse. Une adresse jamais vue (l'adresse nulle) répond `UnknownAddress` ;
- **NEAR** : le solde en jetons d'un compte tiers est une lecture asynchrone → `NotPorted` ; les paiements sortants partent après l'appel ;
- **TON** : pas de jetons ; 1 000 000 de gaz par transaction, soit une centaine de tours de petite boucle — Rempart et les puissances à exposant de 64 bits s'arrêtent sur `OutOfGas` ;
- **Soroban** : le binaire wasm essayé n'est pas passé par l'outil officiel de Stellar (non installé) : bon pour l'essai, pas pour un dépôt ;
- **cosignataires** : chaque chaîne a son mécanisme (secp256k1 sur CosmWasm, autorisation native sur Soroban, ed25519 de comptes implicites sur NEAR, message d'approbation préalable sur TON).

### Interpréteurs Internet Computer, StarkNet, Aptos, Sui

| Famille | Dossier | Essayé dans | Activer |
|---|---|---|---|
| Internet Computer | `icp-host/` (Rust) | PocketIC (`~/.cache/pivot-tools/pocketic`) | `PIVOT_ICP=1` |
| StarkNet | `starknet-host/` (Cairo) | machine de test de Cairo (`scarb cairo-test`) ; pas sous snforge, auquel il manque un binaire ici | `PIVOT_STARKNET=1` |
| Aptos | `aptos-host/` (Move) | `aptos move test` et la chaîne simulée de l'outil (`aptos move sim`) | `PIVOT_APTOS=1` |
| Sui | `sui-host/` (Sui Move) | `sui move test`, configuration sans clé dans un dossier temporaire | `PIVOT_SUI=1` |

Aucun n'a tourné sur un nœud ni sur un réseau. StarkNet et Aptos rendent tous les cas du corpus à l'identique ; ICP et Sui tous sauf 4, les 4 autres sur une seule limite déclarée (le solde en jetons d'un compte n'est pas lisible de façon synchrone depuis un contrat). Les outils sont dans `~/.cache/pivot-tools` (`scarb`, `snfoundry`, `pocketic`, `aptos`, `sui`) ; `~/.aptos` et `~/.sui` ne sont jamais lus.

**Algorand** (`algorand-host/`, TEAL écrit à la main, `PIVOT_ALGORAND=1`) : une seule application interprète le code d'octets ; un appel est un groupe atomique, le budget de 700 opérations par appel est rallongé par des appels internes (175 700 mesuré, 189 000 au plus). Tous les cas du corpus sont identiques à la référence, sur un nœud `algod` privé en mode développeur (go-algorand 5.1.1 dans `~/.cache/pivot-tools/algorand`, lié à 127.0.0.1, arrêté et effacé après chaque essai). `npm install --ignore-scripts` dans le dossier.

**Tezos** (`tezos-host/`, CameLIGO, `PIVOT_TEZOS=1`) : tous les cas du corpus sont identiques à la référence dans `octez-client --mode mockup` (octez-client 26.0, protocole PtUSHuai, outils dans `~/.cache/pivot-tools/tezos`, sans nœud ni réseau). Jetons FA2 ; le solde en jetons d'un compte tiers passe par la vue `get_balance` du jeton, `NotPorted` s'il ne l'expose pas. Les décimales d'un jeton répondent `NotPorted`.

Non faite : Midnight. Stacks : Clarity n'a ni boucle ni récursion, un interpréteur général n'y est pas possible.

### Cloisonnement entre programmes (`test/isolation.test.ts`)

Un interpréteur accepte n'importe quel code d'octets, et le dépôt est ouvert à tous : le compilateur n'est donc pas une barrière. Les opcodes d'état (0x23 à 0x27) prennent leur emplacement sur la pile ; jusqu'au 2026-12-07 cet emplacement servait de clé telle quelle, et un programme écrit à la main pouvait écrire dans l'état d'un autre programme (prouvé sur EVM, Casper, CosmWasm, Soroban, NEAR, ICP, TON, Aptos, Tezos). Chaque interpréteur range maintenant l'état par (programme, emplacement), et ses propres comptes (soldes, jetons, textes, frais) hors de portée de tout emplacement fourni par un programme. Cardano n'était pas concerné (un état par programme), StarkNet et Solana non plus pour l'état — mais sur Solana le compte de jetons d'un programme était dans sa table d'état, donc falsifiable par lui-même : il est maintenant dans une table à part, et le compte `authority` passé à un appel est vérifié (sans quoi un dépôt fictif était crédité).

L'essai joue l'attaque sur chaque interpréteur : le crochet `HOSTILE` de `src/bytecode.ts` (essais seulement) retouche le code compilé d'un module pour y mettre une écriture à un emplacement choisi. `npm run test:isolation`, avec les drapeaux des interpréteurs voulus.

À savoir avant tout dépôt réel : la clé de stockage a changé partout (un état déjà déposé serait illisible — rien ne l'est) ; sur Solana l'initialisation peut être devancée (déposer et initialiser dans la même transaction) ; sur plusieurs chaînes l'autorisation de prélèvement de jetons est donnée à l'interpréteur, pas à un programme précis.

### Polkadot (PolkaVM, `contracts/PivotHostStorage.sol`, `src/run-rpc.ts`)

Polkadot exécute des contrats Solidity compilés pour sa propre machine (PolkaVM) par le compilateur `resolc`. Cette machine n'a ni `EXTCODECOPY` ni création de contrat à code arbitraire : l'interpréteur est donc découpé en une base commune (`PivotHostBase.sol`) et deux variantes qui ne diffèrent que par l'endroit où sont rangés les octets des programmes — `PivotHost.sol` (dans le code d'un contrat, moins cher sur EVM) et `PivotHostStorage.sol` (dans le stockage, la seule possible sur Polkadot).

Contrairement aux autres chaînes, la vérification se fait sur un **vrai nœud** : `polkadot-omni-node` avec le runtime Asset Hub Westend en mode développement, et la passerelle `eth-rpc` (marche à suivre dans `RELAIS.md`). `pivot run … --polkadot-rpc http://127.0.0.1:8545`.

Résultats : traces identiques à la machine de référence sur le coffre à jetons Solidity (24 étapes), le vault Solana (16 étapes) et un séquestre en monnaie native (8 étapes). Interpréteur de 125 356 octets une fois compilé.

Ce qu'un vrai nœud impose, et que la comparaison prend en compte :
- on ne peut pas choisir l'heure : les scénarios avec date imposée (`at`) ne sont pas jouables ; la machine de référence est rejouée à l'heure réelle de chaque appel ;
- chaque transaction coûte du gaz : les soldes natifs des comptes ne sont pas comparés (ceux du contrat et des jetons le sont) ;
- les montants natifs doivent être des multiples de 10⁶ (Polkadot a 12 décimales, la passerelle en présente 18).

Non vérifié : le réseau public (Asset Hub de Polkadot, Kusama ou Westend), et les limites de taille ou de coût qui y sont en vigueur.

### Boucles, et un jeu comme programme d'essai

Le pivot a une instruction `while` (les `for` et `while` de Solidity sont lus ; `break`, `continue` et `do/while` restent bloqués). La machine de référence, le compilateur de programmes et donc **tous les interpréteurs** l'exécutent : une boucle n'est qu'un saut en arrière. La traduction vers Solidity l'écrit ; les traductions vers Odra, Anchor, XRPL et Aiken bloquent le point d'entrée concerné (`withoutLoops`). Sur une chaîne, c'est le gaz qui borne une boucle ; la machine de référence s'arrête à 100 000 tours.

`08-evm-reader/examples/GridDuel.sol` est un jeu à deux joueurs avec mise en monnaie native (grille 3×3, grille codée sur des bits, recherche des alignements par une boucle). Son programme pèse 1 162 octets. Scénario de 43 étapes (une partie gagnée, une nulle, une annulée, treize refus) : trace identique à la machine de référence sur l'interpréteur EVM (194 000 gaz par appel en moyenne), Solana (23 000 unités de calcul), Casper et Cardano. **Sur Cardano, le coup le plus cher consomme 86 % de ce que permet une transaction** : un jeu plus gros n'y tiendrait pas en un seul appel. Non joué sur le nœud Polkadot.

Ce jeu reste petit. Un jeu réel (objets en NFT, tableaux, appels entre contrats, hasard vérifiable) demande ce que le pivot n'a pas encore : tableaux et texte, appels à d'autres contrats, normes de jetons non fongibles.

### Texte, et OpenZeppelin comme programme d'essai

Un texte (`string`) de 31 octets UTF-8 au plus tient dans un mot : octets à gauche, longueur dans le dernier octet (`textWord` / `wordText`). 

Au-delà, et jusqu'à 1 024 octets, c'est un **texte long** : le mot est l'empreinte keccak du contenu, terminée par l'octet `0xFF` ; les octets sont rangés une seule fois dans l'état de l'interpréteur, à l'état réservé `TEXT_STATE` (255) : la longueur, puis les données par mots de 32 octets. Deux textes égaux ont donc le même mot, et l'égalité reste une comparaison de mots. Un littéral de plus de 1 024 octets bloque son point d'entrée ; un texte calculé qui dépasse fait échouer l'appel (`TextTooLong`).

- Opérations du pivot : `concat(a, b, …)`, `text(n)` (écriture décimale d'un entier non signé), `len(t)` (en octets), `==` / `!=`.
- Opcodes : `TLIT 0x71` (longueur sur 2 octets, puis les octets), `TCAT 0x72`, `TDEC 0x73`, `TLEN 0x74`.
- Arguments : un texte long suit les mots des arguments, sous la forme rang de l'argument (1 octet), longueur (2 octets), octets (`textBlob`) ; l'interpréteur le range et met son mot à la place de l'argument.
- Lecture hors chaîne : le lanceur relit les octets dans l'état (`peek(0, 255, true, mot, …)` sur EVM et Casper, compte d'état sur Solana, état affiché sur Cardano) puis `textFromWords`.
- Sur EVM et Casper le rangement est commun à tous les programmes de l'interpréteur ; sur Solana et Cardano il est propre à chaque programme (sur Solana, un texte long passé à un autre programme, ou rendu par lui, y est recopié).
- Le générateur Solidity écrit `string.concat`, `bytes(t).length`, une fonction `_decimal` et la comparaison par `keccak256`. Les générateurs Odra, Anchor, XRPL et Aiken ne traduisent pas ces opérations.

Le rangement d'un texte long coûte une écriture par mot de 32 octets la première fois (sur EVM, environ 22 000 gaz par mot) : à réserver aux textes utiles.

`08-evm-reader/examples/Coin.sol` est un jeton ERC-20 fait uniquement de code OpenZeppelin Contracts 5.6.1 (`ERC20` + `Ownable`, licence MIT) : 15 points d'entrée sur 15 exécutés, programme de 1 718 octets. Scénario de 26 étapes (émission, transferts, autorisations, destruction, changement de propriétaire, refus) : trace identique à la machine de référence sur l'interpréteur EVM (69 000 gaz par appel), Solana (6 700 unités de calcul), Casper et Cardano (36 % d'une transaction au plus).

Deux autres contrats faits uniquement de code OpenZeppelin, exécutés sur les interpréteurs EVM, Solana, Casper et Cardano avec la même trace :

- `RoleCoin.sol` (ERC-20 + `ERC20Burnable` + `ERC20Pausable` + `ERC20Capped` + `AccessControl`) : 23 points d'entrée sur 23, scénario de 44 étapes ;
- `Nft.sol` (ERC-721) : 13 sur 15, scénario de 41 étapes, `tokenURI` compris (préfixe de 49 octets + numéro du jeton). Restent bloqués les deux `safeTransferFrom` (appel au contrat destinataire avec `try/catch`).

**Juge indépendant.** `runOriginal` (src/run-evm.ts) compile et déploie le contrat Solidity d'ORIGINE et joue le même scénario : les sept exemples (Counter, TimeLock, TokenVault, GridDuel, Coin, RoleCoin, Nft) donnent la même trace que la machine de référence. Ce test a révélé une erreur de lecture (constante `bytes32` écrite `0x00`), corrigée. Il ne vaut que pour ce que les scénarios parcourent.

### Appels entre programmes

Un programme pivot peut appeler un point d'entrée d'un **autre programme déposé chez le même interpréteur** (`xcall` dans le pivot, opcode `0x70`). C'est ce que devient, à la lecture, un appel Solidity à un autre contrat (`feed.latest()`).

- **Adresse de programme** : chaque programme en a une. C'est ce qu'il voit comme `self`, ce qu'un programme appelé voit comme appelant, et ce qu'on vise pour l'appeler ou le payer. Sur EVM et Casper c'est un hachage (personne n'en a la clé) ; sur Solana c'est la clé de son compte d'état.
- **Règles**, identiques partout : pas de montant joint à l'appel ; un échec de l'appelé fait échouer tout l'appel ; profondeur bornée à 8 (`CallTooDeep`) ; un programme appelé ne peut jamais prélever chez le programme appelant ; payer une adresse de programme crédite ses comptes chez l'interpréteur.
- **Lien à la compilation** : l'appelant désigne le point d'entrée par son rang dans le programme visé ; `compileProgram(m, { links })` reçoit la liste des points d'entrée de ce programme. Sans lien, le point d'entrée appelant est bloqué.
- **Solana** : les comptes (code et état) du programme appelé doivent être fournis dans la transaction.

Vérifié : machine de référence, interpréteurs EVM, Casper et Solana, sur un test à deux programmes (valeur renvoyée, appelant vu par l'appelé, échec propagé, paiement d'un programme à l'autre, récursion bornée) et sur deux contrats Solidity (`Shop.sol` qui lit son prix dans `PriceFeed.sol`).

**Pas encore** : Cardano (un appel entre programmes y demande de dépenser deux sorties dans la même transaction ; les points d'entrée concernés y sont bloqués) ; appels à un contrat natif de la chaîne qui n'est pas un programme pivot ; `try/catch` ; montant joint ; les traductions vers un langage cible (le point d'entrée y est bloqué). Le nœud Polkadot n'a pas été rejoué.

### Plusieurs signataires par appel, listes en paramètre

Deux ajouts au format, venus du Token Program de Solana (multisig, `../09-solana-native-reader`) :

- l'expression `signed(adresse)` : cette adresse a-t-elle autorisé l'appel ? Vrai pour l'appelant et pour chaque **cosignataire** (`signers` dans une étape de scénario). Dans un appel entre programmes, seul le programme appelant compte : les signatures ne se transmettent pas.
- un paramètre peut être une **liste** de mots (adresses, entiers, booléens…) : le programme en lit la longueur et les éléments ; hors bornes, `IndexOutOfBounds`. Les outils en envoient 64 au plus (limite non imposée par les interpréteurs).

Opcodes : `SIGNED` 0x17, `ALEN` 0x75, `AGET` 0x76. Les listes suivent les arguments, comme les textes longs (0xFE, rang de l'argument, nombre d'éléments, un mot par élément).

Ce que « cosigner » veut dire dépend de la chaîne :

| Chaîne | Cosignataire |
|---|---|
| Solana | un compte cité dans l'appel qui a signé la transaction (natif) |
| Cardano | un signataire de la transaction (`extra_signatories`, natif) |
| EVM | une transaction n'a qu'un signataire : chaque cosignataire signe l'appel hors chaîne (message Ethereum, EIP-191) et sa signature suit les arguments ; l'interpréteur la vérifie (`ecrecover`) |
| Casper | même principe, avec la clé publique du cosignataire et la vérification de signature de Casper |

Sur EVM et Casper la signature porte sur : la chaîne (EVM), l'interpréteur, le programme, le point d'entrée, les arguments avec textes et listes, l'appelant, le montant joint, et un nonce choisi par le signataire. Elle ne sert qu'une fois, et seulement pour cet appel-là : rejouée, `BadSignature` ; présentée pour d'autres arguments ou par un autre appelant, elle désigne une adresse quelconque et ne compte pas (testé sur EVM). `cosignDigest(…)` (EVM) et `cosign_message(…)` (Casper) donnent ce qu'il faut signer.

Jeu d'essai (`test/host.test.ts`) : un conseil compte ceux de ses membres qui ont signé ; 16 étapes identiques sur la machine de référence, EVM, Casper, Solana et Cardano. Les cibles de traduction (Solidity, Odra, Anchor, Aiken, Hook) bloquent pour l'instant un point d'entrée qui utilise `signed`.

Limites : pas de test de rejeu sur Casper (même logique que sur EVM, non exercée par le banc d'essai) ; sur Cardano, le validateur transmet les signataires mais pas encore les listes ni les textes longs passés en arguments (seule la machine les reçoit) ; non essayé sur Polkadot.

Taille des programmes : 65 535 octets au plus sur tous les interpréteurs (24 000 auparavant). Sur EVM, un programme de plus de 24 000 octets est rangé dans plusieurs contrats de code.

### Résistance quantique : empreinte SHA-256 et signature à usage unique

Les signatures de comptes de toutes les chaînes visées (secp256k1, ed25519) seraient cassées par un ordinateur quantique assez puissant ; les fonctions de hachage, elles, tiennent. Un programme pivot peut donc exiger, **en plus** de la signature de la chaîne, une signature qui ne repose que sur SHA-256 : celui qui volerait la clé du compte ne pourrait toujours pas déclencher l'action protégée.

- `hash(a, b, …)` : SHA-256 des arguments, chacun sur un mot de 32 octets (entiers non signés, booléens, `bytes32` ; pas d'adresse, sa forme change d'une chaîne à l'autre). Opcode `HASH` 0x19. Sert aussi aux **coups cachés** d'un jeu : on publie `hash(coup, sel)`, on révèle ensuite.
- `ots_verify(clé, message, signature)` : vrai si `signature` (paramètre liste de 67 `bytes32`) est la signature Winternitz de `message` pour `clé`. Opcode `OTSV` 0x1A. Le schéma (w = 16, 67 chaînes, pas liés à leur chaîne et à leur rang) est décrit dans `src/wots.ts`, qui fournit aussi `otsPublicKey`, `otsSign`, `otsVerify` et `hashWords` pour le côté client.

**Une clé ne signe qu'un message.** Le programme doit la remplacer à chaque usage, et le message signé doit contenir la clé suivante et tout ce que l'action engage — comme `pay` dans le jeu d'essai : `ots_verify(keys[caller], hash(amount, next), sig)` puis `keys[caller] = next`. Si la même clé est inscrite dans deux programmes ou sur deux chaînes, une signature vue sur l'un sert sur l'autre : une clé par programme.

Jeu d'essai (`test/host.test.ts`, 16 étapes) : montant ou clé suivante modifiés, signature tronquée, altérée, absente, rejouée, autre compte — tous refusés ; même trace sur la machine de référence, EVM, Casper, Solana et Cardano. Sur EVM un paiement ainsi signé coûte environ 626 000 gaz.

Limites : cela protège les actions du programme, pas la monnaie détenue directement par un compte ni les frais ; une signature fait 2 144 octets, ce qui dépasse une transaction Solana réelle (1 232 octets) — il faudra l'y déposer en plusieurs fois ; le schéma est le mien, simple et classique, mais non audité ; les cibles de traduction bloquent `hash` et `ots_verify`. Les listes en paramètre vont maintenant jusqu'à 128 éléments.

### Pivot hors chaîne avec comité de signataires (`src/offchain.ts`, `examples/ancre`)

Autre manière d'utiliser les mêmes programmes : ils ne sont plus exécutés par les chaînes mais par un **moteur hors chaîne**, et chaque chaîne n'exécute qu'un petit contrat, l'**ancre**. La taille et le coût d'un programme ne dépendent alors plus des limites d'une chaîne (16 Ko par transaction sur Cardano, taille d'un Hook, gaz sur EVM).

- **Moteur** (`Ledger`) : la machine de référence, plus des comptes (un arbre de clés à usage unique, à base de hachage : résistant au quantique et vérifiable par un programme pivot), des transactions signées et numérotées, et une empreinte SHA-256 de tout l'état. Déterministe : même origine et mêmes lots, même empreinte.
- **Dépôt** : sur la chaîne, à l'ancre, au nom d'un compte hors chaîne. **Retrait** : une transaction hors chaîne ; il est payé par l'ancre au point de contrôle suivant.
- **Comité** (`Member`) : un proposant ordonne un lot (dépôts vus, transactions) et en tire un point de contrôle par chaîne : époque, empreinte, dépôts pris en compte, retraits à payer. Chaque membre **rejoue tout sur sa propre copie**, vérifie les dépôts sur sa propre vue de la chaîne, et ne cosigne que si son calcul donne exactement le même point de contrôle.
- **Ancre** (`examples/ancre`, 448 octets, écrite au format pivot donc exécutable sur tous les interpréteurs) : `init(comité, seuil)`, `deposit(compte)`, `checkpoint(époque, empreinte, dépôts, rangs des signataires, retraits)`. Les membres cosignent l'appel lui-même (cosignatures de la machine pivot) : leur signature couvre tous les arguments.

Essai de bout en bout (`test/offchain.test.ts`) : deux dépôts, un duel de Brèche et une partie de Rempart joués hors chaîne, un retrait ; les membres refusent un proposant qui se paie, gonfle un retrait, invente un dépôt, falsifie ou rejoue une transaction ; l'ancre refuse un point de contrôle sans le seuil, avec un faux signataire, d'une mauvaise époque ou rejoué, et paie le vrai. Même trace de l'ancre sur la machine de référence, EVM, Casper, Solana et Cardano.






**Lecture d'une chaîne par l'autre.** Deux tribunaux ne font pas un pont : celui d'EVM ne peut pas vérifier un dépôt fait sur Solana, ni savoir si une époque y a été inscrite ou annulée. Sans rien de plus, un comité malhonnête pouvait (a) inventer de la monnaie Solana pour un complice et la faire jouer contre de la vraie monnaie EVM, (b) inscrire le résultat d'une partie sur une chaîne et pas sur l'autre, (c) se faire arrêter exprès sur une chaîne pour que son complice y reprenne sa mise pendant que la partie se règle sur l'autre. Ce qui existe ici, en deux étages :

- *Finalité liée, par des lecteurs* (`courtAnchor({ …, reads: [autres chaînes] })`, `test/court-linked.test.ts`). Une époque se **scelle** d'abord sur chaque chaîne (`seal` : fenêtre passée, plus contestable), puis n'y devient définitive que lorsque des **lecteurs** — un groupe fixé à l'ouverture, avec son seuil, distinct du comité — attestent qu'elle est scellée avec la même racine sur l'autre (`read_sealed`). Si une chaîne s'arrête (fraude prouvée, comité muet), les lecteurs le rapportent (`read_halted`) et l'autre s'arrête au même point ; une fraude n'annule plus que son époque et les suivantes, pour que les époques d'avant se closent pareil des deux côtés. Deux états différents pour une même époque : fraude (`mismatch`). Le mode secours n'ouvre que lorsque plus rien n'est en attente — ou, sans nouvelles des lecteurs, après le double du délai. `relay` (src/watcher.ts) est le travail d'un lecteur. Ferme (b) et (c) : une partie se règle sur les deux chaînes, ou sur aucune. Essais : machine de référence (six scénarios), interpréteur EVM, et deux nœuds réels (anvil et validateur Solana : scellement, lectures croisées, époque définitive des deux côtés ; puis fraude prouvée sur Solana seulement, EVM scelle sans le savoir, les lecteurs l'arrêtent à la même époque, et chacun sort du même état).

*En processus* (`test/court-coins-chains.test.ts`, 3e essai, sur les deux nœuds locaux). `node src/offchain-node.ts` accepte `coins: true` et `anchors` (une ancre par chaîne) : le membre relit les dépôts des deux chaînes, fait contrôler le lot, et inscrit son point de contrôle, cosigné, sur chaque ancre. `node src/watch.ts` (avec `chains`, `coins`) contrôle une chaîne. `node src/reader.ts` est un lecteur : `POST /round` rapporte à chaque ancre ce qui est scellé ou arrêté sur l'autre, cosigné par ses pairs, et un lecteur ne cosigne (`POST /cosign`) que ce qu'il relit lui-même sur la chaîne source. Aucune clé dans les fichiers de configuration : variables d'environnement. **Reprise** : si un lot est inscrit sur une ancre et pas sur l'autre (nœud d'une chaîne en panne, compte sans de quoi payer, membre arrêté en route), rien ne peut le suivre, puisque l'ancre servie attend la suite de ce lot-là. Chaque membre, avant de proposer (ou sur `POST /resume`), regarde si une ancre est en avance sur son histoire ; si oui il retrouve le lot — le sien, celui qu'il a cosigné, ou celui qu'un autre membre a gardé (`GET /pending`) —, le fait recontrôler, l'inscrit là où il manque, puis le fait entrer dans l'histoire de tous. Ses transactions ne sont pas rejouées dans un autre lot. Essai sur les deux nœuds (4e de `test/court-coins-chains.test.ts`) : terminé par le proposant, puis par un autre membre. **Sur disque** : avec `store` (un dossier) dans sa configuration, un membre garde ses lots acceptés et leurs approbations (`history.jsonl`) et le lot en cours qu'il a proposé ou cosigné (`pending.json`, noté avant de cosigner). Au démarrage il relit son histoire — chaque lot est recontrôlé comme s'il arrivait d'un autre membre : approbations comptées, lot rejoué, inscription vérifiée sur chaque ancre — puis le lot en cours. Essai (5e) : tout le comité s'arrête avec un lot inscrit sur EVM seulement, repart, retrouve la même empreinte d'état et le lot en cours, et le termine.


Ce que cette lecture **n'est pas** : un client léger. Lire Solana depuis une autre chaîne sans faire confiance à personne n'est pas possible aujourd'hui (le consensus de Solana ne s'engage pas sur le succès d'une transaction ni sur l'état d'un compte d'une façon qu'une preuve courte puisse montrer) ; lire Ethereum demande de vérifier les signatures BLS de son comité de synchronisation, ce que le nœud local (anvil, sans consensus) ne permet pas d'essayer. Le second étage repose donc sur des témoins : voler entre deux chaînes demande désormais la collusion du comité **et** d'un seuil de lecteurs (rien n'impose qu'ils soient d'autres personnes : c'est à l'ouverture qu'on les choisit) ; des lecteurs malhonnêtes seuls peuvent bloquer la finalité (on sort alors de l'état définitif après le double du délai), arrêter l'ancre à tort ou faire condamner le comité à tort. Le premier étage, lui, ne dépend que du joueur.


**Changement de comité.** `rotate(numéro, comité, seuil, signataires)` : le comité en place cosigne son remplacement ; le numéro empêche de rejouer un ancien changement.

**Sortie de secours.** Chaque point de contrôle porte aussi la racine d'un arbre de hachage des soldes (`exitRoot`). Si le comité se tait sept jours (`EXIT_DELAY`), chacun peut, sans lui : reprendre un dépôt pas encore pris en compte (`refund`), ou retirer son solde du dernier point de contrôle en fournissant son chemin dans l'arbre (`exit`, preuve donnée par `Ledger.exitProof`). L'adresse de sortie d'un compte hors chaîne est celle de son premier déposant sur cette chaîne. La première sortie arrête l'ancre pour de bon. L'ancre fait maintenant 1 062 octets.

**Membres en processus séparés** (`src/offchain-node.ts`) : `node src/offchain-node.ts config.json` lance un membre, qui écoute en HTTP local et parle aux autres par le réseau (`/tx`, `/propose`, `/review`, `/accept`, `/status`). Une approbation est une signature ed25519 du lot et de ses points de contrôle ; un membre recompte les signatures et rejoue le lot avant de l'accepter. Essai `test/offchain-node.test.ts` : trois processus, un membre en retard sur la chaîne qui refuse puis rattrape, approbations forgées refusées, proposant seul sans effet.

**Ce que cela garantit, et ce que cela ne garantit pas.** Tant que moins de `seuil` membres trichent ensemble, aucun retrait indu ne passe par un point de contrôle, et si le comité s'arrête chacun retrouve son solde du dernier point de contrôle. Mais ce n'est pas sans confiance : un comité malhonnête au seuil peut inscrire un faux point de contrôle et voler les dépôts ; personne ne peut le contester sur la chaîne. Limites de la sortie de secours : elle ne couvre que le solde libre d'un compte (pas une mise engagée dans un programme), que le dernier point de contrôle (ce qui a été joué depuis est perdu), et il faut avoir gardé sa preuve ou les lots pour la recalculer. Manquent encore : la lecture réelle des dépôts sur une chaîne (ici un fichier par membre), le rattrapage automatique d'un membre absent, le chiffrement et l'authentification du transport entre membres, la contestation sur la chaîne. Un membre rejoue toute l'histoire à chaque lot (simple, pas rapide).

**XRPL principal** (`src/xrpl-anchor.ts`). Il n'a pas de contrats, mais il a la signature multiple native. L'ancre y est un compte ordinaire, clé maîtresse désactivée, avec le comité en liste de signataires et le seuil en quorum. Un point de contrôle est une suite de transactions signées à plusieurs — un paiement par retrait — avec l'époque et les empreintes en mémo ; un dépôt est un paiement vers ce compte avec l'identifiant du compte hors chaîne en mémo. Le fichier construit ces transactions avec la bibliothèque `xrpl`, les fait signer par les membres, et contrôle localement la règle (signataires de la liste, triés, signature portant sur la transaction et le compte du signataire, quorum). Essayé hors ligne (`test/xrpl-anchor.test.ts`) **et sur un vrai nœud local autonome** (`src/xrpl-node.ts`, `npm run test:rippled`, rippled 3.1.3 pris dans le paquet officiel et décompressé sans Docker) : mise en place, clé maîtresse désactivée (`tefMASTER_DISABLED`), dépôt relu sur le registre, point de contrôle à deux sur trois accepté, un seul signataire (`tefBAD_QUORUM`) et un inconnu (`tefBAD_SIGNATURE`) refusés — les mêmes verdicts que le contrôle local. Rien n'a été envoyé au réseau XRPL. Pas de sortie de secours sur XRPL principal : sans contrat, rien ne paie sans le quorum. La même ancre à signataires multiples passe à l'identique sur un nœud **Xahau** local autonome (xahaud 2026.10.13, `PIVOT_XRPL_RPC=http://127.0.0.1:5115 node --test test/xrpl-node.test.ts` sur un nœud lancé à part) ; les frais y dépendent de la transaction, le client les demande au nœud (`XrplNode.fee`). Un **Hook généré depuis le pivot s'exécute aussi sur ce nœud** : `src/xahau-hook.ts` compile le C produit par `gen-xrpl` (`zig cc`, `PIVOT_ZIG`), nettoie le binaire comme le nœud l'exige (`cleanHook` : ni section annexe ni exportation autre que `hook`/`cbak`), l'installe (`SetHook`) et l'appelle ; `npm run test:xahau` joue le séquestre (création, refus du doublon, refus avant l'échéance, paiement émis au bénéficiaire). 

**L'ancre en Hook.** Le générateur de Hooks sait maintenant les listes reçues en paramètre (éléments bout à bout dans un HookParameter, 256 octets au plus), les boucles (bornées par une garde, d'après la taille des listes), les sous-programmes (dépliés dans les points d'entrée, `src/inline.ts`), les cosignataires et `hash` (SHA-256 écrit en C, `src/hook-hashes.ts`). L'ancre simple (`examples/ancre`) se traduit à 5 points d'entrée sur 6 et s'exécute sur le nœud Xahau local : comité, dépôt, points de contrôle cosignés à deux sur trois et payés, refus (signature absente, insuffisante, forgée, clé inconnue, rangs en désordre, époque rejouée), changement de comité — `test/xahau-anchor.test.ts`, joué par `npm run test:xahau`.

Cosignataires : un Hook ne voit que le signataire de la transaction. Chaque cosignataire enregistre donc une fois sa clé publique (paiement d'1 XAH au Hook avec `EP` = 255 ; la clé retenue est celle qui signe ce paiement), puis joint aux appels sa signature (`S0`, `S1`…) d'une empreinte qui couvre le Hook, l'appelant, le numéro de sa transaction — une cosignature ne sert donc qu'une fois —, le point d'entrée, le montant joint et tous les arguments (`cosignDigest`, `cosignature`, `registerCosignKeyTx` dans `src/xahau-hook.ts`).

Ce qui ne tient pas, et pourquoi : le nœud refuse un Hook dont le pire nombre d'instructions dépasse 65 535, boucles comptées à leur maximum, et un bloc de SHA-256 en coûte environ 9 000. La sortie de secours par preuve de Merkle (`exit`) est donc bloquée, avec ce motif dans le rapport, et l'ancre-tribunal ne se traduit qu'à 11 points d'entrée sur 32 (tout ce qui vérifie une preuve ou rejoue un programme dépasse le plafond). Sur Xahau, l'ancre possible est celle à comité, en Hook ou à signataires multiples ; le tribunal n'y est pas. Deux autres règles du nœud ont dicté la forme du C : la garde doit être la première instruction de chaque boucle, et pas plus de 16 blocs imbriqués (`inspectHook` les vérifie hors nœud ; `scripts/hook-outline.ts` montre l'imbrication d'un binaire). La contestation ci-dessous n'existe pas sur XRPL principal (pas de contrat pour rejouer).

### Contestation sur la chaîne (`src/court.ts`, `src/watcher.ts`)

Avec l'ancre simple, un comité malhonnête au seuil peut inscrire un faux point de contrôle. `courtAnchor({ programs, chain })` engendre une ancre qui est aussi un **tribunal** : un point de contrôle n'est définitif qu'après une fenêtre (un jour par défaut) pendant laquelle n'importe qui peut le contester, et c'est **la chaîne qui tranche en rejouant elle-même l'étape contestée**.

- **Engagement par étape.** Le comité s'engage sur chaque étape du lot (dépôts, puis transactions) : rang, empreinte de la transaction, réussite ou échec, racine de l'état après. Les feuilles forment un arbre de hachage dont la racine est dans le point de contrôle.
- **Arbre de l'état.** L'état hors chaîne (états des programmes, soldes, rangs des comptes) est une liste de cellules rangées en 65 536 **casiers** (toutes les cellules d'un programme qui ont la même clé partagent un casier ; solde et rang d'un compte aussi). L'empreinte d'un casier est la chaîne de hachage de ses cellules triées ; l'empreinte de l'état est la racine d'un arbre de hachage creux sur les casiers. Pour rejouer une transaction, la chaîne n'a besoin que **des casiers qu'elle touche**, chacun prouvé par son chemin (16 mots) : le coût ne dépend plus de la taille de l'état.
- **Programmes réécrits.** Chaque programme est réécrit automatiquement : son état est rangé par dossier ; l'appelant, l'heure, le montant joint et les soldes deviennent des données du dossier ; lire ou écrire une cellule exige que son casier ait été apporté (`BucketNotLoaded` sinon). Le tout est un seul programme pivot, exécuté tel quel par tous les interpréteurs.
- **Preuve directe** : `case_new` (la feuille contestée et celle d'avant), `load` (les casiers touchés, avec leur chemin), `run_<programme>_<entrée>` (la chaîne exécute), `settle` (chaque casier est soldé : la chaîne recalcule la racine), `verdict`. Racine ou réussite différente de l'annonce → fraude. De même `run_withdraw`, `run_deposit` (l'ancre connaît les vrais dépôts), `failed` (une étape en échec ne doit avancer que le rang du compte), `prove_final` (la racine finale est celle de la dernière étape). Une transaction hors de son rang est constatée dès l'ouverture du rejeu.
- **Accusation** : ce qui ne se prouve pas en exécutant — « cette transaction échoue », « ce compte ne l'a jamais signée » — renverse la charge : `accuse` avec une caution ; quelqu'un doit rejouer l'étape **avec la signature du compte** (signature à usage unique et chemin dans l'arbre de clés, vérifiés par la chaîne) avant l'échéance. Réponse valable : la caution va à qui a répondu. Pas de réponse : `convict`, fraude.
- **Publication forcée** : `demand(époque, étape)` avec une caution oblige à publier l'étape — sa feuille et le contenu de sa transaction, que la chaîne compare à l'empreinte engagée — avant l'échéance. Publication : la caution va à qui a publié. Silence : `convict_silent`, fraude. Un comité ne peut donc plus faire accepter un lot qu'il cache.
- **Caution du comité** : versée à `init`. Fraude établie : la moitié va à celui qui l'a établie, l'autre reste bloquée (pour qu'un comité ne se dénonce pas lui-même afin de la reprendre). `retire` : le comité se retire au seuil, sans rien en attente, et reprend sa caution.
- **Plusieurs points de contrôle en attente** (8 par défaut) : le débit n'est plus borné par la fenêtre. Ils deviennent définitifs dans l'ordre ; une fraude les annule tous.
- **Heure du lot** : elle ne recule pas et ne devance pas l'horloge de la chaîne (`BadTime`).
- **Mode secours** (fraude établie, comité retiré, ou comité silencieux sept jours) : la chaîne prend le relais sur le dernier état définitif. N'importe qui apporte des casiers (`load`, dossier 0) ; le titulaire d'un compte — l'adresse de son premier dépôt — **appelle lui-même les programmes** (`run_…` avec le dossier 0 : reprendre une mise restée dans un jeu, par exemple) et sort son solde (`leave`). Il n'y a plus d'arbre des soldes séparé, donc plus de compte « oublié » possible : le solde est lu dans l'état lui-même.
- **Ménage** : `sweep` efface d'un dossier clos les cellules apportées et sa tenue de compte (ouvert à tous, sans effet sur le jugement). Un membre qui répond fait le ménage de son dossier. Sur Solana, l'interpréteur libère désormais la place d'un mot remis à zéro : mesuré sur le validateur local, l'état de l'ancre revient à sa taille de repos après le ménage.
- **Le veilleur** (`Watcher`) : il relit chaque lot publié, le rejoue sur sa copie, et rend la liste des appels à soumettre à l'ancre — preuve directe de la première étape fausse, accusation, demande de publication — ou rien. `defend` prépare la réponse à une accusation ou à une demande, `rescue` les casiers à apporter en mode secours. Un membre du comité (`offchain-node`) sert `GET /publication?n=…` : le lot, le point de contrôle et les feuilles.

Essais (`test/court.test.ts`) : un lot réel (duel de Brèche, tir de Rempart, retraits). Point de contrôle honnête : le veilleur ne trouve rien, les contestations ne donnent rien, accusations et demande sont satisfaites, deux époques en attente deviennent définitives, le retrait est payé. Huit fraudes, **toutes trouvées et prouvées par le veilleur sans aide** : mauvais résultat, faux échec, échec trafiqué, dépôt gonflé, transaction rejouée, mauvaise racine finale, transaction jamais signée, lot non publié. Deux fins de vie : comité silencieux (alice annule sur la chaîne son duel resté ouvert, puis sort) et comité qui se retire. Mêmes traces, pour les onze scénarios, sur la machine de référence et sur les interpréteurs EVM, Casper, Solana et Cardano (`PIVOT_COURT_ALL=1` avec le drapeau de chaque chaîne).

Coût mesuré sur EVM : apporter un casier 1,1 à 3,1 millions de gaz, rejouer une révélation de Brèche 2,0 millions, solder un casier 1,8 million, le ménage d'un casier jusqu'à 1,8 million, `case_new` 0,67 million, `checkpoint` 0,45 million, `demand` 0,23 million. Avant l'arbre de l'état, il fallait charger tout l'état (0,74 million par cellule, 27 cellules ici).

**Sur un vrai nœud, par le réseau** (`src/evm-anchor.ts`, `src/watch.ts`, `npm run test:anvil`). `deployAnchor` dépose l'interpréteur et l'ancre sur un nœud EVM ; `EvmAnchor` lit son état et l'appelle par des transactions signées (chaque appel est d'abord simulé : un refus ne coûte rien). `patrol` est la ronde du veilleur — il compare le lot publié à ce que l'ancre a réellement inscrit, puis soumet lui-même preuve, accusation ou demandes, et relance à l'échéance ; `guard` est le rôle inverse, celui d'un membre honnête qui répond. Un membre du comité (`offchain-node`, avec `anchor` dans sa configuration) relit les dépôts sur la chaîne, fait cosigner l'inscription du point de contrôle par les autres (`POST /cosign` : chacun ne signe que ce qu'il approuve lui-même) et n'accepte un lot que si l'ancre l'a inscrit. `node src/watch.ts config.json` est le veilleur en processus. Un membre resté en retard rattrape seul les lots manqués auprès des autres (`POST /catchup`, fait aussi avant chaque contrôle) : chaque lot rattrapé est vérifié comme un lot reçu — approbations comptées, lot rejoué, inscription à l'ancre constatée. Les clés des comptes sur la chaîne ne sont jamais dans un fichier : la configuration nomme la variable d'environnement qui les contient.

Essayé contre un nœud local (anvil) : lot honnête contrôlé, accusation et demande satisfaites par un membre, époque rendue définitive, lot faux prouvé frauduleux par les transactions du veilleur, sortie en mode secours, retrait payé ; lot inscrit mais non publié (publié après demandes, ou jamais : fraude à l'échéance) ; trois membres et un veilleur en processus séparés. **Rien n'a été déployé ailleurs que sur ce nœud local.**

**Sur un vrai validateur Solana aussi** (`src/solana-anchor.ts`, `npm run test:validator`). `SolanaAnchor` offre les mêmes opérations que `EvmAnchor` (le veilleur ne voit pas la différence). Ce que Solana a imposé :
- une transaction y porte 1 232 octets, or une signature à usage unique en fait 2 144 et un casier avec son chemin plus de 1 200. L'interpréteur Solana a donc deux instructions de plus : **déposer des arguments par morceaux** dans un tampon propre à l'appelant (6), puis **appeler en les y lisant** (7). Le client choisit seul selon la taille. Le banc d'essai en mémoire (LiteSVM) ne vérifiait pas cette limite : sans ce passage sur un vrai validateur, elle serait restée invisible ;
- tout compte que l'ancre paie doit être cité dans la transaction : le client les retrouve dans l'état de l'ancre (titulaire d'un retrait, auteur d'une accusation) ;
- les cosignataires du comité signent la transaction elle-même.

Essayé contre `solana-test-validator` : dépôts relus, point de contrôle cosigné, ronde du veilleur, demande et accusation satisfaites par un membre (signature déposée en plusieurs transactions), époque rendue définitive en temps réel, lot faux prouvé frauduleux, sortie en mode secours, retrait payé. Les membres du comité en processus (`offchain-node`, `anchor.kind: "solana"`) inscrivent aussi à une ancre Solana : l'appelant envoie le message de la transaction aux cosignataires, chacun vérifie que c'est exactement l'appel attendu à cette ancre — deux instructions, pas une de plus, son propre compte en lecture seule — puis le signe dans son processus. Le veilleur en processus (`src/watch.ts`) prend `kind: "solana"` de même. Rien n'a été déployé ailleurs que sur ce validateur local.

**Ce que cela change.** La garantie ne repose plus sur l'honnêteté du comité, mais sur la présence d'au moins un veilleur honnête qui contrôle à temps.

**Limites qui restent, à connaître avant tout usage réel :**
- **Non audité.** Les constructions sont désormais classiques (arbre de hachage creux, chaînes de hachage, signatures à usage unique), mais leur assemblage est de moi et n'a été relu par personne. Rien n'est déployé, pas même sur un réseau de test.
- **XRPL principal** n'exécute pas de programme : pas de tribunal possible, l'ancre y reste un compte multisignature (confiance dans le comité). Le tribunal vaut pour la sidechain EVM, Ethereum, Casper, Solana, Cardano.
- **Une seule chaîne par moteur.** Créditer hors chaîne un dépôt fait sur une autre chaîne demanderait que chaque ancre vérifie les dépôts des autres : une messagerie entre chaînes, qui n'existe pas ici.
- **Programmes rejouables seulement** : états et arguments faits d'entiers non signés, booléens, bytes32 et adresses ; paiements en monnaie native ; pas d'enregistrements, de textes, de jetons ni d'appels à un autre programme (`NotContestable`).
- **Taille.** L'ancre-tribunal des deux jeux fait 23,1 Ko (10,2 Ko pour Brèche seule).
- **Cardano : l'interpréteur passe en vraies transactions, pas le tribunal.** Le validateur sépare désormais le programme de son état : la sortie d'état (jeton, empreinte du programme, état trié) est dépensée et recréée, la sortie de code et celle du validateur sont seulement citées. `src/cardano-chain.ts` construit ces transactions (l'état d'après est calculé hors chaîne par la même machine, via `aiken check`), essayées dans l'émulateur de lucid-evolution, qui évalue le vrai validateur avec les limites du réseau (`test/cardano-chain.test.ts`) : un séquestre (transactions d'environ 1 Ko, transaction falsifiée refusée) et une partie de Rempart (début et tir court acceptés). La machine Cardano a ensuite été optimisée (boucle principale sans enregistrement à refaire, variables en temps constant, état en arbre de recherche pendant l'exécution, instructions courantes en premier) : une instruction coûte environ 2,3 fois moins (`scripts/bench-cardano.ts` : 83 tours d'une boucle simple par transaction, contre 35). Ce qui ne passe toujours pas, mesuré : un tir long de Rempart demande 1,8 fois le budget d'exécution d'une transaction (3,7 avant) ; pour le tribunal, `init`, `deposit`, `checkpoint`, `case_new`, `verdict` et `refund` tiennent désormais (0,14 à 0,56 du budget), mais apporter une cellule avec son chemin coûte 1,12, clore un casier 1,6 à 2, et rejouer une transaction (`run_breche_reveal`) 1,82 (`COURT_SHOW=2 PIVOT_AIKEN=1`) ; une sortie de code porte environ 15 Ko, moins que l'ancre-tribunal des deux jeux (23,1 Ko). Il reste donc un facteur 2 sur le rejeu, qui ne se découpe pas : le tribunal n'est pas jouable sur Cardano. Pistes : vérifier un chemin en plusieurs appels, des instructions natives pour les chemins de hachage, ou une machine écrite directement en UPLC. Rien n'a été envoyé à un réseau Cardano, et l'état reste dans une seule sortie (dont le dépôt minimal croît avec lui : réserve de 20 ADA par défaut).
- **« Cette transaction échoue »** ne se prouve pas directement : il faut attendre l'échéance de l'accusation (un jour).
- **Trois chaînes branchées** : le client réseau existe pour l'EVM, Solana et Casper, membres du comité compris. Sur Casper (`src/casper-anchor.ts`), le dialogue passe par un pilote Rust (`casper-host/bin/livenet.rs`, Odra « livenet ») ; il n'y a pas de simulation (un appel refusé est une transaction payée), l'heure est l'horloge locale moins une marge, et les membres du comité s'y branchent comme ailleurs (cosignature par la clé Casper du membre ; `npm run test:casper` : trois membres et le veilleur en processus séparés). Un client qui vit longtemps ne voyait pas les transactions des autres comptes : le pilote relit l'état par un client refait à chaque seconde. Un appel Casper ne porte que 2 048 octets d'arguments : l'interpréteur a reçu `stage`, `invoke_staged` et `add_program_staged` (arguments déposés par morceaux, comme sur Solana). Essayé sur un réseau local à cinq nœuds (casper-node 2.2.0 compilé depuis ses sources ; la branche de développement du nœud répond dans un format que les bibliothèques publiées ne lisent pas). Sur Solana, le compte d'état ne rétrécit pas (la place libérée par le ménage est réutilisée, le loyer déjà versé reste). Le veilleur découvre les accusations en relisant l'état (l'ancre n'émet pas d'événements). Il reprend le numéro de dossier que l'ancre lui rend, mais ce numéro vient de la simulation qui précède l'envoi : si un autre ouvre un dossier dans le même bloc, ses appels suivants échouent (`NoCase`) et il doit recommencer.
- **Suivre l'état.** Le veilleur doit connaître l'état d'avant, donc avoir suivi tous les lots. `demand` force la publication étape par étape (une caution chacune), pas d'un lot entier d'un coup.
- **Mode secours** : un casier s'y apporte en un seul appel ; un casier de plus de huit cellules ne passe pas sur Solana (mémoire d'un programme). Après un simple silence, la caution du comité reste bloquée dans l'ancre : personne ne la reçoit. L'heure du lot peut être en retard sur la chaîne (seule l'avance est refusée).
- **Pas de changement de comité** dans cette ancre : il se retire (`retire`) et on en ouvre une autre.
- **Clés à usage unique** : un compte signe 2^hauteur transactions (1 024 par défaut ; 65 536 avec une hauteur de 16, au prix d'une création plus longue) et ne doit jamais signer deux transactions au même rang. Une signature pèse 2,5 Ko.

### Site local pour développeurs (`site/`)

`npm run site` puis http://127.0.0.1:8790 : on colle le code d'un contrat (Solidity, Rust Anchor, Rust natif Solana, Rust Odra, Aiken), le serveur le fait lire par le lecteur de sa chaîne (dépôts voisins `05` à `10`, qui doivent être présents à côté de celui-ci) et rend le format pivot, la taille du programme pour les interpréteurs, et la traduction vers les cinq cibles (EVM, Solana, Casper, Cardano, Hook Xahau), fichier par fichier, à copier ou enregistrer. Le serveur n'écoute que sur cette machine ; rien n'est envoyé ailleurs ni déployé. `test/site.test.ts` joue un exemple par langue. La page n'a pas été regardée dans un navigateur (aucun n'est disponible ici) : `test/pages.test.ts` exécute son script, et celui de Rempart, dans un faux navigateur contre le vrai serveur — le comportement est vérifié, pas le rendu. Les applications XRPL (plusieurs fichiers) ne s'y collent pas encore.

### Démonstration sur un réseau (`scripts/testnet.ts`)

Un seul script dépose l'interpréteur (s'il le faut) et l'ancre-tribunal de Rempart, inscrit un lot honnête puis un lot faux, laisse le veilleur prouver la fraude par des transactions, et reprend le dépôt en mode secours. La clé ne vient que de l'environnement.

```
PIVOT_NET=evm    PIVOT_RPC=http://…  PIVOT_KEY=0x…                              node scripts/testnet.ts
PIVOT_NET=solana PIVOT_RPC=http://…  PIVOT_KEYFILE=clé.json PIVOT_SBF_ARCH=v3    node scripts/testnet.ts
PIVOT_NET=casper PIVOT_RPC=http://…  PIVOT_KEYFILE=clé.pem PIVOT_CASPER_CHAIN=… PIVOT_CASPER_EVENTS=http://…/events PIVOT_CASPER_DRIVER=…/pivot_host_casper_livenet node scripts/testnet.ts
```

Joué en entier sur trois nœuds **locaux** : anvil, solana-test-validator (interpréteur déposé par `solana program deploy` ; le chargeur n'accepte au dépôt que le jeu d'instructions récent, d'où `PIVOT_SBF_ARCH=v3` ; la démonstration consomme environ 1,7 SOL) et un réseau Casper local. **Rien n'a été déployé sur un réseau public** : le robinet de Solana devnet a refusé toutes les demandes (limite de débit), et aucune clé approvisionnée n'a été fournie pour un réseau de test EVM ou Casper. Un seul compte y joue tous les rôles : c'est une démonstration du mécanisme, pas une mise en service.

### Deux jeux comme tests de bout en bout (`examples/`, `test/games.test.ts`)

Deux petits jeux originaux, écrits directement au format pivot, servent de tests : ils passent par les mises en monnaie native, l'heure, le hachage, les boucles et les sous-programmes.

- **Brèche** (`examples/breche`, 802 octets) : duel à mise. Chaque joueur choisit en secret une force de 1 à 5 ; la plus haute gagne, sauf si elle dépasse l'autre de 3 ou plus. Les coups sont cachés par `hash(force, sel)` puis révélés ; un joueur qui ne révèle pas perd le pot après une heure. Le scénario joue les 25 rencontres, les tricheries et les délais (125 étapes).
- **Rempart** (`examples/rempart`, 5,0 Ko, dix niveaux) : tir en cloche (angle, puissance, trois projectiles) contre une forteresse de cinq colonnes. Le donjon change de place d'un niveau à l'autre (derrière le mur d'enceinte, au centre, tout au fond) : sa colonne est dans l'état du programme (`keep`), la page le dessine où le programme le dit, et chaque place demande une autre façon de tirer (`scripts/rempart-search.ts` retrouve une suite gagnante par niveau). L'adversaire est dans le contrat : la forteresse retient le style de chaque joueur, renforce ce qu'il touche, et évolue tous les trois tirs (« voûte » contre les tirs en cloche, « muraille » contre les tirs tendus, « garnison » sinon). Dans le scénario, trois joueurs aux styles différents obtiennent trois forteresses différentes ; seul celui qui varie gagne. C'est un algorithme d'adaptation à compteurs, pas un modèle d'IA. Dix niveaux (`LEVELS`) : forteresse plus haute, donjon plus solide, moins de munitions ; gagner un niveau ouvre le suivant (`start_level`). Chaque niveau est gagnable : une suite de tirs gagnante par niveau (`WINNING`, trouvée par recherche) est rejouée dans les tests. La page fête chaque niveau, et tire un grand feu d'artifice quand la dixième forteresse tombe.

Même trace sur la machine de référence, sur l'interpréteur EVM sous l'identité de la **sidechain EVM de XRPL** et d'Ethereum, et sur les interpréteurs Casper, Solana et Cardano. Sur Xahau, le générateur de Hook traduit Brèche sauf `reveal` (l'API des Hooks n'a pas SHA-256).

**Jouer à Rempart** : `npm run rempart` ou `node examples/rempart/play.ts`, puis ouvrir http://127.0.0.1:8787 (ajouter `?p=nom` pour une partie à soi). La page ne contient aucune règle : chaque tir est un appel au programme pivot, exécuté par la machine de référence ; elle dessine la trajectoire et l'état renvoyé. Serveur local, sans dépendance.

Limites : rien n'est déployé sur un réseau ; la page de Rempart parle à la machine de référence locale, pas à une chaîne ; un tir de Rempart coûte de 0,6 à 1,9 million de gaz sur EVM (la boucle de trajectoire passe par l'interpréteur, qui reste à optimiser).

### Sous-programmes

Un module peut déclarer des **sous-programmes** (`functions`) : du code partagé par plusieurs points d'entrée, qu'on n'appelle pas de l'extérieur. `icall` (expression ou instruction) en appelle un ; il voit le même appel (appelant, signataires, montant joint, état, listes) et a ses propres variables ; `return` en sort. Un sous-programme n'appelle que ceux déclarés avant lui : pas de récursion, et 16 niveaux au plus (`CallTooDeep`).

Dans le programme : opcode `CALLI` 0x18 (adresse sur 2 octets, nombre d'arguments, nombre de variables) ; `RET0`/`RET1` reviennent chez l'appelant en laissant un mot. Les sous-programmes sont placés avant les points d'entrée ; l'en-tête ne change pas.

Jeu d'essai (`test/host.test.ts`) : appels imbriqués, retour anticipé, liste transmise, variables de l'appelant intactes ; identique sur la machine de référence, EVM, Casper, Solana et Cardano. Premier usage réel : le Token Program de SPL lu par `../09-solana-native-reader` passe de 33 Ko à 11,7 Ko. Les cibles de traduction bloquent pour l'instant un point d'entrée qui en appelle un.

### Interpréteur Cardano (`cardano-host/`, Aiken)

Toujours le **même programme, octet pour octet**. Cardano n'exécute pas un contrat : un validateur dit si une transaction est acceptable. L'interpréteur est donc en deux parties : la machine (`lib/pivot_host/vm.ak`) calcule, à partir de l'état et de l'appel, le nouvel état et les mouvements d'actifs ; le validateur (`validators/pivot_host.ak`) exige que la transaction s'y conforme exactement (nouvel état dans la sortie, valeur conservée, paiements faits).

- **Un programme = une sortie (UTXO)** à l'adresse du script, repérée par un jeton d'état unique ; sa donnée contient les octets du programme et son état, sa valeur ce qu'il détient. Le cloisonnement entre programmes vient donc du registre lui-même.
- **Adresses** : hash de clé de paiement (28 octets). **Jetons** : identifiant de politique, nom d'actif vide. **Heure** : borne basse de l'intervalle de validité (10 minutes au plus). **Hachage** : keccak, donc mêmes clés que sur EVM.
- **Ce que Cardano ne permet pas** : lire le solde d'un tiers ou les décimales d'un jeton (`UnknownAddress`) ; les événements n'existent pas en chaîne (la machine les calcule, le validateur ne les vérifie pas) ; les appels à un même programme ne se font pas en parallèle (une seule sortie).
- **Commission par appel** : le validateur est paramétré par l'exploitant et le montant ; chaque appel accepté doit lui verser ce montant. Comme partout, elle ne vaut que pour les programmes déposés sous ce validateur.

Résultats (`PIVOT_AIKEN=1 npm test`) : traces identiques à la machine de référence sur les six contrats ; 14 tests du validateur avec des transactions construites à la main (dépôt, appel accepté, refus si l'argent n'arrive pas, si l'état diffère, sans signature, sans les fonds, avant la date, bénéficiaire non payé, dépôt minimal emporté, commission versée ou manquante). Coût de la machine seule : l'appel le plus cher des six scénarios consomme 29 % de la mémoire et 13 % du calcul permis à une transaction (vault Solana) ; les autres entre 6 et 13 %.

Limites : le banc d'essai tient lui-même le registre des comptes (Aiken n'en fournit pas) et donne à l'appelant, comme fonds apportés, son solde dans la machine de référence. Le code hors chaîne qui construit les transactions n'existe pas. Rien n'est déployé, pas même sur un réseau de test.

### Interpréteur Casper (`casper-host/`)

Le **même programme, octet pour octet**, est exécuté par un contrat Odra. Mêmes règles que l'interpréteur EVM (cloisonnement, jetons prélevés chez l'appelant seulement, commission par appel plafonnée par `MAX_FEE` = 10 CSPR). Ce qui change, parce que la chaîne est différente :

- **Adresses** : une adresse Casper (33 octets) ne tient pas dans un mot ; son mot est son hash de 32 octets, et l'hôte tient la table mot → adresse. L'appelant y est inscrit à chaque appel ; les autres adresses citées en argument sont passées dans `addresses`. Payer une adresse jamais vue échoue (`UnknownAddress`).
- **Erreurs** : codes sur 16 bits = (2 premiers octets du sélecteur) mod 60000. `src/run-casper.ts` refuse un programme dont deux erreurs tomberaient sur le même code.
- **Hachage** : blake2b au lieu de keccak ; les clés dérivées n'ont donc pas la même valeur que sur EVM (le comportement, lui, est identique).
- **Événements** : tous du type `PivotEvent { program, topic, data }`.
- **Jetons** : CEP-18 (`transfer`, `transfer_from`, `balance_of`, `decimals`).
- Le dépôt s'appelle `add_program` et l'appel `invoke` (`deploy` et `call` sont réservés par Odra et Casper).

Résultats (`PIVOT_CARGO=1 npm test`) : traces identiques à la machine de référence sur les six mêmes contrats, dans la VM de test Odra (qui ne compte pas le gaz : le coût réel n'est pas mesuré). Le contrat compile aussi en WebAssembly pour la chaîne, mais ce binaire n'a été ni exécuté ni déployé.

### Interpréteur Solana (`solana-host/`)

Toujours le **même programme, octet pour octet**, exécuté par un programme Solana natif (`solana-host/program`, sans Anchor), compilé en SBF et chargé dans une machine Solana locale (LiteSVM, `solana-host/harness`). Mêmes règles que les deux autres. Ce qui est propre à Solana :

- **État** : tout l'état d'un programme pivot tient dans un seul compte (table triée emplacement → mot, agrandie à la demande). Conséquences : les appels à un même programme pivot ne s'exécutent pas en parallèle, et l'état est plafonné par la taille d'un compte (10 Mo, soit environ 160 000 mots).
- **Comptes** : tout compte payé ou lu (destinataire, compte de jetons, mint) doit être fourni dans la transaction, sinon `UnknownAddress`. Le client doit donc savoir qui sera payé.
- **Adresse du contrat** : la clé publique du compte d'état ; c'est lui qui détient les lamports du programme.
- **Jetons SPL** : détenus par un PDA commun (`authority`), la part de chaque programme est tenue dans son état. L'appelant signe lui-même le prélèvement ; un tiers n'est jamais débité, même s'il a signé.
- **Dépôt en morceaux** : un programme peut dépasser la taille d'une transaction ; instructions `add_program` puis `write`. Au-delà de 10 000 octets, le compte du programme grandit au fil des morceaux (Solana limite à 10 240 octets l'agrandissement d'un compte par instruction) : `write` reçoit alors aussi le programme système, et le déposant complète le dépôt de loyer.
- **Erreurs** : `Custom(sélecteur)` ; **événements** : `sol_log_data` ; **hachage** : keccak, donc les clés dérivées ont la même valeur que sur EVM.

Résultats (`PIVOT_SOLANA=1 npm test`) : traces identiques à la machine de référence sur les six contrats ; coût mesuré de 5 600 à 13 600 unités de calcul par appel en moyenne (maximum 24 830, pour une limite par défaut de 200 000). Deux réglages du banc d'essai, pour comparer les soldes au lamport près : le loyer est mis à zéro et les frais de transaction sont payés par un compte à part. Sur un vrai réseau, un compte doit garder son minimum de loyer : un destinataire presque vide ne pourrait pas recevoir un très petit montant. Rien n'est déployé.

## Cible Casper (Odra)

`gen casper` (`src/gen-odra.ts`) écrit un projet Odra 2.x complet : `Cargo.toml`, `Odra.toml`, `rust-toolchain.toml` (Odra exige une chaîne nightly), `src/`, `bin/` et `PORTING_NOTES.md` (état, différences de modèle, rappel de licence). C'est ce qui permet Solana → Casper et XRPL → Casper.

| Pivot | Casper / Odra |
|---|---|
| `records` | `Mapping<[u8; 32], Option<T>>` ; `None` = supprimé. Lire ou modifier un enregistrement absent fait échouer l'appel (`RecordMissing`) |
| `keyFns` | `derive_<nom>_key(...)` : blake2b des parties sérialisées (`env().hash`) |
| `map`, `value` | `Mapping<K, V>`, `Var<T>` |
| `caller`, `self`, `now`, `value` | `env().caller()`, `self_address()`, `get_block_time_secs()`, `attached_value()` |
| `transfer` natif | `#[odra(payable)]` + contrôle du montant joint à l'entrée ; `transfer_tokens` à la sortie (CSPR en motes, `U512`) |
| `transfer` de jeton | contrat CEP-18 appelé par référence externe (`transfer`, `transfer_from`) |
| `require`, `revert` | `env().revert(Error::X)` ; les codes d'erreur d'origine sont conservés quand c'est possible |
| `emit` | `env().emit_event(...)` |
| affectation vérifiée | `checked_add/sub/mul/div` + `unwrap_or_revert_with` ; `overflow-checks = true` pour le reste |
| entiers | `u8`, `u32`, `u64`, `U128`, `U256`, `U512`, `i32`, `i64`. `u16` est élargi à `u32` et signalé |
| `opaque` | `// TODO(port)` et la fonction commence par `env().revert(Error::NotPorted)` |

Bloqué plutôt qu'approximé : entiers signés de plus de 64 bits, adresses littérales, transfert natif entre tiers, solde natif d'un tiers, opérations entre signé et non signé.

Résultats (`node scripts/odra-check.ts <sortie> <pivots…>`, qui génère chaque projet et lance `cargo check`) :

| Source des pivots | Projets qui compilent | Points d'entrée traduits |
|---|---|---|
| Solana : 47 programmes Anchor du corpus | 47/47 | 32/104 (31 %) |
| XRPL : exemples de `07-xrpl-to-evm-porter` | 9/9 | 14/31 |
| Casper (aller-retour) : exemples de `06-casper-to-evm-porter` | 3/3 | 19/24 |

Quatre tests de comportement s'exécutent sur la machine virtuelle de test d'Odra (`PIVOT_CARGO=1 npm test`) :

- le séquestre natif écrit à la main : dépôt, doublon refusé, paiement refusé avant la date, paiement après, suppression ;
- **Solana `counter` → Casper** : initialisation unique, incrément, pas maximal, droits du propriétaire, dépassement par le bas ;
- **XRPL `dareskro-xrpl` → Casper** : séquestre natif (montant joint exact, dates cohérentes, reprise seulement après `CancelAfter`, vers le payeur) et chèque (encaissé par son destinataire seulement, plafond respecté, reste rendu au payeur) ; `escrow_finish` reste bloquée (cryptocondition non traduite) ;
- **Solana `vault` → Casper**, avec un jeton CEP-18 de test : dépôt refusé sans `approve`, dépôt, retrait limité au solde, fermeture refusée tant qu'il reste des jetons.

Ces exécutions ont révélé deux défauts que la compilation seule ne voyait pas, corrigés depuis : `Vec<u8>` refusé par casper-types à l'exécution (→ `Bytes`), et un paramètre `amount` écrasé par le montant joint dans une fonction payable (→ renommé `amount_arg`). Les autres projets sont compilés, pas exécutés : compiler ne prouve pas l'équivalence.

## Cible Solana/Anchor

`generateAnchor(module, options)` (`src/gen-anchor.ts`) renvoie les fichiers d'un projet Anchor : `programs/<nom>/src/lib.rs`, `programs/<nom>/Cargo.toml`, `Cargo.toml` (workspace, `overflow-checks = true`) et `Anchor.toml`. Il renvoie aussi l'état de chaque point d'entrée (`ported`, `todos`) et des avertissements. C'est ce qui permet XRPL → Solana et Casper → Solana.

Le pivot décrit un contrat qui possède son stockage. Anchor veut, pour chaque instruction, la liste des comptes touchés. Le générateur analyse donc chaque point d'entrée : chaque couple (état, clé) devient un compte de la struct `#[derive(Accounts)]`.

| Pivot | Solana / Anchor |
|---|---|
| `records` + `keyFns` | compte PDA `Account<'info, T>` : `seeds` = parties de la keyFn (littéral → `b"…"`, adresse → `.as_ref()`, entier → `.to_le_bytes()`), `bump` |
| clé reçue en paramètre | le paramètre disparaît : l'appelant passe le compte, Anchor vérifie son type et son propriétaire |
| `create` / `delete` | `init, payer, space = 8 + T::INIT_SPACE` / `close = …` ; le loyer revient au champ qui a reçu l'appelant à la création |
| `exists` | garanti par `Account<'info, T>` ; un drapeau `is_initialized` est ajouté aux enregistrements créés sous condition (`init_if_needed`) |
| `map` | un PDA par clé, seeds `[b"<état>", clé]` ; en lecture seule le compte peut ne pas exister (valeur par défaut) |
| `state` `value` | un compte de configuration PDA `Config`, seeds `[b"pivot_config"]` |
| `transfer` natif | trésorerie PDA `[b"pivot_treasury"]` : `system_program::transfer` à l'entrée, `sub_lamports` / `add_lamports` à la sortie |
| `transfer` de jeton | SPL `token::transfer` ; les jetons du contrat sont sur des comptes dont l'autorité est la trésorerie (mint et propriétaire vérifiés) |
| type `token-account` | vrai compte SPL `TokenAccount` (`token::mint`, `token::authority`), signé par son PDA d'autorité |
| `caller`, `now`, `value` | `Signer`, `Clock::get()?.unix_timestamp`, argument `attached_lamports` versé à la trésorerie |
| `require`, `revert` | `require!`, `return err!` avec `#[error_code]` ; `enregistrement.champ == compte` en tête de corps → `has_one` |
| `emit` | `emit!` avec `#[event]` |
| affectation avec opérateur | toujours `checked_add/sub/mul/div` |
| `opaque` | `// TODO(port)` et l'instruction commence par `return err!(…::NotPorted)` |

Trois écarts de modèle sont traités sans rien deviner :

- **Seed calculée pendant l'exécution** (un numéro de séquence incrémenté dans le corps) : Anchor valide les comptes avant le corps. La seed devient un argument que l'appelant fournit et que le corps vérifie (`SeedMismatch`).
- **Actif choisi à l'exécution** (`if token == 0 { natif } else { jeton }`) : les comptes SPL d'une branche sont `Option<…>` et exigés seulement dans cette branche (`MissingAccount`).
- **Entiers de plus de 128 bits** : `u128`, signalé dans les avertissements. Les montants transférés passent en `u64` par `try_from` (`ValueOutOfRange`).

Bloqué plutôt qu'approximé : transfert depuis un tiers qui ne signe pas, solde natif du contrat, solde ou `decimals` d'un jeton dont le mint n'est pas un paramètre, test d'existence hors `require` sur un enregistrement sans drapeau, mouvement interne entre deux comptes de jetons, adresses littérales EVM.

À savoir avant de déployer :

- Sans `programId`, le programme porte un identifiant factice : lancer `anchor keys sync`.
- Les champs `String` / `Vec` des comptes sont dimensionnés par `#[max_len(128)]` (option `maxLen`).
- Les codes d'erreur d'Anchor remplacent ceux du pivot quand une contrainte de compte échoue avant le corps (`init` sur un compte existant, compte absent).
- Les opérateurs arithmétiques hors affectation reposent sur `overflow-checks = true`.

Résultats, mesurés en générant chaque projet puis en lançant `cargo check` (anchor-lang 1.2.2) :

| Source des pivots | Projets qui compilent | Points d'entrée sans TODO | Exprimables dans le pivot |
|---|---|---|---|
| Solana (aller-retour) : `vault` et `counter` | 2/2 | 9/9 | 9 |
| Solana : 47 programmes Anchor du corpus | 47/47 | 28/104 (27 %) | 32 |
| XRPL : exemples de `07-xrpl-to-evm-porter` | 9/9 | 14/31 | 14 |
| Casper : exemples de `06-casper-to-evm-porter` | 3/3 | 19/24 | 19 |
| Séquestre natif écrit à la main | 1/1 | 2/3 | 2 |

Sur `vault` et `counter`, le code généré retrouve les instructions, les seeds, `has_one`, `close`, `token::mint` / `token::authority`, les structs, les events et les erreurs de l'original. Les adresses qui ne servent que de seed restent des arguments au lieu de comptes.

`cargo check` vérifie les types sur la machine hôte. Il ne construit pas le binaire SBF (`anchor build`) et n'exécute rien : compiler ne prouve pas l'équivalence. Les tests lancent `cargo check` si `cargo` est installé (`PIVOT_SKIP_CARGO=1` pour l'éviter).

## Cible XRPL (Hook Xahau)

`src/gen-xrpl.ts` exporte `generateXrpl(module, options)`. La fonction renvoie `{ files, entrypoints, stats, warnings }` (`files` et `stats` ont la même forme que pour Odra) : un Hook en C (`<nom>.hook.c`, autonome, sans en-tête externe), son manifeste (`<nom>.hook.json` : points d'entrée, paramètres, disposition de l'état, codes d'erreur) et un rapport (`<nom>.PORTAGE.md`).

### Pourquoi un Hook, et pourquoi Xahau

Recherche faite le 4 décembre 2026. Pour les Smart Escrows, la source datée la plus récente trouvée est d'août 2026 : revérifier la page Known Amendments avant de s'y fier.

| Piste | État | Verdict |
|---|---|---|
| **Hooks** (C → WASM, état persistant, lecture de la transaction, émission de paiements) | En production sur **Xahau**, réseau distinct dérivé du XRPL. Jamais activés sur le XRPL principal. | **Cible retenue** : seule exécution programmable générale de la famille XRPL. |
| **Smart Escrows** (XLS-100) sur le XRPL principal | Spécification en brouillon ; amendement `SmartEscrow` « In Development », vote par défaut « No », aucun vote de validateurs ouvert ([Known Amendments](https://xrpl.org/resources/known-amendments), [index XLS](https://xls.xrpl.org/), [documentation RippleX](https://opensource.ripple.com/docs/xls-100-smart-escrows)). | Écarté : rien à déployer, et le code ne garderait que la libération d'un séquestre, pas un état général. |
| **Primitives natives** (Escrow, Check, Payment, trustlines, MPT) | En production. Les séquestres de jetons existent (XLS-85) ; les sources divergent sur l'activation et sur le correctif `TokenEscrowV1` ([XLS-85](https://xls.xrpl.org/xls/XLS-0085-token-escrow.html), [RippleX](https://dev.to/ripplexdev/tokenescrowv1-fixing-mpt-escrow-accounting-5adb)). | Écartées comme cible générale : motifs figés, sans état ni logique libres. Un compteur ou un coffre Solana n'y a pas d'équivalent. |

Conséquence à ne pas perdre de vue : **le résultat ne tourne pas sur le XRPL principal**, et la monnaie native de Xahau est **XAH**, pas XRP. Le générateur le rappelle dans chaque rapport.

Les signatures de l'API, les limites (valeur d'état de 256 octets, 16 paramètres par transaction) et les règles d'émission viennent du code de [Xahau/xahaud](https://github.com/Xahau/xahaud) : `hook/extern.h`, `include/xrpl/hook/Enum.h`, `src/xrpld/app/hook/detail/HookAPI.cpp`.

### Correspondances

| Pivot | Hook |
|---|---|
| contrat | le **compte** qui porte le Hook |
| appel d'un point d'entrée | transaction `Invoke` vers ce compte (ou `Payment` pour joindre des fonds), HookParameter `EP` = index du point d'entrée (1 octet), un HookParameter par paramètre (clé = nom, entiers en gros-boutiste) |
| `caller` | `sfAccount` de la transaction (`otxn_field`) |
| `self` | `hook_account` |
| `now` | `ledger_last_time() + 946684800` : heure de clôture du ledger **parent**, ramenée à l'époque Unix |
| `value` | montant natif du `Payment` entrant, en drops ; un paiement partiel (`tfPartialPayment`) est rejeté |
| `records`, `map`, `value` | état du Hook. Clé de stockage = `SHA-512Half(index de l'état ‖ clé)`. Un enregistrement = marqueur d'1 octet + champs à décalage fixe. Existence = présence de l'entrée ; `delete` = `state_set` de longueur 0 |
| `keyFns` | `SHA-512Half` des parties (littéral sur 32 octets, paramètres à largeur fixe) |
| `transfer native` entrant | le `Payment` doit apporter exactement le montant |
| `transfer native` sortant | `Payment` **émis** par le compte du Hook, après vérification que le destinataire existe |
| `transfer fungible` | **IOU à trustline** : l'adresse du jeton est le compte émetteur ; la devise (`CUR`, 20 octets) et l'échelle (`DEC`, 0 à 15) sont des HookParameters d'installation. Entrant : `Payment` de cet IOU, montant exact. Sortant : `Payment` émis, après vérification de la trustline |
| `require` / `revert` | `rollback(nom, code)` : la transaction est rejetée, avec le code d'erreur d'origine |
| `emit` | `trace` (journal de débogage du nœud, hors ledger) |
| `return` d'un entier | code de retour de `accept`, publié dans les métadonnées (`HookReturnCode`) |
| arithmétique | 64 bits, vérifiée : tout dépassement rejette la transaction |

Le C généré ne contient ni boucle ni appel de fonction interne : tout est développé en ligne, la seule garde est `_g(1,1)`.

### Ce qui devient un TODO bloquant

Un point d'entrée qui contient un seul élément non traduit commence par `rollback("NotPorted")`. Sont dans ce cas :

- tout `opaque` du pivot ;
- les types de taille variable (`string`, `bytes`, tableaux), `bytesN` autre que 32, entiers signés de plus de 64 bits ;
- les littéraux qui dépassent 64 bits, `**`, `<<`, `~` ;
- un enregistrement de plus de 256 octets ;
- `balance`, `decimals`, `len`, la lecture d'un champ sur un compte externe ;
- le retour d'une adresse ou d'un `bytes32` ;
- un littéral d'adresse qui n'est pas en hexadécimal (une adresse classique `r…` se décode à la main) ;
- avec `fungible: "todo"`, tout transfert de jeton.
- une struct renvoyée, passée en paramètre, émise dans un événement ou comparée ; les structs imbriquées ;
- les points d'entrée qui feraient dépasser au Hook la taille que le nœud accepte : le générateur garde les moins coûteux et bloque les autres (SPL Token : 13 sur 28).

Depuis le 2026-12-07, les structs en variable locale et en état (lecture et affectation d'un champ, copie entière) sont traduites, et remplacer un enregistrement absent répond `RecordMissing` comme la référence. Neuf modules sont joués sur le nœud Xahau local et comparés pas à pas à la référence (`test/gen-xrpl-run.ts`, `test/gen-xrpl-struct.test.ts`) ; les autres sont compilés et acceptés à l'installation, sans que leur comportement soit joué.

Deux cas ne sont pas bloqués mais gardés à l'exécution : un transfert « depuis un tiers » est rejeté si ce tiers n'est pas le signataire, et un `uint128`/`uint256` est rejeté dès que sa valeur dépasse 64 bits.

### Vérification

- `node --test` : assertions sur le C et le rapport, puis analyse de types par `clang --target=wasm32-unknown-unknown -fsyntax-only -Werror` si le clang local connaît cette cible.
- Compilation réelle en WASM si `@yowasp/clang` est disponible (clang 22 empaqueté en WebAssembly, `npm i @yowasp/clang`, ou `PIVOT_YOWASP_CLANG=<dossier du paquet>`). Le test vérifie que le module n'importe que l'API des Hooks et exporte `hook`.
- Fait une fois, hors dépôt : les 61 Hooks du corpus ci-dessous ont été compilés en WASM, nettoyés par [`hook-cleaner`](https://github.com/XRPLF/hook-cleaner-c) et **validés par le `guard_checker` de xahaud** (gardes et liste blanche des imports), ces deux outils officiels étant eux-mêmes compilés en WASI.
- **Non fait** : aucun Hook n'a été installé ni exécuté sur un réseau Xahau. Le comportement à l'exécution (émission de paiements, IOU, réserves) n'est donc pas testé.

### Couverture

Part des points d'entrée générés sans TODO (entre parenthèses : ceux que le pivot donne déjà sans élément opaque, plafond du générateur).

| Pivots | IOU (défaut) | `fungible: "todo"` |
|---|---|---|
| Solana : `counter` et `vault` | **9/9** (9) | 7/9 |
| Séquestre natif des tests | 2/3 (2) | 2/3 |
| Solana : 47 programmes Anchor de `program-examples` | 18/104 (32) | 13/104 |
| Casper : 3 exemples de `06-casper-to-evm-porter` | 15/24 (19) | 15/24 |
| XRPL : 9 pivots de `07-xrpl-to-evm-porter` | 7/31 (14) | 7/31 |
| **Total hors séquestre** | **49/168 (29 %)**, soit 66 % des 74 traduits par les lecteurs | 42/168 |

Sur le corpus Solana, les pertes viennent surtout des chaînes de caractères (noms, métadonnées), puis des `bytes20` et de `decimals`.

### Limites

- **Sorties d'actifs non atomiques.** Un paiement émis s'applique après la transaction. S'il échoue (réserve du compte insuffisante, trustline gelée ou plafonnée), l'état du Hook reste modifié. Le Hook ne vérifie que l'existence du destinataire ou de sa trustline.
- **Jetons.** Une seule devise et une seule échelle par Hook ; 16 chiffres significatifs ; MPT non pris en charge (l'API des Hooks ne sérialise que le natif et les IOU).
- **Unité du montant natif.** Le pivot ne dit pas dans quelle unité est `value`. Un lecteur qui a mis à l'échelle pour l'EVM (18 décimales) donne ici un résultat faux d'un facteur constant : c'est le cas des Hooks relus par `07-xrpl-to-evm-porter` (`DROP_SCALE`).
- **Coût.** Chaque lecture ou écriture de champ relit ou réécrit l'enregistrement entier. Correct, mais pas optimisé. Chaque entrée d'état augmente la réserve du compte du Hook, pas celle de l'appelant.
- **Events** absents du ledger ; **clés** différentes de celles de la chaîne d'origine.
- Lire ou modifier un enregistrement absent rejette la transaction (l'EVM lirait des zéros).

## Cible Cardano (Aiken)

`pivot gen cardano x.pivot.json -o dossier` écrit un projet Aiken (`aiken.toml`, `validators/<nom>.ak`, `PORTING_NOTES.md`).

Vérifié avec Aiken 1.1.24 et sa bibliothèque standard v2.2.0 (`PIVOT_AIKEN=1 [PIVOT_AIKEN_BIN=…/aiken] npm test`) : les 9 exemples ci-dessous compilent (`aiken check`), et deux sont exécutés par leur vrai validateur sur des transactions construites à la main — le séquestre natif (15 scénarios, `test/aiken/native_escrow_flow.ak`) et le coffre à jetons lu depuis Solidity (8 scénarios, `08-evm-reader/test/aiken/`). Rien n'a été déployé sur un réseau Cardano, et le code hors chaîne n'existe pas.

Cardano n'a pas de contrat avec mémoire : un validateur dit seulement si une transaction a le droit de dépenser une sortie (modèle eUTXO). Le générateur reproduit donc la logique ainsi :

| Pivot | Cardano |
|---|---|
| état (`value`, `map`, `records`) | datum d'UNE sortie à l'adresse du script, repérée par un jeton unique émis une fois |
| point d'entrée | action du redeemer ; le validateur recalcule l'état et exige que le nouveau datum lui soit égal |
| point d'entrée `view` | rien sur la chaîne : l'état se lit hors chaîne dans le datum |
| `caller` | clé hachée (28 octets) donnée dans le redeemer, qui doit signer |
| monnaie native | ADA en lovelace ; montant joint = champ `attached` du redeemer |
| jeton | actif natif (policy ++ nom) |
| `now` | borne basse de l'intervalle de validité, intervalle borné (10 min par défaut) |
| entiers | `Int` sans limite, bornes d'origine revérifiées à chaque calcul |
| événements | aucun (commentaire) |

Bloqué (`NotPorted`) : opérateurs bit à bit, adresses littérales, ADA versé par un tiers, solde d'un compte tiers, décimales d'un jeton, tout élément `opaque`.

Limites assumées : un seul appel par bloc (une seule sortie d'état), taille de l'état limitée par la taille d'une transaction, code hors chaîne (construction des transactions) non généré, risque de « double satisfaction » si la transaction dépense un autre script.

Génération sur les exemples (actions générées, projets compilés) : Solana counter 5/5, vault 4/4 ; Solidity Counter 5/6, TimeLock 3/4, TokenVault 7/9 (le reste : lectures hors chaîne) ; Casper tlw 3/5 (+2 lectures), dareskro-escrow 5/15 (+7 lectures, 3 bloqués), owned-token 1/4 ; XRPL dareskro 5/8.

## Résultats (chemin Solana → pivot → Solidity)

Mesurés sur les 47 programmes Anchor de `solana-developers/program-examples` :

| Mesure | Pivot | Chemin direct `sol2evm port` |
|---|---|---|
| Modules valides | 47/47 | — |
| Contrats qui compilent (solc 0.8.28, viaIR) | 47/47 | 47/47 |
| Fonctions entièrement traduites par règles | **32/104 (31 %)** | 28/104 (27 %) |
| Projets dont les tests Hardhat générés passent | 44/47 | 47/47 |

Les 3 écarts Hardhat ne sont pas des bugs. Les tests venaient du chemin direct et attendaient `NotPorted` sur des fonctions que le pivot traduit désormais :

- escrow et transfer-tokens : verts après régénération des tests ;
- fundraiser : le contrat applique correctement `amount >= 3^decimals`, mais les données heuristiques du test ne respectent pas cette condition.

## Tests

```bash
npm test          # analyseur Rust, conversion, validation, génération + compilation Solidity, génération Odra
PIVOT_CARGO=1 npm test   # + compilation Rust et test de comportement Odra (cargo, chaîne nightly)
npm run typecheck
```

Les tests de parité côté Solana (counter, vault, regressions, ABI identique) sont dans `../05-solana-to-evm-porter/test/porter.test.ts`.
