// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Limites déclarées par chaîne.
//
// Un même programme pivot s'exécute sur chaque interpréteur, mais chaque chaîne a ses plafonds :
// taille d'une transaction, budget de calcul, forme des adresses, ce qu'un appel peut porter.
// Jusqu'ici ces plafonds étaient éparpillés dans les clients (src/solana-anchor.ts), les pilotes
// (src/run-cardano.ts) et un générateur (src/gen-xrpl.ts), et on ne les découvrait qu'à l'exécution.
// Ici ils sont DÉCLARÉS, chaîne par chaîne, avec leur origine, et un programme peut être contrôlé
// AVANT d'être déposé : `checkLimits(module, chaîne)` dit, point d'entrée par point d'entrée, ce
// qui passe tel quel, ce qui demande un dépôt des arguments par morceaux, et ce qui est refusé.
// Après exécution, `headroom` dit quelle part du budget de calcul chaque appel a consommée.
//
// Règle de sincérité : un chiffre n'est écrit que s'il vient du protocole de la chaîne (et il est
// alors repris tel que ce dépôt l'utilise déjà), ou s'il a été mesuré ici. Ce qui n'a pas été
// vérifié reste `undefined` et le contrôle le dit (« non déclaré ») au lieu de supposer.
import { compileProgram, MAX_LIST_LENGTH, type Program } from "./bytecode.ts";
import { stmtExprs, walkExpr, type Expr, type PivotModule, type Stmt, type Type } from "./ir.ts";

/** D'où vient un chiffre. */
export type Origin = "protocole" | "mesuré" | "outil";

export interface ChainLimits {
  id: string;
  label: string;
  /** l'interpréteur qui sert cette chaîne */
  host: "evm" | "solana" | "casper" | "cardano" | "xahau" | "polkadot" | "cosmwasm" | "near" | "soroban" | "ton" | "icp" | "starknet" | "aptos" | "sui" | "algorand" | "tezos";
  /** octets d'une adresse native (le mot de 32 octets de la machine la contient) */
  addressBytes: number;
  /** octets d'arguments qu'UN appel peut porter dans une seule transaction (après les en-têtes) */
  maxCallBytes?: number;
  /** des arguments plus longs peuvent être déposés par morceaux puis lus par l'appel (taille d'un morceau) */
  stagingChunk?: number;
  /** nombre de paramètres au plus, si la chaîne en fixe un plus bas que la machine (253) */
  maxParams?: number;
  /** octets au plus pour UN paramètre */
  maxParamBytes?: number;
  /** octets au plus d'une valeur gardée dans l'état : le programme déposé doit y tenir d'un seul tenant */
  maxStoredValueBytes?: number;
  /** budget de calcul d'une transaction, par unité propre à la chaîne */
  compute?: Record<string, number>;
  /** l'interpréteur de cette chaîne ne sait pas faire (construction → raison) */
  unsupported?: Partial<Record<Feature, string>>;
  /** origine de chaque chiffre déclaré ci-dessus */
  origin: Record<string, Origin>;
  /** ce qui n'est pas déclaré, et pourquoi */
  notes: string[];
}

/** Constructions dont la disponibilité dépend de la chaîne. */
export type Feature = "token" | "xcall" | "ots_verify" | "text" | "loop";

const EVM_NOTES = [
  "pas de plafond d'arguments propre : c'est le gaz de l'appel qui borne, et le plafond de gaz d'un bloc dépend du réseau (non déclaré ici)",
  "essayé sous les règles d'une machine EVM locale, pas contre les particularités réelles de chaque réseau",
];
const evm = (id: string, label: string): ChainLimits => ({ id, label, host: "evm", addressBytes: 20, origin: { addressBytes: "protocole" }, notes: EVM_NOTES });

export const CHAIN_LIMITS: ChainLimits[] = [
  evm("ethereum", "Ethereum"),
  evm("avalanche", "Avalanche C-Chain"),
  evm("polygon", "Polygon PoS"),
  evm("xrplevm", "XRPL EVM Sidechain"),
  evm("rootstock", "Rootstock (Bitcoin)"),
  evm("bnb", "BNB Smart Chain"),
  evm("hedera", "Hedera"),
  evm("telcoin", "Telcoin Network"),
  { ...evm("tron", "Tron (TVM)"), notes: [...EVM_NOTES, "Tron a son propre compilateur, son énergie et ses adresses (préfixe 0x41, base58) : rien de cela n'est essayé, seul le binaire EVM l'est"] },
  {
    id: "solana",
    label: "Solana",
    host: "solana",
    addressBytes: 32,
    // un paquet porte 1 232 octets : signatures, clés des comptes cités et en-tête de l'appel en sortent
    // (src/solana-anchor.ts : appel direct tant que la transaction tient dans 1 232 − 8 octets ; au-delà, tampon)
    maxCallBytes: 600,
    stagingChunk: 850,
    compute: { "unités de calcul": 1_400_000 },
    origin: { addressBytes: "protocole", maxCallBytes: "outil", stagingChunk: "outil", compute: "protocole" },
    notes: [
      "maxCallBytes est la marge que prennent les clients de ce dépôt (examples/siege/chain.js) ; la limite du protocole est 1 232 octets pour la transaction entière",
      "tout compte que le programme paie doit être cité dans la transaction : le client doit le connaître avant l'appel",
    ],
  },
  {
    id: "cardano",
    label: "Cardano",
    host: "cardano",
    addressBytes: 28,
    compute: { mem: 14_000_000, cpu: 10_000_000_000 },
    origin: { addressBytes: "protocole", compute: "protocole" },
    notes: [
      "budget d'exécution : celui que src/run-cardano.ts vérifie pour chaque appel (CARDANO_TX_LIMITS)",
      "taille maximale d'une transaction : non déclarée ici (non vérifiée dans ce dépôt) ; le programme et l'état voyagent dans la transaction, ce qui borne aussi leur taille",
      "pas de code hors chaîne dans ce dépôt pour construire de vraies transactions",
    ],
  },
  {
    id: "casper",
    label: "Casper",
    host: "casper",
    addressBytes: 32,
    origin: { addressBytes: "protocole" },
    notes: ["taille d'un appel et budget de calcul : non mesurés (essais dans la machine de test Odra, qui ne les applique pas)"],
  },
  {
    id: "polkadot",
    label: "Polkadot (Asset Hub, PolkaVM)",
    host: "polkadot",
    addressBytes: 20,
    origin: { addressBytes: "outil" },
    notes: ["adresses de 20 octets : celles que voit le contrat Solidity compilé pour PolkaVM", "plafonds non mesurés ; les scénarios à date imposée ne se rejouent pas sur un vrai nœud"],
  },
  {
    id: "xahau",
    label: "Xahau (Hook)",
    host: "xahau",
    addressBytes: 20,
    maxParams: 16,
    maxParamBytes: 256,
    compute: { "instructions du Hook": 65_535 },
    unsupported: { ots_verify: "la vérification d'une signature à usage unique dépasse le plafond d'instructions d'un Hook", xcall: "pas d'appel entre programmes dans un Hook" },
    origin: { addressBytes: "protocole", maxParams: "protocole", maxParamBytes: "protocole", compute: "protocole" },
    notes: ["ici le programme n'est pas interprété : il est traduit en un Hook (src/gen-xrpl.ts), qui bloque lui-même ce qui dépasse ses plafonds"],
  },
];

/** Familles ajoutées après coup : une entrée par interpréteur, écrite quand son essai a été relancé et vérifié. */
CHAIN_LIMITS.push({
  id: "cosmwasm",
  label: "CosmWasm (chaînes Cosmos)",
  host: "cosmwasm",
  addressBytes: 32,
  maxStoredValueBytes: 128 * 1024,
  origin: { addressBytes: "outil", maxStoredValueBytes: "protocole" },
  notes: [
    "une adresse est un texte bech32 (256 octets au plus) : le mot de la machine en porte l'empreinte SHA-256 et l'interpréteur garde la table empreinte → adresse",
    "maxStoredValueBytes : lu dans cosmwasm-vm 2.3.7 (128 Kio par valeur, 64 Kio par clé)",
    "taille d'une transaction, taille du binaire déposé et gaz : paramètres de chaque chaîne Cosmos, non déclarés ici",
    "essayé dans cw-multi-test (Rust natif), pas dans une vraie machine wasm ; les paiements partent après l'appel, de façon atomique",
  ],
});

CHAIN_LIMITS.push({
  id: "soroban",
  label: "Stellar (Soroban)",
  host: "soroban",
  addressBytes: 32,
  maxStoredValueBytes: 65_536,
  compute: { instructions: 400_000_000 },
  origin: { addressBytes: "outil", maxStoredValueBytes: "protocole", compute: "protocole" },
  notes: [
    "chiffres lus dans soroban-sdk 30.0.0 (limites du réseau principal telles que le SDK les fige ; elles évoluent par vote du réseau)",
    "une adresse est une structure : le mot de la machine en porte l'empreinte SHA-256 et l'interpréteur garde la table empreinte → adresse",
    "un programme de 65 535 octets (le plafond de la machine) n'a pas été essayé contre la limite de 65 536 octets par entrée, enveloppe comprise",
    "taille d'une transaction, frais et loyer de l'état : non déclarés ; l'état non relu finit archivé (non essayé)",
    "le binaire wasm essayé n'est pas passé par l'outil officiel de Stellar : bon pour l'essai, pas pour un dépôt",
  ],
});

CHAIN_LIMITS.push({
  id: "near",
  label: "NEAR",
  host: "near",
  addressBytes: 32,
  maxCallBytes: 1_572_864,
  maxStoredValueBytes: 4_194_304,
  compute: { gaz: 300_000_000_000_000 },
  origin: { addressBytes: "outil", maxCallBytes: "protocole", maxStoredValueBytes: "protocole", compute: "protocole" },
  notes: [
    "chiffres lus dans near-parameters 0.36 ; maxCallBytes est la taille maximale d'une transaction entière (les arguments seuls : 4 194 304 octets)",
    "gaz : 300 Tgaz par appel, ce que l'essai attache ; la version 83 du protocole le porte à 1 000 Tgaz",
    "une adresse est un nom de compte (2 à 64 caractères) : le mot de la machine en porte l'empreinte SHA-256",
    "le solde en jetons d'un compte tiers n'est pas lisible dans l'appel (lecture asynchrone sur NEAR) : l'interpréteur répond NotPorted — seul écart avec la référence",
    "les paiements sortants partent après l'appel et peuvent échouer séparément (le montant est alors recrédité) ; les journaux sont plafonnés à 100 par appel",
    "essayé dans la machine wasm de nearcore, avec un banc qui joue la chaîne (pas de vrai nœud, jeton simulé)",
  ],
});

CHAIN_LIMITS.push({
  id: "ton",
  label: "TON",
  host: "ton",
  addressBytes: 32,
  compute: { gaz: 1_000_000 },
  unsupported: { token: "les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur ne les porte pas" },
  origin: { addressBytes: "protocole", compute: "protocole" },
  notes: [
    "gaz : plafond par transaction lu dans la configuration du bac à sable (@ton/sandbox, paramètre 21)",
    "mesuré : environ 1 100 de gaz par instruction pivot, soit une centaine de tours d'une petite boucle par appel — c'est LA limite sur TON (le jeu Rempart et les puissances à exposant de 64 bits la dépassent : OutOfGas)",
    "un paiement natif part après l'appel : son échec n'est pas visible du programme ; les cosignataires approuvent par un message préalable",
    "toutes les listes d'un appel réunies : 255 éléments au plus ; taille des messages et loyer de l'état : non déclarés",
    "essayé dans le bac à sable de TON, pas sur un réseau",
  ],
});

CHAIN_LIMITS.push({
  id: "icp",
  label: "Internet Computer",
  host: "icp",
  addressBytes: 29,
  maxCallBytes: 2_097_152,
  compute: { instructions: 40_000_000_000 },
  origin: { addressBytes: "protocole", maxCallBytes: "mesuré", compute: "mesuré" },
  notes: [
    "mesuré dans PocketIC 16.1.0 (sous-réseau d'application) : un message de plus de 2 Mio est refusé, une boucle sans fin est arrêtée à 40 milliards d'instructions",
    "une adresse est un principal (29 octets au plus) : le mot de la machine en porte l'empreinte SHA-256 et l'interpréteur garde la table",
    "un appel ne porte pas de valeur : monnaie et jetons passent par une bourse tenue par l'interpréteur, alimentée depuis un grand livre ICRC ; les paiements sortants sont poussés après l'appel",
    "le solde en jetons d'un compte est une lecture asynchrone : NotPorted ; c'est le contrat qui paie le calcul (cycles), pas l'appelant",
    "essayé avec un grand livre d'essai maison, pas avec le vrai grand livre ICRC ni sur le réseau ; le journal des événements grossit sans borne",
  ],
});

CHAIN_LIMITS.push({
  id: "starknet",
  label: "StarkNet",
  host: "starknet",
  addressBytes: 32,
  compute: { "gaz Sierra": 1_000_000_000 },
  origin: { addressBytes: "protocole", compute: "protocole" },
  notes: [
    "gaz : plafond d'exécution lu dans les constantes de blockifier embarquées par Starknet Foundry 0.65.0 (1,0 à 1,1 milliard selon la version) ; aussi 5 000 éléments par appel, non converti ici en octets",
    "une adresse tient sur 251 bits dans un mot de 32 octets ; la monnaie native est un jeton prélevé après approbation ; les cosignataires approuvent par un appel préalable",
    "mesuré dans la machine de test de Cairo (scarb cairo-test), qui sous-évalue les accès à l'état : environ 41 000 de gaz par instruction pivot, 4 400 par octet de programme à chaque appel ; une signature à usage unique prend près de la moitié d'une transaction",
    "pas joué sous snforge (il lui manque un binaire sur cette machine), ni sur un nœud, ni sur un réseau ; le dépassement de gaz n'est pas exercé",
  ],
});

CHAIN_LIMITS.push({
  id: "aptos",
  label: "Aptos",
  host: "aptos",
  addressBytes: 32,
  maxCallBytes: 65_387,
  maxStoredValueBytes: 65_412,
  compute: { "unités de gaz d'exécution": 9_200 },
  origin: { addressBytes: "protocole", maxCallBytes: "mesuré", maxStoredValueBytes: "mesuré", compute: "outil" },
  notes: [
    "barème de la genèse locale de l'Aptos CLI 9.6.0 (version 54) : transaction de 65 536 octets, 9 200 unités de gaz d'exécution, 8 192 écritures, 1 Mo par écriture ; le barème d'un réseau réel n'a pas été relu",
    "mesuré : ≈ 0,62 unité par instruction pivot, ≈ 1 600 tours d'une petite boucle par appel ; un appel vide 85 unités ; le coût est dominé par les frais de stockage (400 000 octas par nouvelle entrée d'état)",
    "le programme doit tenir dans la transaction de dépôt : 65 412 octets",
    "jetons : actifs fongibles seulement, montants sur 64 bits ; signer un appel permet au programme de prélever chez le signataire (pas d'allowance) ; 4 cosignataires au plus (transaction multi-agents)",
    "essayé dans la machine Move et la chaîne simulée de l'outil, pas sur un réseau",
  ],
});

CHAIN_LIMITS.push({
  id: "sui",
  label: "Sui",
  host: "sui",
  addressBytes: 32,
  maxCallBytes: 16_384,
  compute: { "unités de calcul": 5_000_000 },
  origin: { addressBytes: "protocole", maxCallBytes: "protocole", compute: "protocole" },
  notes: [
    "lu dans sui-protocol-config au commit de la CLI 1.85.2 : 5 000 000 d'unités de calcul par transaction, argument de 16 Kio, transaction de 128 Kio, objet de 250 Kio, paquet de 100 Kio, 1 000 entrées de table touchées par transaction, 1 024 événements ; la version de protocole du réseau principal n'a pas été relue",
    "mesuré dans le compteur de sui move test : ≈ 104 unités par instruction pivot au palier le plus cher, soit ≈ 45 000 instructions simples ou ≈ 5 000 tours d'une petite boucle par transaction ; un appel vide 43 unités",
    "un programme de plus de 16 Kio se dépose en plusieurs morceaux",
    "le solde en jetons d'un compte n'est pas lisible depuis un contrat (les Coin<T> sont des objets possédés) : NotPorted ; un seul type de jeton par appel ; les cosignataires approuvent par une transaction préalable",
    "essayé dans sui move test, sans nœud ni réseau ; frais de stockage non mesurés",
  ],
});

CHAIN_LIMITS.push({
  id: "algorand",
  label: "Algorand (AVM)",
  host: "algorand",
  addressBytes: 32,
  maxCallBytes: 4096,
  maxParams: 63,
  maxStoredValueBytes: 28_658,
  compute: { "opcodes AVM par groupe": 189_000 },
  origin: { addressBytes: "protocole", maxCallBytes: "mesuré", maxParams: "mesuré", maxStoredValueBytes: "mesuré", compute: "protocole" },
  notes: [
    "paramètres de consensus lus dans `goal protocols` de go-algorand 5.1.1 (AVM 13) et vérifiés par test/algorand-host.test.ts : 700 opcodes par appel d'application, mis en commun sur un groupe de 16 transactions et 256 appels internes",
    "budget mesuré : appel vide 211 ; 32 à 150 opcodes AVM par instruction pivot simple ; plus gros appel accepté 175 700 (16 transactions, 247 relances)",
    "maxCallBytes : textes longs et listes d'un appel, assemblés en une valeur de l'AVM (4 096 octets) : 127 éléments pour une liste seule ; les arguments simples tiennent à part (63 mots)",
    "maxStoredValueBytes : plus grand programme déposé en un groupe (14 transactions de 2 047 octets) ; un mot d'état est une boîte de 32 octets",
    "journaux : 1 024 octets par appel, dont 40 pour la valeur renvoyée (27 événements sans argument au plus)",
    "le solde minimal des boîtes créées est payé par le groupe de l'appel ; les jetons (ASA) passent par un dépôt chez l'hôte dans le groupe, et tout destinataire doit être inscrit au jeton",
    "essayé sur un nœud algod privé en mode développeur, pas sur un réseau ; un client réel doit simuler l'appel pour déclarer ses ressources",
  ],
});

CHAIN_LIMITS.push({
  id: "tezos",
  label: "Tezos",
  host: "tezos",
  addressBytes: 20,
  compute: { "unités de gaz par opération": 1_040_000 },
  origin: { addressBytes: "protocole", compute: "protocole" },
  notes: [
    "protocole PtUSHuai, celui qu'annonce octez-client 26.0 (src/run-tezos.ts) : chaque opération est demandée avec 1 040 000 unités de gaz et 60 000 octets de stockage payés. La chaîne locale est octez-client --mode mockup, sans nœud.",
    "une adresse implicite est l'empreinte blake2b sur 20 octets de la clé ed25519 (tz1) ; le mot de la machine la contient.",
    "le plafond de stockage d'une opération n'est pas repris comme taille maximale d'une valeur : test/tezos-host.test.ts attend qu'un programme de 60 100 octets ne soit pas déposé (la machine en admet 65 535) et que 2 000 mots nouveaux dépassent les 60 000 octets. Le plus grand programme accepté n'est pas mesuré.",
    "le même essai attend un tour de boucle de 9 instructions pivot entre 5 et 60 unités de gaz ; ce n'est pas un plafond, donc non déclaré comme budget.",
    "taille maximale d'un appel non déclarée. Le banc refuse lui-même un montant joint supérieur au solde de scénario (InsufficientBalance) : chaque compte porte une réserve de 1 000 tez pour les frais, que la chaîne accepterait.",
    "jetons FA2 : l'appelant autorise l'interpréteur par update_operators. Avec le jeton d'essai qui expose la vue get_balance, aucun écart de corpus n'est déclaré. Sans cette vue, le solde d'un compte auprès d'un jeton répond NotPorted (balance_of répond par un rappel). Les décimales d'un jeton (0x68) répondent NotPorted ; aucun cas du corpus ne les exerce.",
    "essayé sur une chaîne locale mockup, pas sur un réseau. Les frais de boulanger ne sont pas modélisés : les appels passent à frais nuls.",
  ],
});

export const limitsOf = (id: string): ChainLimits => {
  const c = CHAIN_LIMITS.find((x) => x.id === id);
  if (!c) throw new Error(`chaîne ${id} : aucune limite déclarée (${CHAIN_LIMITS.map((x) => x.id).join(", ")})`);
  return c;
};

export interface Finding {
  entry: string;
  /** refusé : ne passera pas sur cette chaîne ; morceaux : passe en plusieurs transactions ; info */
  level: "refusé" | "morceaux" | "info";
  message: string;
}
export interface EntryReport {
  name: string;
  /** octets d'arguments hors listes */
  fixedBytes: number;
  /** nombre de paramètres liste */
  lists: number;
  /** octets d'arguments si chaque liste est pleine (MAX_LIST_LENGTH éléments) */
  worstBytes: number;
  /** éléments de liste qu'un appel direct peut porter au total, si la chaîne plafonne l'appel */
  directListItems?: number;
  uses: Feature[];
}
export interface LimitsReport {
  chain: string;
  program: Program;
  entries: EntryReport[];
  findings: Finding[];
  /** points d'entrée qui ne passeront pas sur cette chaîne (refusés ici, ou déjà bloqués par le compilateur) */
  refused: string[];
}

const isList = (t: Type): boolean => t.k === "array";
function stmtsOf(body: Stmt[], out: Stmt[] = []): Stmt[] {
  for (const s of body) {
    out.push(s);
    const any = s as unknown as { then?: Stmt[]; else?: Stmt[]; body?: Stmt[] };
    if (any.then) stmtsOf(any.then, out);
    if (any.else) stmtsOf(any.else, out);
    if (any.body) stmtsOf(any.body, out);
  }
  return out;
}
/** Constructions sensibles à la chaîne qu'un corps utilise, sous-programmes compris. */
function usesOf(m: PivotModule, body: Stmt[], seen = new Set<string>()): Set<Feature> {
  const out = new Set<Feature>();
  for (const s of stmtsOf(body)) {
    if (s.k === "while") out.add("loop");
    if (s.k === "transfer" && (s.asset as { kind: string }).kind !== "native") out.add("token");
    for (const e of stmtExprs(s))
      walkExpr(e, (x: Expr) => {
        if (x.k === "xcall") out.add("xcall");
        if (x.k === "call" && x.fn === "ots_verify") out.add("ots_verify");
        if (x.k === "call" && (x.fn === "concat" || x.fn === "text")) out.add("text");
        if (x.k === "call" && (x.fn === "balance" || x.fn === "decimals")) out.add("token");
        if (x.k === "icall" && !seen.has(x.fn)) {
          seen.add(x.fn);
          const f = (m.functions ?? []).find((y) => y.name === x.fn);
          if (f) for (const u of usesOf(m, f.body, seen)) out.add(u);
        }
      });
  }
  return out;
}

/**
 * Contrôle un programme contre les limites déclarées d'une chaîne, avant tout dépôt.
 * Ne remplace pas la mesure : un point d'entrée « sans remarque » peut encore dépasser le budget
 * de calcul à l'exécution (voir `headroom`).
 */
export function checkLimits(m: PivotModule, chain: string): LimitsReport {
  const c = limitsOf(chain);
  const program = compileProgram(m);
  const findings: Finding[] = [];
  const entries: EntryReport[] = [];
  const codeBytes = (program.code.length - 2) / 2;
  if (c.maxStoredValueBytes !== undefined && codeBytes > c.maxStoredValueBytes) findings.push({ entry: "*", level: "refusé", message: `programme de ${codeBytes} octets : ${c.maxStoredValueBytes} au plus par valeur d'état sur ${c.label}` });
  for (const ep of m.entrypoints) {
    const compiled = program.entries.find((e) => e.name === ep.name);
    if (compiled?.blocked) findings.push({ entry: ep.name, level: "refusé", message: `bloqué par le compilateur : ${compiled.reason ?? "construction non traduite"}` });
    const lists = ep.params.filter((p) => isList(p.type)).length;
    // un mot par paramètre (zéro pour une liste), puis chaque liste : 4 octets d'en-tête et un mot par élément
    const fixedBytes = 1 + 32 * ep.params.length + 4 * lists;
    const worstBytes = fixedBytes + 32 * MAX_LIST_LENGTH * lists;
    const uses = [...usesOf(m, ep.body)].sort();
    const report: EntryReport = { name: ep.name, fixedBytes, lists, worstBytes, uses };
    for (const u of uses) if (c.unsupported?.[u]) findings.push({ entry: ep.name, level: "refusé", message: c.unsupported[u]! });
    if (c.maxParams !== undefined && ep.params.length > c.maxParams) findings.push({ entry: ep.name, level: "refusé", message: `${ep.params.length} paramètres : ${c.maxParams} au plus sur ${c.label}` });
    if (c.maxParamBytes !== undefined && lists > 0) {
      const items = Math.floor((c.maxParamBytes - 4) / 32);
      findings.push({ entry: ep.name, level: "info", message: `un paramètre tient ${c.maxParamBytes} octets sur ${c.label} : ${items} éléments au plus par liste` });
    }
    if (c.maxCallBytes !== undefined) {
      if (fixedBytes > c.maxCallBytes) {
        if (c.stagingChunk) findings.push({ entry: ep.name, level: "morceaux", message: `${fixedBytes} octets d'arguments avant même les listes : ${Math.ceil(fixedBytes / c.stagingChunk)} dépôts par morceaux puis l'appel` });
        else findings.push({ entry: ep.name, level: "refusé", message: `${fixedBytes} octets d'arguments : ${c.maxCallBytes} au plus par appel sur ${c.label}` });
      } else if (lists > 0) {
        report.directListItems = Math.floor((c.maxCallBytes - fixedBytes) / 32);
        if (worstBytes > c.maxCallBytes) {
          const worst = c.stagingChunk ? `jusqu'à ${Math.ceil(worstBytes / c.stagingChunk)} dépôts par morceaux puis l'appel pour des listes pleines` : `au-delà, l'appel est refusé sur ${c.label}`;
          findings.push({ entry: ep.name, level: c.stagingChunk ? "morceaux" : "info", message: `en une transaction : ${report.directListItems} éléments de liste au plus ; ${worst}` });
        }
      }
    }
    entries.push(report);
  }
  const refused = [...new Set(findings.filter((f) => f.level === "refusé").map((f) => f.entry))];
  return { chain, program, entries, findings, refused };
}

/** Le même contrôle sur toutes les chaînes déclarées : chaîne → points d'entrée refusés. */
export const checkEverywhere = (m: PivotModule): Record<string, string[]> => Object.fromEntries(CHAIN_LIMITS.map((c) => [c.id, checkLimits(m, c.id).refused]));

/**
 * Part du budget de calcul consommée par chaque appel mesuré (0 à 1, par unité de la chaîne), et
 * le pire. `costs` : ce que le pilote de la chaîne a mesuré (un nombre, ou un nombre par unité).
 * Rend `undefined` si la chaîne ne déclare pas de budget : on ne suppose rien.
 */
export function headroom(chain: string, costs: (number | bigint | Record<string, number>)[]): { worst: number; unit: string; step: number; shares: number[] } | undefined {
  const budget = limitsOf(chain).compute;
  if (!budget || !costs.length) return undefined;
  const units = Object.keys(budget);
  let best = { worst: 0, unit: units[0], step: 0 };
  const shares = costs.map((cost, step) => {
    let share = 0;
    for (const unit of units) {
      const used = typeof cost === "object" ? cost[unit] : units.length === 1 ? Number(cost) : undefined;
      if (used === undefined) continue;
      const s = used / budget[unit];
      if (s > share) share = s;
      if (s > best.worst) best = { worst: s, unit, step };
    }
    return share;
  });
  return { ...best, shares };
}
