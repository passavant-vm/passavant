#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Matrice de traduction :  node src/translation-matrix.ts [--write] [--cache fichier.json] [--compile evm,solana,…]
//
// « La traduction des contrats doit se faire dans tous les sens. » Ce fichier MESURE où on en est,
// sans rien corriger : pour chaque contrat d'exemple de chaque lecteur (dépôts voisins 05 à 28),
//   1. le lecteur de sa chaîne le lit (même commande `pivot` que site/server.ts) → module pivot, validé ;
//   2. chaque générateur d'ici le traduit ; on relève, point d'entrée par point d'entrée, s'il est
//      traduit ou bloqué (`NotPorted`), et pourquoi ;
//   3. le compilateur de programmes pour les interpréteurs en chaîne (src/bytecode.ts) dit ce qu'il accepte ;
//   4. si l'outil de la cible est demandé, le code produit est compilé. Sinon : « non compilé ici ».
//
// Un point d'entrée bloqué l'est soit par le LECTEUR (le pivot contient un élément `opaque` : la
// construction d'origine n'a pas été lue), soit par le GÉNÉRATEUR (le pivot est complet, la cible ne
// sait pas l'écrire). Le classement de ces raisons, par nombre de points d'entrée bloqués, est la
// liste de travail.
//
// Compilations (une variable par outil, comme les tests gen-*.test.ts) :
//   solc            toujours (en mémoire)
//   PIVOT_CARGO=1   Solana (Anchor) et Casper (Odra) : `cargo check`
//   PIVOT_AIKEN=1   Cardano : `aiken check` (PIVOT_AIKEN_BIN = chemin du binaire)
//   PIVOT_ZIG=…     XRPL : Hook C → WebAssembly (`zig cc`)
//   PIVOT_COSMWASM=1  CosmWasm : `cargo check` (verrou de cosmwasm-host/ ; dossier PIVOT_COSMWASM_TARGET)
//   PIVOT_NEAR=1      NEAR : `cargo check --target wasm32-unknown-unknown` (verrou de near-host/ ; dossier PIVOT_NEAR_TARGET)
//   PIVOT_SOROBAN=1   Soroban : `cargo check` (verrou de soroban-host/ ; dossier PIVOT_SOROBAN_TARGET)
//   PIVOT_TON=1       TON : FunC compilé par func-js (paquets de ton-host/node_modules)
//   PIVOT_CLARINET=1  Stacks : `clarinet check` (PIVOT_CLARINET_BIN = chemin du binaire)
//   PIVOT_APTOS=1     Aptos : `aptos move compile` (PIVOT_APTOS_BIN, cache git PIVOT_APTOS_HOME)
//   PIVOT_SUI=1       Sui : `sui move build` (PIVOT_SUI_BIN, cache git HOME PIVOT_SUI_HOME, MOVE_HOME = ce dossier + /.move)
//   PIVOT_SCARB=1     Starknet : `scarb build` (PIVOT_SCARB_BIN)
//   PIVOT_LIGO=1      Tezos : `ligo compile contract` (PIVOT_TEZOS_LIGO). Pas PIVOT_TEZOS : ce drapeau-là rejoue l'interpréteur.
//   PIVOT_GOAL=1      Algorand : `goal clerk compile` (PIVOT_GOAL_BIN)
//   PIVOT_IC_CDK=1    Internet Computer : `cargo check --target wasm32-unknown-unknown`. Pas PIVOT_ICP : ce drapeau-là rejoue l'interpréteur.
//   PIVOT_SBF_GEN=1   Solana natif : `cargo-build-sbf` (PIVOT_SBF_BIN). Pas PIVOT_SBF_TARGET_DIR : ce dossier-là est celui de l'interpréteur.
// `--compile a,b` restreint aux cibles nommées ; `--cache f.json` garde les résultats de compilation
// (clé = empreinte des fichiers produits) pour lancer les outils un par un.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { compileProgram } from "./bytecode.ts";
import { generateAiken } from "./gen-aiken.ts";
import { generateAnchor } from "./gen-anchor.ts";
import { generateCosmwasm } from "./gen-cosmwasm.ts";
import { generateNear } from "./gen-near.ts";
import { generateOdra } from "./gen-odra.ts";
import { generateSolidity } from "./gen-solidity.ts";
import { generateSoroban } from "./gen-soroban.ts";
import { generateAptos } from "./gen-aptos.ts";
import { generateCairo } from "./gen-cairo.ts";
import { generateSui } from "./gen-sui.ts";
import { generateClarity } from "./gen-clarity.ts";
import { generateTon } from "./gen-ton.ts";
import { generateXrpl } from "./gen-xrpl.ts";
import { generateAlgorand } from "./gen-algorand.ts";
import { generateTezos } from "./gen-tezos.ts";
import { generateIcp } from "./gen-icp.ts";
import { generateSbf } from "./gen-sbf.ts";
import { generateTron } from "./gen-tron.ts";
import { generateInk } from "./gen-ink.ts";
import { generateCompact } from "./gen-compact.ts";
import { generateBtc } from "./gen-btc.ts";
import { stmtExprs, walkExpr, walkStmts, type Entrypoint, type PivotModule } from "./ir.ts";
import { validate } from "./validate.ts";

const ROOT = new URL("../../", import.meta.url).pathname;
const HERE = new URL("../", import.meta.url).pathname;

// ───────────────────────────── sources : les exemples des lecteurs

export interface SourceExample {
  /** langue d'origine (clé de SOURCE_LANGUAGES) */
  language: string;
  /** nom court de l'exemple */
  name: string;
  /** arguments de `node <lecteur>/src/cli.ts pivot …`, sans la sortie */
  args: string[];
  /** le lecteur écrit un fichier (`-o x.pivot.json`) ou un dossier de modules (XRPL) */
  out: "file" | "dir";
}
export interface SourceLanguage {
  key: string;
  label: string;
  /** dépôt du lecteur */
  reader: string;
  /** chaîne d'origine : la cible de même nom est un aller-retour ; « polkadot » n'a pas de cible (pas de générateur ink!) */
  chain: TargetKey | "polkadot";
  /** exemples du dépôt, tels que ses propres tests les lisent */
  examples: (dir: string) => Omit<SourceExample, "language">[];
}

/**
 * Exemples d'un lecteur « un fichier par contrat » : chaque `examples/<nom><ext>`, ou — quand le lecteur range
 * l'exemple dans un projet — chaque dossier `examples/<nom>/` qui contient un fichier de cette extension à sa racine,
 * dans `src/` ou dans `sources/`. Le lecteur reçoit le chemin tel quel ; s'il ne sait pas le lire, c'est un échec de lecture, dit comme tel.
 */
function byExtension(d: string, ext: string): Omit<SourceExample, "language">[] {
  const root = path.join(d, "examples");
  const holds = (dir: string): boolean => ["", "src", "sources"].some((sub) => fs.existsSync(path.join(dir, sub)) && fs.readdirSync(path.join(dir, sub)).some((f) => f.endsWith(ext)));
  return fs
    .readdirSync(root)
    .sort()
    .filter((f) => (fs.statSync(path.join(root, f)).isDirectory() ? holds(path.join(root, f)) : f.endsWith(ext)))
    .map((f) => ({ name: f.endsWith(ext) ? f.slice(0, -ext.length) : f, args: [path.join(root, f)], out: "file" as const }));
}
const dirs = (p: string): string[] => (fs.existsSync(p) ? fs.readdirSync(p).sort().filter((f) => fs.statSync(path.join(p, f)).isDirectory()) : []);
/** Fichiers du programme SPL Token, dans l'ordre de 09-solana-native-reader/test/reader.test.ts. */
const SPL_FILES = ["program/src/processor.rs", "program/src/lib.rs", "interface/src/state.rs", "interface/src/instruction.rs", "interface/src/error.rs", "interface/src/native_mint.rs"];

export const SOURCE_LANGUAGES: SourceLanguage[] = [
  {
    key: "solidity",
    label: "Solidity (EVM)",
    reader: "08-evm-reader",
    chain: "evm",
    // test/reader.test.ts : examples/<Nom>.sol
    examples: (d) => fs.readdirSync(path.join(d, "examples")).sort().filter((f) => f.endsWith(".sol")).map((f) => ({ name: f.replace(/\.sol$/, ""), args: [path.join(d, "examples", f)], out: "file" })),
  },
  {
    key: "anchor",
    label: "Rust Anchor (Solana)",
    reader: "05-solana-to-evm-porter",
    chain: "solana",
    // test/scenario.test.ts : `pivot examples/vault`
    examples: (d) => dirs(path.join(d, "examples")).map((n) => ({ name: n, args: [path.join(d, "examples", n)], out: "file" })),
  },
  {
    key: "solana-native",
    label: "Rust natif (Solana)",
    reader: "09-solana-native-reader",
    chain: "solana",
    // test/reader.test.ts : tally = processor.rs ; spl-token = six fichiers nommés
    examples: (d) =>
      dirs(path.join(d, "examples")).map((n) =>
        n === "spl-token"
          ? { name: n, args: [...SPL_FILES.map((f) => path.join(d, "examples", n, f)), "--name", "spl_token", "--license", "Apache-2.0"], out: "file" as const }
          : { name: n, args: [path.join(d, "examples", n), "--name", n.replace(/[^a-z0-9_]/gi, "_")], out: "file" as const },
      ),
  },
  {
    key: "casper",
    label: "Rust Odra (Casper)",
    reader: "06-casper-to-evm-porter",
    chain: "casper",
    // test/porter.test.ts et scenario.test.ts : examples/<nom>/contract
    examples: (d) => dirs(path.join(d, "examples")).filter((n) => fs.existsSync(path.join(d, "examples", n, "contract"))).map((n) => ({ name: n, args: [path.join(d, "examples", n, "contract")], out: "file" })),
  },
  {
    key: "xrpl",
    label: "XRPL (transactions natives et Hooks)",
    reader: "07-xrpl-to-evm-porter",
    chain: "xrpl",
    // test/porter.test.ts : `pivot examples/<nom> -o <dossier>` : un module pour l'application, un par Hook
    examples: (d) => dirs(path.join(d, "examples")).map((n) => ({ name: n, args: [path.join(d, "examples", n)], out: "dir" })),
  },
  {
    key: "aiken",
    label: "Aiken (Cardano)",
    reader: "10-cardano-aiken-reader",
    chain: "cardano",
    // test/reader.test.ts : examples/<nom>/validators/<nom>.ak
    examples: (d) => dirs(path.join(d, "examples")).filter((n) => fs.existsSync(path.join(d, "examples", n, "validators", `${n}.ak`))).map((n) => ({ name: n, args: [path.join(d, "examples", n, "validators", `${n}.ak`)], out: "file" })),
  },
  {
    key: "cosmwasm",
    label: "Rust CosmWasm (Cosmos)",
    reader: "11-cosmwasm-reader",
    chain: "cosmos",
    // README : `pivot examples/escrow` (dossier de la caisse)
    examples: (d) => dirs(path.join(d, "examples")).map((n) => ({ name: n, args: [path.join(d, "examples", n)], out: "file" })),
  },
  {
    key: "near",
    label: "Rust near-sdk (NEAR)",
    reader: "12-near-reader",
    chain: "near",
    // README : `pivot examples/escrow` (dossier de la caisse)
    examples: (d) => dirs(path.join(d, "examples")).map((n) => ({ name: n, args: [path.join(d, "examples", n)], out: "file" })),
  },
  {
    key: "soroban",
    label: "Rust soroban-sdk (Stellar)",
    reader: "13-soroban-reader",
    chain: "stellar",
    // test/reader.test.ts : `pivot examples/counter` (dossier de la caisse)
    examples: (d) => dirs(path.join(d, "examples")).map((n) => ({ name: n, args: [path.join(d, "examples", n)], out: "file" })),
  },
  {
    key: "func",
    label: "FunC (TON)",
    reader: "14-ton-reader",
    chain: "ton",
    // README : `pivot examples/jar.fc`
    examples: (d) => fs.readdirSync(path.join(d, "examples")).sort().filter((f) => f.endsWith(".fc")).map((f) => ({ name: f.replace(/\.fc$/, ""), args: [path.join(d, "examples", f)], out: "file" })),
  },
  {
    key: "clarity",
    label: "Clarity (Stacks)",
    reader: "15-clarity-reader",
    chain: "stacks",
    // README : `pivot examples/counter.clar`
    examples: (d) => byExtension(d, ".clar"),
  },
  {
    key: "move",
    label: "Move (Aptos)",
    reader: "16-aptos-reader",
    chain: "aptos",
    // README : `pivot examples/counter.move`
    examples: (d) => byExtension(d, ".move"),
  },
  {
    key: "sui",
    label: "Move (Sui)",
    reader: "17-sui-reader",
    chain: "sui",
    // README : `pivot examples/counter.move`
    examples: (d) => byExtension(d, ".move"),
  },
  {
    key: "cairo",
    label: "Cairo (Starknet)",
    reader: "18-cairo-reader",
    chain: "starknet",
    // README : `pivot examples/counter.cairo`
    examples: (d) => byExtension(d, ".cairo"),
  },
  {
    key: "michelson",
    label: "Michelson (Tezos)",
    reader: "19-michelson-reader",
    chain: "tezos",
    // README : `pivot examples/counter.tz`
    examples: (d) => byExtension(d, ".tz"),
  },
  {
    key: "vyper",
    label: "Vyper (EVM)",
    reader: "20-vyper-reader",
    chain: "evm",
    // README : `pivot examples/counter.vy`
    examples: (d) => byExtension(d, ".vy"),
  },
  {
    key: "motoko",
    label: "Motoko (Internet Computer)",
    reader: "21-motoko-reader",
    chain: "icp",
    // README : `pivot examples/counter.mo`
    examples: (d) => byExtension(d, ".mo"),
  },
  {
    key: "tolk",
    label: "Tolk (TON)",
    reader: "23-tolk-reader",
    chain: "ton",
    // README : `pivot examples/counter.tolk`
    examples: (d) => byExtension(d, ".tolk"),
  },
  {
    key: "tact",
    label: "Tact (TON)",
    reader: "24-tact-reader",
    chain: "ton",
    // README : `pivot examples/counter.tact`
    examples: (d) => byExtension(d, ".tact"),
  },
  {
    key: "nearjs",
    label: "JavaScript (NEAR)",
    reader: "25-nearjs-reader",
    chain: "near",
    // README : `pivot examples/counter.js`
    examples: (d) => byExtension(d, ".js"),
  },
  {
    key: "icp-rs",
    label: "Rust ic-cdk (Internet Computer)",
    reader: "22-icp-reader",
    chain: "icp",
    // un exemple est une caisse (`pivot examples/counter`, dossier avec src/lib.rs) ou, avant, un fichier (`pivot examples/counter.rs`)
    examples: (d) => byExtension(d, ".rs"),
  },
  {
    key: "casper-rs",
    label: "Rust casper-contract (Casper)",
    reader: "26-casper-reader",
    chain: "casper",
    // README : `pivot examples/counter.rs`
    examples: (d) => byExtension(d, ".rs"),
  },
  {
    key: "plutus",
    label: "Plinth (Plutus, Cardano)",
    reader: "27-plutus-reader",
    chain: "cardano",
    // README : `pivot examples/Counter.hs`
    examples: (d) => byExtension(d, ".hs"),
  },
  {
    key: "ink",
    label: "Rust ink! (Polkadot)",
    reader: "28-ink-reader",
    chain: "polkadot",
    // README : `pivot examples/counter.rs`
    examples: (d) => byExtension(d, ".rs"),
  },
];
/** Numéros du premier et du dernier dépôt de lecteur enregistré (« 05 à 28 »). */
const READER_SPAN = ((n) => `${n[0]} à ${n[n.length - 1]}`)(SOURCE_LANGUAGES.map((l) => l.reader.slice(0, 2)).sort());

/** Tous les exemples trouvés sur cette machine. */
export function discoverExamples(): SourceExample[] {
  return SOURCE_LANGUAGES.flatMap((l) => {
    const d = path.join(ROOT, l.reader);
    return fs.existsSync(path.join(d, "examples")) ? l.examples(d).map((e) => ({ ...e, language: l.key })) : [];
  });
}

// ───────────────────────────── cibles

export type TargetKey = "evm" | "solana" | "casper" | "xrpl" | "cardano" | "cosmos" | "near" | "stellar" | "ton" | "stacks" | "aptos" | "sui" | "starknet" | "tezos" | "algorand" | "icp" | "sbf" | "tron" | "ink" | "midnight" | "btc";
export const TARGETS: { key: TargetKey; label: string; tool: string }[] = [
  { key: "evm", label: "EVM (Solidity)", tool: "solc en mémoire" },
  { key: "solana", label: "Solana (Anchor)", tool: "cargo check (PIVOT_CARGO=1)" },
  { key: "casper", label: "Casper (Odra)", tool: "cargo check (PIVOT_CARGO=1)" },
  { key: "xrpl", label: "XRPL (Hook Xahau, C)", tool: "zig cc (PIVOT_ZIG)" },
  { key: "cardano", label: "Cardano (Aiken)", tool: "aiken check (PIVOT_AIKEN=1)" },
  { key: "cosmos", label: "Cosmos (CosmWasm)", tool: "cargo check (PIVOT_COSMWASM=1)" },
  { key: "near", label: "NEAR (near-sdk)", tool: "cargo check --target wasm32-unknown-unknown (PIVOT_NEAR=1)" },
  { key: "stellar", label: "Stellar (Soroban)", tool: "cargo check (PIVOT_SOROBAN=1)" },
  { key: "ton", label: "TON (FunC)", tool: "func-js (PIVOT_TON=1)" },
  { key: "stacks", label: "Stacks (Clarity)", tool: "clarinet check (PIVOT_CLARINET=1)" },
  { key: "aptos", label: "Aptos (Move)", tool: "aptos move compile (PIVOT_APTOS=1)" },
  { key: "sui", label: "Sui (Move)", tool: "sui move build (PIVOT_SUI=1)" },
  { key: "starknet", label: "Starknet (Cairo)", tool: "scarb build (PIVOT_SCARB=1)" },
  { key: "tezos", label: "Tezos (CameLIGO)", tool: "ligo compile contract (PIVOT_LIGO=1)" },
  { key: "algorand", label: "Algorand (TEAL)", tool: "goal clerk compile (PIVOT_GOAL=1)" },
  { key: "icp", label: "Internet Computer (ic-cdk)", tool: "cargo check --target wasm32-unknown-unknown (PIVOT_IC_CDK=1)" },
  { key: "sbf", label: "Solana natif (SBF)", tool: "cargo-build-sbf (PIVOT_SBF_GEN=1)" },
  { key: "tron", label: "Tron (TVM, Solidity)", tool: "tron-solc via tronbox (PIVOT_TRON=1)" },
  { key: "ink", label: "Polkadot (ink!)", tool: "cargo contract check (PIVOT_INK=1)" },
  { key: "midnight", label: "Midnight (Compact)", tool: "compactc 0.37.0 (PIVOT_MIDNIGHT=1)" },
  { key: "btc", label: "Bitcoin (Script P2PKH)", tool: "mini-VM run-btc, toujours hors ligne" },
];
/** La troisième voie : pas une traduction, un programme pour l'interpréteur de chaque chaîne. */
export const INTERP = "interp";
export type Column = TargetKey | typeof INTERP;
export const COLUMNS: Column[] = [...TARGETS.map((t) => t.key), INTERP];
/** Les colonnes par groupes de cinq : un tableau plus large ne se lit plus. */
const COLUMN_GROUPS: Column[][] = Array.from({ length: Math.ceil(COLUMNS.length / 5) }, (_, i) => COLUMNS.slice(i * 5, i * 5 + 5));
const columnLabel = (c: Column): string => (c === INTERP ? "Interpréteurs (programme pivot)" : TARGETS.find((t) => t.key === c)!.label);

/**
 * Sort d'un point d'entrée pour une cible :
 *   traduit      écrit en entier dans la langue cible
 *   lecteur      bloqué : le pivot contient un élément opaque (le lecteur n'a pas lu la construction)
 *   generateur   bloqué : le pivot est complet, la cible ne sait pas l'écrire
 *   hors-chaine  lecture (`view`) sans transaction sur Cardano : rien n'est écrit, l'état se lit dans le datum
 *   echec        le générateur a levé une exception pour tout le module
 */
export type Verdict = "traduit" | "lecteur" | "generateur" | "hors-chaine" | "echec";
export interface EpResult {
  verdict: Verdict;
  reasons: string[];
}
export interface CompileResult {
  /** ok / erreur : compilé pendant cette exécution ; cache : résultat repris d'une exécution précédente ; non : non compilé ici */
  status: "ok" | "erreur" | "non";
  detail?: string;
  /** date d'une compilation reprise du cache */
  cachedAt?: string;
}
export interface TargetResult {
  error?: string;
  eps: Record<string, EpResult>;
  compile: CompileResult;
}
export interface ModuleRow {
  language: string;
  example: string;
  module: string;
  entrypoints: string[];
  /** points d'entrée que le lecteur a laissés opaques → raisons */
  opaque: Record<string, string[]>;
  warnings: number;
  columns: Record<Column, TargetResult>;
}
export interface ReadFailure {
  language: string;
  example: string;
  error: string;
  log: string;
}
export interface Matrix {
  date: string;
  rows: ModuleRow[];
  failures: ReadFailure[];
  /** exemples lus, par langue */
  examples: Record<string, string[]>;
  /** cibles dont le code a été compilé pendant cette exécution */
  compiled: TargetKey[];
}

// ───────────────────────────── lecture

const tail = (s: string, n = 1500): string => s.trim().slice(-n);
const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));
/** Message d'une exception inattendue, avec l'endroit du code où elle est partie. */
const crash = (e: unknown): string => {
  const at = e instanceof Error ? /\/src\/([\w-]+\.ts:\d+)/.exec(e.stack ?? "")?.[1] : undefined;
  return `${message(e).replace(/\s+/g, " ").slice(0, 200)}${at ? ` (${at})` : ""}`;
};

/** Lance le lecteur d'un exemple ; rend ses modules pivot, ou l'échec. */
export function readExample(ex: SourceExample, work: string): { modules: PivotModule[]; failure?: ReadFailure } {
  const lang = SOURCE_LANGUAGES.find((l) => l.key === ex.language)!;
  const cli = path.join(ROOT, lang.reader, "src", "cli.ts");
  const fail = (error: string, log = ""): { modules: PivotModule[]; failure: ReadFailure } => ({ modules: [], failure: { language: ex.language, example: ex.name, error, log: log.split(ROOT).join("") } });
  if (!fs.existsSync(cli)) return fail(`lecteur absent de cette machine : ${lang.reader}`);
  const dir = path.join(work, "pivot", ex.language, ex.name);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const out = ex.out === "file" ? path.join(dir, "out.pivot.json") : path.join(dir, "out");
  const r = spawnSync(process.execPath, [cli, "pivot", ...ex.args, "-o", out], { encoding: "utf8", timeout: 180_000, cwd: dir, maxBuffer: 1 << 26 });
  const log = tail(`${r.stdout ?? ""}${r.stderr ?? ""}`);
  const files = ex.out === "file" ? (fs.existsSync(out) ? [out] : []) : fs.existsSync(out) ? fs.readdirSync(out).sort().filter((f) => f.endsWith(".pivot.json")).map((f) => path.join(out, f)) : [];
  if (!files.length) return fail(r.error ? `le lecteur n'a pas pu être lancé : ${message(r.error)}` : `le lecteur n'a rien écrit (code de sortie ${r.status})`, log);
  try {
    return { modules: files.map((f) => JSON.parse(fs.readFileSync(f, "utf8")) as PivotModule) };
  } catch (e) {
    return fail(`sortie du lecteur illisible : ${message(e)}`, log);
  }
}

/** Raisons des éléments opaques d'un point d'entrée (ce que le lecteur n'a pas lu). */
export function opaqueReasons(ep: Entrypoint): string[] {
  const out: string[] = [];
  const add = (o: { lang: string; text: string; reason?: string }) => out.push(o.reason ? oneLine(o.reason) : `[${o.lang}] ${oneLine(o.text).slice(0, 70)}`);
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") add(s);
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "opaque" && add(x));
  });
  return [...new Set(out)];
}

// ───────────────────────────── génération : qui bloque, et pourquoi

const oneLine = (s: string): string => s.replace(/\s+/g, " ").trim();
/** Ce que ir.ts (`withoutLoops`, `withoutXcalls`) met à la place d'un corps que la cible ne sait pas écrire. */
const PIVOT_OPAQUE: Record<string, string> = {
  "[pivot] while": "boucle : pas encore traduite pour cette cible",
  "[pivot] xcall": "appel à un autre programme ou cosignataires : pas encore traduit pour cette cible",
  "[pivot] (pas encore traduit pour cette cible) appel à un autre programme": "appel à un autre programme ou cosignataires : pas encore traduit pour cette cible",
  "élément opaque": "élément opaque (raison non donnée par le générateur)",
};
const UNKNOWN = "raison non retrouvée dans le code produit";

/**
 * Raisons des TODO d'un source produit, fonction par fonction. `header` reconnaît le début d'une
 * fonction, `marker` la ligne qui la bloque (`NotPorted`). Rend les fonctions bloquées, dans l'ordre.
 */
export function blockedFunctions(src: string, header: RegExp, marker: RegExp): { fn: string; label?: string; reasons: string[] }[] {
  const out: { fn: string; label?: string; reasons: string[] }[] = [];
  let fn = "";
  let cur: { fn: string; label?: string; reasons: string[] } | undefined;
  for (const line of src.split("\n")) {
    const h = header.exec(line);
    if (h) {
      fn = h[1];
      cur = undefined;
      continue;
    }
    const k = marker.exec(line);
    if (k) {
      cur = { fn, ...(k[1] ? { label: k[1] } : {}), reasons: [] };
      out.push(cur);
      continue;
    }
    // « // TODO(port): message »  ou  « // TODO(port) [langue] (raison) : »
    const t = /\/\/ TODO\(port\)(?: \[([^\]]*)\])?(?: \((.*)\))? ?:\s*(.*)$/.exec(line);
    if (t && cur) cur.reasons.push(oneLine(t[2] ?? (t[3] || `[${t[1] ?? "?"}] élément opaque`)));
  }
  return out;
}

type Blocked = Record<string, string[]>;
interface Generated {
  files: Record<string, string>;
  blocked: Blocked;
  offchain: string[];
}
const pair = (names: string[], found: { reasons: string[] }[]): Blocked => Object.fromEntries(names.map((n, i) => [n, found.length === names.length && found[i].reasons.length ? found[i].reasons : [UNKNOWN]]));

const withReasons = (stats: { blockedNames: string[]; reasons: Record<string, string[]> }): Blocked => Object.fromEntries(stats.blockedNames.map((n) => [n, stats.reasons[n]?.length ? stats.reasons[n].map(oneLine) : [UNKNOWN]]));

/** Un générateur par cible : fichiers produits, points d'entrée bloqués et leurs raisons. */
export const GENERATORS: Record<TargetKey, (m: PivotModule) => Generated> = {
  evm: (m) => {
    // gen-solidity n'a pas de statistiques : la ligne `revert NotPorted("nom")` désigne chaque fonction bloquée
    const src = generateSolidity(m);
    const found = blockedFunctions(src, /^\s*function (\w+)\(/, /revert NotPorted\("([^"]*)"\); \/\/ des éléments/);
    return { files: { [`${m.name}.sol`]: src }, blocked: Object.fromEntries(found.map((f) => [f.label!, f.reasons.length ? f.reasons : [UNKNOWN]])), offchain: [] };
  },
  solana: (m) => {
    const p = generateAnchor(m);
    return { files: p.files, blocked: Object.fromEntries(p.entrypoints.filter((e) => !e.ported).map((e) => [e.name, e.todos.length ? e.todos.map(oneLine) : [UNKNOWN]])), offchain: [] };
  },
  casper: (m) => {
    const p = generateOdra(m);
    const src = Object.entries(p.files).filter(([f]) => f.startsWith("src/") && f !== "src/lib.rs").map(([, c]) => c).join("\n");
    return { files: p.files, blocked: pair(p.stats.blockedNames, blockedFunctions(src, /^\s*pub fn (\w+)\(/, /::NotPorted\); \/\/ des éléments/)), offchain: [] };
  },
  xrpl: (m) => {
    const p = generateXrpl(m);
    return { files: p.files, blocked: Object.fromEntries(p.entrypoints.filter((e) => !e.ported).map((e) => [e.name, e.todos.length ? e.todos.map(oneLine) : [UNKNOWN]])), offchain: [] };
  },
  cardano: (m) => {
    // gen-aiken : « // TODO(port): raison » juste avant chaque « DoNom -> fail @"NotPorted" », dans l'ordre de blockedNames
    const p = generateAiken(m);
    const src = Object.entries(p.files).filter(([f]) => f.endsWith(".ak")).map(([, c]) => c).join("\n");
    const lines = src.split("\n");
    const found = lines.flatMap((l, i) => (/-> fail @"NotPorted"/.test(l) && /\/\/ TODO\(port\): /.test(lines[i - 1] ?? "") ? [{ reasons: [oneLine(lines[i - 1].replace(/^.*\/\/ TODO\(port\): /, ""))] }] : []));
    return { files: p.files, blocked: pair(p.stats.blockedNames, found), offchain: p.stats.offchain };
  },
  // gen-cosmwasm, gen-near, gen-soroban : `stats.reasons` donne les raisons de chaque point d'entrée de `stats.blockedNames`
  cosmos: (m) => {
    const p = generateCosmwasm(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  near: (m) => {
    const p = generateNear(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  stellar: (m) => {
    const p = generateSoroban(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  ton: (m) => {
    // gen-ton : un rapport par point d'entrée (`ported`, `todos`), comme gen-anchor et gen-xrpl
    const p = generateTon(m);
    return { files: p.files, blocked: Object.fromEntries(p.entrypoints.filter((e) => !e.ported).map((e) => [e.name, e.todos.length ? e.todos.map(oneLine) : [UNKNOWN]])), offchain: [] };
  },
  stacks: (m) => {
    const p = generateClarity(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  aptos: (m) => {
    const p = generateAptos(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  sui: (m) => {
    const p = generateSui(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  starknet: (m) => {
    const p = generateCairo(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  tezos: (m) => {
    const p = generateTezos(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  algorand: (m) => {
    const p = generateAlgorand(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  icp: (m) => {
    const p = generateIcp(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  sbf: (m) => {
    const p = generateSbf(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  tron: (m) => {
    // gen-tron réutilise gen-solidity : pas de statistiques, on lit `revert NotPorted("…")` comme pour evm
    const p = generateTron(m);
    const src = Object.values(p.files).find((f) => f.includes("pragma solidity")) ?? "";
    const found = blockedFunctions(src, /^\s*function (\w+)\(/, /revert NotPorted\("([^"]*)"\); \/\/ des éléments/);
    return { files: p.files, blocked: Object.fromEntries(found.map((f) => [f.label!, f.reasons.length ? f.reasons : [UNKNOWN]])), offchain: [] };
  },
  ink: (m) => {
    const p = generateInk(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  midnight: (m) => {
    const p = generateCompact(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
  btc: (m) => {
    const p = generateBtc(m);
    return { files: p.files, blocked: withReasons(p.stats), offchain: [] };
  },
};

const XCALL = "appel à un autre programme ou cosignataires : pas encore traduit pour cette cible";
/** Ce que `hasXcall` (ir.ts) range sous « appel à un autre programme » : on dit laquelle de ces constructions le point d'entrée contient. */
export function foreignConstructs(ep: Entrypoint): string[] {
  const found = new Set<string>();
  walkStmts(ep.body, (s) => {
    if (s.k === "icall") found.add("sous-programme (icall)");
    for (const e of stmtExprs(s))
      walkExpr(e, (x) => {
        if (x.k === "xcall") found.add("appel à un autre contrat (xcall)");
        else if (x.k === "signed") found.add("cosignataires (signed)");
        else if (x.k === "icall") found.add("sous-programme (icall)");
        else if (x.k === "call" && (x.fn === "hash" || x.fn === "ots_verify")) found.add(`fonction ${x.fn}`);
      });
  });
  return [...found];
}

/** Raisons d'un blocage par le générateur, remises en forme : la cause, pas ses conséquences. */
function generatorReasons(ep: Entrypoint, raw: string[]): string[] {
  // gen-cosmwasm et gen-soroban redonnent la raison de `withoutXcalls` avec leur propre habillage (« [pivot] … », « [pivot] xcall (…) »)
  let r = raw.map((x) => PIVOT_OPAQUE[x] ?? (x.startsWith("[pivot] ") && x.includes(XCALL) ? XCALL : x.replace(/^élément non traduit par le lecteur \((.*)\)$/, "$1")));
  // « `x` dépend d'une instruction non traduite » n'est que la suite d'un autre refus du même point d'entrée
  const causes = r.filter((x) => !/dépend d'une instruction non traduite/.test(x));
  if (causes.length) r = causes;
  const foreign = foreignConstructs(ep);
  r = r.flatMap((x) => (x === XCALL && foreign.length ? foreign.map((c) => `pas encore traduit pour cette cible : ${c}`) : [x]));
  return [...new Set(r)];
}

/** Sort de chaque point d'entrée, à partir de ce qu'un générateur a bloqué. */
function verdicts(m: PivotModule, opaque: Record<string, string[]>, g: { blocked: Blocked; offchain: string[] }): Record<string, EpResult> {
  const eps: Record<string, EpResult> = {};
  for (const ep of m.entrypoints) {
    if (g.offchain.includes(ep.name)) eps[ep.name] = { verdict: "hors-chaine", reasons: ["lecture (`view`) : pas de transaction sur Cardano, l'état se lit hors chaîne dans le datum"] };
    else if (!(ep.name in g.blocked)) eps[ep.name] = { verdict: "traduit", reasons: [] };
    else if (opaque[ep.name]) eps[ep.name] = { verdict: "lecteur", reasons: opaque[ep.name] };
    else eps[ep.name] = { verdict: "generateur", reasons: generatorReasons(ep, g.blocked[ep.name]) };
  }
  return eps;
}

// ───────────────────────────── compilation du code produit (facultative)

export interface CompileOptions {
  /** cibles à compiler pendant cette exécution */
  targets: TargetKey[];
  /** dossier de travail (projets écrits, dossiers `target` de cargo) */
  work: string;
  /** fichier de résultats gardés d'une exécution à l'autre */
  cache?: string;
  log?: (line: string) => void;
}
type Cache = Record<string, { ok: boolean; detail?: string; at: string }>;
/** Résultat d'un compilateur. `unavailable` : l'outil est absent ou n'a pas pu être lancé — on ne sait rien du code produit. */
interface Compiled {
  ok: boolean;
  detail?: string;
  unavailable?: boolean;
}
const missing = (detail: string): Compiled => ({ ok: false, detail, unavailable: true });

function writeProject(dir: string, files: Record<string, string>): void {
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
}
const errorLines = (s: string, n = 3): string => {
  // les premières erreurs distinctes ; « could not compile … » ne fait que les résumer
  const l = [...new Set(s.split("\n").filter((x) => /^\s*(error|×|erreur)|\b[A-Z]\w*Error:/.test(x) && !/could not compile/.test(x)))];
  return oneLine((l.length ? l.slice(0, n).join(" | ") : tail(s, 600)).split(ROOT).join("")).slice(0, 900);
};
/** `cargo check` strictement hors ligne (`--offline` + `CARGO_NET_OFFLINE`), comme test/gen-anchor.test.ts. Un paquet absent du cache donne « non compilé ici », jamais de téléchargement. */
function cargoCheck(dir: string, target: string, lock?: string, extra: string[] = []): Compiled {
  if (lock && fs.existsSync(lock)) fs.copyFileSync(lock, path.join(dir, "Cargo.lock"));
  const env = { ...process.env, CARGO_TARGET_DIR: target, CARGO_NET_OFFLINE: "true" };
  const r = spawnSync("cargo", ["check", "--offline", ...extra], { cwd: dir, env, encoding: "utf8", maxBuffer: 1 << 28 });
  if (r.error) return missing(`cargo n'a pas pu être lancé : ${message(r.error)}`);
  return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(r.stderr ?? "") };
}

const COMPILERS: Record<TargetKey, (files: Record<string, string>, dir: string, work: string) => Promise<Compiled>> = {
  evm: async (files) => {
    // solc en mémoire, comme test/pivot.test.ts (second essai viaIR si « Stack too deep »)
    const { compileSolidity } = await import("./run-evm.ts");
    try {
      compileSolidity(files);
      return { ok: true };
    } catch (e) {
      return { ok: false, detail: errorLines(message(e)) };
    }
  },
  solana: async (files, dir, work) => {
    writeProject(dir, Object.fromEntries(Object.entries(files).filter(([f]) => f !== "Anchor.toml")));
    return cargoCheck(dir, process.env.PIVOT_CARGO_TARGET_DIR ?? path.join(work, "target-anchor"), path.join(ROOT, "05-solana-to-evm-porter/examples/vault/Cargo.lock"));
  },
  casper: async (files, dir, work) => {
    writeProject(dir, files);
    return cargoCheck(dir, process.env.PIVOT_CARGO_TARGET ?? path.join(work, "target-odra"), process.env.PIVOT_CARGO_LOCK);
  },
  xrpl: async (files) => {
    const { buildHook } = await import("./xahau-hook.ts");
    try {
      for (const [f, c] of Object.entries(files)) if (f.endsWith(".hook.c")) buildHook(c);
      return { ok: true };
    } catch (e) {
      const err = e as { stderr?: Buffer | string };
      return { ok: false, detail: errorLines(`${err.stderr ? String(err.stderr) : ""}\n${message(e)}`) };
    }
  },
  cardano: async (files, dir) => {
    writeProject(dir, files);
    const r = spawnSync(process.env.PIVOT_AIKEN_BIN ?? "aiken", ["check"], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 28, env: { ...process.env, NO_COLOR: "1" } });
    if (r.error) return missing(`aiken n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stderr ?? ""}\n${r.stdout ?? ""}`.replace(/\x1b\[[0-9;]*m/g, "")) };
  },
  // les trois caisses Rust : `cargo check` avec le verrou de l'interpréteur de la même chaîne (mêmes versions, hors ligne), comme test/gen-*.test.ts
  cosmos: async (files, dir, work) => {
    writeProject(dir, files);
    return cargoCheck(dir, process.env.PIVOT_COSMWASM_TARGET ?? path.join(work, "target-cosmwasm"), process.env.PIVOT_COSMWASM_LOCK ?? path.join(HERE, "cosmwasm-host/Cargo.lock"));
  },
  near: async (files, dir, work) => {
    // near-sdk refuse d'être compilé en natif hors des tests : il demande lui-même `cargo check --target wasm32-unknown-unknown`
    writeProject(dir, files);
    return cargoCheck(dir, process.env.PIVOT_NEAR_TARGET ?? path.join(work, "target-near"), process.env.PIVOT_NEAR_LOCK ?? path.join(HERE, "near-host/Cargo.lock"), ["--target", "wasm32-unknown-unknown"]);
  },
  stellar: async (files, dir, work) => {
    writeProject(dir, files);
    return cargoCheck(dir, process.env.PIVOT_SOROBAN_TARGET ?? path.join(work, "target-soroban"), path.join(HERE, "soroban-host/Cargo.lock"));
  },
  ton: async (files) => {
    // func-js (compilateur FunC en WebAssembly), comme test/gen-ton.test.ts
    const { compileFunC } = await import("./run-ton-gen.ts");
    try {
      for (const [f, c] of Object.entries(files)) if (f.endsWith(".fc")) await compileFunC(c, path.basename(f));
      return { ok: true };
    } catch (e) {
      return { ok: false, detail: errorLines(message(e)) };
    }
  },
  stacks: async (files, dir) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_CLARINET_BIN || path.join(os.homedir(), ".cache/pivot-tools/clarinet/clarinet");
    if (!fs.existsSync(bin)) return missing(`clarinet introuvable (${bin})`);
    const r = spawnSync(bin, ["check"], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 24 });
    if (r.error) return missing(`clarinet n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  aptos: async (files, dir) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_APTOS_BIN || path.join(os.homedir(), ".cache/pivot-tools/aptos/aptos");
    if (!fs.existsSync(bin)) return missing(`aptos introuvable (${bin})`);
    const src = Object.keys(files).find((f) => f.endsWith(".move"));
    const name = src ? path.basename(src, ".move") : "m";
    const r = spawnSync(bin, ["move", "compile", "--package-dir", dir, "--named-addresses", `${name}=0x42`, "--skip-fetch-latest-git-deps"], {
      cwd: dir,
      encoding: "utf8",
      maxBuffer: 1 << 24,
      env: { ...process.env, HOME: process.env.PIVOT_APTOS_HOME || path.join(os.homedir(), ".cache/pivot-tools/aptos/home") },
    });
    if (r.error) return missing(`aptos n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  sui: async (files, dir) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_SUI_BIN || path.join(os.homedir(), ".cache/pivot-tools/sui/sui");
    if (!fs.existsSync(bin)) return missing(`sui introuvable (${bin})`);
    const home = process.env.PIVOT_SUI_HOME || path.join(os.tmpdir(), "pivot-sui-home");
    const r = spawnSync(bin, ["move", "build", "-p", dir, "--silence-warnings"], {
      cwd: dir,
      encoding: "utf8",
      maxBuffer: 1 << 24,
      env: { ...process.env, HOME: home, MOVE_HOME: path.join(home, ".move") },
    });
    if (r.error) return missing(`sui n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  starknet: async (files, dir) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_SCARB_BIN || path.join(os.homedir(), ".cache/pivot-tools/scarb/bin/scarb");
    if (!fs.existsSync(bin)) return missing(`scarb introuvable (${bin})`);
    const r = spawnSync(bin, ["build", "--no-warnings"], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 24 });
    if (r.error) return missing(`scarb n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  tezos: async (files, dir) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_TEZOS_LIGO || path.join(os.homedir(), ".cache/pivot-tools/tezos/dl-ligo/ligo");
    if (!fs.existsSync(bin)) return missing(`ligo introuvable (${bin})`);
    const src = Object.keys(files).find((f) => f.endsWith(".mligo"));
    if (!src) return { ok: false, detail: "pas de fichier .mligo" };
    const r = spawnSync(bin, ["compile", "contract", path.join(dir, src), "--skip-analytics", "--no-color", "--no-warn", "-o", path.join(dir, "out.tz")], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 24 });
    if (r.error) return missing(`ligo n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  algorand: async (files, dir) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_GOAL_BIN || path.join(os.homedir(), ".cache/pivot-tools/algorand/node-5.1.1/bin/goal");
    if (!fs.existsSync(bin)) return missing(`goal introuvable (${bin})`);
    const src = Object.keys(files).find((f) => f.endsWith(".teal"));
    if (!src) return { ok: false, detail: "pas de fichier .teal" };
    const r = spawnSync(bin, ["clerk", "compile", path.join(dir, src), "-o", path.join(dir, "out.tok")], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 24 });
    if (r.error) return missing(`goal n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  icp: async (files, dir, work) => {
    writeProject(dir, files);
    return cargoCheck(dir, process.env.PIVOT_IC_TARGET ?? path.join(work, "target-icp"), undefined, ["--target", "wasm32-unknown-unknown"]);
  },
  sbf: async (files, dir, work) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_SBF_BIN || path.join(os.homedir(), ".local/share/solana/install/active_release/bin/cargo-build-sbf");
    if (!fs.existsSync(bin)) return missing(`cargo-build-sbf introuvable (${bin})`);
    const r = spawnSync(bin, ["--offline"], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 28, env: { ...process.env, CARGO_TARGET_DIR: process.env.PIVOT_SBF_GEN_TARGET ?? path.join(work, "target-sbf"), CARGO_NET_OFFLINE: "true" } });
    if (r.error) return missing(`cargo-build-sbf n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  tron: async (files, dir) => {
    writeProject(dir, files);
    const home = process.env.PIVOT_TRON_HOME ?? "/tmp/pivot-tron-app";
    const tronbox = path.join(home, "node_modules/.bin/tronbox");
    if (!fs.existsSync(tronbox)) return missing(`tronbox introuvable (${tronbox})`);
    const cfg = files["tronbox-config.js"];
    if (!cfg) return { ok: false, detail: "pas de tronbox-config.js" };
    const r = spawnSync(tronbox, ["compile", "--config", "tronbox-config.js", "--network", "local"], { cwd: dir, encoding: "utf8", maxBuffer: 32 << 20, timeout: 600_000, env: { ...process.env, TRONBOX_NO_ANALYTICS: "1" } });
    if (r.error) return missing(`tronbox n'a pas pu être lancé : ${message(r.error)}`);
    const out = `${r.stdout ?? ""}\n${r.stderr ?? ""}`;
    return r.status === 0 && /Compiled successfully/.test(out) ? { ok: true } : { ok: false, detail: errorLines(out) };
  },
  ink: async (files, dir, work) => {
    writeProject(dir, files);
    const target = process.env.PIVOT_INK_GEN_TARGET ?? path.join(work, "target-ink");
    fs.mkdirSync(target, { recursive: true });
    const r = spawnSync("rustup", ["run", process.env.PIVOT_INK_TOOLCHAIN ?? "1.85.0", "cargo", "contract", "check"], { cwd: dir, encoding: "utf8", maxBuffer: 64 << 20, timeout: 3_000_000, env: { ...process.env, CARGO_TARGET_DIR: target, CARGO_NET_OFFLINE: "true" } });
    if (r.error) return missing(`cargo contract check n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`.replace(/\x1b\[[0-9;]*m/g, "")) };
  },
  midnight: async (files, dir, work) => {
    writeProject(dir, files);
    const bin = process.env.PIVOT_MIDNIGHT_COMPACTC ?? path.join(os.homedir(), ".cache/pivot-tools/midnight/toolchain/versions/0.37.0/x86_64-unknown-linux-musl/compactc.bin");
    if (!fs.existsSync(bin)) return missing(`compactc introuvable (${bin})`);
    const src = Object.keys(files).find((f) => f.endsWith(".compact"));
    if (!src) return { ok: false, detail: "pas de fichier .compact" };
    const r = spawnSync(bin, [path.join(dir, src), path.join(work, "out-compact")], { encoding: "utf8", maxBuffer: 32 << 20, timeout: 600_000 });
    if (r.error) return missing(`compactc n'a pas pu être lancé : ${message(r.error)}`);
    return r.status === 0 ? { ok: true } : { ok: false, detail: errorLines(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
  },
  btc: async (files) => {
    // Juge toujours disponible, 100 % hors ligne : on signe une dépense P2PKH de l'enveloppe générée
    // avec la clé de démonstration et on la valide avec la mini-VM Bitcoin Script.
    const { runScript } = await import("./run-btc.ts");
    const { demoPrivateKey } = await import("./gen-btc.ts");
    const { SigningKey, sha256 } = await import("ethers");
    const hexFile = Object.keys(files).find((f) => f.endsWith(".scriptpubkey.hex"));
    if (!hexFile) return { ok: false, detail: "pas de fichier .scriptpubkey.hex" };
    const name = hexFile.replace(/\.scriptpubkey\.hex$/, "");
    const scriptPubKey = [...Buffer.from(files[hexFile]!.trim(), "hex")];
    const key = new SigningKey(demoPrivateKey(name));
    const txHash = sha256("0x" + Buffer.from("pivot-btc-juge:" + name, "utf8").toString("hex")).slice(2);
    const digest = sha256("0x" + txHash);
    const sig = key.sign(digest);
    const der = Buffer.from(sig.r.slice(2) + sig.s.slice(2), "hex");
    const recid = sig.v - 27;
    const pub = Buffer.from(key.compressedPublicKey.slice(2), "hex");
    const scriptSig = [der.length + 1, ...der, recid, pub.length, ...pub];
    const res = runScript(scriptSig, scriptPubKey, { txHash, inputIndex: 0, amount: 1000n });
    return res.ok ? { ok: true } : { ok: false, detail: `mini-VM run-btc a rejeté la dépense P2PKH : ${res.error ?? "sans détail"}` };
  },
};

/** Cibles que l'environnement demande de compiler. */
export function compileTargetsFromEnv(env: NodeJS.ProcessEnv = process.env): TargetKey[] {
  return [
    "evm",
    ...(env.PIVOT_CARGO ? (["solana", "casper"] as const) : []),
    ...(env.PIVOT_ZIG ? (["xrpl"] as const) : []),
    ...(env.PIVOT_AIKEN ? (["cardano"] as const) : []),
    ...(env.PIVOT_COSMWASM ? (["cosmos"] as const) : []),
    ...(env.PIVOT_NEAR ? (["near"] as const) : []),
    ...(env.PIVOT_SOROBAN ? (["stellar"] as const) : []),
    ...(env.PIVOT_TON ? (["ton"] as const) : []),
    ...(env.PIVOT_CLARINET ? (["stacks"] as const) : []),
    ...(env.PIVOT_APTOS ? (["aptos"] as const) : []),
    ...(env.PIVOT_SUI ? (["sui"] as const) : []),
    ...(env.PIVOT_SCARB ? (["starknet"] as const) : []),
    ...(env.PIVOT_LIGO ? (["tezos"] as const) : []),
    ...(env.PIVOT_GOAL ? (["algorand"] as const) : []),
    ...(env.PIVOT_IC_CDK ? (["icp"] as const) : []),
    ...(env.PIVOT_SBF_GEN ? (["sbf"] as const) : []),
    ...(env.PIVOT_TRON ? (["tron"] as const) : []),
    ...(env.PIVOT_INK ? (["ink"] as const) : []),
    ...(env.PIVOT_MIDNIGHT ? (["midnight"] as const) : []),
    "btc", // juge mini-VM toujours disponible, hors ligne
  ];
}

// ───────────────────────────── la matrice

export async function runMatrix(opts: Partial<CompileOptions> & { examples?: SourceExample[] } = {}): Promise<Matrix> {
  const work = opts.work ?? path.join(os.tmpdir(), "pivot-translation");
  const log = opts.log ?? (() => undefined);
  const compileTargets = opts.targets ?? ["evm", "btc"];
  const cache: Cache = opts.cache && fs.existsSync(opts.cache) ? (JSON.parse(fs.readFileSync(opts.cache, "utf8")) as Cache) : {};
  const date = new Date().toISOString().slice(0, 10);
  fs.mkdirSync(work, { recursive: true });
  const rows: ModuleRow[] = [];
  const failures: ReadFailure[] = [];
  const examples: Record<string, string[]> = {};
  const found = opts.examples ?? discoverExamples();
  // un lecteur enregistré dont on ne trouve aucun exemple (dépôt absent, exemples déplacés) : c'est un échec, pas une ligne de zéros
  if (!opts.examples)
    for (const l of SOURCE_LANGUAGES)
      if (!found.some((e) => e.language === l.key)) {
        failures.push({ language: l.key, example: "(aucun exemple)", error: `aucun exemple trouvé pour ce lecteur (${l.reader}/examples absent, vide, ou d'une autre forme que celle enregistrée dans SOURCE_LANGUAGES)`, log: "" });
        log(`✗ ${l.key} : aucun exemple trouvé (${l.reader})`);
      }
  for (const ex of found) {
    (examples[ex.language] ??= []).push(ex.name);
    const read = readExample(ex, work);
    if (read.failure) {
      failures.push(read.failure);
      log(`✗ ${ex.language}/${ex.name} : ${read.failure.error}`);
      continue;
    }
    for (const m of read.modules) {
      const issues = validate(m);
      if (issues.length) {
        failures.push({ language: ex.language, example: read.modules.length > 1 ? `${ex.name}/${m.name}` : ex.name, error: `pivot invalide (${issues.length})`, log: issues.slice(0, 8).map((i) => `${i.where} : ${i.message}`).join("\n") });
        log(`✗ ${ex.language}/${ex.name}/${m.name} : pivot invalide`);
        continue;
      }
      const opaque: Record<string, string[]> = {};
      for (const ep of m.entrypoints) {
        const r = opaqueReasons(ep);
        if (r.length) opaque[ep.name] = r;
      }
      const columns = {} as Record<Column, TargetResult>;
      for (const t of TARGETS) {
        const none: CompileResult = { status: "non" };
        let g: Generated;
        try {
          g = GENERATORS[t.key](m);
        } catch (e) {
          columns[t.key] = { error: crash(e), eps: Object.fromEntries(m.entrypoints.map((ep) => [ep.name, { verdict: "echec" as const, reasons: [`exception du générateur : ${crash(e)}`] }])), compile: none };
          continue;
        }
        const key = crypto.createHash("sha256").update(t.key).update(JSON.stringify(Object.entries(g.files).sort())).digest("hex");
        let compile = none;
        if (compileTargets.includes(t.key)) {
          const dir = path.join(work, "gen", ex.language, ex.name, m.name, t.key);
          const started = Date.now();
          const c = await COMPILERS[t.key](g.files, dir, work);
          if (c.unavailable) {
            // outil absent : rien n'a été compilé, et rien n'est gardé en cache
            compile = { status: "non", ...(c.detail ? { detail: c.detail } : {}) };
            log(`  ? ${ex.language}/${m.name} → ${t.key} : non compilé (${c.detail ?? "outil indisponible"})`);
          } else {
            compile = { status: c.ok ? "ok" : "erreur", ...(c.detail ? { detail: c.detail } : {}) };
            cache[key] = { ok: c.ok, ...(c.detail ? { detail: c.detail } : {}), at: date };
            if (opts.cache) fs.writeFileSync(opts.cache, `${JSON.stringify(cache, null, 1)}\n`);
            log(`  ${c.ok ? "✓" : "✗"} ${ex.language}/${m.name} → ${t.key} : ${c.ok ? "compile" : "ne compile pas"} (${Math.round((Date.now() - started) / 1000)} s)`);
          }
        } else if (cache[key]) compile = { status: cache[key].ok ? "ok" : "erreur", ...(cache[key].detail ? { detail: cache[key].detail } : {}), cachedAt: cache[key].at };
        columns[t.key] = { eps: verdicts(m, opaque, g), compile };
      }
      // troisième voie : programme pour les interpréteurs
      try {
        const p = compileProgram(m);
        columns[INTERP] = { eps: verdicts(m, opaque, { blocked: Object.fromEntries(p.entries.filter((e) => e.blocked).map((e) => [e.name, [oneLine(e.reason ?? UNKNOWN)]])), offchain: [] }), compile: { status: "non" } };
      } catch (e) {
        columns[INTERP] = { error: crash(e), eps: Object.fromEntries(m.entrypoints.map((ep) => [ep.name, { verdict: "echec" as const, reasons: [`exception du compilateur : ${crash(e)}`] }])), compile: { status: "non" } };
      }
      rows.push({ language: ex.language, example: ex.name, module: m.name, entrypoints: m.entrypoints.map((e) => e.name), opaque, warnings: m.warnings.length, columns });
      log(`✓ ${ex.language}/${ex.name}${read.modules.length > 1 ? `/${m.name}` : ""} : ${m.entrypoints.length} point(s) d'entrée, ${Object.keys(opaque).length} avec élément opaque`);
    }
  }
  return { date, rows, failures, examples, compiled: TARGETS.map((t) => t.key).filter((k) => compileTargets.includes(k)) };
}

// ───────────────────────────── comptes

export interface Cell {
  /** modules : entièrement traduits / en partie / pas du tout (aucun point d'entrée traduit, ou exception) */
  full: number;
  partial: number;
  failed: number;
  /** points d'entrée */
  translated: number;
  total: number;
  /** bloqués par le lecteur / par le générateur / lectures hors chaîne (Cardano) */
  byReader: number;
  byGenerator: number;
  offchain: number;
}
const emptyCell = (): Cell => ({ full: 0, partial: 0, failed: 0, translated: 0, total: 0, byReader: 0, byGenerator: 0, offchain: 0 });

export function cellOf(rows: ModuleRow[], col: Column): Cell {
  const c = emptyCell();
  for (const r of rows) {
    const v = Object.values(r.columns[col].eps).map((e) => e.verdict);
    const n = (x: Verdict) => v.filter((y) => y === x).length;
    c.total += v.length;
    c.translated += n("traduit");
    c.byReader += n("lecteur");
    c.byGenerator += n("generateur") + n("echec");
    c.offchain += n("hors-chaine");
    // un module sans point d'entrée n'a rien à traduire : compté entier s'il a été généré
    if (r.columns[col].error || (v.length > 0 && n("traduit") === 0)) c.failed++;
    else if (n("traduit") + n("hors-chaine") === v.length) c.full++;
    else c.partial++;
  }
  return c;
}

/** Comptes par langue d'origine et par cible : ce que le test garde en instantané. */
export function summarize(mx: Matrix): Record<string, Record<Column, string> & { lus: string }> {
  const out: Record<string, Record<Column, string> & { lus: string }> = {};
  for (const l of SOURCE_LANGUAGES) {
    const rows = mx.rows.filter((r) => r.language === l.key);
    const failed = mx.failures.filter((f) => f.language === l.key).length;
    const cells = Object.fromEntries(COLUMNS.map((c) => [c, cellText(cellOf(rows, c))])) as Record<Column, string>;
    out[l.key] = { lus: `${(mx.examples[l.key] ?? []).length} exemple(s), ${rows.length} module(s), ${failed} échec(s) de lecture`, ...cells };
  }
  return out;
}
/** « points d'entrée traduits/total ; modules entiers/partiels/nuls » */
export const cellText = (c: Cell): string => `${c.translated}/${c.total} ; ${c.full}+${c.partial}+${c.failed}${c.offchain ? ` ; ${c.offchain} hors chaîne` : ""}`;

/** Ramène une raison à sa forme générale, pour compter ensemble les refus de même nature. */
export function normalizeReason(r: string): string {
  return oneLine(
    r
      .replace(/`[^`]*`/g, "`…`")
      .replace(/lu sur une valeur \w+/, "lu sur une valeur de type struct")
      .replace(/« [^»]* »/g, "« … »")
      .replace(/"[^"]*"/g, '"…"')
      .replace(/\b0x[0-9a-fA-F]+\b/g, "0x…")
      .replace(/\b\d{4,}\b/g, "N"),
  ).slice(0, 150);
}

export interface Ranked {
  reason: string;
  /** points d'entrée bloqués (un point d'entrée compte une fois par cible) */
  count: number;
  /** exemples de points d'entrée concernés */
  where: string[];
}
/** Raisons de refus classées. `side` : celles du lecteur (par langue d'origine) ou du générateur (par cible). */
export function rankReasons(mx: Matrix, side: "lecteur" | "generateur"): Record<string, Ranked[]> {
  const acc: Record<string, Map<string, Set<string>>> = {};
  const put = (group: string, reason: string, where: string) => {
    const g = (acc[group] ??= new Map());
    const k = normalizeReason(reason);
    if (!g.has(k)) g.set(k, new Set());
    g.get(k)!.add(where);
  };
  for (const r of mx.rows) {
    // côté lecteur : un point d'entrée opaque est perdu pour toutes les cibles, on le compte une fois
    if (side === "lecteur") for (const [ep, reasons] of Object.entries(r.opaque)) for (const x of reasons) put(r.language, x, `${r.module}.${ep}`);
    else for (const c of COLUMNS) for (const [ep, res] of Object.entries(r.columns[c].eps)) if (res.verdict === "generateur" || res.verdict === "echec") for (const x of res.reasons) put(c, x, `${r.language}:${r.module}.${ep}`);
  }
  return Object.fromEntries(Object.entries(acc).map(([g, m]) => [g, [...m.entries()].map(([reason, w]) => ({ reason, count: w.size, where: [...w].slice(0, 4) })).sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason))]));
}

// ───────────────────────────── rapport

const md = (s: string): string => s.replace(/\|/g, "\\|");
const compileText = (c: CompileResult): string => (c.status === "non" ? "non compilé ici" : `${c.status === "ok" ? "compile" : "NE COMPILE PAS"}${c.cachedAt ? ` (essai du ${c.cachedAt})` : ""}`);

export function renderMarkdown(mx: Matrix): string {
  const o: string[] = [];
  const label = (k: string) => SOURCE_LANGUAGES.find((l) => l.key === k)!.label;
  const all = (c: Column) => cellOf(mx.rows, c);
  o.push("# Traduction des contrats : où on en est", "");
  o.push(`Fichier produit par \`node src/translation-matrix.ts --write\` le ${mx.date}. Ne pas le corriger à la main : relancer la commande.`, "");
  o.push("But : « la traduction des contrats doit se faire dans tous les sens ». Ce fichier mesure, il ne promet rien.");
  o.push(`Chaque contrat d'exemple des lecteurs (dépôts ${READER_SPAN}) est lu vers le format pivot, puis traduit par chaque générateur.`);
  o.push("Un point d'entrée compte comme **traduit** quand le générateur l'écrit en entier, sans `NotPorted` ni TODO.");
  o.push("Traduit ne veut pas dire exécuté : ce fichier ne vérifie pas que le code produit se comporte comme l'original (voir les tests de scénarios de chaque dépôt et CONFORMANCE.md pour les interpréteurs).", "");

  // (a) matrice
  o.push("## 1. Matrice langue d'origine × cible", "");
  o.push("Dans chaque case : points d'entrée traduits / total, puis modules **entiers + partiels + nuls** (nul = aucun point d'entrée traduit, ou le générateur a échoué).");
  o.push("La case d'une langue vers sa propre chaîne est un aller-retour (marquée ↺). « hors chaîne » : lectures (`view`) que la cible Cardano n'écrit pas, l'état se lisant dans le datum ; elles ne sont comptées ni traduites ni bloquées.", "");
  // un tableau par groupe de colonnes (mêmes lignes) : le premier porte aussi le nombre d'exemples lus
  COLUMN_GROUPS.forEach((cols, g) => {
    o.push(`| Origine | ${g === 0 ? "Exemples lus | " : ""}${cols.map(columnLabel).join(" | ")} |`, `|---|${g === 0 ? "---|" : ""}${cols.map(() => "---").join("|")}|`);
    for (const l of SOURCE_LANGUAGES) {
      const rows = mx.rows.filter((r) => r.language === l.key);
      const nf = mx.failures.filter((f) => f.language === l.key).length;
      const read = g === 0 ? `${(mx.examples[l.key] ?? []).length} exemple(s) → ${rows.length} module(s)${nf ? `, **${nf} échec(s)**` : ""} | ` : "";
      o.push(`| ${l.label} | ${read}${cols.map((c) => `${c === l.chain ? "↺ " : ""}${cellText(cellOf(rows, c))}`).join(" | ")} |`);
    }
    o.push(`| **Tout** | ${g === 0 ? `${Object.values(mx.examples).flat().length} exemple(s) → ${mx.rows.length} module(s) | ` : ""}${cols.map((c) => `**${cellText(all(c))}**`).join(" | ")} |`, "");
  });
  o.push("Pourquoi les points d'entrée manquants manquent :", "");
  o.push("| Cible | Traduits | Bloqués par le lecteur (pivot opaque) | Bloqués par le générateur | Hors chaîne | Total |", "|---|---|---|---|---|---|");
  for (const c of COLUMNS) {
    const x = all(c);
    o.push(`| ${columnLabel(c)} | ${x.translated} | ${x.byReader} | ${x.byGenerator} | ${x.offchain} | ${x.total} |`);
  }
  o.push("");

  // (c) classement : la liste de travail
  o.push("## 2. Liste de travail : ce qui bloque, classé", "");
  o.push("Classement par nombre de points d'entrée bloqués. C'est la sortie la plus utile de ce fichier : lever la première ligne d'un tableau débloque le plus de points d'entrée.", "");
  o.push("### 2.1 Côté lecteurs : ce qui n'est pas lu (élément `opaque` dans le pivot)", "");
  o.push("Un point d'entrée que le lecteur laisse opaque est perdu pour **toutes** les cibles et pour les interpréteurs.", "");
  const byReader = rankReasons(mx, "lecteur");
  for (const l of SOURCE_LANGUAGES) {
    const rows = mx.rows.filter((r) => r.language === l.key);
    const total = rows.reduce((n, r) => n + r.entrypoints.length, 0);
    const opaque = rows.reduce((n, r) => n + Object.keys(r.opaque).length, 0);
    o.push(`**${l.label}** — ${opaque} point(s) d'entrée opaque(s) sur ${total}.`, "");
    const list = byReader[l.key] ?? [];
    if (!list.length) {
      o.push("Rien de bloqué par ce lecteur sur ses exemples.", "");
      continue;
    }
    o.push("| Points d'entrée | Raison donnée par le lecteur | Exemples |", "|---|---|---|");
    for (const x of list.slice(0, 15)) o.push(`| ${x.count} | ${md(x.reason)} | ${md(x.where.join(", "))} |`);
    if (list.length > 15) o.push(`| … | ${list.length - 15} autre(s) raison(s), ${list.slice(15).reduce((n, x) => n + x.count, 0)} occurrence(s) | |`);
    o.push("");
  }
  o.push("### 2.2 Côté générateurs : ce que la cible ne sait pas écrire (pivot complet, `NotPorted` à la sortie)", "");
  const byGen = rankReasons(mx, "generateur");
  for (const c of COLUMNS) {
    const x = all(c);
    o.push(`**${columnLabel(c)}** — ${x.byGenerator} point(s) d'entrée bloqué(s) par ${c === INTERP ? "le compilateur de programmes" : "le générateur"} sur ${x.total - x.byReader} lisibles.`, "");
    const list = byGen[c] ?? [];
    if (!list.length) {
      o.push("Rien de bloqué ici.", "");
      continue;
    }
    o.push("| Points d'entrée | Raison | Exemples (origine:module.point d'entrée) |", "|---|---|---|");
    for (const r of list.slice(0, 15)) o.push(`| ${r.count} | ${md(r.reason)} | ${md(r.where.join(", "))} |`);
    if (list.length > 15) o.push(`| … | ${list.length - 15} autre(s) raison(s), ${list.slice(15).reduce((n, r) => n + r.count, 0)} occurrence(s) | |`);
    o.push("");
  }

  // échecs de lecture
  o.push("### 2.3 Exemples que leur lecteur n'a pas lus", "");
  if (!mx.failures.length) o.push("Aucun : tous les exemples ont été lus et leur pivot est valide.", "");
  else {
    for (const f of mx.failures) o.push(`- **${label(f.language)} / ${f.example}** : ${f.error}`, ...(f.log ? ["", "  ```", ...f.log.split("\n").slice(-12).map((l) => `  ${l}`), "  ```"] : []));
    o.push("");
  }

  // code produit refusé par le compilateur de la cible
  o.push("### 2.4 Code produit que le compilateur de la cible refuse", "");
  const refused = new Map<string, string[]>();
  for (const r of mx.rows) for (const t of TARGETS) if (r.columns[t.key].compile.status === "erreur") {
    const k = `${t.label} : ${(r.columns[t.key].compile.detail ?? "").split(" | ")[0].slice(0, 200)}`;
    refused.set(k, [...(refused.get(k) ?? []), `${r.language}:${r.module}`]);
  }
  if (!refused.size) o.push(TARGETS.every((t) => mx.rows.every((r) => r.columns[t.key].error || r.columns[t.key].compile.status !== "non")) ? "Rien : tout le code produit compile." : "Rien parmi ce qui a été compilé (voir la section 5 : tout n'a pas été compilé ici).", "");
  else {
    o.push("Ici le générateur a écrit du code sans le signaler bloqué, et ce code est faux. Première erreur du compilateur :", "", "| Modules | Cible : erreur | Modules concernés |", "|---|---|---|");
    for (const [k, v] of [...refused].sort((a, b) => b[1].length - a[1].length)) o.push(`| ${v.length} | ${md(k)} | ${md(v.join(", "))} |`);
    o.push("");
  }

  // (d) ce qui n'existe pas
  o.push("## 3. Ce qui n'existe pas du tout", "");
  o.push(`- **Lecteurs** : il y en a ${SOURCE_LANGUAGES.length} (${SOURCE_LANGUAGES.map((l) => l.label).join(" ; ")}). Le lecteur Compact (Midnight) vit dans le dossier voisin « 29-midnight-reader » (sous-ensemble déclaré) : il n'est pas dans cette liste d'exemples.`);
  o.push(`- **Générateurs** : il y en a ${TARGETS.length} (${TARGETS.map((t) => t.label).join(" ; ")}), dont ink! (Polkadot), Compact (Midnight) et l'enveloppe Bitcoin Script P2PKH.`);
  o.push("- Sur une chaîne sans générateur, un contrat lu n'arrive, là où un interpréteur existe, que par la **troisième voie** : le programme pivot exécuté par l'interpréteur de la chaîne (dossiers `*-host` ; lesquels, et leur état réel : CONFORMANCE.md). Ce n'est pas une traduction : aucun code source dans la langue de la chaîne n'est produit.");
  o.push("- La colonne « Interpréteurs » ci-dessus dit seulement ce que le compilateur de programmes (`src/bytecode.ts`) accepte ; elle ne dit pas que chaque interpréteur l'exécute à l'identique.");
  o.push(`- « Dans tous les sens » fait aujourd'hui ${SOURCE_LANGUAGES.length} origines × ${TARGETS.length} cibles = ${SOURCE_LANGUAGES.length * TARGETS.length} cases, toutes essayées ci-dessus. Les chaînes sans lecteur ou sans générateur n'y sont pas.`, "");

  // (b) détail
  o.push("## 4. Détail par exemple", "");
  o.push("Par module et par cible : points d'entrée traduits / total, puis l'état de la compilation du code produit.", "");
  for (const l of SOURCE_LANGUAGES) {
    const rows = mx.rows.filter((r) => r.language === l.key);
    o.push(`### ${l.label} — lecteur \`${l.reader}\``, "");
    if (!rows.length) {
      o.push("Aucun module lu.", "");
      continue;
    }
    // un tableau par groupe de colonnes, mêmes lignes
    COLUMN_GROUPS.forEach((cols, g) => {
      o.push(`| Exemple | Module | ${g === 0 ? "Points d'entrée (opaques) | " : ""}${cols.map(columnLabel).join(" | ")} |`, `|---|---|${g === 0 ? "---|" : ""}${cols.map(() => "---").join("|")}|`);
      for (const r of rows) {
        const cells = cols.map((c) => {
          const t = r.columns[c];
          const x = cellOf([r], c);
          if (t.error) return `**échec du générateur** : ${md(t.error.slice(0, 120))}`;
          return `${x.translated}/${x.total}${x.offchain ? ` (+${x.offchain} hors chaîne)` : ""}${c === INTERP ? "" : ` · ${compileText(t.compile)}`}`;
        });
        o.push(`| ${r.example} | \`${r.module}\` | ${g === 0 ? `${r.entrypoints.length} (${Object.keys(r.opaque).length}) | ` : ""}${cells.join(" | ")} |`);
      }
      o.push("");
    });
    const blocked = rows.flatMap((r) => COLUMNS.flatMap((c) => Object.entries(r.columns[c].eps).filter(([, e]) => e.verdict === "generateur" || e.verdict === "echec").map(([ep, e]) => ({ r, c, ep, e }))));
    const opaque = rows.flatMap((r) => Object.entries(r.opaque).map(([ep, reasons]) => `\`${r.module}.${ep}\` : ${md(reasons.slice(0, 2).join(" ; ").slice(0, 200))}`));
    if (opaque.length) o.push("Non lus (opaques) :", "", ...opaque.map((x) => `- ${x}`), "");
    if (blocked.length) {
      o.push("Lus mais non écrits par une cible :", "");
      const by = new Map<string, string[]>();
      for (const b of blocked) {
        const k = `\`${b.r.module}.${b.ep}\``;
        by.set(k, [...(by.get(k) ?? []), `${b.c === INTERP ? "interpréteurs" : b.c} (${md(b.e.reasons[0].slice(0, 110))})`]);
      }
      for (const [k, v] of by) o.push(`- ${k} → ${v.join(" ; ")}`);
      o.push("");
    }
    const bad = rows.flatMap((r) => TARGETS.filter((t) => r.columns[t.key].compile.status === "erreur").map((t) => `- \`${r.module}\` → ${t.label} : ${md((r.columns[t.key].compile.detail ?? "").slice(0, 320))}`));
    if (bad.length) o.push("Code produit qui ne compile pas :", "", ...bad, "");
  }

  // (e) compilations
  o.push("## 5. Compilations faites", "");
  o.push("| Cible | Outil | Modules compilés pendant cette exécution | Repris d'une exécution précédente | Compilent | Ne compilent pas | Non compilés ici |", "|---|---|---|---|---|---|---|");
  for (const t of TARGETS) {
    const cs = mx.rows.filter((r) => !r.columns[t.key].error).map((r) => r.columns[t.key].compile);
    const ran = cs.filter((c) => c.status !== "non" && !c.cachedAt).length;
    const cached = cs.filter((c) => c.cachedAt);
    const dates = [...new Set(cached.map((c) => c.cachedAt))].sort().join(", ");
    o.push(`| ${t.label} | ${t.tool} | ${ran} | ${cached.length}${dates ? ` (${dates})` : ""} | ${cs.filter((c) => c.status === "ok").length} | ${cs.filter((c) => c.status === "erreur").length} | ${cs.filter((c) => c.status === "non").length} |`);
  }
  o.push("");
  o.push("Compiler veut dire : le compilateur de la cible accepte le fichier produit (`solc`, `cargo check`, `aiken check`, `zig cc`, `func-js`, `clarinet check`, `aptos move compile`, `sui move build`, `scarb build`, `ligo compile contract`, `goal clerk compile`, `cargo check --target wasm32-unknown-unknown`, `cargo-build-sbf`). Un module dont des points d'entrée sont bloqués compile quand même : ils y sont remplacés par `NotPorted`. « Non compilé ici » : l'outil n'a pas été lancé, on ne sait pas.");
  o.push("Les interpréteurs n'ont pas de compilation à faire ici : leur conformité se mesure par `npm run conformance`.", "");
  o.push("Relancer : `node src/translation-matrix.ts --write` (solc seul), ou avec les outils : `PIVOT_CARGO=1 PIVOT_AIKEN=1 PIVOT_AIKEN_BIN=… PIVOT_ZIG=… PIVOT_COSMWASM=1 PIVOT_NEAR=1 PIVOT_SOROBAN=1 PIVOT_TON=1 PIVOT_CLARINET=1 PIVOT_APTOS=1 PIVOT_SUI=1 PIVOT_SCARB=1 PIVOT_LIGO=1 PIVOT_GOAL=1 PIVOT_IC_CDK=1 PIVOT_SBF_GEN=1 node src/translation-matrix.ts --write --cache <fichier.json>`.", "");
  return o.join("\n");
}

// ───────────────────────────── ligne de commande

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const opt = (name: string): string | undefined => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
  const wanted = opt("--compile");
  const targets = wanted === undefined ? compileTargetsFromEnv() : (wanted.split(",").filter((k) => TARGETS.some((t) => t.key === k)) as TargetKey[]);
  // `--only langue[/exemple]` : pour essayer un outil sur un exemple ; jamais avec --write (le rapport serait partiel)
  const only = opt("--only");
  if (only && args.includes("--write")) throw new Error("--only et --write ne vont pas ensemble : TRANSLATION.md doit porter sur tous les exemples");
  const examples = discoverExamples().filter((e) => !only || e.language === only || `${e.language}/${e.name}` === only);
  const mx = await runMatrix({ targets, examples, ...(opt("--cache") ? { cache: opt("--cache")! } : {}), ...(opt("--work") ? { work: opt("--work")! } : {}), log: (l) => console.error(l) });
  if (args.includes("--json")) console.log(JSON.stringify(mx, null, 1));
  else {
    console.log(`\nMatrice du ${mx.date} — points d'entrée traduits/total ; modules entiers+partiels+nuls`);
    for (const [lang, cells] of Object.entries(summarize(mx))) {
      console.log(`\n${SOURCE_LANGUAGES.find((l) => l.key === lang)!.label} : ${cells.lus}`);
      for (const c of COLUMNS) console.log(`  → ${columnLabel(c).padEnd(34)} ${cells[c]}`);
    }
    console.log(`\nCompilé pendant cette exécution : ${mx.compiled.join(", ") || "rien"}`);
  }
  if (args.includes("--write")) {
    fs.writeFileSync(path.join(HERE, "TRANSLATION.md"), renderMarkdown(mx));
    console.error("TRANSLATION.md écrit");
  }
  if (mx.failures.length) process.exitCode = 1;
}
