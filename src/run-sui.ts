// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Sui (sui-host/, Sui Move) : le MÊME programme pivot que celui donné aux autres
// interpréteurs, exécuté par la machine Move de l'outil `sui` dans son banc d'essai local
// (`sui move test`, `sui::test_scenario`) : aucun nœud, aucun réseau, aucune clé.
//
// Ce fichier traduit un scénario en un module Move d'essai (une fonction qui rejoue tout le
// scénario), le fait exécuter, puis relit ce que le banc sui-host/tests/harness.move a écrit par
// `std::debug::print` et le remet sous la forme commune pour le comparer à la machine de référence.
//
// Ce qui diffère sur Sui, et comment c'est joué ici :
// - un échec est un `abort` dont le code est le sélecteur de l'erreur ; dans l'essai, l'appel passe
//   par `try_invoke`, qui rend ce code au lieu d'arrêter l'essai (même exécution, rien d'appliqué) ;
// - les comptes sont des adresses de 32 octets tirées du nom du compte (SHA-256) : personne n'en
//   a la clé, le banc d'essai n'en demande pas ;
// - la monnaie native est le SUI (en MIST) : le solde d'un compte est la somme de ses pièces ;
//   celui du « contrat » est ce que l'hôte doit au programme (le banc vérifie à chaque étape que
//   l'hôte détient exactement ce qu'il doit) ;
// - un jeton du scénario est un type Move du module engendré ; un appel ne joint qu'UN jeton
//   (`invoke_with<T>`) : celui que ses arguments nomment ;
// - plusieurs signataires : chaque cosignataire envoie d'abord sa transaction d'accord ;
// - l'outil `sui` exige un fichier de configuration de client même pour compiler : le pilote en
//   écrit un SANS CLÉ (trousseau vide, aucune adresse active, nœud fictif 127.0.0.1:9) dans un
//   dossier temporaire, avec HOME et ~/.move redirigés ; il vérifie après coup qu'aucune clé n'y
//   est apparue. Rien n'est écrit dans le profil Sui de l'utilisateur (~/.sui).
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { keccak256, toUtf8Bytes } from "ethers";
import { compileProgram, decodeWord, deriveKey, encodeWord, errorSelector, isLongText, isTextHandle, listBlob, listOf, textBlob, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";

const DIR = new URL("../sui-host/", import.meta.url).pathname;

/** Code d'arrêt Move (u64) d'un sélecteur de 4 octets : le sélecteur entier. */
export const suiErrorCode = (selector: string) => Number.parseInt(selector.slice(0, 8), 16);

/** Erreurs de l'hôte (en plus de celles que le compilateur déclare dans chaque programme). */
const HOST_ERRORS = ["NotPorted", "NotPayable", "RecordMissing", "ArithmeticOverflow", "DivisionByZero", "IncorrectNativeAmount", "MissingAuthorization", "InsufficientBalance", "BadProgram", "UnknownProgram", "UnknownEntry", "BadArguments", "FeeRequired", "FeeTooHigh", "NotOwner", "UnknownAddress", "CallTooDeep", "TextTooLong", "IndexOutOfBounds", "BadSignature", "TokenNotAttached"];

/** Erreurs de l'hôte, relues dans la source du contrat : nom → code d'arrêt. */
export function hostErrorCodes(): Map<string, number> {
  const out = new Map<string, number>();
  for (const x of fs.readFileSync(path.join(DIR, "sources/pivot_host.move"), "utf8").matchAll(/^const E_\w+: u64 = 0x([0-9a-f]{8}); \/\/ (\w+)$/gm)) out.set(x[2], Number.parseInt(x[1], 16));
  return out;
}

/** Adresse Sui d'un compte du scénario : SHA-256 de son nom (aucune clé derrière). */
export const suiAddress = (name: string) => `0x${createHash("sha256").update(`pivot-sui:${name}`).digest("hex")}`;

/** Nom du module Move engendré, et mot d'un jeton du scénario : keccak-256 du nom de son type (paquet d'essai : adresse 0x0). */
const MODULE = "scenario";
const tokenType = (name: string) => `T_${name.replace(/[^A-Za-z0-9_]/g, "_")}`;
export const suiTokenWord = (name: string) => keccak256(toUtf8Bytes(`${"0".repeat(64)}::${MODULE}::${tokenType(name)}`));

export interface SuiCall {
  /** l'appelant avait de quoi joindre le montant (sinon l'appel n'a pas été émis) */
  sent: boolean;
  ok: boolean;
  /** code d'arrêt Move (0 : réussite) */
  code: number;
  /** instructions pivot exécutées */
  instructions: number;
  /** mots de l'état lus ou écrits (un champ dynamique chacun), et mots écrits */
  touched: number;
  written: number;
  /** octets des arguments de l'appel */
  argBytes: number;
  /** unités de calcul Sui de l'appel seul (avec `perCall` : essai avec l'appel moins le même essai sans lui) */
  gas?: number;
}

export interface SuiRun {
  trace: StepTrace[];
  program: Program;
  /** commissions perçues par l'hôte à la fin du scénario (MIST) */
  feesAccrued: bigint;
  /** instructions pivot de chaque appel du scénario */
  cost: number[];
  calls: SuiCall[];
  /** taille du programme déposé */
  deploy: { bytes: number };
  /**
   * Mesures du banc d'essai : nombre d'essais Move qu'il a fallu (un essai est compté comme une
   * transaction : 5 000 000 d'unités de calcul au plus), unités de calcul Sui de chacun (banc
   * d'essai compris : dépôt, soldes, écriture des lignes), et durée totale.
   */
  test: { segments: number; gas: number[]; seconds: number };
}

export interface SuiOptions {
  fee?: bigint;
  neighbour?: Neighbour;
  /** dépose le programme par morceaux de cette taille (`stage` puis `deploy_staged`) */
  stagedDeploy?: number;
  /** nombre d'étapes par essai Move (défaut : tout le scénario, puis moitié par moitié si le gaz d'un essai n'y suffit pas) */
  segment?: number;
  /** une étape par essai, et le gaz de chaque appel mesuré seul (lent : deux essais par étape) */
  perCall?: boolean;
}

/** Unités de calcul qu'un essai Move peut dépenser : le plafond d'une transaction Sui (`max_gas_computation_bucket`). */
export const SUI_MAX_COMPUTATION = 5_000_000;
/** Borne donnée à `sui move test -i` ; l'outil la ramène à SUI_MAX_COMPUTATION unités (prix de 500 par unité). */
const BOUND = 1_000_000_000_000;

// ───────────────────────────── l'outil `sui`, sans clé ni profil

const SUI = process.env.PIVOT_SUI_BIN ?? path.join(os.homedir(), ".cache/pivot-tools/sui/sui");

/**
 * Dossier de travail de l'outil : HOME et ~/.move y sont redirigés (le cadre de Sui y est
 * téléchargé une fois depuis GitHub), avec une configuration de client sans clé. `PIVOT_SUI_HOME`
 * pour le choisir.
 */
function toolHome(): { home: string; config: string; keystore: string } {
  const home = process.env.PIVOT_SUI_HOME ?? path.join(os.tmpdir(), "pivot-sui-home");
  const cfg = path.join(home, "cfg");
  const config = path.join(cfg, "client.yaml");
  const keystore = path.join(cfg, "sui.keystore");
  fs.mkdirSync(cfg, { recursive: true });
  // jamais de clé : trousseau vide, pas d'adresse active ; le « nœud » est un port local fermé
  if (!fs.existsSync(keystore)) fs.writeFileSync(keystore, "[]", { mode: 0o600 });
  if (!fs.existsSync(config)) fs.writeFileSync(config, `---\nkeystore:\n  File: ${keystore}\nexternal_keys: ~\nenvs:\n  - alias: testnet\n    rpc: "http://127.0.0.1:9"\n    ws: ~\n    basic_auth: ~\nactive_env: testnet\nactive_address: ~\n`);
  return { home, config, keystore };
}

function suiMove(pkg: string, args: string[], timeout = 3_600_000): { status: number | null; out: string } {
  if (!fs.existsSync(SUI)) throw new Error(`outil sui introuvable (${SUI}) : PIVOT_SUI_BIN pour le désigner`);
  const t = toolHome();
  // l'entrée répond « n » à toute question : l'outil ne doit jamais créer de configuration ni de clé
  const r = spawnSync(SUI, ["move", "--client.config", t.config, "-p", pkg, ...args], { env: { ...process.env, HOME: t.home, MOVE_HOME: path.join(t.home, ".move"), NO_COLOR: "1" }, input: "n\nn\nn\n", encoding: "utf8", maxBuffer: 1 << 28, timeout });
  if (fs.readFileSync(t.keystore, "utf8").trim() !== "[]") throw new Error(`l'outil sui a écrit une clé dans ${t.keystore} : arrêt`);
  return { status: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

/** Paquet Move temporaire : l'interpréteur, le banc d'essai et le module de scénario engendré. */
function packageWith(scenario: string): string {
  const pkg = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sui-"));
  fs.mkdirSync(path.join(pkg, "sources"));
  fs.mkdirSync(path.join(pkg, "tests"));
  fs.copyFileSync(path.join(DIR, "Move.toml"), path.join(pkg, "Move.toml"));
  // les versions épinglées du cadre de Sui : sans ce fichier l'outil les recherche à chaque essai
  if (fs.existsSync(path.join(DIR, "Move.lock"))) fs.copyFileSync(path.join(DIR, "Move.lock"), path.join(pkg, "Move.lock"));
  fs.copyFileSync(path.join(DIR, "sources/pivot_host.move"), path.join(pkg, "sources/pivot_host.move"));
  fs.copyFileSync(path.join(DIR, "tests/harness.move"), path.join(pkg, "tests/harness.move"));
  fs.writeFileSync(path.join(pkg, `tests/${MODULE}.move`), scenario);
  return pkg;
}

/**
 * Lance les essais Move du paquet (sui-host/tests/host_tests.move) : les vraies entrées de l'interpréteur,
 * où un refus est un arrêt de la transaction avec le sélecteur pour code. Rend le décompte de l'outil.
 */
export function runSuiUnitTests(): { passed: number; failed: number; total: number; out: string } {
  const pkg = packageWith("");
  fs.rmSync(path.join(pkg, `tests/${MODULE}.move`));
  fs.copyFileSync(path.join(DIR, "tests/host_tests.move"), path.join(pkg, "tests/host_tests.move"));
  const r = suiMove(pkg, ["test", "-e", "testnet", "--silence-warnings", "host_tests"]);
  fs.rmSync(pkg, { recursive: true, force: true });
  const x = /Test result: \w+\. Total tests: (\d+); passed: (\d+); failed: (\d+)/.exec(r.out);
  if (!x) throw new Error(`les essais Move de sui-host n'ont pas pu être lancés :\n${r.out.slice(-4000)}`);
  return { total: Number(x[1]), passed: Number(x[2]), failed: Number(x[3]), out: r.out };
}

/** Identifiant d'objet de l'hôte dans le banc d'essai (relu d'un essai vide). */
let hostId: string | undefined;
function probeHost(): string {
  const source = ["#[test_only]", `module pivot_host::${MODULE};`, "", "#[test]", "fun replay() {", `    let sc = pivot_host::harness::setup(@${suiAddress("@owner")}, 0);`, "    pivot_host::harness::finish(sc);", "}", ""].join("\n");
  const pkg = packageWith(source);
  const r = suiMove(pkg, ["test", "-e", "testnet", "--silence-warnings", `${MODULE}::replay`]);
  fs.rmSync(pkg, { recursive: true, force: true });
  const id = /^\[debug\] "HOST\|([0-9a-f]{64})"$/m.exec(r.out)?.[1];
  if (r.status !== 0 || !id) throw new Error(`l'interpréteur Sui ne compile pas ou ne démarre pas :\n${r.out.slice(-4000)}`);
  return id;
}

/** Adresse d'un programme : même calcul que `program_address` du contrat. */
const programAddress = (host: string, id: number) => keccak256(`0x${Buffer.from("pivot-program").toString("hex")}${host}${id.toString(16).padStart(64, "0")}`);

// ───────────────────────────── scénario → module Move

const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
const bytesLit = (hex: string) => `x"${hex.replace(/^0x/, "")}"`;

/** Jetons (`$NOM`) nommés dans les arguments d'une étape. */
function tokensIn(a: unknown, out = new Set<string>()): Set<string> {
  if (typeof a === "string" && a.startsWith("$")) out.add(a.slice(1));
  else if (Array.isArray(a)) for (const x of a) tokensIn(x, out);
  else if (a !== null && typeof a === "object") for (const x of Object.values(a)) tokensIn(x, out);
  return out;
}

export async function runOnSuiHost(m: PivotModule, sc: Scenario, opts: SuiOptions = {}): Promise<SuiRun> {
  const addresses = new Map<string, string>([["@0", hex64(0n)]]);
  const names = new Map<string, string>([[hex64(0n), "@0"]]);
  const register = (name: string, word: string) => {
    addresses.set(name, word.toLowerCase());
    names.set(word.toLowerCase(), name);
  };
  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  for (const a of accounts) register(a, suiAddress(a));
  const tokens = Object.keys(sc.tokens ?? {});
  for (const t of tokens) register(`$${t}`, suiTokenWord(t));
  const owner = suiAddress("@owner");
  // adresse d'un programme : l'hôte la calcule (elle dépend de son identifiant d'objet) ; le banc d'essai
  // est déterministe, on la relit donc d'une première exécution à blanc quand le scénario la cite
  const peerName = opts.neighbour?.name ? `@${opts.neighbour.name}` : undefined;

  const prepare = (mod: PivotModule, links: Record<string, string[]> = {}) => {
    const program = compileProgram(mod, { links });
    const word = (v: unknown, t: Type): string => {
      if (t.k === "address") return `0x${String(v).slice(2).toLowerCase().padStart(64, "0")}`;
      if (t.k === "named") {
        const d = mod.types.find((x) => x.name === t.name);
        if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
      }
      return encodeWord(mod, t, v);
    };
    const chain: Chain = {
      label: (a) => names.get(a.toLowerCase()),
      address: (n) => {
        const a = addresses.get(n);
        if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
        return a;
      },
      // même calcul que l'opcode KEY du contrat : keccak-256 des mots mis bout à bout
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        return deriveKey(mod, k, args.map((v, i) => word(v, def.params[i].type)));
      },
    };
    return { mod, word, tr: new Translator(mod, chain), program };
  };

  const callOf = async (q: ReturnType<typeof prepare>, id: number, s: Extract<Step, { call: string }>, at: number) => {
    const entry = q.program.entries.find((e) => e.name === s.call);
    const ep = q.mod.entrypoints.find((e) => e.name === s.call);
    if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    const args: string[] = [];
    const lists: { index: number; words: string[] }[] = [];
    const texts: { index: number; text: string }[] = [];
    if (!entry.blocked)
      for (const [i, prm] of ep.params.entries()) {
        const v = await q.tr.resolve((s.args ?? {})[prm.name], prm.type);
        const of = listOf(q.mod, prm.type);
        if (of) {
          // une liste : ses éléments suivent les arguments, l'interpréteur met (début << 16 | longueur) à la place
          lists.push({ index: i, words: (v as unknown[]).map((x) => q.word(x, of)) });
          args.push(hex64(0n));
        } else if (isLongText(prm.type, v)) {
          texts.push({ index: i, text: String(v) });
          args.push(hex64(0n));
        } else args.push(q.word(v, prm.type));
      }
    const blob = args.map((w) => w.slice(2).padStart(64, "0")).join("") + textBlob(texts) + listBlob(lists);
    const used = [...tokensIn(s.args ?? {})];
    if (used.length > 1) throw new Error(`interpréteur Sui : l'appel ${s.call} nomme ${used.length} jetons (${used.join(", ")}) ; un appel ne joint qu'un jeton (invoke_with<T>)`);
    for (const t of used) if (!tokens.includes(t)) throw new Error(`jeton $${t} inconnu dans le scénario`);
    const cosigners = [...new Set((s.signers ?? []).filter((x) => x !== s.from))].map((x) => `@${addresses.get(`@${x}`)!}`);
    const fn = used.length ? `h::call_with<${tokenType(used[0])}>` : "h::call";
    return { line: `${fn}(sc, @${addresses.get(`@${s.from}`)!}, ${id}, ${entry.index}, ${bytesLit(blob)}, vector[${cosigners.join(", ")}], ${BigInt(s.value ?? 0)}, ${at}, WRITES);`, argBytes: blob.length / 2 };
  };

  const peer = opts.neighbour ? prepare(opts.neighbour.m) : undefined;
  const p = prepare(m, linksOf(opts.neighbour));
  const mainId = peer ? 2 : 1;
  const A = (name: string) => `@${addresses.get(name)!}`;
  const everyone = `vector[${accounts.map(A).join(", ")}]`;

  // les adresses de programme dépendent de l'identifiant d'objet de l'hôte, le même à chaque essai (le banc
  // est déterministe) : si le scénario les cite, on le relit d'un essai vide, une fois par processus
  const cites = (n: string) => JSON.stringify([sc.steps, opts.neighbour?.steps ?? []]).includes(`"${n}"`);
  if (cites("@contract") || (peerName && cites(peerName))) {
    const host = (hostId ??= probeHost());
    if (peerName) register(peerName, programAddress(host, 1));
    register("@contract", programAddress(host, mainId));
  }

  // ── les instructions Move de chaque étape
  let time = 1;
  const before: string[] = [];
  // le voisin d'abord, sans trace
  for (const s of opts.neighbour?.steps ?? []) if ("call" in s) before.push((await callOf(peer!, 1, s, s.at ?? time)).line);
  const argBytes: number[] = [];
  const moves: { act: string; after: string[] }[] = [];
  for (const s of sc.steps) {
    let act: string;
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const lay = p.program.state[s.read];
      if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key = s.key !== undefined && kt ? p.word(await p.tr.resolve(s.key, kt), kt) : hex64(0n);
      act = `h::read(sc, ${mainId}, ${lay.index}, ${st.layout !== "value"}, ${key}, ${st.layout === "records"}, vector[${lay.words.map((w) => w.offset).join(", ")}]);`;
    } else {
      if (s.at !== undefined) time = s.at;
      const c = await callOf(p, mainId, s, time);
      argBytes.push(c.argBytes);
      act = c.line;
    }
    moves.push({ act, after: [`h::balances(sc, ${mainId}, ${everyone});`, ...tokens.map((t) => `h::token_balances<${tokenType(t)}>(sc, ${mainId}, ${everyone});`)] });
  }

  // ── l'état d'un essai à l'autre : ce que le banc d'essai remet en place avant de continuer
  const state = {
    store: new Map<string, string>(),
    fees: 0n,
    treasury: 0n,
    native: new Map(accounts.map((a) => [a, BigInt(sc.accounts[a.slice(1)])])),
    tokens: new Map(tokens.map((t) => [t, { vault: 0n, of: new Map(accounts.map((a) => [a, BigInt(sc.tokens![t][a.slice(1)] ?? 0)])) }])),
  };

  /** Module Move d'un essai : mise en place (ou reprise de l'état), puis les étapes [from, to). */
  const moduleFor = (from: number, to: number, writes: boolean, baseline: boolean, idle: boolean): string => {
    const deploy = (program: Program) => (opts.stagedDeploy ? `h::deploy_staged(sc, @${owner}, ${bytesLit(program.code)}, ${opts.stagedDeploy});` : `h::deploy(sc, @${owner}, ${bytesLit(program.code)});`);
    const body = (skip: boolean): string[] => {
      const out: string[] = [];
      for (const t of tokens) out.push(`h::token<${tokenType(t)}>();`);
      for (const a of accounts) out.push(`h::fund<sui::sui::SUI>(sc, ${A(a)}, ${state.native.get(a)!});`);
      for (const t of tokens) for (const a of accounts) if (state.tokens.get(t)!.of.get(a)! !== 0n) out.push(`h::fund<${tokenType(t)}>(sc, ${A(a)}, ${state.tokens.get(t)!.of.get(a)!});`);
      if (peer) out.push(deploy(peer.program));
      out.push(deploy(p.program));
      if (from === 0) out.push(...before);
      else {
        const entries = [...state.store];
        for (let i = 0; i < entries.length; i += 40) out.push(`h::restore(sc, vector[${entries.slice(i, i + 40).map(([k]) => k.split(":")[0]).join(", ")}], vector[${entries.slice(i, i + 40).map(([k]) => `0x${k.split(":")[1]}`).join(", ")}], vector[${entries.slice(i, i + 40).map(([, v]) => `0x${v}`).join(", ")}]);`);
        out.push(`h::restore_funds(sc, ${state.fees}, ${state.treasury});`);
        for (const t of tokens) if (state.tokens.get(t)!.vault !== 0n) out.push(`h::restore_vault<${tokenType(t)}>(sc, ${state.tokens.get(t)!.vault});`);
      }
      for (const mv of moves.slice(from, to)) out.push(...(skip ? [] : [mv.act]), ...mv.after);
      return out.map((l) => l.replace(/WRITES\);$/, `${writes});`));
    };
    // une fonction Move par tranche d'instructions : le vérificateur borne la taille d'une fonction
    const test = (name: string, lines: string[]): string[] => {
      const parts: string[][] = [];
      for (let i = 0; i < lines.length; i += 20) parts.push(lines.slice(i, i + 20));
      return ["", "#[test]", `fun ${name}() {`, `    h::begin(b"${name}");`, `    let mut sc = h::setup(@${owner}, ${opts.fee ?? 0n});`, ...parts.map((_, i) => `    ${name}_${i}(&mut sc);`), "    h::finish(sc);", "}", ...parts.flatMap((part, i) => ["", `fun ${name}_${i}(sc: &mut Scenario) {`, ...part.map((l) => `    ${l}`), "}"])];
    };
    return ["// Engendré par src/run-sui.ts : ne pas modifier.", "#[test_only]", `module pivot_host::${MODULE};`, "", "use pivot_host::harness as h;", "use sui::test_scenario::Scenario;", "", ...tokens.map((t) => `public struct ${tokenType(t)} has drop {}`), ...test("replay", body(idle)), ...(baseline ? test("without", body(true)) : []), ""].join("\n");
  };

  /** Exécute un essai ; rend ses lignes, son gaz, ou `undefined` si le gaz d'un essai n'a pas suffi. */
  const playSegment = (from: number, to: number, writes: boolean, baseline: boolean, idle = false): { lines: string[][]; gas: number; without?: number } | undefined => {
    const pkg = packageWith(moduleFor(from, to, writes, baseline, idle));
    const r = suiMove(pkg, ["test", "-e", "testnet", "-i", String(BOUND), "-t", "1", "-s", "--silence-warnings", `${MODULE}::`]);
    const keep = process.env.PIVOT_SUI_KEEP === "1";
    if (!keep) fs.rmSync(pkg, { recursive: true, force: true });
    if (/\[ TIMEOUT \] .*::replay/.test(r.out)) return undefined;
    if (r.status !== 0 || !/\[ PASS\s+\] .*::replay/.test(r.out)) throw new Error(`l'interpréteur Sui n'a pas pu jouer le scénario${keep ? ` (paquet gardé : ${pkg})` : ""} :\n${r.out.replace(/^\[debug\].*\n/gm, "").slice(-4000)}`);
    // lignes de l'essai « replay » seulement (l'essai « without » écrit les siennes après son propre BEGIN)
    const all = [...r.out.matchAll(/^\[debug\] "(.*)"$/gm)].map((x) => x[1].split("|"));
    const lines: string[][] = [];
    let mine = false;
    for (const l of all) {
      if (l[0] === "BEGIN") mine = l[1] === "replay";
      else if (mine) lines.push(l);
    }
    // statistiques du banc : │ pivot_host::scenario::replay │ secondes │ gaz │ ; le gaz affiché est la borne moins ce qui reste des 5 000 000 d'unités
    const gasOf = (name: string): number | undefined => {
      const stat = r.out.split("\n").find((l) => l.includes(`${MODULE}::${name} `) && l.includes("│"));
      const n = stat ? Number(stat.split("│")[3]?.trim()) : Number.NaN;
      return Number.isFinite(n) ? n - BOUND + SUI_MAX_COMPUTATION : undefined;
    };
    const gas = gasOf("replay");
    if (gas === undefined) throw new Error(`banc d'essai Sui : statistiques de gaz illisibles :\n${r.out.replace(/^\[debug\].*\n/gm, "").slice(-2000)}`);
    return { lines, gas, ...(baseline ? { without: gasOf("without") } : {}) };
  };

  // ── exécution, en un essai si possible, sinon en plusieurs
  const started = Date.now();
  const lines: string[][] = [];
  const segmentGas: number[] = [];
  const stepGas: (number | undefined)[] = [];
  let size = opts.perCall ? 1 : (opts.segment ?? Math.max(1, moves.length));
  for (let from = 0, first = true; first || from < moves.length; ) {
    const to = Math.min(moves.length, from + size);
    const last = to >= moves.length;
    let seg = playSegment(from, to, !last, opts.perCall === true);
    if (!seg) {
      if (to - from > 1) {
        size = Math.ceil((to - from) / 2);
        continue;
      }
      // l'étape dépasse à elle seule le plafond de calcul d'une transaction : sur la chaîne elle échoue faute de
      // gaz et rien ne change. On rejoue l'essai sans elle pour relire les soldes, et on la note « OutOfGas ».
      seg = playSegment(from, to, !last, false, true);
      if (!seg || "read" in sc.steps[from]) throw new Error(`interpréteur Sui : l'étape ${from} (« ${describeStep(sc.steps[from])} ») ne peut pas être jouée dans un essai`);
      const header = 1 + tokens.length + (peer ? 2 : 1) + (first ? before.length : 0);
      seg.lines.splice(header, 0, ["CALL", "outofgas"]);
      seg.gas = SUI_MAX_COMPUTATION;
    }
    segmentGas.push(seg.gas);
    if (opts.perCall) for (let i = from; i < to; i++) stepGas.push(seg.without !== undefined ? seg.gas - seg.without : undefined);
    // l'en-tête (hôte, jetons, programmes, voisin) n'est gardé que du premier essai ; les commissions, du dernier
    const header = 1 + tokens.length + (peer ? 2 : 1);
    const body = seg.lines.slice(first ? 0 : header, last ? undefined : -1);
    lines.push(...body);
    // état à reprendre : mots écrits, soldes, ce que l'hôte détient
    for (const l of seg.lines) {
      if (l[0] === "CALL" && l[8]) for (const kv of l[8].split(",")) {
        const [space, k, v] = kv.split(":");
        if (/^0+$/.test(v)) state.store.delete(`${space}:${k}`);
        else state.store.set(`${space}:${k}`, v);
      }
      if (l[0] === "FEES") state.fees = BigInt(l[1]);
    }
    const nat = seg.lines.filter((l) => l[0] === "NATIVE").pop();
    if (nat) {
      accounts.forEach((a, i) => state.native.set(a, BigInt(nat[2 + i])));
      state.treasury = BigInt(nat[2 + accounts.length]);
    }
    const tl = seg.lines.filter((l) => l[0] === "TOKENS").slice(-tokens.length);
    tokens.forEach((t, n) => {
      if (!tl[n]) return;
      accounts.forEach((a, i) => state.tokens.get(t)!.of.set(a, BigInt(tl[n][2 + i])));
      state.tokens.get(t)!.vault = BigInt(tl[n][2 + accounts.length]);
    });
    from = to;
    first = false;
  }
  const test = { segments: segmentGas.length, gas: segmentGas, seconds: (Date.now() - started) / 1000 };

  // ── relecture
  const texts = new Map<string, string>();
  for (const l of lines) if (l[0] === "TEXT") texts.set(`0x${l[1]}`.toLowerCase(), Buffer.from(l[2], "hex").toString("utf8"));
  const facts = lines.filter((l) => l[0] !== "TEXT");
  let at = 0;
  const next = (tag: string): string[] => {
    const l = facts[at++];
    if (!l || l[0] !== tag) throw new Error(`banc d'essai Sui : ligne ${tag} attendue, ${l ? l.join("|") : "rien"} trouvée`);
    return l;
  };
  next("HOST");
  for (const t of tokens) {
    const l = next("TOKEN");
    if (`0x${l[1]}` !== suiTokenWord(t)) throw new Error(`mot du jeton $${t} : le pilote calcule ${suiTokenWord(t)}, l'hôte 0x${l[1]} (type ${l[2]})`);
  }
  const programs: string[][] = [];
  if (opts.neighbour) programs.push(next("PROGRAM"));
  programs.push(next("PROGRAM"));
  const seen = (name: string, word: string) => {
    if (addresses.has(name) && addresses.get(name) !== word) throw new Error(`adresse de ${name} : le pilote a prévu ${addresses.get(name)}, l'hôte donne ${word}`);
    register(name, word);
  };
  if (peerName) seen(peerName, `0x${programs[0][2]}`);
  seen("@contract", `0x${programs[programs.length - 1][2]}`);
  for (const s of opts.neighbour?.steps ?? []) if ("call" in s) next("CALL");

  const codes = new Map<number, string>();
  const addCode = (code: number, name: string) => {
    if (codes.has(code) && codes.get(code) !== name) throw new Error(`les erreurs ${codes.get(code)} et ${name} ont le même code d'arrêt Sui (${code})`);
    codes.set(code, name);
  };
  const inSource = hostErrorCodes();
  for (const [name, code] of inSource) if (code !== suiErrorCode(errorSelector(name))) throw new Error(`sui-host/sources/pivot_host.move : le code de ${name} devrait être 0x${errorSelector(name)}`);
  for (const e of HOST_ERRORS) addCode(suiErrorCode(errorSelector(e)), e);
  const peerErrors = opts.neighbour ? compileProgram(opts.neighbour.m).errors : {};
  for (const [sel, name] of Object.entries({ ...peerErrors, ...p.program.errors })) addCode(suiErrorCode(sel), name);

  const unword = (h: string, t: Type): unknown => {
    const w = BigInt(h);
    // adresse sans nom tenant sur 20 octets (constante du programme) : même écriture que la machine de référence
    if (t.k === "address") return names.has(h) || w >> 160n !== 0n ? h : `0x${w.toString(16).padStart(40, "0")}`;
    if (t.k === "string" && isTextHandle(h) && !texts.has(h)) throw new Error(`texte long ${h} : le banc d'essai ne l'a pas écrit`);
    return decodeWord(m, t, h, texts);
  };
  const rebuild = (words: { path: string; value: unknown }[]): unknown => {
    if (words.length === 1 && words[0].path === "") return words[0].value;
    const o: Record<string, unknown> = {};
    for (const w of words) {
      const parts = w.path.split(".");
      let cur = o;
      for (const part of parts.slice(0, -1)) cur = (cur[part] ??= {}) as Record<string, unknown>;
      cur[parts[parts.length - 1]] = w.value;
    }
    return o;
  };

  const trace: StepTrace[] = [];
  const calls: SuiCall[] = [];
  for (const [index, s] of sc.steps.entries()) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read)!;
      const lay = p.program.state[s.read];
      const l = next("READ");
      if (l[1] === "absent") t.read = null;
      else t.read = p.tr.norm(rebuild(lay.words.map((w, n) => ({ path: w.path, value: unword(`0x${l[1 + n]}`, w.type) }))), st.value);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      const l = next("CALL");
      const argB = argBytes[calls.length];
      if (l[1] === "outofgas") {
        calls.push({ sent: true, ok: false, code: -1, instructions: 0, touched: 0, written: 0, argBytes: argB, gas: SUI_MAX_COMPUTATION });
        t.ok = false;
        t.error = "OutOfGas";
      } else if (l[1] === "unsent") {
        // l'appelant n'a pas le montant à joindre : il ne peut pas bâtir la transaction
        calls.push({ sent: false, ok: false, code: 0, instructions: 0, touched: 0, written: 0, argBytes: argB });
        t.ok = false;
        t.error = "InsufficientBalance";
      } else {
        const code = Number(l[1]);
        calls.push({ sent: true, ok: code === 0, code, instructions: Number(l[4]), touched: Number(l[5]), written: Number(l[6]), argBytes: argB, ...(stepGas[index] !== undefined ? { gas: stepGas[index] } : {}) });
        t.ok = code === 0;
        if (code !== 0) t.error = codes.get(code) ?? `Revert(${code})`;
        else {
          if (ep.returns) t.returned = p.tr.norm(unword(`0x${l[3]}`, ep.returns), ep.returns);
          t.events = [];
          // comme la machine de référence : seulement les événements du programme appelé, pas ceux d'un programme qu'il appelle
          for (const raw of (l[7] ?? "").split(";").filter((x) => x !== "")) {
            const [program, topic, words] = raw.split(":");
            if (Number(program) !== mainId) continue;
            const ev = p.program.events[`0x${topic}`];
            if (!ev) t.events.push({ name: `?0x${topic}`, args: [] });
            else {
              const ws = (words ?? "").split(",").filter((x) => x !== "");
              t.events.push({ name: ev.name, args: ev.types.map((ty, n) => p.tr.norm(unword(`0x${ws[n]}`, ty), ty) as J) });
            }
          }
        }
      }
    }
    const nat = next("NATIVE");
    const native: Record<string, string> = {};
    accounts.forEach((a, i) => (native[a] = nat[2 + i]));
    native["@contract"] = nat[1];
    t.balances = { native };
    for (const tok of tokens) {
      const l = next("TOKENS");
      const b: Record<string, string> = {};
      accounts.forEach((a, i) => (b[a] = l[2 + i]));
      b["@contract"] = l[1];
      t.balances[`$${tok}`] = b;
    }
    trace.push(t);
  }
  const fees = next("FEES");
  return { trace, program: p.program, feesAccrued: BigInt(fees[1]), cost: calls.map((c) => c.instructions), calls, deploy: { bytes: (p.program.code.length - 2) / 2 }, test };
}
