// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Conformité des interpréteurs : un seul corpus (test/corpus.ts), joué sur chaque interpréteur et
// comparé à la machine de référence (src/vm.ts), avec un rapport.
//
//   node src/conformance.ts [--hosts id,id] [--cases nom,nom] [--save f.json] [--load a.json,b.json] [--write]
//
// - `HOSTS` : le registre des interpréteurs. Ceux qui compilent du Rust ou de l'Aiken ne tournent
//   que sous leur variable d'environnement ; un interpréteur non joué est dit « non joué », jamais
//   « conforme ».
// - `runConformance` : pour chaque cas × interpréteur, `identical`, `different` (liste de `compare`),
//   `blocked` (le compilateur ou l'interpréteur refuse le programme : raison gardée), `skipped`
//   (interpréteur non activé) ou `error`.
// - `coverage` : quelles constructions du format (src/ir.ts) le corpus exerce. L'univers est lu
//   dans les définitions de types d'ir.ts, pas recopié ici : une construction ajoutée au format
//   sans cas de conformité apparaît comme non couverte (et fait échouer test/conformance.test.ts).
// - `--write` écrit CONFORMANCE.md à la racine. `--save` / `--load` : garder les résultats d'un
//   interpréteur lent et les réunir ensuite dans un seul rapport.
import fs from "node:fs";
import { compileProgram, type Program } from "./bytecode.ts";
import type { Asset, Expr, FieldDef, PivotModule, Stmt, Type } from "./ir.ts";
import { runOnCardanoHost } from "./run-cardano.ts";
import { runOnCasperHost } from "./run-casper.ts";
import { EVM_CHAINS, runOnHost, type EvmChain } from "./run-evm.ts";
import { runOnSolanaHost } from "./run-solana.ts";
import { compare, linksOf, runOnVm, type Difference, type Neighbour, type Scenario, type StepTrace } from "./scenario.ts";

// ───────────────────────────── le corpus (forme attendue ; les cas sont dans test/corpus.ts)

export interface ConformanceBuild {
  m: PivotModule;
  sc: Scenario;
  neighbour?: Neighbour;
  opts?: { fee?: bigint };
}

export interface ConformanceCase {
  name: string;
  title: string;
  build(): ConformanceBuild;
  /** points d'entrée que le compilateur doit bloquer (leur refus fait partie du cas) */
  blocked?: string[];
  /** trace attendue à partir de celle de la référence, quand une option la change (commission) */
  expected?(reference: StepTrace[], built: ConformanceBuild): StepTrace[];
  /**
   * Écart connu : ce cas ne fait pas partie du corpus exigé. Il montre un point où la machine de
   * référence et les interpréteurs ne répondent pas pareil ; le texte dit lequel. Il est joué et
   * rapporté à part, pour que l'écart reste visible tant qu'il n'est pas tranché.
   */
  gap?: string;
  /**
   * Limite déclarée d'un interpréteur (par identifiant) : sur lui, ce cas diffère de la référence
   * ou est refusé, pour une raison propre à sa chaîne. La raison accompagne le résultat.
   */
  hostLimits?: Record<string, string>;
}

interface CorpusModule {
  CORPUS: ConformanceCase[];
  KNOWN_GAPS?: ConformanceCase[];
  uncoveredNotes?: () => Record<Feature, UncoveredNote>;
}
const corpusModule = async () => (await import(new URL("../test/corpus.ts", import.meta.url).href)) as CorpusModule;

/** Le corpus exigé (test/corpus.ts). */
export async function loadCorpus(): Promise<ConformanceCase[]> {
  return (await corpusModule()).CORPUS;
}

/** Les écarts connus (test/corpus.ts), hors corpus. */
export async function loadKnownGaps(): Promise<ConformanceCase[]> {
  return (await corpusModule()).KNOWN_GAPS ?? [];
}

// ───────────────────────────── le registre des interpréteurs

export interface HostRunResult {
  trace: StepTrace[];
  program?: Program;
}

export interface HostDef {
  id: string;
  label: string;
  family: string;
  /** `true`, ou la raison pour laquelle l'interpréteur ne peut pas être joué ici */
  enabled(): true | string;
  /** l'interpréteur lie-t-il un programme à son voisin (appels entre programmes) ? */
  links: boolean;
  /** l'interpréteur sait-il percevoir une commission par appel (option `fee`) ? */
  fee: boolean;
  run(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour }): Promise<HostRunResult>;
}

const flag = (name: string) => (): true | string => process.env[name] === "1" || `${name}=1 pour l'activer`;

/** Interpréteur en cours d'écriture : son module `src/run-<id>.ts` n'est chargé que s'il existe et que sa variable est mise. */
function optionalHost(id: string, label: string, envFlag: string, fn: string): HostDef {
  const file = new URL(`./run-${id}.ts`, import.meta.url);
  return {
    id,
    label,
    family: id,
    links: true,
    fee: true,
    enabled: () => (!fs.existsSync(file) ? `src/run-${id}.ts n'existe pas encore` : flag(envFlag)()),
    run: async (m, sc, opts) => {
      const mod = (await import(file.href)) as Record<string, unknown>;
      const run = mod[fn];
      if (typeof run !== "function") throw new Error(`src/run-${id}.ts n'exporte pas ${fn}`);
      return (await (run as HostDef["run"])(m, sc, opts)) as HostRunResult;
    },
  };
}

export const HOSTS: HostDef[] = [
  // la famille EVM, en mémoire : le même contrat interpréteur sous les règles de chaque chaîne
  ...(Object.keys(EVM_CHAINS) as EvmChain[]).map(
    (chain): HostDef => ({
      id: chain === "ethereum" ? "evm" : chain,
      label: chain === "ethereum" ? "EVM en mémoire (Ethereum)" : EVM_CHAINS[chain].label,
      family: "evm",
      links: true,
      fee: true,
      enabled: () => true,
      run: (m, sc, opts) => runOnHost(m, sc, { ...opts, chain }),
    }),
  ),
  { id: "casper", label: "Casper (casper-host, VM de test Odra)", family: "casper", links: true, fee: true, enabled: flag("PIVOT_CARGO"), run: (m, sc, opts) => runOnCasperHost(m, sc, opts) },
  { id: "solana", label: "Solana (solana-host, LiteSVM)", family: "solana", links: true, fee: true, enabled: flag("PIVOT_SOLANA"), run: (m, sc, opts) => runOnSolanaHost(m, sc, opts) },
  // l'interpréteur Aiken joue un voisin mais ne lie pas les programmes entre eux, et n'a pas de commission
  { id: "cardano", label: "Cardano (cardano-host, aiken check)", family: "cardano", links: false, fee: false, enabled: flag("PIVOT_AIKEN"), run: (m, sc, opts) => runOnCardanoHost(m, sc, opts.neighbour ? { neighbour: opts.neighbour } : {}) },
  optionalHost("cosmwasm", "CosmWasm (cosmwasm-host)", "PIVOT_COSMWASM", "runOnCosmwasmHost"),
  optionalHost("near", "NEAR (near-host)", "PIVOT_NEAR", "runOnNearHost"),
  optionalHost("soroban", "Stellar Soroban (soroban-host)", "PIVOT_SOROBAN", "runOnSorobanHost"),
  optionalHost("ton", "TON (ton-host)", "PIVOT_TON", "runOnTonHost"),
  optionalHost("icp", "Internet Computer (icp-host, PocketIC)", "PIVOT_ICP", "runOnIcpHost"),
  optionalHost("aptos", "Aptos (aptos-host, machine Move locale)", "PIVOT_APTOS", "runOnAptosHost"),
  optionalHost("sui", "Sui (sui-host, sui move test)", "PIVOT_SUI", "runOnSuiHost"),
  optionalHost("algorand", "Algorand (algorand-host, nœud algod privé)", "PIVOT_ALGORAND", "runOnAlgorandHost"),
  optionalHost("tezos", "Tezos (tezos-host, octez-client mockup)", "PIVOT_TEZOS", "runOnTezosHost"),
  optionalHost("starknet", "StarkNet (starknet-host, scarb cairo-test)", "PIVOT_STARKNET", "runOnStarknetHost"),
];

// ───────────────────────────── exécution

export type Status = "identical" | "different" | "blocked" | "skipped" | "error";

export interface CaseResult {
  case: string;
  host: string;
  status: Status;
  /** `different` : ce que `compare` a trouvé */
  differences?: Difference[];
  /** `blocked`, `skipped`, `error` : pourquoi */
  reason?: string;
  /** `different` : la limite que le cas déclare pour cet interpréteur, s'il y en a une */
  declared?: string;
  /** nombre d'étapes comparées */
  steps?: number;
  ms?: number;
  /** date de l'exécution (ISO) */
  at: string;
}

export interface ConformanceReport {
  hosts: { id: string; label: string; family: string; enabled: true | string }[];
  cases: { name: string; title: string; gap?: string }[];
  results: CaseResult[];
}

/** Points d'entrée appelés par le scénario que le programme compilé bloque, hors ceux que le cas attend bloqués. */
function unexpectedlyBlocked(program: Program, sc: Scenario, expected: string[]): string | undefined {
  const called = new Set(sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
  const bad = program.entries.filter((e) => e.blocked && called.has(e.name) && !expected.includes(e.name));
  return bad.length ? bad.map((e) => `\`${e.name}\` : ${e.reason ?? "bloqué"}`).join(" ; ") : undefined;
}

/**
 * Joue les cas sur les interpréteurs, l'un après l'autre. `hosts` / `cases` : identifiants à garder
 * (tous par défaut). Un interpréteur non activé donne `skipped` pour chaque cas, jamais autre chose.
 */
export async function runConformance(opts: { hosts?: string[]; cases?: string[]; corpus?: ConformanceCase[]; onResult?: (r: CaseResult) => void } = {}): Promise<ConformanceReport> {
  const corpus = opts.corpus ?? (await loadCorpus());
  for (const id of opts.hosts ?? []) if (!HOSTS.some((h) => h.id === id)) throw new Error(`interpréteur ${id} inconnu (connus : ${HOSTS.map((h) => h.id).join(", ")})`);
  for (const name of opts.cases ?? []) if (!corpus.some((c) => c.name === name)) throw new Error(`cas ${name} absent du corpus`);
  const hosts = HOSTS.filter((h) => !opts.hosts || opts.hosts.includes(h.id));
  const cases = corpus.filter((c) => !opts.cases || opts.cases.includes(c.name));
  const results: CaseResult[] = [];
  const push = (r: CaseResult) => {
    results.push(r);
    opts.onResult?.(r);
  };
  const references = new Map<string, StepTrace[] | Error>();
  const reference = async (c: ConformanceCase): Promise<StepTrace[]> => {
    if (!references.has(c.name)) {
      const b = c.build();
      try {
        const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
        references.set(c.name, c.expected ? c.expected(ref, b) : ref);
      } catch (e) {
        references.set(c.name, e as Error);
      }
    }
    const r = references.get(c.name)!;
    if (r instanceof Error) throw new Error(`machine de référence : ${r.message}`);
    return r;
  };
  for (const h of hosts) {
    const on = h.enabled();
    for (const c of cases) {
      const at = new Date().toISOString();
      if (on !== true) {
        push({ case: c.name, host: h.id, status: "skipped", reason: on, at });
        continue;
      }
      const start = Date.now();
      const declaredLimit = c.hostLimits?.[h.id];
      const done = (r: Omit<CaseResult, "case" | "host" | "at" | "ms">) => push({ case: c.name, host: h.id, ...r, ms: Date.now() - start, at });
      const blockedResult = (reason: string) => done({ status: "blocked", reason, ...(declaredLimit ? { declared: declaredLimit } : {}) });
      try {
        const b = c.build();
        if (b.opts?.fee && !h.fee) {
          blockedResult("cet interpréteur n'a pas de commission par appel (option `fee`)");
          continue;
        }
        // le compilateur refuse-t-il un point d'entrée que le scénario appelle ?
        const blocked = unexpectedlyBlocked(compileProgram(b.m, { links: h.links ? linksOf(b.neighbour) : {} }), b.sc, c.blocked ?? []);
        if (blocked) {
          blockedResult(`${blocked}${!h.links && b.neighbour?.ifaces?.length ? " (cet interpréteur ne lie pas les programmes entre eux)" : ""}`);
          continue;
        }
        const ref = await reference(c);
        const run = await h.run(b.m, b.sc, { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) });
        const refused = run.program ? unexpectedlyBlocked(run.program, b.sc, c.blocked ?? []) : undefined;
        if (refused) {
          blockedResult(refused);
          continue;
        }
        const differences = compare(ref, run.trace);
        if (run.trace.length !== ref.length) differences.push({ index: ref.length, step: "(fin)", what: "nombre d'étapes", reference: String(ref.length), chain: String(run.trace.length) });
        done(differences.length ? { status: "different", differences, steps: ref.length, ...(declaredLimit ? { declared: declaredLimit } : {}) } : { status: "identical", steps: ref.length });
      } catch (e) {
        const reason = String((e as Error)?.message ?? e).slice(-1500);
        // un interpréteur qui refuse d'emblée un cas pour lequel il a une limite déclarée : c'est un refus, pas une panne
        if (declaredLimit) blockedResult(reason);
        else done({ status: "error", reason });
      }
    }
  }
  return { hosts: hosts.map((h) => ({ id: h.id, label: h.label, family: h.family, enabled: h.enabled() })), cases: cases.map((c) => ({ name: c.name, title: c.title, ...(c.gap ? { gap: c.gap } : {}) })), results };
}

// ───────────────────────────── couverture des constructions du format

/** Une construction du format, écrite `catégorie:nom` (`stmt:while`, `bin:<<`, `call:hash`, `layout:records`…). */
export type Feature = string;

const CATEGORIES: [string, string][] = [
  ["stmt", "Instructions"],
  ["assign", "Affectations composées"],
  ["expr", "Expressions"],
  ["bin", "Opérateurs binaires"],
  ["un", "Opérateurs unaires"],
  ["call", "Fonctions intégrées"],
  ["balance", "Solde, par actif"],
  ["decimals", "Décimales, par actif"],
  ["transfer", "Transferts, par actif"],
  ["from", "Origine d'un transfert"],
  ["to", "Destination d'un transfert"],
  ["layout", "Formes d'état"],
  ["typedef", "Types déclarés"],
  ["type", "Types de valeurs"],
];

/**
 * L'univers : toutes les constructions que déclare src/ir.ts, lues dans le texte de ses définitions
 * de types (les littéraux `k: "…"`, les opérateurs, les fonctions intégrées, les formes d'état…).
 */
export function irUniverse(source: string = fs.readFileSync(new URL("./ir.ts", import.meta.url), "utf8")): Feature[] {
  const src = source.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
  const block = (name: string): string => {
    const at = src.search(new RegExp(`export type ${name} =`));
    if (at < 0) throw new Error(`src/ir.ts : type ${name} introuvable`);
    // jusqu'au premier « ; » hors accolades
    let depth = 0;
    for (let i = at; i < src.length; i++) {
      if (src[i] === "{") depth++;
      else if (src[i] === "}") depth--;
      else if (src[i] === ";" && depth === 0) return src.slice(at, i);
    }
    throw new Error(`src/ir.ts : type ${name} sans fin`);
  };
  const quoted = (text: string): string[] => [...text.matchAll(/"([^"]+)"/g)].map((x) => x[1]);
  const kinds = (text: string, key = "k"): string[] => [...text.matchAll(new RegExp(`\\{ ${key}: "([^"]+)"`, "g"))].map((x) => x[1]);
  const part = (text: string, re: RegExp, what: string): string[] => {
    const hit = re.exec(text);
    if (!hit) throw new Error(`src/ir.ts : ${what} introuvable`);
    return quoted(hit[1]);
  };
  const [type, expr, stmt, binOp, asset, party] = ["Type", "Expr", "Stmt", "BinOp", "Asset", "Party"].map(block);
  const assets = kinds(asset, "kind");
  const groups: Record<string, string[]> = {
    stmt: kinds(stmt),
    assign: part(stmt, /k: "assign";[^\n]*?op\?: ([^;]+);/, "opérateurs d'affectation").map((op) => `${op}=`),
    expr: kinds(expr),
    bin: quoted(binOp),
    un: part(expr, /k: "un"; op: ([^;]+);/, "opérateurs unaires"),
    call: part(expr, /k: "call"; fn: ([^;]+);/, "fonctions intégrées"),
    balance: assets,
    decimals: assets,
    transfer: assets,
    from: kinds(party),
    to: kinds(party),
    layout: part(src, /layout: ("[^;]+);/, "formes d'état"),
    typedef: part(src, /interface TypeDef \{\s*kind: ([^;]+);/, "sortes de types déclarés"),
    type: kinds(type),
  };
  const out: Feature[] = [];
  for (const [cat] of CATEGORIES) {
    if (!groups[cat]?.length) throw new Error(`src/ir.ts : aucune construction lue pour « ${cat} »`);
    out.push(...[...new Set(groups[cat])].map((x) => `${cat}:${x}`));
  }
  return out;
}

/**
 * Constructions présentes dans le code qu'un scénario atteint : les points d'entrée `entries`, les
 * sous-programmes qu'ils appellent, les constantes, états, événements, clés et types qu'ils citent.
 * `reads` : états lus directement par le scénario.
 */
export function featuresOf(m: PivotModule, entries: string[], reads: string[] = []): { features: Set<Feature>; xcalls: Set<string> } {
  const features = new Set<Feature>();
  const xcalls = new Set<string>();
  const seenTypes = new Set<string>();
  const seenFns = new Set<string>();
  const seenConsts = new Set<string>();
  const seenStates = new Set<string>();
  const add = (cat: string, x: string) => features.add(`${cat}:${x}`);
  const type = (t: Type | undefined): void => {
    if (!t) return;
    add("type", t.k);
    if (t.k === "array") type(t.of);
    if (t.k === "named" && !seenTypes.has(t.name)) {
      seenTypes.add(t.name);
      const d = m.types.find((x) => x.name === t.name);
      if (d) add("typedef", d.kind);
      (d?.fields ?? []).forEach((f) => type(f.type));
    }
  };
  const fields = (fs: FieldDef[]) => fs.forEach((f) => type(f.type));
  const state = (name: string): void => {
    if (seenStates.has(name)) return;
    seenStates.add(name);
    const s = m.state.find((x) => x.name === name);
    if (!s) return;
    add("layout", s.layout);
    type(s.key);
    type(s.value);
  };
  const asset = (a: Asset | undefined, cat: string): void => {
    add(cat, a?.kind ?? "native");
    if (a?.kind === "fungible") expr(a.token);
  };
  const fn = (name: string): void => {
    if (seenFns.has(name)) return;
    seenFns.add(name);
    const f = (m.functions ?? []).find((x) => x.name === name);
    if (!f) return;
    fields(f.params);
    type(f.returns);
    f.body.forEach(stmt);
  };
  function expr(e: Expr): void {
    add("expr", e.k);
    switch (e.k) {
      case "lit":
        return type(e.type);
      case "const": {
        const c = m.consts.find((x) => x.name === e.name);
        if (c && !seenConsts.has(c.name)) {
          seenConsts.add(c.name);
          type(c.type);
          expr(c.value);
        }
        return;
      }
      case "signed":
        return expr(e.who);
      case "record":
      case "exists":
      case "mapGet":
        state(e.state);
        return expr(e.key);
      case "stateVal":
        return state(e.state);
      case "field":
        return expr(e.of);
      case "index":
        expr(e.of);
        return expr(e.index);
      case "key": {
        const k = m.keyFns.find((x) => x.name === e.fn);
        if (k) fields(k.params);
        return e.args.forEach(expr);
      }
      case "keyAddr":
        return expr(e.key);
      case "bin":
        add("bin", e.op);
        expr(e.l);
        return expr(e.r);
      case "un":
        add("un", e.op);
        return expr(e.e);
      case "cast":
        type(e.to);
        return expr(e.e);
      case "cond":
        expr(e.c);
        expr(e.t);
        return expr(e.f);
      case "call":
        add("call", e.fn);
        if (e.fn === "balance" || e.fn === "decimals") asset(e.asset, e.fn);
        return e.args.forEach(expr);
      case "struct": {
        type({ k: "named", name: e.name });
        return e.fields.forEach((x) => expr(x.value));
      }
      case "xcall":
        xcalls.add(e.fn);
        type(e.returns);
        expr(e.target);
        return e.args.forEach(expr);
      case "icall":
        fn(e.fn);
        return e.args.forEach(expr);
      default:
        return;
    }
  }
  function stmt(s: Stmt): void {
    add("stmt", s.k);
    switch (s.k) {
      case "let":
        type(s.type);
        return expr(s.init);
      case "assign":
        if (s.op) add("assign", `${s.op}=`);
        expr(s.target);
        return expr(s.value);
      case "require":
        return expr(s.cond);
      case "emit": {
        const ev = m.events.find((x) => x.name === s.event);
        if (ev) fields(ev.fields);
        return s.args.forEach(expr);
      }
      case "transfer":
        asset(s.asset, "transfer");
        for (const [cat, p] of [["from", s.from], ["to", s.to]] as const) {
          add(cat, p.k);
          if (p.k === "address") expr(p.expr);
        }
        return expr(s.amount);
      case "create":
        state(s.state);
        expr(s.key);
        return (s.init ?? []).forEach((x) => expr(x.value));
      case "delete":
        state(s.state);
        return expr(s.key);
      case "if":
        expr(s.cond);
        s.then.forEach(stmt);
        return (s.else ?? []).forEach(stmt);
      case "while":
        expr(s.cond);
        return s.body.forEach(stmt);
      case "return":
        if (s.value) expr(s.value);
        return;
      case "icall":
        fn(s.fn);
        return s.args.forEach(expr);
      default:
        return;
    }
  }
  for (const name of new Set(entries)) {
    const ep = m.entrypoints.find((x) => x.name === name);
    if (!ep) continue;
    fields(ep.params);
    type(ep.returns);
    ep.body.forEach(stmt);
  }
  reads.forEach(state);
  return { features, xcalls };
}

export interface Coverage {
  universe: Feature[];
  /** construction → cas dont le scénario atteint du code qui l'exécute */
  exercised: Record<Feature, string[]>;
  /** construction → cas où elle n'apparaît que dans un point d'entrée que le compilateur doit bloquer (le refus est comparé) */
  refused: Record<Feature, string[]>;
  /** constructions de l'univers qu'aucun cas n'exerce (un simple refus n'est pas une exécution) */
  uncovered: Feature[];
}

const calls = (steps: Scenario["steps"]): string[] => steps.flatMap((s) => ("call" in s ? [s.call] : []));

/** Ce que le corpus exerce, par parcours du code atteint par chaque scénario (programme principal et voisin). */
export function coverage(corpus: ConformanceCase[], universe: Feature[] = irUniverse()): Coverage {
  const exercised: Record<Feature, string[]> = {};
  const refused: Record<Feature, string[]> = {};
  const note = (into: Record<Feature, string[]>, features: Iterable<Feature>, name: string) => {
    for (const f of features) if (!(into[f] ??= []).includes(name)) into[f].push(name);
  };
  for (const c of corpus) {
    const b = c.build();
    const called = [...new Set(calls(b.sc.steps))];
    const reads = b.sc.steps.flatMap((s) => ("read" in s ? [s.read] : []));
    const live = featuresOf(b.m, called.filter((n) => !(c.blocked ?? []).includes(n)), reads);
    note(exercised, live.features, c.name);
    note(refused, featuresOf(b.m, called.filter((n) => (c.blocked ?? []).includes(n))).features, c.name);
    if (b.neighbour) note(exercised, featuresOf(b.neighbour.m, [...calls(b.neighbour.steps), ...(b.neighbour.ifaces?.length ? live.xcalls : [])]).features, c.name);
  }
  for (const f of Object.keys(refused)) if (exercised[f]) delete refused[f];
  return { universe, exercised, refused, uncovered: universe.filter((f) => !exercised[f]) };
}

// ───────────────────────────── rapport

const WORD: Record<Status, string> = { identical: "identique", different: "DIFFÉRENT", blocked: "bloqué", skipped: "non joué", error: "ERREUR" };
const oneLine = (s: string) => s.replace(/\s+/g, " ").trim();
/** Le mot d'un résultat ; un écart ou un refus que le cas déclare comme limite de l'interpréteur est marqué. */
const wordOf = (r: CaseResult | undefined): string => (r?.declared && r.status === "different" ? "DIFFÉRENT (limite déclarée)" : r?.declared && r.status === "blocked" ? "bloqué (limite déclarée)" : WORD[r?.status ?? "skipped"]);

/** Décompte par interpréteur, sur le corpus exigé (les écarts connus sont comptés à part, voir `gaps`). */
export function tally(report: ConformanceReport): Record<string, Record<Status, number>> {
  const out: Record<string, Record<Status, number>> = {};
  const gap = new Set(report.cases.filter((c) => c.gap).map((c) => c.name));
  for (const h of report.hosts) out[h.id] = { identical: 0, different: 0, blocked: 0, skipped: 0, error: 0 };
  for (const r of report.results) if (!gap.has(r.case)) out[r.host][r.status]++;
  return out;
}

/** Réunit des rapports (un par interpréteur, par exemple) : le résultat le plus récent de chaque cas × interpréteur l'emporte. */
export function mergeReports(reports: ConformanceReport[]): ConformanceReport {
  const hosts = new Map<string, ConformanceReport["hosts"][number]>();
  const cases = new Map<string, ConformanceReport["cases"][number]>();
  const results = new Map<string, CaseResult>();
  for (const r of reports) {
    for (const c of r.cases) cases.set(c.name, c);
    for (const x of r.results) {
      const key = `${x.case}\n${x.host}`;
      const old = results.get(key);
      // un résultat réel n'est jamais remplacé par « non joué »
      if (!old || old.status === "skipped" || (x.status !== "skipped" && x.at >= old.at)) results.set(key, x);
    }
    for (const h of r.hosts) hosts.set(h.id, h);
  }
  // un interpréteur est « joué » s'il a au moins un résultat réel, d'où qu'il vienne
  for (const [id, h] of hosts) if ([...results.values()].some((x) => x.host === id && x.status !== "skipped")) hosts.set(id, { ...h, enabled: true });
  // ce qui manque est « non joué », avec la raison connue
  for (const h of hosts.values()) for (const c of cases.values()) if (!results.has(`${c.name}\n${h.id}`)) results.set(`${c.name}\n${h.id}`, { case: c.name, host: h.id, status: "skipped", reason: h.enabled === true ? "pas exécuté pour ce cas" : h.enabled, at: new Date().toISOString() });
  const order = HOSTS.map((h) => h.id);
  return { hosts: [...hosts.values()].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id)), cases: [...cases.values()], results: [...results.values()] };
}

/** La matrice en texte, pour le terminal. */
export function printMatrix(report: ConformanceReport): string {
  const cell = (c: string, h: string) => wordOf(report.results.find((r) => r.case === c && r.host === h));
  const w0 = Math.max(...report.cases.map((c) => c.name.length), 4);
  const widths = report.hosts.map((h) => Math.max(h.id.length, 9));
  const lines = [`${"cas".padEnd(w0)}  ${report.hosts.map((h, i) => h.id.padEnd(widths[i])).join("  ")}`];
  for (const c of report.cases.filter((x) => !x.gap)) lines.push(`${c.name.padEnd(w0)}  ${report.hosts.map((h, i) => cell(c.name, h.id).padEnd(widths[i])).join("  ")}`);
  const gaps = report.cases.filter((x) => x.gap);
  if (gaps.length) lines.push("", "écarts connus (hors corpus) :");
  for (const c of gaps) lines.push(`${c.name.padEnd(w0)}  ${report.hosts.map((h, i) => cell(c.name, h.id).padEnd(widths[i])).join("  ")}`);
  return lines.join("\n");
}

export interface UncoveredNote {
  /** pourquoi aucun cas ne l'exerce */
  why: string;
  /** message du compilateur quand il bloque la construction */
  compiler?: string;
}

/** CONFORMANCE.md : matrice, détails, couverture, constructions non couvertes. */
export function renderMarkdown(report: ConformanceReport, cov: Coverage, notes: Record<Feature, UncoveredNote> = {}): string {
  const t = tally(report);
  const res = (c: string, h: string) => report.results.find((r) => r.case === c && r.host === h);
  const played = report.hosts.filter((h) => report.results.some((r) => r.host === h.id && r.status !== "skipped"));
  const skipped = report.hosts.filter((h) => !played.includes(h));
  const dates = (id: string) => {
    const d = report.results.filter((r) => r.host === id && r.status !== "skipped").map((r) => r.at.slice(0, 10)).sort();
    return d.length ? (d[0] === d[d.length - 1] ? d[0] : `${d[0]} → ${d[d.length - 1]}`) : "";
  };
  const required = report.cases.filter((c) => !c.gap);
  const gaps = report.cases.filter((c) => c.gap);
  const out: string[] = [];
  out.push("# Conformité des interpréteurs pivot", "");
  out.push(`Rapport écrit par \`node src/conformance.ts --write\` le ${new Date().toISOString().slice(0, 10)}. Ne pas le modifier à la main.`, "");
  out.push("Chaque cas du corpus (`test/corpus.ts`) est un programme pivot et un scénario. Il est joué sur la machine de référence (`src/vm.ts`) puis sur chaque interpréteur, dans la machine de test locale de sa chaîne, et les deux traces sont comparées étape par étape (réussite, erreur, valeur renvoyée, événements, lectures d'état, soldes). Rien n'est déployé sur un réseau.", "");
  out.push("- **identique** : même trace que la machine de référence, à chaque étape.", "- **DIFFÉRENT** : au moins un écart (détaillé plus bas) : c'est un défaut. « limite déclarée » : l'écart tient à la chaîne de cet interpréteur, et le cas le dit.", "- **bloqué** : le compilateur ou l'interpréteur refuse le programme ; la raison est donnée plus bas. « limite déclarée » : le cas nomme cette limite.", "- **non joué** : l'interpréteur n'a pas été exécuté pour ce rapport. Cela ne dit rien de sa conformité.", "- **ERREUR** : l'exécution n'a pas abouti.", "");

  out.push("## Résumé par interpréteur", "");
  out.push("| Interpréteur | Famille | Identiques | Différents | Bloqués | Erreurs | Non joués | Joué le |", "|---|---|---:|---:|---:|---:|---:|---|");
  for (const h of report.hosts) out.push(`| ${h.label} (\`${h.id}\`) | ${h.family} | ${t[h.id].identical} | ${t[h.id].different} | ${t[h.id].blocked} | ${t[h.id].error} | ${t[h.id].skipped} | ${dates(h.id) || "non joué"} |`);
  out.push("");
  if (skipped.length) {
    out.push("### Interpréteurs non joués", "");
    out.push("Aucun résultat n'est affirmé pour eux.", "");
    for (const h of skipped) out.push(`- ${h.label} (\`${h.id}\`) : ${h.enabled === true ? (report.results.find((r) => r.host === h.id)?.reason ?? "pas exécuté") : h.enabled}`);
    out.push("");
  }

  if (played.length) {
    out.push("## Matrice", "");
    out.push(`| Cas | ${played.map((h) => `\`${h.id}\``).join(" | ")} |`, `|---|${played.map(() => "---").join("|")}|`);
    for (const c of required) out.push(`| \`${c.name}\` | ${played.map((h) => wordOf(res(c.name, h.id))).join(" | ")} |`);
    out.push("");
  }
  out.push("### Cas", "");
  for (const c of required) {
    const steps = report.results.find((r) => r.case === c.name && r.steps !== undefined)?.steps;
    out.push(`- \`${c.name}\` — ${c.title}${steps !== undefined ? ` (${steps} étape${steps > 1 ? "s" : ""})` : ""}`);
  }
  out.push("");

  if (gaps.length) {
    out.push("## Écarts connus entre la machine de référence et les interpréteurs", "");
    out.push("Ces cas ne font pas partie du corpus exigé : ils montrent un point où la machine de référence et les interpréteurs ne répondent pas pareil. Ils sont joués pour que l'écart reste visible tant qu'il n'est pas tranché (corriger la référence, ou les interpréteurs). « identique » ici voudrait dire que l'écart a disparu sur cet interpréteur.", "");
    for (const c of gaps) out.push(`- \`${c.name}\` — ${c.title}. ${c.gap}`);
    out.push("");
    if (played.length) {
      out.push(`| Cas | ${played.map((h) => `\`${h.id}\``).join(" | ")} |`, `|---|${played.map(() => "---").join("|")}|`);
      for (const c of gaps) out.push(`| \`${c.name}\` | ${played.map((h) => wordOf(res(c.name, h.id))).join(" | ")} |`);
      out.push("");
    }
  }

  const details = report.results.filter((r) => r.status === "different" || r.status === "blocked" || r.status === "error");
  if (details.length) {
    out.push("## Écarts, blocages et erreurs", "");
    // les mêmes raisons sur plusieurs interpréteurs sont regroupées
    const groups = new Map<string, CaseResult[]>();
    for (const r of details) {
      const key = `${r.case}\n${r.status}\n${r.declared ?? ""}\n${r.status === "different" ? JSON.stringify(r.differences) : oneLine(r.reason ?? "")}`;
      groups.set(key, [...(groups.get(key) ?? []), r]);
    }
    for (const g of groups.values()) {
      const r = g[0];
      out.push(`### \`${r.case}\`${gaps.some((c) => c.name === r.case) ? " (écart connu)" : ""} — ${WORD[r.status]} sur ${g.map((x) => `\`${x.host}\``).join(", ")}`, "");
      if (r.declared) out.push(`Limite déclarée de l'interpréteur : ${r.declared}`, "");
      if (r.status === "different") {
        out.push("| Étape | Quoi | Référence | Interpréteur |", "|---|---|---|---|");
        const cut = (x: unknown) => {
          const s = JSON.stringify(x) ?? "(rien)";
          return (s.length > 160 ? `${s.slice(0, 160)}…` : s).replace(/\|/g, "\\|");
        };
        // soldes : seulement les comptes qui diffèrent
        const only = (a: unknown, b: unknown): unknown => {
          if (!a || !b || typeof a !== "object" || typeof b !== "object") return a;
          const [x, y] = [a as Record<string, Record<string, string>>, b as Record<string, Record<string, string>>];
          return Object.fromEntries(Object.keys(x).map((asset): [string, Record<string, string>] => [asset, Object.fromEntries(Object.entries(x[asset] ?? {}).filter(([who, v]) => y[asset]?.[who] !== v))]).filter(([, v]) => Object.keys(v).length));
        };
        for (const d of (r.differences ?? []).slice(0, 12)) {
          const [ref, got] = d.what === "soldes" ? [only(d.reference, d.chain), only(d.chain, d.reference)] : [d.reference, d.chain];
          out.push(`| ${d.index} : \`${d.step.replace(/\|/g, "\\|").slice(0, 80)}\` | ${d.what} | \`${cut(ref)}\` | \`${cut(got)}\` |`);
        }
        if ((r.differences ?? []).length > 12) out.push("", `… et ${(r.differences ?? []).length - 12} autres écarts.`);
      } else out.push(r.status === "error" ? `\`\`\`\n${(r.reason ?? "").slice(-1200)}\n\`\`\`` : oneLine(r.reason ?? ""));
      out.push("");
    }
  }

  out.push("## Couverture du format", "");
  const covered = cov.universe.filter((f) => cov.exercised[f]);
  out.push(`L'univers est lu dans les définitions de types de \`src/ir.ts\` : ${cov.universe.length} constructions. Le corpus en exerce **${covered.length}** (${((100 * covered.length) / cov.universe.length).toFixed(1)} %) ; ${cov.uncovered.length} ne le sont par aucun cas. Une construction est dite exercée quand elle figure dans du code que le scénario d'un cas atteint (point d'entrée appelé, sous-programmes, programme voisin) et que le compilateur accepte.`, "");
  out.push("| Catégorie | Exercées | Total | Non couvertes |", "|---|---:|---:|---|");
  for (const [cat, label] of CATEGORIES) {
    const all = cov.universe.filter((f) => f.startsWith(`${cat}:`));
    const un = all.filter((f) => !cov.exercised[f]);
    out.push(`| ${label} (\`${cat}\`) | ${all.length - un.length} | ${all.length} | ${un.map((f) => `\`${f.slice(cat.length + 1).replace(/\|/g, "\\|")}\``).join(", ")} |`);
  }
  out.push("");
  out.push("### Constructions non couvertes", "");
  if (!cov.uncovered.length) out.push("Aucune.", "");
  else {
    out.push("| Construction | Raison | Message du compilateur |", "|---|---|---|");
    for (const f of cov.uncovered) {
      const n = notes[f];
      const refusal = cov.refused[f] ? ` Le refus est comparé dans : ${cov.refused[f].map((c) => `\`${c}\``).join(", ")}.` : "";
      out.push(`| \`${f.replace(/\|/g, "\\|")}\` | ${n ? n.why : "**sans raison déclarée**"}${refusal} | ${n?.compiler ? `« ${n.compiler} »` : ""} |`);
    }
    out.push("");
  }
  out.push("### Où chaque construction est exercée", "");
  out.push("| Construction | Cas |", "|---|---|");
  for (const f of covered) out.push(`| \`${f.replace(/\|/g, "\\|")}\` | ${cov.exercised[f].map((c) => `\`${c}\``).join(", ")} |`);
  out.push("");
  out.push("## Rejouer", "");
  out.push("```", "node src/conformance.ts                      # EVM en mémoire (toutes les chaînes de la famille)", "node src/conformance.ts --hosts evm          # un seul interpréteur", "PIVOT_CARGO=1 node src/conformance.ts --hosts casper --save casper.json", "PIVOT_SOLANA=1 PIVOT_SBF_ARCH=v3 node src/conformance.ts --hosts solana --save solana.json", "PIVOT_AIKEN=1 PIVOT_AIKEN_BIN=…/aiken node src/conformance.ts --hosts cardano --save cardano.json", "node src/conformance.ts --load evm.json,casper.json,solana.json,cardano.json --write", "node --test --test-force-exit test/conformance.test.ts", "```", "");
  return out.join("\n");
}

// ───────────────────────────── ligne de commande

async function main(argv: string[]): Promise<void> {
  const arg = (name: string): string | undefined => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const list = (name: string) => arg(name)?.split(",").filter(Boolean);
  const corpus = await loadCorpus();
  const gaps = await loadKnownGaps();
  const { uncoveredNotes } = await corpusModule();
  let report: ConformanceReport;
  const load = list("--load");
  if (load) {
    // tous les interpréteurs du registre et tous les cas d'aujourd'hui figurent au rapport ; un cas retiré du corpus n'y figure plus
    const all = [...corpus, ...gaps];
    const base: ConformanceReport = { hosts: HOSTS.map((h) => ({ id: h.id, label: h.label, family: h.family, enabled: h.enabled() === true ? "pas exécuté pour ce rapport" : h.enabled() })), cases: all.map((c) => ({ name: c.name, title: c.title, ...(c.gap ? { gap: c.gap } : {}) })), results: [] };
    const loaded = load.map((f) => JSON.parse(fs.readFileSync(f, "utf8")) as ConformanceReport).map((r) => ({ ...r, cases: [], results: r.results.filter((x) => all.some((c) => c.name === x.case)) }));
    report = mergeReports([base, ...loaded]);
  } else {
    const hosts = list("--hosts");
    report = await runConformance({
      corpus: [...corpus, ...gaps],
      ...(hosts ? { hosts } : {}),
      ...(list("--cases") ? { cases: list("--cases")! } : {}),
      onResult: (r) => console.error(`${r.host.padEnd(10)} ${r.case.padEnd(26)} ${WORD[r.status]}${r.ms !== undefined ? ` (${(r.ms / 1000).toFixed(1)} s)` : ""}${r.status === "skipped" || r.status === "identical" ? "" : ` : ${r.status === "different" ? `${r.differences?.length} écart(s)${r.declared ? " (limite déclarée)" : ""}` : oneLine(r.reason ?? "").slice(0, 300)}`}`),
    });
  }
  if (arg("--save")) fs.writeFileSync(arg("--save")!, JSON.stringify(report, null, 1));
  const cov = coverage(corpus);
  console.log(printMatrix(report));
  console.log("");
  const t = tally(report);
  for (const h of report.hosts) {
    const n = t[h.id];
    const total = report.cases.filter((c) => !c.gap).length;
    console.log(n.skipped === total ? `${h.id} : non joué (${h.enabled === true ? "pas exécuté" : h.enabled})` : `${h.id} : ${n.identical}/${total} identiques, ${n.different} différents, ${n.blocked} bloqués, ${n.error} erreurs${n.skipped ? `, ${n.skipped} non joués` : ""}`);
  }
  console.log(`\ncouverture du format : ${cov.universe.length - cov.uncovered.length}/${cov.universe.length} constructions exercées ; non couvertes : ${cov.uncovered.join(", ") || "aucune"}`);
  if (argv.includes("--write")) {
    const file = new URL("../CONFORMANCE.md", import.meta.url).pathname;
    fs.writeFileSync(file, renderMarkdown(report, cov, uncoveredNotes?.() ?? {}));
    console.log(`\n${file} écrit`);
  }
  const gapNames = new Set(report.cases.filter((c) => c.gap).map((c) => c.name));
  for (const r of report.results) if (gapNames.has(r.case) && r.status !== "skipped") console.log(`écart connu ${r.case} sur ${r.host} : ${r.status === "different" ? "toujours là" : WORD[r.status]}`);
  if (report.results.some((r) => !gapNames.has(r.case) && ((r.status === "different" && !r.declared) || r.status === "error"))) process.exitCode = 1;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === new URL(import.meta.url).pathname) {
  main(process.argv.slice(2)).then(
    () => process.exit(process.exitCode ?? 0),
    (e) => {
      console.error(e);
      process.exit(2);
    },
  );
}
