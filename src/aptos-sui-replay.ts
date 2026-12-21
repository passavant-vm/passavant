// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Rejeu d'un scénario sur le Move ÉCRIT par src/gen-aptos.ts et src/gen-sui.ts, contre la machine
// de référence. Aucun nœud, aucune clé : `aptos move test` et `sui move test` exécutent le module
// produit dans la machine Move locale de l'outil.
//
// Comment : une étape = une fonction `#[test]`. Un appel qui échoue ne change rien (c'est la règle
// du pivot, et celle d'une transaction Move) : la fonction de l'étape N rejoue donc les appels
// réussis qui la précèdent, puis joue l'étape N et VÉRIFIE ce que la machine de référence a
// rendu — la valeur renvoyée (`assert!`), l'état lu, ou l'abandon attendu avec son code
// (`#[expected_failure(abort_code = …, location = le module produit)]`). L'essai passe si et
// seulement si le Move produit se comporte comme la référence à cette étape.
//
// Ce que la comparaison couvre : réussite ou échec de chaque appel, NOM de l'erreur (par son code
// d'abandon, table `errorCodes` du générateur), valeur renvoyée, lectures d'état (`read`).
// Ce qu'elle ne couvre pas, et pourquoi :
//   - les soldes : le générateur n'écrit ni montant joint ni transfert (ces points d'entrée sont
//     bloqués), donc rien ne bouge sur la chaîne ; la trace porte les soldes de départ, et
//     `compare` signale toute étape où la référence, elle, les a fait bouger ;
//   - les événements : `emit` n'est pas écrit, un point d'entrée qui en émet est bloqué ;
//   - les cosignataires et un montant joint : sans forme ici, l'étape est rendue comme un écart
//     au lieu d'être jouée à moitié ;
//   - l'heure (`at`) est ignorée : un point d'entrée qui lit l'heure est bloqué, il abandonne.
// Quand un essai échoue, la trace porte ce que l'outil a dit (code d'abandon observé, ou « ≠ »
// pour une valeur différente), pas la valeur exacte observée.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateAptos } from "./gen-aptos.ts";
import { generateSui } from "./gen-sui.ts";
import type { MoveFn, MoveModule } from "./aptos-sui-common.ts";
import type { PivotModule, Type } from "./ir.ts";
import { compare, describeStep, runOnVm, type Arg, type Difference, type J, type Scenario, type Step, type StepTrace } from "./scenario.ts";

export interface MoveTool {
  bin: string;
  home: string;
  /** l'outil et son cadre (dépendance git déjà en cache) sont là : rien ne sera téléchargé */
  ready: boolean;
  why?: string;
}

const hasEntries = (dir: string): boolean => fs.existsSync(dir) && fs.readdirSync(dir).length > 0;

/** Aptos CLI, avec son propre dossier personnel (mêmes variables que src/run-aptos.ts). */
export function aptosTool(): MoveTool {
  const base = path.join(os.homedir(), ".cache", "pivot-tools", "aptos");
  const bin = process.env.PIVOT_APTOS_BIN ?? path.join(base, "aptos");
  const home = process.env.PIVOT_APTOS_HOME ?? path.join(base, "home");
  if (!fs.existsSync(bin)) return { bin, home, ready: false, why: `Aptos CLI introuvable : ${bin} (PIVOT_APTOS_BIN)` };
  if (!hasEntries(path.join(home, ".move"))) return { bin, home, ready: false, why: `cadre Aptos absent de ${home}/.move (PIVOT_APTOS_HOME) : pas de téléchargement ici` };
  return { bin, home, ready: true };
}

/** `sui`, HOME et ~/.move redirigés, client sans clé (mêmes variables que src/run-sui.ts). */
export function suiTool(): MoveTool {
  const bin = process.env.PIVOT_SUI_BIN ?? path.join(os.homedir(), ".cache/pivot-tools/sui/sui");
  const home = process.env.PIVOT_SUI_HOME ?? path.join(os.tmpdir(), "pivot-sui-home");
  if (!fs.existsSync(bin)) return { bin, home, ready: false, why: `outil sui introuvable : ${bin} (PIVOT_SUI_BIN)` };
  if (!hasEntries(path.join(home, ".move"))) return { bin, home, ready: false, why: `cadre Sui absent de ${home}/.move (PIVOT_SUI_HOME) : pas de téléchargement ici` };
  return { bin, home, ready: true };
}

export function writeMoveProject(dir: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
}

const clean = (s: string): string => s.replace(/\x1b\[[0-9;]*m/g, "");

/** `aptos move compile|test` sur un paquet écrit par le générateur. Hors ligne. */
export function aptosMove(action: "compile" | "test", dir: string, moduleName: string): { ok: boolean; output: string } {
  const t = aptosTool();
  if (!t.ready) throw new Error(t.why);
  const args = ["move", action, "--package-dir", dir, "--named-addresses", `${moduleName}=0x42`, "--skip-fetch-latest-git-deps", ...(action === "test" ? ["--instructions", "100000000"] : [])];
  const r = spawnSync(t.bin, args, { encoding: "utf8", maxBuffer: 1 << 28, timeout: 3_600_000, env: { ...process.env, HOME: t.home, APTOS_DISABLE_TELEMETRY: "true", NO_COLOR: "1" } });
  if (r.error) throw r.error;
  return { ok: r.status === 0, output: clean(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
}

/** `sui move build|test` sur un paquet écrit par le générateur. Hors ligne, sans clé. */
export function suiMove(action: "build" | "test", dir: string): { ok: boolean; output: string } {
  const t = suiTool();
  if (!t.ready) throw new Error(t.why);
  const cfg = path.join(t.home, "cfg");
  const config = path.join(cfg, "client.yaml");
  const keystore = path.join(cfg, "sui.keystore");
  fs.mkdirSync(cfg, { recursive: true });
  // jamais de clé : trousseau vide, pas d'adresse active ; le « nœud » est un port local fermé
  if (!fs.existsSync(keystore)) fs.writeFileSync(keystore, "[]", { mode: 0o600 });
  if (!fs.existsSync(config)) fs.writeFileSync(config, `---\nkeystore:\n  File: ${keystore}\nexternal_keys: ~\nenvs:\n  - alias: testnet\n    rpc: "http://127.0.0.1:9"\n    ws: ~\n    basic_auth: ~\nactive_env: testnet\nactive_address: ~\n`);
  const r = spawnSync(t.bin, ["move", "--client.config", config, "-p", dir, action, ...(action === "build" ? ["--silence-warnings"] : [])], { encoding: "utf8", maxBuffer: 1 << 28, timeout: 3_600_000, input: "n\nn\nn\n", env: { ...process.env, HOME: t.home, MOVE_HOME: path.join(t.home, ".move"), NO_COLOR: "1" } });
  if (r.error) throw r.error;
  if (fs.readFileSync(keystore, "utf8").trim() !== "[]") throw new Error(`l'outil sui a écrit une clé dans ${keystore} : arrêt`);
  return { ok: r.status === 0, output: clean(`${r.stdout ?? ""}\n${r.stderr ?? ""}`) };
}

// ───────────────────────────── écriture du module d'essai

interface Generated {
  moduleName: string;
  files: Record<string, string>;
  stats: { blockedNames: string[] };
  errorCodes: Record<string, number>;
  abi: Record<string, MoveFn>;
  hasState: boolean;
  peeks: MoveModule["peeks"];
}

/** Code d'abandon du module d'essai quand une valeur n'est pas celle de la référence. */
const MISMATCH = 7777;
/** Code attendu pour une erreur que le Move produit ne lève jamais : l'essai échoue, l'écart est rendu. */
const NO_SUCH_CODE = 7778;

class Unplayable extends Error {}

function moveValue(v: unknown, t: Type | undefined, address: (name: string) => string): string {
  if (t?.k === "uint" && (typeof v === "number" || typeof v === "string")) return `${BigInt(v)}u${t.bits}`;
  if (t?.k === "bool" && (typeof v === "boolean" || v === "true" || v === "false")) return String(v);
  if (t?.k === "address" && typeof v === "string" && v.startsWith("@")) return address(v);
  throw new Unplayable(`valeur ${JSON.stringify(v)} de type ${t?.k ?? "inconnu"} : sans forme dans le module d'essai`);
}

interface Plan {
  /** lignes de la fonction d'essai de chaque étape ; `undefined` : étape non jouable */
  tests: ({ lines: string[]; abort?: number } | { skip: string })[];
}

function plan(m: PivotModule, sc: Scenario, g: Generated, reference: StepTrace[], dialect: "aptos" | "sui"): Plan {
  const mod = `${g.moduleName}::${g.moduleName}`;
  const names = Object.keys(sc.accounts);
  const address = (name: string): string => {
    if (name === "@0") return "@0x0";
    if (name === "@contract") {
      if (dialect === "sui") throw new Unplayable("@contract : un paquet Sui n'a pas d'adresse de compte");
      return `@${g.moduleName}`;
    }
    const i = names.indexOf(name.slice(1));
    if (i < 0) throw new Unplayable(`compte ${name} inconnu du scénario`);
    return `@0x${(0x1001 + i).toString(16)}`;
  };
  const signer = (name: string): string => {
    const i = names.indexOf(name);
    if (i < 0) throw new Unplayable(`compte ${name} inconnu du scénario`);
    return `a${i}`;
  };
  /** Une expression Move, et ce qu'il faut autour d'elle sur Sui (transaction, objet partagé). */
  const around = (from: string | undefined, reg: MoveFn["reg"], body: (regArg: string[], ctxArg: string) => string): string[] => {
    if (dialect === "aptos") return [body([], "")];
    const lines = [`ts::next_tx(&mut sc, ${from ? address(`@${from}`) : "@0x42"});`, "{"];
    if (reg !== "none") lines.push(`    let ${reg === "mut" ? "mut " : ""}reg = ts::take_shared<${mod}::Registry>(&sc);`);
    lines.push(`    ${body(reg === "none" ? [] : [reg === "mut" ? "&mut reg" : "&reg"], "ts::ctx(&mut sc)")}`);
    if (reg !== "none") lines.push("    ts::return_shared(reg);");
    lines.push("};");
    return lines;
  };
  const call = (s: Extract<Step, { call: string }>): { abi: MoveFn; expr: (regArg: string[], ctxArg: string) => string } => {
    const ep = m.entrypoints.find((e) => e.name === s.call);
    const abi = g.abi[s.call];
    if (!ep || !abi) throw new Unplayable(`point d'entrée ${s.call} inconnu`);
    if (s.value && BigInt(s.value) !== 0n) throw new Unplayable("montant joint : sans forme en Move");
    if (s.signers?.length) throw new Unplayable("cosignataires : pas écrits en Move");
    const args = abi.blocked ? [] : ep.params.map((p) => moveValue((s.args ?? {})[p.name], p.type, address));
    return { abi, expr: (regArg, ctxArg) => `${mod}::${abi.fn}(${[...regArg, ...(abi.signer ? [signer(s.from)] : []), ...args, ...(abi.ctx ? [ctxArg] : [])].join(", ")})` };
  };
  const play = (s: Extract<Step, { call: string }>, expected?: { returned: J | undefined; type: Type | undefined }): string[] => {
    const c = call(s);
    return around(s.from, c.abi.reg, (r, x) => (expected?.returned !== undefined ? `assert!(${c.expr(r, x)} == ${moveValue(expected.returned, expected.type, address)}, ${MISMATCH});` : `${c.expr(r, x)};`));
  };
  const read = (s: Extract<Step, { read: string }>, got: J | undefined): string[] => {
    const peek = g.peeks[s.read];
    if (!peek) throw new Unplayable(`état ${s.read} : pas écrit en Move, rien à lire`);
    const st = m.state.find((x) => x.name === s.read)!;
    const key = (t: Type | undefined): string => moveValue(s.key as Arg, t, address);
    const reg = (r: string[], rest: string[] = []): string => [...r, ...rest].join(", ");
    if (peek.kind !== "records") return around(undefined, "ref", (r) => `assert!(${mod}::${peek.fn}(${reg(r, peek.kind === "map" ? [key(st.key)] : [])}) == ${moveValue(got, peek.type, address)}, ${MISMATCH});`);
    // enregistrement : sa clé est une adresse dans les modules que ce rejeu sait jouer
    const k = key({ k: "address" });
    if (got === null || got === undefined) return around(undefined, "ref", (r) => `assert!(!${mod}::${peek.has}(${reg(r, [k])}), ${MISMATCH});`);
    if (typeof got !== "object" || Array.isArray(got)) throw new Unplayable(`lecture de ${s.read} : forme inattendue`);
    return [
      ...around(undefined, "ref", (r) => `assert!(${mod}::${peek.has}(${reg(r, [k])}), ${MISMATCH});`),
      ...peek.fields.flatMap((f) => around(undefined, "ref", (r) => `assert!(${mod}::${f.fn}(${reg(r, [k])}) == ${moveValue(got[f.name], f.type, address)}, ${MISMATCH});`)),
    ];
  };

  const tests: Plan["tests"] = [];
  const before: string[] = [];
  sc.steps.forEach((s, i) => {
    const ref = reference[i]!;
    try {
      if ("read" in s) {
        tests.push({ lines: [...before, ...read(s, ref.read)] });
        return;
      }
      const ep = m.entrypoints.find((e) => e.name === s.call);
      if (ref.ok) {
        tests.push({ lines: [...before, ...play(s, { returned: ref.returned, type: ep?.returns })] });
        // une lecture seule ne change rien : inutile de la rejouer avant les étapes suivantes
        if (!ep?.view) before.push(...play(s));
      } else {
        tests.push({ lines: [...before, ...play(s)], abort: g.errorCodes[ref.error ?? ""] ?? NO_SUCH_CODE });
      }
    } catch (e) {
      if (!(e instanceof Unplayable)) throw e;
      tests.push({ skip: e.message });
    }
  });
  return { tests };
}

function testModule(sc: Scenario, g: Generated, p: Plan, dialect: "aptos" | "sui"): string {
  const mod = `${g.moduleName}::${g.moduleName}`;
  const names = Object.keys(sc.accounts);
  const out: string[] = ["// Module d'essai engendré par src/aptos-sui-replay.ts : une fonction par étape du scénario.", "#[test_only]"];
  const id = (i: number) => `step_${String(i).padStart(3, "0")}`;
  if (dialect === "aptos") {
    out.push(`module ${g.moduleName}::pv_replay {`);
    const attrs = [`deployer = @${g.moduleName}`, ...names.map((_, i) => `a${i} = @0x${(0x1001 + i).toString(16)}`)].join(", ");
    const params = ["deployer: &signer", ...names.map((_, i) => `a${i}: &signer`)].join(", ");
    p.tests.forEach((t, i) => {
      if ("skip" in t) return;
      out.push(`    #[test(${attrs})]`);
      if (t.abort !== undefined) out.push(`    #[expected_failure(abort_code = ${t.abort}, location = ${mod})]`);
      out.push(`    fun ${id(i)}(${params}) {`);
      if (g.hasState) out.push(`        ${mod}::init_for_test(deployer);`);
      out.push(...t.lines.map((l) => `        ${l}`), "    }");
    });
    out.push("}");
  } else {
    out.push(`module ${g.moduleName}::pv_replay;`, "", "use sui::test_scenario as ts;", "", "fun start(): ts::Scenario {", "    let mut sc = ts::begin(@0x42);");
    if (g.hasState) out.push(`    ${mod}::init_for_testing(ts::ctx(&mut sc));`);
    out.push("    sc", "}");
    p.tests.forEach((t, i) => {
      if ("skip" in t) return;
      out.push("", "#[test]");
      if (t.abort !== undefined) out.push(`#[expected_failure(abort_code = ${t.abort}, location = ${mod})]`);
      out.push(`fun ${id(i)}() {`, "    let mut sc = start();", ...t.lines.map((l) => `    ${l}`), "    ts::end(sc);", "}");
    });
  }
  return `${out.join("\n")}\n`;
}

// ───────────────────────────── lecture de la sortie de l'outil

function observed(output: string, g: Generated, p: Plan, sc: Scenario, reference: StepTrace[]): StepTrace[] {
  const accounts = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  const start: StepTrace["balances"] = { native: Object.fromEntries(accounts.map((a) => [a, String(BigInt(sc.accounts[a.slice(1)] ?? 0))])) };
  for (const [tok, holders] of Object.entries(sc.tokens ?? {})) start[`$${tok}`] = Object.fromEntries(accounts.map((a) => [a, String(BigInt(holders[a.slice(1)] ?? 0))]));
  const byCode = new Map(Object.entries(g.errorCodes).map(([name, code]) => [code, name]));
  const verdict = new Map<number, string>();
  for (const x of output.matchAll(/\[\s*(PASS|FAIL|TIMEOUT)\s*\]\s+\S*::step_(\d+)/g)) verdict.set(Number(x[2]), x[1]!);
  return sc.steps.map((s, i) => {
    const ref = reference[i]!;
    const t = p.tests[i]!;
    const base: StepTrace = { step: describeStep(s), balances: start };
    if ("skip" in t) return { ...base, ...("read" in s ? { read: `non joué : ${t.skip}` } : { ok: false, error: `non joué : ${t.skip}` }) };
    const v = verdict.get(i);
    if (v === "PASS") {
      // l'essai a vérifié lui-même ces valeurs contre la référence
      if ("read" in s) return { ...base, read: ref.read as J };
      return ref.ok ? { ...base, ok: true, ...(ref.returned !== undefined ? { returned: ref.returned } : {}), events: [] } : { ...base, ok: false, error: ref.error! };
    }
    const block = new RegExp(`┌── step_${String(i).padStart(3, "0")} ─[\\s\\S]*?└──`).exec(output)?.[0] ?? "";
    const abort = /aborted with code (\d+) originating in the module (\S+)/.exec(block);
    if ("read" in s) return { ...base, read: v === undefined ? "non joué : l'essai n'a pas tourné" : "≠" };
    if (v === undefined) return { ...base, ok: false, error: "non joué : l'essai n'a pas tourné" };
    if (abort) {
      const code = Number(abort[1]);
      if (code === MISMATCH && /pv_replay/.test(abort[2]!)) return { ...base, ok: true, returned: "≠", events: [] };
      return { ...base, ok: false, error: byCode.get(code) ?? `abandon ${code}` };
    }
    if (/did not (error|abort)/i.test(block)) return { ...base, ok: true, events: [] };
    return { ...base, ok: false, error: "échec non reconnu (voir la sortie de l'outil)" };
  });
}

export interface MoveReplay {
  reference: StepTrace[];
  trace: StepTrace[];
  differences: Difference[];
  /** étapes rendues comme un écart sans avoir été jouées, avec la raison */
  unplayed: { index: number; why: string }[];
  blocked: string[];
  output: string;
  seconds: number;
  dir: string;
}

export interface ReplayOptions {
  /** dossier du paquet (gardé) ; sinon un dossier temporaire, effacé */
  dir?: string;
  keep?: boolean;
  /**
   * Module joué par la machine de référence, s'il n'est pas celui qui est traduit. Sert à vérifier que
   * le rejeu VOIT un écart : on traduit un module faussé et on le compare à la référence du bon.
   */
  reference?: PivotModule;
}

async function replay(m: PivotModule, sc: Scenario, dialect: "aptos" | "sui", opts: ReplayOptions): Promise<MoveReplay> {
  const g: Generated = dialect === "aptos" ? generateAptos(m, { test: true }) : generateSui(m, { test: true });
  const reference = await runOnVm(opts.reference ?? m, sc);
  const p = plan(m, sc, g, reference, dialect);
  const dir = opts.dir ?? fs.mkdtempSync(path.join(os.tmpdir(), `pivot-${dialect}-gen-`));
  writeMoveProject(dir, { ...g.files, "tests/pv_replay.move": testModule(sc, g, p, dialect) });
  const started = Date.now();
  const r = dialect === "aptos" ? aptosMove("test", dir, g.moduleName) : suiMove("test", dir);
  const seconds = (Date.now() - started) / 1000;
  const trace = observed(r.output, g, p, sc, reference);
  if (!opts.keep && !opts.dir) fs.rmSync(dir, { recursive: true, force: true });
  return {
    reference,
    trace,
    differences: compare(reference, trace),
    unplayed: p.tests.flatMap((t, index) => ("skip" in t ? [{ index, why: t.skip }] : [])),
    blocked: g.stats.blockedNames,
    output: r.output,
    seconds,
    dir,
  };
}

/** Joue `sc` sur le Move Aptos écrit pour `m` (`aptos move test`) et compare à la machine de référence. */
export const replayOnGeneratedAptos = (m: PivotModule, sc: Scenario, opts: ReplayOptions = {}): Promise<MoveReplay> => replay(m, sc, "aptos", opts);
/** Joue `sc` sur le Move Sui écrit pour `m` (`sui move test`) et compare à la machine de référence. */
export const replayOnGeneratedSui = (m: PivotModule, sc: Scenario, opts: ReplayOptions = {}): Promise<MoveReplay> => replay(m, sc, "sui", opts);
