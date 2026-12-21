// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario sur un contrat Soroban GÉNÉRÉ par gen-soroban.ts : le crate est écrit dans un
// dossier temporaire, compilé en natif, et exécuté dans la machine de test du SDK par `cargo test`
// (gabarit du banc : src/soroban-gen-harness.rs). La trace brute est remise sous la forme commune
// pour la comparer à la machine de référence.
//
// Ce n'est pas run-plan.ts : là-bas le plan s'adresse à un interpréteur (mots de 256 bits) ; ici il
// appelle les fonctions typées du contrat généré.
//
// Écarts assumés (ils ne viennent pas du contrat) :
// - joindre un montant à un point d'entrée non payable ne peut pas s'écrire sur Soroban : le banc
//   rend lui-même `InsufficientBalance` ou `NotPayable`, dans l'ordre de la machine de référence ;
// - les autorisations sont simulées (`mock_all_auths`), le banc vérifie seulement que personne
//   d'autre que l'appelant et les cosignataires de l'étape n'a eu à autoriser. `strictAuth` désigne
//   des étapes jouées au contraire avec la seule autorisation de l'appelant, exacte (`mock_auths`) :
//   un cosignataire qui n'a rien autorisé y fait échouer l'appel — la machine de référence n'a pas
//   cette notion, la trace de ces étapes s'écarte donc exprès de la sienne.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateSoroban, sorobanType, type SorobanProject } from "./gen-soroban.ts";
import { stmtExprs, walkExpr, walkStmts, type PivotModule, type Type } from "./ir.ts";
import { describeStep, keyType, Translator, type Chain, type Scenario, type StepTrace } from "./scenario.ts";

const HARNESS = new URL("./soroban-gen-harness.rs", import.meta.url);
/** Verrou de dépendances de l'interpréteur Soroban : mêmes versions, compilation hors ligne. */
const HOST_LOCK = new URL("../soroban-host/Cargo.lock", import.meta.url).pathname;

type Val = { t: string; v?: unknown; fn?: string; args?: Val[]; id?: string };

interface RawStep {
  ok?: boolean;
  client?: string;
  code?: number;
  detail?: string;
  ret?: unknown;
  events?: { name: string; data: unknown[] }[];
  read?: unknown;
  balances: Record<string, Record<string, string>>;
}

export interface SorobanBuildOptions {
  /** dossier `target` de cargo, partagé d'une exécution à l'autre (défaut : PIVOT_SOROBAN_TARGET, sinon un dossier du répertoire temporaire) */
  targetDir?: string;
  /** garder le crate écrit (pour le lire après coup) */
  keep?: boolean;
  /** rangs des étapes jouées avec la seule autorisation de l'appelant (preuve qu'un cosignataire doit autoriser) */
  strictAuth?: number[];
}

export function sorobanTargetDir(opts: SorobanBuildOptions = {}): string {
  return opts.targetDir ?? process.env.PIVOT_SOROBAN_TARGET ?? path.join(os.tmpdir(), "pivot-gen-soroban-target");
}

/** Écrit le crate généré (et le banc d'essai) dans un dossier temporaire. */
export function writeSorobanCrate(p: SorobanProject, withHarness = true): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-gen-soroban-"));
  for (const [rel, content] of Object.entries(p.files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  if (withHarness) {
    // le banc lit et écrit du JSON : une dépendance de test de plus, que le crate généré n'a pas
    fs.writeFileSync(path.join(dir, "Cargo.toml"), p.files["Cargo.toml"].replace(/(\[dev-dependencies\]\n)/, `$1serde_json = "1"\n`));
    fs.mkdirSync(path.join(dir, "tests"));
    const ctor = p.abi.constructor.length ? "(&native_id,)" : "()";
    fs.writeFileSync(path.join(dir, "tests/scenario.rs"), fs.readFileSync(HARNESS, "utf8").replaceAll("__CRATE__", p.crateName).replaceAll("__CONTRACT__", p.contractName).replaceAll("__CTOR__", ctor));
  }
  if (fs.existsSync(HOST_LOCK)) fs.copyFileSync(HOST_LOCK, path.join(dir, "Cargo.lock"));
  return dir;
}

function cargo(dir: string, args: string[], env: Record<string, string>, opts: SorobanBuildOptions) {
  const run = (offline: boolean) => spawnSync("cargo", [...args.slice(0, 1), ...(offline ? ["--offline"] : []), ...args.slice(1)], { cwd: dir, env: { ...process.env, CARGO_TARGET_DIR: sorobanTargetDir(opts), ...env }, encoding: "utf8", maxBuffer: 1 << 26 });
  // d'abord hors ligne (verrou et cache locaux) ; à défaut, avec l'index
  let r = run(true);
  if (r.status !== 0 && /offline|no matching package|failed to (select|get|download)|can't be accessed/i.test(r.stderr ?? "")) r = run(false);
  return r;
}

/** Compile le crate généré en natif (bibliothèque seule). Lève une erreur avec la fin de la sortie de cargo. */
export function buildSoroban(p: SorobanProject, opts: SorobanBuildOptions = {}): void {
  const dir = writeSorobanCrate(p, false);
  const r = cargo(dir, ["build", "--lib"], {}, opts);
  if (!opts.keep) fs.rmSync(dir, { recursive: true, force: true });
  if (r.status !== 0) throw new Error(`le contrat Soroban généré ne compile pas${opts.keep ? ` (${dir})` : ""} :\n${((r.stdout ?? "") + (r.stderr ?? "")).slice(-4000)}`);
}

export interface GenSorobanRun {
  trace: StepTrace[];
  project: SorobanProject;
  /** étapes dont le résultat vient du banc, pas du contrat (montant joint à un point d'entrée non payable) */
  clientSide: number[];
}

export async function runOnGeneratedSoroban(m: PivotModule, sc: Scenario, opts: SorobanBuildOptions & { project?: SorobanProject } = {}): Promise<GenSorobanRun> {
  const p = opts.project ?? generateSoroban(m);
  const keyVals = new Map<string, Val>();
  /** adresses écrites en clair (« 0x… », 32 octets au plus) dans le programme ou le scénario */
  const literals = new Set<string>();
  const isLiteral = (s: string): boolean => /^0x([0-9a-f]{2}){1,32}$/.test(s) && !/^0x0*$/.test(s);
  const seen = (x: { k: string; type?: Type; value?: string }): void => {
    if (x.k === "lit" && x.type?.k === "address" && isLiteral(String(x.value).toLowerCase())) literals.add(String(x.value).toLowerCase());
  };
  for (const b of [...m.entrypoints, ...(m.functions ?? [])]) walkStmts(b.body, (s) => stmtExprs(s).forEach((e) => walkExpr(e, seen)));
  for (const c of m.consts) walkExpr(c.value, seen);

  const enumIndex = (t: Type, v: unknown): bigint | undefined => {
    if (t.k !== "named") return undefined;
    const d = m.types.find((x) => x.name === t.name);
    return d?.kind === "enum" ? BigInt(typeof v === "string" ? (d.variants ?? []).indexOf(v) : Number(v)) : undefined;
  };
  /** Valeur résolue → valeur du plan, selon le type Rust que le générateur donne au type pivot. */
  const enc = (v: unknown, t: Type): Val => {
    if (typeof v === "string" && v.startsWith("key:")) return keyVals.get(v)!;
    switch (t.k) {
      case "address":
        if (typeof v === "string" && v.startsWith("addr:")) return { t: "addr", v: v.slice(5) };
        if (typeof v === "string" && /^(0x)?0*$/.test(v)) return { t: "addr", v: "@0" };
        if (typeof v === "string" && isLiteral(v.toLowerCase())) {
          literals.add(v.toLowerCase());
          return { t: "addr", v: v.toLowerCase() };
        }
        throw new Error(`adresse ${String(v)} : un scénario ne connaît que des comptes nommés`);
      case "uint":
      case "int": {
        const rs = sorobanType(t);
        const n = BigInt(v as bigint | number | string);
        if (rs === "I256") return { t: "i256", v: `0x${BigInt.asUintN(256, n).toString(16).padStart(64, "0")}` };
        return rs === "U256" ? { t: "u256", v: `0x${n.toString(16).padStart(64, "0")}` } : { t: rs, v: n.toString() };
      }
      case "bool":
        return { t: "bool", v: v === true || v === "true" };
      case "bytes32":
      case "fbytes":
        // un compte nommé là où le contrat attend une clé : l'adresse convertie en bytes32 (son empreinte)
        if (typeof v === "string" && v.startsWith("addr:")) return { t: "addrkey", v: v.slice(5) };
        return { t: "bytesn", v: String(v) };
      case "bytes":
        return { t: "bytes", v: String(v) };
      case "string":
        return { t: "str", v: String(v) };
      case "array":
        if (t.of.k === "uint" && t.of.bits <= 8) return { t: t.len !== undefined ? "bytesn" : "bytes", v: `0x${(v as unknown[]).map((x) => Number(x).toString(16).padStart(2, "0")).join("")}` };
        return { t: "vec", v: (v as unknown[]).map((x) => enc(x, t.of)) };
      case "named": {
        const i = enumIndex(t, v);
        if (i !== undefined) return { t: "u32", v: i.toString() };
        const d = m.types.find((x) => x.name === t.name);
        return { t: "struct", v: Object.fromEntries((d?.fields ?? []).map((f) => [f.name, enc((v as Record<string, unknown>)[f.name], f.type)])) };
      }
      case "opaque":
        throw new Error("argument de type non traduit");
    }
  };
  const chain: Chain = {
    label: (a) => (a.startsWith("addr:") ? a.slice(5) : undefined),
    address: (n) => `addr:${n}`,
    key: (k, args) => {
      const def = m.keyFns.find((x) => x.name === k)!;
      const fn = p.abi.keyFns[k];
      if (!fn) throw new Error(`fonction de clé ${k} : pas de fonction dans le contrat généré`);
      const vals = def.params.map((prm, i) => enc(args[i], prm.type));
      const id = `key:${createHash("sha256").update(JSON.stringify([k, vals])).digest("hex").slice(0, 24)}`;
      keyVals.set(id, { t: "key", fn, args: vals, id });
      return id;
    },
  };
  const tr = new Translator(m, chain);

  const steps: unknown[] = [];
  const clientSide: number[] = [];
  for (const [i, s] of sc.steps.entries()) {
    if ("read" in s) {
      const fn = p.abi.getters[s.read];
      if (!fn) throw new Error(`état ${s.read} : pas de fonction de lecture dans le contrat généré`);
      const kt = keyType(m, s.read);
      steps.push({ read: { fn, args: s.key !== undefined && kt ? [enc(await tr.resolve(s.key, kt), kt)] : [] } });
      continue;
    }
    const entry = p.abi.entries.find((e) => e.name === s.call);
    if (!entry) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (!entry.rust) throw new Error(`point d'entrée ${s.call} : le générateur n'a pas pu l'écrire`);
    const value = BigInt(s.value ?? 0);
    // un point d'entrée bloqué échoue avant tout le reste (NotPorted), montant joint ou non
    const refuse = value > 0n && !entry.attached && !entry.blocked;
    if (refuse) clientSide.push(i);
    const args: Val[] = [];
    if (!refuse) for (const prm of entry.params) args.push(enc(await tr.resolve((s.args ?? {})[prm.name], prm.type), prm.type));
    const cosign = entry.cosigners ? { cosigners: (s.signers ?? []).filter((x) => x !== s.from).map((x) => `@${x}`), strict: !!opts.strictAuth?.includes(i) } : {};
    steps.push({ call: { fn: entry.rust, caller: entry.caller, attached: entry.attached, ...cosign, refuse, args, from: `@${s.from}`, value: value.toString(), ...(s.at !== undefined ? { at: s.at } : {}) } });
  }
  const plan = {
    zero: p.abi.zeroAddress,
    accounts: Object.entries(sc.accounts).map(([name, balance]) => ({ name: `@${name}`, balance: String(balance) })),
    literals: [...literals],
    tokens: Object.entries(sc.tokens ?? {}).map(([name, holders]) => ({ name: `$${name}`, holders: Object.entries(holders).map(([a, amount]) => ({ name: `@${a}`, amount: String(amount) })) })),
    steps,
  };

  const dir = writeSorobanCrate(p);
  const planFile = path.join(dir, "plan.json");
  const outFile = path.join(dir, "out.json");
  fs.writeFileSync(planFile, JSON.stringify(plan));
  const r = cargo(dir, ["test", "--test", "scenario", "--", "--exact", "scenario"], { PIVOT_PLAN: planFile, PIVOT_OUT: outFile }, opts);
  if (r.status !== 0 || !fs.existsSync(outFile)) throw new Error(`le contrat Soroban généré n'a pas pu jouer le scénario (${dir}) :\n${((r.stdout ?? "") + (r.stderr ?? "")).slice(-4000)}`);
  const raw = JSON.parse(fs.readFileSync(outFile, "utf8")) as { steps: RawStep[]; addrs: Record<string, string>; keys: Record<string, string> };
  if (!opts.keep) fs.rmSync(dir, { recursive: true, force: true });

  // remise en forme : valeurs brutes → valeurs typées, adresses et clés → noms du scénario
  const names = new Map(Object.entries(raw.addrs).map(([name, strkey]) => [strkey, `addr:${name}`]));
  const keys = new Map(Object.entries(raw.keys).map(([id, w]) => [w.toLowerCase(), id]));
  const dec = (v: unknown, t: Type | undefined): unknown => {
    if (v === null || v === undefined || !t) return v;
    switch (t.k) {
      case "address":
        return names.get(String(v)) ?? String(v);
      case "uint":
        return BigInt(String(v));
      case "int":
        // un I256 sort en hexadécimal, complément à deux
        return typeof v === "string" && v.startsWith("0x") ? BigInt.asIntN(256, BigInt(v)) : BigInt(String(v));
      case "bytes32":
        return keys.get(String(v).toLowerCase()) ?? String(v).toLowerCase();
      case "array":
        if (typeof v === "string" && t.of.k === "uint" && t.of.bits <= 8) return (v.slice(2).match(/../g) ?? []).map((b) => BigInt(`0x${b}`));
        return (v as unknown[]).map((x) => dec(x, t.of));
      case "named": {
        const d = m.types.find((x) => x.name === t.name);
        if (d?.kind === "enum") return BigInt(String(v));
        return Object.fromEntries((d?.fields ?? []).map((f) => [f.name, dec((v as Record<string, unknown>)[f.name], f.type)]));
      }
      default:
        return v;
    }
  };

  const order = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  const assets = ["native", ...Object.keys(sc.tokens ?? {}).map((k) => `$${k}`)];
  const trace: StepTrace[] = sc.steps.map((s, i) => {
    const x = raw.steps[i];
    const t: StepTrace = { step: describeStep(s), balances: Object.fromEntries(assets.map((asset) => [asset, Object.fromEntries(order.map((a) => [a, x.balances[asset][a]]))])) };
    if ("read" in s) {
      const st = m.state.find((y) => y.name === s.read)!;
      t.read = tr.norm(dec(x.read, st.value), st.value);
      return t;
    }
    const ep = m.entrypoints.find((e) => e.name === s.call)!;
    t.ok = x.ok;
    if (!x.ok) t.error = x.client ?? (x.code ? (p.abi.errors[x.code] ?? `Revert(${x.code})`) : `Revert(${x.detail})`);
    else {
      if (ep.returns) t.returned = tr.norm(dec(x.ret, ep.returns), ep.returns);
      t.events = (x.events ?? []).map((e) => {
        const def = m.events.find((y) => y.name === e.name);
        return { name: e.name, args: e.data.map((v, n) => tr.norm(dec(v, def?.fields[n]?.type), def?.fields[n]?.type)) };
      });
    }
    return t;
  });
  return { trace, project: p, clientSide };
}
