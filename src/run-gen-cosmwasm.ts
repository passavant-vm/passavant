// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario sur le contrat CosmWasm GÉNÉRÉ par gen-cosmwasm.ts (et non sur l'interpréteur
// cosmwasm-host/) : le crate est écrit dans un dossier temporaire avec le banc d'essai
// src/gen-cosmwasm-harness.rs, `cargo test` l'exécute dans cw-multi-test (aucun nœud, aucun
// réseau), puis la trace brute est remise sous la forme commune pour être comparée à la machine
// de référence (`runOnVm` + `compare`).
//
// Les valeurs voyagent en JSON, sous la forme que le contrat généré attend : adresses et clés
// restent symboliques (« addr:@alice », « key:<id> ») ; le banc d'essai met les adresses réelles et
// demande les clés au contrat lui-même (requêtes `derive_<clé>_key`).
//
// Cosignataires (`signers` d'une étape) : le banc signe pour eux avec des clés d'essai, selon la
// convention du contrat généré (voir gen-cosmwasm.ts). `replay` désigne des étapes où il présente à
// nouveau les cosignatures du dernier appel cosigné au lieu d'en signer de neuves : la machine de
// référence n'a pas cette notion, la trace de ces étapes s'écarte donc exprès de la sienne.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateCosmwasm, snake, type CosmwasmProject } from "./gen-cosmwasm.ts";
import { stmtExprs, walkExpr, walkStmts, type PivotModule, type Type } from "./ir.ts";
import { describeStep, keyType, Translator, type Chain, type J, type Scenario, type StepTrace } from "./scenario.ts";

export interface GenCosmwasmOptions {
  /** dossier de compilation partagé (défaut : PIVOT_COSMWASM_TARGET, sinon <tmp>/pivot-cosmwasm-target) */
  targetDir?: string;
  /** Cargo.lock à réutiliser (défaut : PIVOT_COSMWASM_LOCK, sinon celui de cosmwasm-host/) */
  lock?: string;
  /** garde le dossier du crate après l'exécution (pour le lire) */
  keep?: boolean;
  /** rangs des étapes qui rejouent les cosignatures du dernier appel cosigné (preuve que le rejeu est refusé) */
  replay?: number[];
}

export interface GenCosmwasmRun {
  trace: StepTrace[];
  project: CosmwasmProject;
  /** dossier du crate, s'il a été gardé */
  dir?: string;
}

/** Erreurs que le contrat généré déclare en plus de celles du module. */
const BUILTIN = ["NotPorted", "NotPayable", "AlreadyExists", "RecordMissing", "IncorrectNativeAmount", "MissingAuthorization", "ArithmeticOverflow", "DivisionByZero", "IndexOutOfBounds", "BadArguments", "TextTooLong", "BadSignature", "OutOfGas"];

const isByteType = (t: Type | undefined): boolean => !!t && (t.k === "bytes" || t.k === "bytes32" || t.k === "fbytes" || (t.k === "array" && t.of.k === "uint" && t.of.bits <= 8));
const raw = (s: string): unknown => (JSON as unknown as { rawJSON(s: string): unknown }).rawJSON(s);

/** Écrit un crate généré (et son banc d'essai) dans `dir`. */
export function writeCosmwasmCrate(dir: string, project: CosmwasmProject, lock?: string): void {
  for (const [rel, content] of Object.entries(project.files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  fs.mkdirSync(path.join(dir, "tests"), { recursive: true });
  const harness = fs.readFileSync(new URL("./gen-cosmwasm-harness.rs", import.meta.url), "utf8");
  fs.writeFileSync(path.join(dir, "tests/scenario.rs"), harness.replace(/\bCRATE\b/g, project.crateName));
  // le banc signe pour les cosignataires : trois dépendances de test de plus, que le crate généré n'a pas
  fs.writeFileSync(path.join(dir, "Cargo.toml"), project.files["Cargo.toml"].replace(/(\[dev-dependencies\]\n)/, `$1k256 = { version = "0.13", features = ["ecdsa"] }\nsha2 = "0.10"\nripemd = "0.1"\n`));
  const l = lock ?? process.env.PIVOT_COSMWASM_LOCK ?? new URL("../cosmwasm-host/Cargo.lock", import.meta.url).pathname;
  if (fs.existsSync(l)) fs.copyFileSync(l, path.join(dir, "Cargo.lock"));
}

export const cosmwasmTargetDir = (opts: GenCosmwasmOptions = {}): string => opts.targetDir ?? process.env.PIVOT_COSMWASM_TARGET ?? path.join(os.tmpdir(), "pivot-cosmwasm-target");

export async function runOnGeneratedCosmwasm(m: PivotModule, sc: Scenario, opts: GenCosmwasmOptions = {}): Promise<GenCosmwasmRun> {
  const project = generateCosmwasm(m);
  const keyMsgs: { id: string; msg: unknown }[] = [];
  /** adresses écrites en clair (« 0x… », 20 ou 32 octets) dans le programme ou le scénario */
  const literals = new Set<string>();
  const isLiteral = (s: string): boolean => /^0x([0-9a-f]{40}|[0-9a-f]{64})$/.test(s) && !/^0x0*$/.test(s);
  const seen = (x: { k: string; type?: Type; value?: string }): void => {
    if (x.k === "lit" && x.type?.k === "address" && isLiteral(String(x.value).toLowerCase())) literals.add(String(x.value).toLowerCase());
  };
  for (const b of [...m.entrypoints, ...(m.functions ?? [])]) walkStmts(b.body, (s) => stmtExprs(s).forEach((e) => walkExpr(e, seen)));
  for (const c of m.consts) walkExpr(c.value, seen);

  /** Valeur de scénario résolue → JSON attendu par le contrat généré. */
  const toJson = (v: unknown, t: Type | undefined): unknown => {
    if (!t) return typeof v === "bigint" ? raw(v.toString()) : v;
    switch (t.k) {
      case "uint":
      case "int": {
        const n = BigInt(v as string | number | bigint);
        return t.bits <= 64 ? raw(n.toString()) : n.toString();
      }
      case "bool":
        return v === true || v === "true";
      case "bytes32":
      case "fbytes":
      case "bytes": {
        const s = String(v);
        if (s.startsWith("key:")) return s;
        // un compte nommé là où le contrat attend des octets : l'adresse convertie en bytes32 (SHA-256 de son texte)
        if (s.startsWith("addr:")) return `addrkey:${s.slice(5)}`;
        return /^0x([0-9a-fA-F]{2})*$/.test(s) ? s.slice(2).toLowerCase() : Buffer.from(s, "utf8").toString("hex");
      }
      case "array":
        if (isByteType(t)) return toJson(v, { k: "bytes" });
        return (v as unknown[]).map((x) => toJson(x, t.of));
      case "named": {
        const d = m.types.find((x) => x.name === t.name);
        if (d?.kind === "struct") return Object.fromEntries((d.fields ?? []).map((f) => [f.name, toJson((v as Record<string, unknown>)[f.name], f.type)]));
        return String(v);
      }
      case "address": {
        const s = String(v);
        if (/^(0x)?0*$/.test(s)) return "addr:@0";
        if (isLiteral(s.toLowerCase())) {
          literals.add(s.toLowerCase());
          return `addr:${s.toLowerCase()}`;
        }
        return s;
      }
      default:
        return String(v);
    }
  };

  const chain: Chain = {
    label: (a) => (a.startsWith("addr:") ? a.slice(5) : a === "" ? "@0" : undefined),
    address: (n) => `addr:${n}`,
    key: (fn, args) => {
      const def = m.keyFns.find((x) => x.name === fn)!;
      const msg = { [`derive_${snake(fn)}_key`]: Object.fromEntries(def.params.map((p, i) => [p.name, toJson(args[i], p.type)])) };
      const id = `key:${createHash("sha256").update(JSON.stringify(msg)).digest("hex").slice(0, 24)}`;
      if (!keyMsgs.some((k) => k.id === id)) keyMsgs.push({ id, msg });
      return id;
    },
  };
  const tr = new Translator(m, chain);

  const steps: unknown[] = [];
  for (const [i, s] of sc.steps.entries()) {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      if (!st) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key = s.key !== undefined && kt ? { key: toJson(await tr.resolve(s.key, kt), kt) } : {};
      steps.push({ read: { msg: { [project.getters[s.read] ?? `get_${snake(s.read)}`]: key } } });
      continue;
    }
    const ep = m.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    const args: Record<string, unknown> = {};
    for (const p of ep.params) args[p.name] = toJson(await tr.resolve((s.args ?? {})[p.name], p.type), p.type);
    const msg = { [ep.name]: args };
    if (ep.view) steps.push({ read: { msg, ...(s.at !== undefined ? { at: s.at } : {}) } });
    else {
      const field = project.cosign.fields[ep.name];
      const cosign = field && ((s.signers ?? []).length || opts.replay?.includes(i)) ? { cosign: { field, query: project.cosign.digest }, signers: (s.signers ?? []).map((x) => `@${x}`), replay: !!opts.replay?.includes(i) } : {};
      steps.push({ call: { msg, from: `@${s.from}`, value: String(s.value ?? 0), ...cosign, ...(s.at !== undefined ? { at: s.at } : {}) } });
    }
  }
  const plan = {
    accounts: Object.entries(sc.accounts).map(([name, balance]) => ({ name: `@${name}`, balance: String(balance) })),
    tokens: Object.entries(sc.tokens ?? {}).map(([name, holders]) => ({ name: `$${name}`, holders: Object.entries(holders).map(([a, amount]) => ({ name: `@${a}`, amount: String(amount) })) })),
    keys: keyMsgs,
    literals: [...literals],
    steps,
  };

  // exécution dans cw-multi-test
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-gen-cosmwasm-"));
  writeCosmwasmCrate(dir, project, opts.lock);
  const planFile = path.join(dir, "plan.json");
  const outFile = path.join(dir, "out.json");
  fs.writeFileSync(planFile, JSON.stringify(plan));
  const r = spawnSync("cargo", ["test", "--test", "scenario", "--", "--exact", "scenario"], { cwd: dir, env: { ...process.env, CARGO_TARGET_DIR: cosmwasmTargetDir(opts), PIVOT_PLAN: planFile, PIVOT_OUT: outFile }, encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.status !== 0 || !fs.existsSync(outFile)) throw new Error(`le contrat CosmWasm généré n'a pas pu jouer le scénario (${dir}) :\n${(r.stdout + r.stderr).slice(-4000)}`);
  type RawStep = { ok?: boolean; error?: string[]; data?: unknown; events?: { name: string; attrs: [string, string][] }[]; read?: unknown; balances: Record<string, Record<string, string>> };
  // les entiers de plus de 53 bits sont relus sans perte
  const big = (_k: string, v: unknown, ctx?: { source?: string }): unknown => (typeof v === "number" && !Number.isSafeInteger(v) && ctx?.source && /^-?\d+$/.test(ctx.source) ? BigInt(ctx.source) : v);
  const out = JSON.parse(fs.readFileSync(outFile, "utf8"), big as (k: string, v: unknown) => unknown) as { steps: RawStep[]; addrs: Record<string, string>; keys: Record<string, string> };
  if (!opts.keep) fs.rmSync(dir, { recursive: true, force: true });

  // remise en forme : JSON du contrat → valeurs, adresses et clés → noms du scénario
  const names = new Map<string, string>([["", "addr:@0"]]);
  for (const [name, a] of Object.entries(out.addrs)) names.set(a, `addr:${name}`);
  const keys = new Map(Object.entries(out.keys).map(([id, hex]) => [`0x${hex.toLowerCase()}`, id]));
  // une adresse convertie en bytes32 par le contrat (SHA-256 de son texte) reprend le nom du compte
  for (const [a, name] of names) keys.set(`0x${createHash("sha256").update(a).digest("hex")}`, name.slice(5) === "@0" ? "0x0" : name.slice(5));
  const decode = (v: unknown, t: Type | undefined): unknown => {
    if (v === null || v === undefined || !t) return v;
    switch (t.k) {
      case "uint":
      case "int":
        return BigInt(v as string | number | bigint);
      case "address":
        return names.get(String(v)) ?? String(v);
      case "bytes32":
      case "fbytes":
      case "bytes": {
        const hex = `0x${String(v).toLowerCase()}`;
        return keys.get(hex) ?? hex;
      }
      case "array":
        if (isByteType(t)) return decode(v, { k: "bytes" });
        return (v as unknown[]).map((x) => decode(x, t.of));
      case "named": {
        const d = m.types.find((x) => x.name === t.name);
        if (d?.kind === "struct" && typeof v === "object") return Object.fromEntries((d.fields ?? []).map((f) => [f.name, decode((v as Record<string, unknown>)[f.name], f.type)]));
        return v;
      }
      default:
        return v;
    }
  };
  /** Attribut d'événement (toujours du texte) → valeur. */
  const attr = (text: string, t: Type): unknown => {
    if (t.k === "uint" || t.k === "int" || t.k === "address" || t.k === "string" || isByteType(t)) return decode(text, t);
    if (t.k === "bool") return text === "true";
    return decode(JSON.parse(text), t);
  };
  const known = new Set([...m.errors.map((e) => e.name), ...BUILTIN]);
  const errorOf = (chainOfCauses: string[]): string => {
    // la cause la plus profonde est l'erreur du contrat : son texte est le nom pivot de l'erreur
    for (const c of [...chainOfCauses].reverse()) {
      const head = c.trim();
      if (known.has(head)) return head;
      const name = head.split(":")[0].trim();
      if (known.has(name)) return name;
    }
    const all = chainOfCauses.join(" | ");
    // refusé par la banque ou le jeton, avant ou après le contrat : fonds insuffisants
    if (/insufficient|Cannot Sub|overflow/i.test(all)) return "InsufficientBalance";
    return `Revert(${chainOfCauses[chainOfCauses.length - 1] ?? "?"})`;
  };

  const order = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  const assets = ["native", ...Object.keys(sc.tokens ?? {}).map((k) => `$${k}`)];
  const trace: StepTrace[] = sc.steps.map((s, i) => {
    const x = out.steps[i];
    const t: StepTrace = { step: describeStep(s), balances: Object.fromEntries(assets.map((asset) => [asset, Object.fromEntries(order.map((a) => [a, x.balances[asset][a]]))])) };
    if ("read" in s) {
      const st = m.state.find((y) => y.name === s.read)!;
      if (x.error) throw new Error(`lecture de ${s.read} refusée par le contrat : ${x.error.join(" | ")}`);
      t.read = tr.norm(decode(x.read, st.value), st.value);
      return t;
    }
    const ep = m.entrypoints.find((e) => e.name === s.call)!;
    if (ep.view) {
      t.ok = !x.error;
      if (x.error) t.error = errorOf(x.error);
      else {
        if (ep.returns) t.returned = tr.norm(decode(x.read, ep.returns), ep.returns);
        t.events = [];
      }
      return t;
    }
    t.ok = x.ok;
    if (!x.ok) t.error = errorOf(x.error ?? []);
    else {
      if (x.data !== undefined && x.data !== null) t.returned = tr.norm(decode(x.data, ep.returns), ep.returns);
      t.events = (x.events ?? []).map((e) => {
        const def = m.events.find((d) => d.name === e.name);
        if (!def) return { name: `?${e.name}`, args: [] };
        return { name: def.name, args: def.fields.map((f, n) => tr.norm(attr(e.attrs[n]?.[1] ?? "", f.type), f.type) as J) };
      });
    }
    return t;
  });
  return { trace, project, ...(opts.keep ? { dir } : {}) };
}
