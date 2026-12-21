// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario sur un interpréteur écrit en Rust (Casper : casper-host/ ; Solana :
// solana-host/) : le MÊME programme que celui donné à l'interpréteur EVM, exécuté dans la
// machine de test locale de la chaîne par `cargo test`.
// Ce fichier prépare le plan (valeurs en mots de 256 bits), lance cargo, puis remet la
// trace brute sous la forme commune pour la comparer à la machine de référence.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AbiCoder, id as keccakText } from "ethers";
import { compileProgram, errorSelector, decodeWord, encodeWord, isLongText, listOf, textBlob, wordAbiType, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";

const HOST_ERRORS = ["NotPorted", "NotPayable", "RecordMissing", "ArithmeticOverflow", "DivisionByZero", "IncorrectNativeAmount", "MissingAuthorization", "InsufficientBalance", "BadProgram", "UnknownProgram", "UnknownEntry", "BadArguments", "FeeRequired", "FeeTooHigh", "NotOwner", "UnknownAddress", "CallTooDeep", "TextTooLong", "IndexOutOfBounds", "BadSignature"];

/** Ce qui distingue une chaîne d'une autre pour jouer un plan. */
export interface PlanBackend {
  name: string;
  /** dossier du projet cargo dont le test `scenario` joue le plan */
  dir: string;
  /** code d'erreur que la chaîne renvoie pour un sélecteur de 4 octets */
  codeOf(selector: string): number;
  /** variables d'environnement supplémentaires */
  env?: Record<string, string>;
}

/** Valeur du plan : mot littéral, compte ou jeton nommé, ou clé dérivée (hachée par Casper). */
type Val = { w: string } | { a: string } | { k: Val[]; id: string };

interface RawStep {
  ok?: boolean;
  /** coût de l'appel dans l'unité de la chaîne, si elle le mesure */
  cu?: number;
  code?: number;
  detail?: string;
  ret?: string;
  events?: { topic: string; data: string[] }[];
  words?: string[];
  absent?: boolean;
  balances: Record<string, Record<string, string>>;
}

export interface PlanRun {
  trace: StepTrace[];
  program: Program;
  /** commissions perçues par l'hôte à la fin du scénario, dans la plus petite unité de la chaîne */
  feesAccrued: bigint;
  /** coût de chaque appel, si la chaîne le mesure */
  cost: number[];
}

export async function runPlan(backend: PlanBackend, m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour } = {}): Promise<PlanRun> {
  const coder = AbiCoder.defaultAbiCoder();
  const keyVals = new Map<string, Val>();

  /** De quoi traduire les valeurs d'un module ; adresses et clés restent symboliques, la chaîne les calcule. */
  const prepare = (mod: PivotModule, links: Record<string, string[]> = {}) => {
    const word = (v: unknown, t: Type): Val => {
      if (typeof v === "string" && v.startsWith("addr:")) return { a: v.slice(5) };
      if (typeof v === "string" && v.startsWith("key:")) return keyVals.get(v)!;
      // adresse littérale de 20 octets (constante du programme) : même mot que dans le programme
      if (t.k === "address" && typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v)) return { w: `0x${v.slice(2).toLowerCase().padStart(64, "0")}` };
            if (t.k === "address") throw new Error(`adresse ${String(v)} : un scénario ne connaît que des comptes nommés`);
      if (t.k === "named") {
        const d = mod.types.find((x) => x.name === t.name);
        if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
      }
      return { w: encodeWord(mod, t, v) };
    };
    const chain: Chain = {
      label: (a) => (a.startsWith("addr:") ? a.slice(5) : undefined),
      address: (n) => `addr:${n}`,
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        const parts = def.parts.map((p): Val => {
          if (p.k === "lit") return { w: keccakText(p.value) };
          const i = def.params.findIndex((x) => x.name === p.name);
          return word(args[i], def.params[i].type);
        });
        const id = `key:${createHash("sha256").update(JSON.stringify([k, parts])).digest("hex").slice(0, 24)}`;
        keyVals.set(id, { k: parts, id });
        return id;
      },
    };
    return { mod, word, tr: new Translator(mod, chain), program: compileProgram(mod, { links }) };
  };
  const callStep = async (p: ReturnType<typeof prepare>, index: number, s: Extract<Step, { call: string }>, silent: boolean) => {
    const entry = p.program.entries.find((e) => e.name === s.call);
    const ep = p.mod.entrypoints.find((e) => e.name === s.call);
    if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    const args: Val[] = [];
    const long: { index: number; text: string }[] = [];
    const lists: { index: number; items: Val[] }[] = [];
    if (!entry.blocked)
      for (const [i, prm] of ep.params.entries()) {
        const v = await p.tr.resolve((s.args ?? {})[prm.name], prm.type);
        // un texte long suit les arguments ; l'interpréteur met son mot à la place (mot nul ici)
        if (isLongText(prm.type, v)) long.push({ index: i, text: String(v) });
        // une liste aussi : ses éléments suivent les arguments (la chaîne calcule les mots des adresses)
        const of = listOf(p.mod, prm.type);
        if (of) lists.push({ index: i, items: (v as unknown[]).map((x) => p.word(x, of)) });
        args.push(isLongText(prm.type, v) || of ? { w: `0x${"00".repeat(32)}` } : p.word(v, prm.type));
      }
    return { call: { program: index, entry: entry.index, args, lists, texts: `0x${textBlob(long)}`, from: `@${s.from}`, signers: (s.signers ?? []).map((x) => `@${x}`), value: String(s.value ?? 0), ...(s.at !== undefined ? { at: s.at } : {}), silent } };
  };

  const programs: string[] = [];
  let peerErrors: Record<string, string> = {};
  const steps: unknown[] = [];
  if (opts.neighbour) {
    // un autre programme, hébergé par le même hôte, joué d'abord (pour vérifier le cloisonnement)
    const n = prepare(opts.neighbour.m);
    programs.push(n.program.code);
    for (const s of opts.neighbour.steps) if ("call" in s) steps.push(await callStep(n, 0, s, true));
    peerErrors = n.program.errors;
  }
  const p = prepare(m, linksOf(opts.neighbour));
  const index = programs.push(p.program.code) - 1;
  for (const s of sc.steps) {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const lay = p.program.state[s.read];
      if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key: Val = s.key !== undefined && kt ? p.word(await p.tr.resolve(s.key, kt), kt) : { w: `0x${"00".repeat(32)}` };
      steps.push({ read: { program: index, state: lay.index, keyed: st.layout !== "value", key, record: st.layout === "records", offsets: lay.words.map((w) => w.offset) } });
    } else steps.push(await callStep(p, index, s, false));
  }
  const plan = {
    fee: String(opts.fee ?? 0n),
    accounts: Object.entries(sc.accounts).map(([name, balance]) => ({ name: `@${name}`, balance: String(balance) })),
    tokens: Object.entries(sc.tokens ?? {}).map(([name, holders]) => ({ name: `$${name}`, holders: Object.entries(holders).map(([a, amount]) => ({ name: `@${a}`, amount: String(amount) })) })),
    programs,
    // noms des programmes voisins que le scénario désigne par leur adresse de programme
    names: opts.neighbour?.name ? { [`@${opts.neighbour.name}`]: 0 } : {},
    steps,
  };

  // exécution dans la machine de test de la chaîne
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `pivot-${backend.name}-`));
  const planFile = path.join(dir, "plan.json");
  const outFile = path.join(dir, "out.json");
  fs.writeFileSync(planFile, JSON.stringify(plan));
  const r = spawnSync("cargo", ["test", "--test", "scenario", "--", "--exact", "scenario"], { cwd: backend.dir, env: { ...process.env, ...backend.env, PIVOT_PLAN: planFile, PIVOT_OUT: outFile }, encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.status !== 0 || !fs.existsSync(outFile)) throw new Error(`l'interpréteur ${backend.name} n'a pas pu jouer le scénario :\n${(r.stdout + r.stderr).slice(-3000)}`);
  const raw = JSON.parse(fs.readFileSync(outFile, "utf8")) as { steps: RawStep[]; addrs: Record<string, string>; keys: Record<string, string>; texts?: Record<string, string>; feesAccrued: string };
  fs.rmSync(dir, { recursive: true, force: true });

  // remise en forme : mots → valeurs, adresses et clés → noms du scénario
  const names = new Map<string, string>([[`0x${"00".repeat(32)}`, "addr:@0"]]);
  for (const [name, w] of Object.entries(raw.addrs)) names.set(w, `addr:${name}`);
  const keys = new Map(Object.entries(raw.keys).map(([id, w]) => [w, id]));
  // textes longs relus par le banc d'essai dans l'état de l'interpréteur : mot → texte
  const texts = new Map(Object.entries(raw.texts ?? {}).map(([w, bytes]) => [w.toLowerCase(), Buffer.from(bytes.slice(2), "hex").toString("utf8")]));
  const unword = (w: string, t: Type): unknown => {
    // adresse sans nom tenant sur 20 octets (constante du programme) : même écriture que la machine de référence
    if (t.k === "address") return names.get(w) ?? (/^0x0{24}[0-9a-f]{40}$/.test(w) ? `0x${w.slice(26)}` : w);
    if (t.k === "bytes32" && keys.has(w)) return keys.get(w);
    return decodeWord(m, t, w, texts);
  };
  const codes = new Map<number, string>();
  const addCode = (selector: string, name: string) => {
    const c = backend.codeOf(selector);
    if (codes.has(c) && codes.get(c) !== name) throw new Error(`les erreurs ${codes.get(c)} et ${name} ont le même code sur ${backend.name} (${c})`);
    codes.set(c, name);
  };
  for (const e of HOST_ERRORS) addCode(errorSelector(e), e);
  for (const [sel, name] of Object.entries({ ...peerErrors, ...p.program.errors })) addCode(sel, name);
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
  const cost: number[] = [];
  const visible = raw.steps;
  let i = 0;
  for (const s of sc.steps) {
    const x = visible[i++];
    // même ordre que la machine de référence : natif puis jetons, comptes du scénario puis le contrat
    const order = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
    const assets = ["native", ...Object.keys(sc.tokens ?? {}).map((k) => `$${k}`)];
    const balances = Object.fromEntries(assets.map((asset) => [asset, Object.fromEntries(order.map((a) => [a, x.balances[asset][a]]))]));
    const t: StepTrace = { step: describeStep(s), balances };
    if ("read" in s) {
      const st = m.state.find((y) => y.name === s.read)!;
      const lay = p.program.state[s.read];
      t.read = x.absent ? null : p.tr.norm(rebuild(lay.words.map((w, n) => ({ path: w.path, value: unword(x.words![n], w.type) }))), st.value);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      t.ok = x.ok;
      if (x.cu !== undefined) cost.push(x.cu);
      if (!x.ok) {
        // sans code : la machine a refusé avant d'entrer dans le contrat (montant joint supérieur au solde)
        t.error = x.code ? (codes.get(x.code) ?? `Revert(${x.code})`) : /balance|funds|transfer/i.test(x.detail ?? "") ? "InsufficientBalance" : `Revert(${x.detail})`;
      } else {
        if (ep.returns) t.returned = p.tr.norm(unword(x.ret!, ep.returns), ep.returns);
        t.events = (x.events ?? []).map((e) => {
          const ev = p.program.events[e.topic];
          if (!ev) return { name: `?${e.topic}`, args: [] };
          return { name: ev.name, args: ev.types.map((ty, n) => p.tr.norm(unword(e.data[n], ty), ty) as J) };
        });
      }
    }
    trace.push(t);
  }
  return { trace, program: p.program, feesAccrued: BigInt(raw.feesAccrued), cost };
}
