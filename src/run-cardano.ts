// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Cardano (cardano-host/, Aiken) : le même programme pivot, exécuté par la
// machine `pivot_host/vm` que le validateur utilise. Aiken n'a pas de machine de test avec
// registre : ce fichier écrit un test Aiken qui enchaîne les étapes du scénario, le lance
// avec `aiken check`, relit les traces, et tient lui-même le registre des comptes (ce que
// fait le registre Cardano : appliquer les paiements exigés par le validateur).
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { AbiCoder, keccak256 } from "ethers";
import { compileProgram, deriveKey, errorSelector, decodeWord, encodeWord, isLongText, listOf, isTextHandle, TEXT_STATE, textFromWords, wordAbiType, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, runOnVm, Translator, type Chain, type J, type Scenario, type Step, type StepTrace } from "./scenario.ts";

const DIR = new URL("../cardano-host/", import.meta.url).pathname;
const HOST_ERRORS = ["NotPorted", "NotPayable", "RecordMissing", "ArithmeticOverflow", "DivisionByZero", "IncorrectNativeAmount", "MissingAuthorization", "InsufficientBalance", "UnknownEntry", "BadArguments", "UnknownAddress", "CallTooDeep", "TextTooLong", "IndexOutOfBounds", "BadSignature"];
const TWO256 = 1n << 256n;
/** Limites d'une transaction Cardano (paramètres du protocole en vigueur fin 2025). */
export const CARDANO_TX_LIMITS = { mem: 14_000_000, cpu: 10_000_000_000 };

export interface CardanoRun {
  trace: StepTrace[];
  program: Program;
  /** coût de chaque appel du scénario (unités d'exécution Plutus), exécution de la machine seule */
  cost: { mem: number; cpu: number }[];
}

let counter = 0;
// `-f user-defined` : seules nos traces (qui portent les résultats) sont gardées ; celles que le
// compilateur ajoute aux `expect` sont retirées, comme dans le validateur construit par `aiken build`.
// Les coûts mesurés sont ainsi ceux du validateur réel, à nos traces de fin près.
export function aikenCheck(moduleName: string, source: string): { title: string; traces: string[]; execution_units: { mem: number; cpu: number } }[] {
  const file = path.join(DIR, "lib", "pivot_host", `${moduleName}.ak`);
  fs.writeFileSync(file, source);
  try {
    const r = spawnSync(process.env.PIVOT_AIKEN_BIN ?? "aiken", ["check", "-f", "user-defined", "-m", `pivot_host/${moduleName}`], { cwd: DIR, encoding: "utf8", maxBuffer: 1 << 28 });
    const start = r.stdout.indexOf("{");
    if (start < 0) throw new Error(`aiken check a échoué :\n${(r.stdout + r.stderr).slice(-3000)}`);
    const report = JSON.parse(r.stdout.slice(start)) as { modules: { name: string; tests: { title: string; status: string; traces: string[]; execution_units: { mem: number; cpu: number } }[] }[] };
    const tests = report.modules.flatMap((x) => x.tests);
    const bad = tests.find((t) => t.status !== "pass");
    if (bad || !tests.length) throw new Error(`test Aiken ${bad?.title ?? "(aucun)"} en échec :\n${(bad?.traces ?? []).join("\n").slice(-2000)}\n${r.stderr.slice(-2000)}`);
    return tests;
  } finally {
    fs.rmSync(file, { force: true });
  }
}

export async function runOnCardanoHost(m: PivotModule, sc: Scenario, opts: { neighbour?: { m: PivotModule; steps: Step[] } } = {}): Promise<CardanoRun> {
  const coder = AbiCoder.defaultAbiCoder();
  const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
  // adresses et jetons : des hash de 28 octets, comme sur Cardano
  const hash28 = (name: string) => BigInt(`0x${createHash("sha256").update(`pivot-cardano:${name}`).digest("hex").slice(0, 56)}`);
  const addresses = new Map<string, string>([["@0", hex64(0n)]]);
  const names = new Map<string, string>([[hex64(0n), "@0"]]);
  const register = (name: string) => {
    addresses.set(name, hex64(hash28(name)));
    names.set(hex64(hash28(name)), name);
  };
  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  const tokens = Object.keys(sc.tokens ?? {}).map((t) => `$${t}`);
  for (const n of [...accounts, ...tokens, "@contract"]) register(n);
  const unitHex = (asset: string) => (asset === "native" ? "" : hash28(asset).toString(16).padStart(56, "0"));
  const assetOfUnit = new Map<string, string>([["0", "native"], ...tokens.map((t): [string, string] => [hash28(t).toString(), t])]);
  const assets = ["native", ...tokens];

  const prepare = (mod: PivotModule) => {
    const word = (v: unknown, t: Type): string => {
      if (t.k === "address") return String(v);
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
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        return deriveKey(mod, k, args.map((v, i) => word(v, def.params[i].type)));
      },
    };
    return { mod, word, tr: new Translator(mod, chain), program: compileProgram(mod) };
  };
  const p = prepare(m);
  // textes longs : relus dans les états affichés par le banc d'essai (rangement immuable, par empreinte)
  const slots = new Map<bigint, bigint>();
  const texts = new Map<string, string>();
  const unword = (w: bigint, t: Type): unknown => {
    // adresse sans nom tenant sur 20 octets (constante du programme) : même écriture que la machine de référence
    if (t.k === "address") return names.has(hex64(w)) || w >> 160n !== 0n ? hex64(w) : `0x${w.toString(16).padStart(40, "0")}`;
    if (t.k === "string" && isTextHandle(hex64(w)) && !texts.has(hex64(w))) {
      const slot = BigInt(keccak256(`0x${TEXT_STATE.toString(16)}01${w.toString(16).padStart(64, "0")}`));
      const len = slots.get(slot) ?? 0n;
      const words = [hex64(len)];
      for (let k = 0n; k * 32n < len; k++) words.push(hex64(slots.get((slot + 1n + k) % TWO256) ?? 0n));
      texts.set(hex64(w), textFromWords(words));
    }
    return decodeWord(m, t, hex64(w), texts);
  };

  // l'appelant apporte ce qu'il possède : on le prend dans la machine de référence (avant chaque étape)
  const ref = await runOnVm(m, sc);
  const initial = Object.fromEntries(assets.map((asset) => [asset, Object.fromEntries(accounts.map((a) => [a, BigInt(asset === "native" ? sc.accounts[a.slice(1)] : ((sc.tokens ?? {})[asset.slice(1)][a.slice(1)] ?? 0))]))]));
  const walletLit = (who: string, bal: (asset: string) => bigint) => `[${assets.map((asset) => `Pair(#"${unitHex(asset)}", ${bal(asset)})`).join(", ")}]`;

  // ── écriture du test Aiken
  const lines: string[] = [];
  let n = 0;
  let time = 1;
  const emitCall = async (q: ReturnType<typeof prepare>, s: Extract<Step, { call: string }>, v: { code: string; store: string; held: string }, wallet: string, tag: string) => {
    const entry = q.program.entries.find((e) => e.name === s.call);
    const ep = q.mod.entrypoints.find((e) => e.name === s.call);
    if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.at !== undefined) time = s.at;
    const args: string[] = [];
    const long: string[] = [];
    const lists: string[] = [];
    if (!entry.blocked)
      for (const [k, prm] of ep.params.entries()) {
        const val = await q.tr.resolve((s.args ?? {})[prm.name], prm.type);
        // un texte long accompagne les arguments ; la machine met son mot à la place (mot nul ici)
        if (isLongText(prm.type, val)) long.push(`(${k}, #"${Buffer.from(String(val), "utf8").toString("hex")}")`);
        const of = listOf(q.mod, prm.type);
        if (of) lists.push(`(${k}, [${(val as unknown[]).map((x) => BigInt(q.word(x, of)).toString()).join(", ")}])`);
        args.push(isLongText(prm.type, val) || of ? "0" : BigInt(q.word(val, prm.type)).toString());
      }
    const signers = `[${(s.signers ?? []).filter((x) => x !== s.from).map((x) => hash28(`@${x}`)).join(", ")}]`;
    n++;
    const env = `Env { caller: ${hash28(`@${s.from}`)}, this: ${hash28("@contract")}, attached: ${BigInt(s.value ?? 0)}, now: ${time}, held: ${v.held}, wallet: ${wallet}, signers: ${signers}, lists: [] }`;
    const call = `exec(${v.code}, ${v.store}, ${env}, ${entry.index}, [${args.join(", ")}], [${long.join(", ")}], [${lists.join(", ")}])`;
    lines.push(`  trace show_store(${v.store})`, `  let o${n} = ${call}`, `  trace string.concat(@"${tag}", show(o${n}))`, `  let s${n} = next_store(o${n}, ${v.store})`, `  let h${n} = next_held(o${n}, ${v.held})`, `  trace show_held(h${n})`);
    const template = (store: string, held: string) => `exec(${v.code}, ${store}, Env { caller: ${hash28(`@${s.from}`)}, this: ${hash28("@contract")}, attached: ${BigInt(s.value ?? 0)}, now: ${time}, held: ${held}, wallet: ${wallet}, signers: ${signers}, lists: [] }, ${entry.index}, [${args.join(", ")}], [${long.join(", ")}], [${lists.join(", ")}])`;
    return { store: `s${n}`, held: `h${n}`, template };
  };
  let consts = `const code = #"${p.program.code.slice(2)}"\n`;
  if (opts.neighbour) {
    const q = prepare(opts.neighbour.m);
    consts += `const neighbour_code = #"${q.program.code.slice(2)}"\n`;
    let v = { code: "neighbour_code", store: "empty_store", held: "empty_held" };
    for (const s of opts.neighbour.steps) if ("call" in s) v = { code: "neighbour_code", ...(await emitCall(q, s, v, walletLit(s.from, (asset) => initial[asset][`@${s.from}`]), "N")) };
  }
  // le programme principal a sa propre sortie : état vide, rien en caisse
  let cur = { code: "code", store: "empty_store", held: "empty_held" };
  const templates: (((store: string, held: string) => string) | undefined)[] = [];
  for (const [i, s] of sc.steps.entries()) {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const lay = p.program.state[s.read];
      if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key = s.key !== undefined && kt ? BigInt(p.word(await p.tr.resolve(s.key, kt), kt)) : 0n;
      const slot = BigInt(keccak256(`0x${lay.index.toString(16).padStart(2, "0")}${st.layout !== "value" ? "01" : "00"}${key.toString(16).padStart(64, "0")}`));
      const offsets = [0, ...lay.words.map((w) => w.offset)];
      lines.push(`  trace show_read([${offsets.map((o) => `load(${cur.store}, ${(slot + BigInt(o)) % TWO256})`).join(", ")}])`);
      templates.push(undefined);
    } else {
      const before = i === 0 ? undefined : ref[i - 1].balances;
      const r = await emitCall(p, s, cur, walletLit(s.from, (asset) => (before ? BigInt(before[asset === "native" ? "native" : asset][`@${s.from}`]) : initial[asset][`@${s.from}`])), "");
      cur = { code: "code", store: r.store, held: r.held };
      templates.push(r.template);
    }
  }
  // état final : les textes longs créés par la dernière étape s'y trouvent
  lines.push(`  trace show_store(${cur.store})`);
  const header = `// Fichier généré par src/run-cardano.ts pour un scénario ; supprimé après exécution.\nuse aiken/primitive/string\nuse pivot_host/show.{next_held, next_store, show, show_held, show_read, show_store}\nuse pivot_host/vm.{Done, Env, Failed, exec, load}\n\n${consts}\nconst empty_store: Pairs<Int, Int> = []\n\nconst empty_held: Pairs<ByteArray, Int> = []\n\n`;
  const id = `scenario_${process.pid}_${++counter}`;
  const [test] = aikenCheck(id, `${header}test scenario() {\n${lines.join("\n")}\n  string.concat(@"", @"") == @"" && load(empty_store, 0) == 0 && exec(code, empty_store, Env { caller: 0, this: 0, attached: 0, now: 0, held: empty_held, wallet: [], signers: [], lists: [] }, 255, [], [], []) != Done { store: [], fx: vm.Fx { delta: [], pays: [] }, ret: 0, events: [] } && Failed(0) == Failed(0)\n}\n`.replace("use pivot_host/vm.{Done, Env, Failed, exec, load}", "use pivot_host/vm.{Done, Env, Failed, exec, load}\nuse pivot_host/vm"));

  // ── lecture des traces et tenue du registre
  const codes = new Map<string, string>();
  for (const e of HOST_ERRORS) codes.set(BigInt(`0x${errorSelector(e)}`).toString(), e);
  for (const [sel, name] of Object.entries(p.program.errors)) codes.set(BigInt(`0x${sel}`).toString(), name);
  const ledger: Record<string, Record<string, bigint>> = Object.fromEntries(assets.map((asset) => [asset, { ...initial[asset] }]));
  const apply = (callLine: string, caller: string) => {
    const f = callLine.split("|");
    if (f[1] !== "ok") return;
    const delta = new Map(f[4].split(";").filter(Boolean).map((x) => x.split("=") as [string, string]));
    const out = new Map<string, bigint>();
    for (const pay of f[5].split(";").filter(Boolean)) {
      const [to, unit, amount] = pay.split("=");
      const asset = assetOfUnit.get(unit)!;
      out.set(asset, (out.get(asset) ?? 0n) + BigInt(amount));
      const name = names.get(hex64(BigInt(to)));
      if (name && ledger[asset][name] !== undefined) ledger[asset][name] += BigInt(amount);
    }
    // ce que l'appelant a sorti : ce que le programme a reçu en net, plus tous les paiements faits
    for (const asset of assets) {
      const unit = asset === "native" ? "0" : hash28(asset).toString();
      const spent = BigInt(delta.get(unit) ?? 0) + (out.get(asset) ?? 0n);
      if (spent !== 0n) ledger[asset][caller] -= spent;
    }
  };
  for (const line of test.traces) if (line.startsWith("S|")) for (const pair of line.slice(2).split(",").filter(Boolean)) slots.set(BigInt(pair.split("=")[0]), BigInt(pair.split("=")[1]));
  const t = [...test.traces];
  const next = (prefix: string) => {
    const line = t.shift();
    if (line === undefined || !line.startsWith(prefix)) throw new Error(`trace Aiken inattendue : ${line} (attendu ${prefix}…)`);
    return line;
  };
  for (const s of opts.neighbour?.steps ?? [])
    if ("call" in s) {
      next("S|");
      apply(next("NC|").slice(1), `@${s.from}`);
      next("H|");
    }
  const rebuild = (words: { path: string; value: unknown }[]): unknown => {
    if (words.length === 1 && words[0].path === "") return words[0].value;
    const o: Record<string, unknown> = {};
    for (const w of words) {
      const parts = w.path.split(".");
      let c = o;
      for (const part of parts.slice(0, -1)) c = (c[part] ??= {}) as Record<string, unknown>;
      c[parts[parts.length - 1]] = w.value;
    }
    return o;
  };
  const trace: StepTrace[] = [];
  const costInputs: string[] = [];
  let held: Record<string, bigint> = {};
  let heldLit = "empty_held";
  for (const [i, s] of sc.steps.entries()) {
    const tr: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read)!;
      const lay = p.program.state[s.read];
      const ws = next("R|").slice(2).split(",").map((x) => BigInt(x));
      tr.read = st.layout === "records" && ws[0] === 0n ? null : p.tr.norm(rebuild(lay.words.map((w, k) => ({ path: w.path, value: unword(ws[k + 1], w.type) }))), st.value);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      const storeLit = `[${next("S|").slice(2).split(",").filter(Boolean).map((x) => `Pair(${x.replace("=", ", ")})`).join(", ")}]`;
      costInputs.push(templates[i]!(storeLit, heldLit));
      const line = next("C|");
      const f = line.split("|");
      tr.ok = f[1] === "ok";
      if (!tr.ok) tr.error = codes.get(f[2]) ?? `Revert(${f[2]})`;
      else {
        if (ep.returns) tr.returned = p.tr.norm(unword(BigInt(f[2]), ep.returns), ep.returns);
        tr.events = f[3].split(";").filter(Boolean).map((e) => {
          const [topic, data] = e.split(":");
          const ev = p.program.events[hex64(BigInt(topic))];
          if (!ev) return { name: `?${topic}`, args: [] };
          const ws = data.split(",").filter(Boolean).map((x) => BigInt(x));
          return { name: ev.name, args: ev.types.map((ty, k) => p.tr.norm(unword(ws[k], ty), ty) as J) };
        });
        apply(line, `@${s.from}`);
      }
      const h = next("H|").slice(2).split(";").filter(Boolean).map((x) => x.split("="));
      held = Object.fromEntries(h.map(([unit, q]) => [assetOfUnit.get(unit)!, BigInt(q)]));
      heldLit = `[${h.map(([unit, q]) => `Pair(#"${unit === "0" ? "" : BigInt(unit).toString(16).padStart(56, "0")}", ${q})`).join(", ")}]`;
    }
    tr.balances = Object.fromEntries(assets.map((asset) => [asset, Object.fromEntries([...accounts.map((a) => [a, ledger[asset][a].toString()]), ["@contract", (held[asset] ?? 0n).toString()]])]));
    trace.push(tr);
  }

  // ── coût de chaque appel, mesuré seul (sans les traces du banc d'essai)
  const costTests = costInputs.map((c, k) => `test cost_${String(k).padStart(3, "0")}() {\n  when ${c} is {\n    Done { .. } -> True\n    Failed { .. } -> True\n  }\n}\n`).join("\n");
  const costs = costInputs.length ? aikenCheck(`scenario_${process.pid}_${++counter}`, `// Fichier généré par src/run-cardano.ts (coûts) ; supprimé après exécution.\nuse pivot_host/vm.{Done, Env, Failed, exec}\n\n${consts}\nconst empty_held: Pairs<ByteArray, Int> = []\n\n${costTests}`) : [];
  costs.sort((a, b) => a.title.localeCompare(b.title));
  return { trace, program: p.program, cost: costs.map((c) => c.execution_units) };
}
