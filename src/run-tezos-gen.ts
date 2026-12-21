// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Banc du générateur CameLIGO (src/gen-tezos.ts) : compile un contrat GÉNÉRÉ avec
// `ligo compile contract`, et rejoue un scénario sur lui avec `ligo run test` (l'interpréteur de
// tests de LIGO : il compile le contrat en Michelson et l'exécute avec le code du protocole Tezos,
// sans nœud ni réseau), pour comparer sa trace à celle de la machine de référence
// (src/scenario.ts, `runOnVm` + `compare`).
//
// Comment un scénario est joué :
// - le contrat est originé avec son `initial_storage` ; chaque compte du scénario est un compte
//   d'amorçage de la chaîne d'essai ;
// - un appel qui écrit est un vrai transfert vers le point d'entrée (`Test.transfer_to_contract`),
//   signé par le compte (`Test.set_source`), avec le montant joint du scénario en mutez. Un échec
//   (FAILWITH) annule tout ; sa chaîne est ramenée au nom de l'erreur pivot par `errors` du projet ;
// - une vue est lue par un petit contrat relais (`Tezos.call_view`), donc par l'instruction VIEW du
//   Michelson compilé. EXCEPTION : une vue qui lit l'appelant. Sur Tezos l'appelant d'une vue lue
//   par un contrat est ce contrat, jamais un compte ; pour jouer « alice lit sa propre ligne », le
//   banc évalue alors la fonction de la vue avec l'interpréteur LIGO, compte choisi comme
//   expéditeur — la même source CameLIGO, mais PAS le Michelson compilé ;
// - une lecture d'état relit le stockage du contrat (`Test.get_storage`), sans passer par lui.
//
// Ce qui N'EST PAS comparé, et pourquoi : les soldes et les événements. Ce générateur n'écrit ni
// transfert, ni point d'entrée payable, ni événement (bloqués) : un appel traduit ne peut ni garder
// ni envoyer de valeur. La trace porte les soldes de départ du scénario et une liste d'événements
// vide. Comme les comptes d'amorçage sont riches, c'est le banc qui refuse un montant joint
// supérieur au solde de scénario (`InsufficientBalance`), comme le fait src/run-tezos.ts.
// Un scénario avec des cosignataires est refusé par ce banc.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ligoInt, TEZOS_ZERO_ADDRESS, type TezosProject } from "./gen-tezos.ts";
import { stmtExprs, walkExpr, walkStmts, type Entrypoint, type PivotModule, type Type } from "./ir.ts";
import { describeStep, type Arg, type J, type Scenario, type StepTrace } from "./scenario.ts";

export function ligoBin(): string {
  return process.env.PIVOT_TEZOS_LIGO ?? path.join(os.homedir(), ".cache/pivot-tools/tezos/dl-ligo/ligo");
}

/** LIGO tourne avec son propre dossier personnel et sans télémétrie, jamais dans celui de l'utilisateur. */
function ligo(args: string[], cwd: string): { status: number | null; out: string; err: string; error?: Error } {
  const home = process.env.PIVOT_TEZOS_HOME ?? path.join(os.homedir(), ".cache/pivot-tools/tezos/home");
  fs.mkdirSync(home, { recursive: true });
  const r = spawnSync(ligoBin(), [...args, "--skip-analytics", "--no-color", "--no-warn"], { cwd, env: { ...process.env, HOME: home, LIGO_SKIP_ANALYTICS: "true", NO_COLOR: "1" }, encoding: "utf8", maxBuffer: 1 << 28 });
  return { status: r.status, out: r.stdout ?? "", err: r.stderr ?? "", ...(r.error ? { error: r.error } : {}) };
}

function writeProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-tezos-gen-"));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

const sourceOf = (files: Record<string, string>): string => {
  const f = Object.keys(files).find((x) => x.endsWith(".mligo"));
  if (!f) throw new Error("pas de fichier .mligo dans le projet");
  return f;
};

/** `ligo compile contract` d'un projet généré, dans un dossier jetable : réussi si du Michelson est écrit. */
export function ligoCompile(files: Record<string, string>): { ok: boolean; log: string; michelson: string } {
  const dir = writeProject(files);
  try {
    const r = ligo(["compile", "contract", sourceOf(files), "-o", "out.tz"], dir);
    if (r.error) return { ok: false, log: `ligo n'a pas pu être lancé : ${r.error.message}`, michelson: "" };
    const tz = fs.existsSync(path.join(dir, "out.tz")) ? fs.readFileSync(path.join(dir, "out.tz"), "utf8") : "";
    return { ok: r.status === 0 && /parameter/.test(tz) && /storage/.test(tz) && /code/.test(tz), log: `${r.out}${r.err}`, michelson: tz };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function usesCaller(ep: Entrypoint): boolean {
  let yes = false;
  walkStmts(ep.body, (s) => {
    for (const e of stmtExprs(s)) walkExpr(e, (x) => {
      if (x.k === "caller") yes = true;
    });
  });
  return yes;
}

function ltype(t: Type): string {
  if (t.k === "uint") return "nat";
  if (t.k === "int") return "int";
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "address";
  throw new Error(`type ${t.k} : ce banc ne sait pas l'écrire`);
}

export interface TezosGenRun {
  trace: StepTrace[];
  /** durée de `ligo run test`, en millisecondes */
  ms: number;
  /** étapes jouées par l'interpréteur LIGO et non par le Michelson compilé (vues qui lisent l'appelant) */
  interpreted: number[];
}

/** Rejoue `sc` sur le contrat CameLIGO généré `p` (depuis `m`) ; rend sa trace, comparable à celle de `runOnVm`. */
export function runOnGeneratedTezos(m: PivotModule, p: TezosProject, sc: Scenario): TezosGenRun {
  const names = Object.keys(sc.accounts);
  const acct = (name: string) => `a_${names.indexOf(name)}`;
  const address = (a: Arg | undefined): string => {
    if (a === "@contract") return "c_addr";
    if (a === "@0") return `("${TEZOS_ZERO_ADDRESS}" : address)`;
    if (typeof a === "string" && a.startsWith("@") && names.includes(a.slice(1))) return acct(a.slice(1));
    throw new Error(`adresse de scénario inconnue : ${JSON.stringify(a)}`);
  };
  const lit = (a: Arg | undefined, t: Type): string => {
    if (t.k === "address") return address(a);
    if (t.k === "bool") return a === true || a === "true" ? "true" : "false";
    if (t.k === "uint" || t.k === "int") return ligoInt(a as string | number, t);
    throw new Error(`type ${t.k} : ce banc ne sait pas le passer`);
  };
  const tuple = (xs: string[]): string => (xs.length === 0 ? "()" : xs.length === 1 ? xs[0]! : `(${xs.join(", ")})`);
  const ptype = (ts: Type[]): string => (ts.length === 0 ? "unit" : ts.map(ltype).join(" * "));

  const proxies: string[] = [];
  const proxyOf = new Map<string, string>();
  const body: string[] = [];
  const interpreted: number[] = [];
  const refused = new Map<number, string>();
  sc.steps.forEach((s, i) => {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const field = p.fields[s.read];
      if (!st || !field) throw new Error(`état ${s.read} : pas écrit par le générateur, ce banc ne peut pas le relire`);
      const value = st.layout === "map" ? `Big_map.find_opt (${lit(s.key as Arg, st.key!)}) (Test.get_storage orig.addr).${field}` : `Some ((Test.get_storage orig.addr).${field})`;
      body.push(`let () = Test.log ("PV", ${i}n, "val", ${value}) in`);
      return;
    }
    const ep = m.entrypoints.find((e) => e.name === s.call);
    const sig = p.entries[s.call];
    if (!ep || !sig) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.signers?.length) throw new Error("cosignataires : ce banc ne les joue pas");
    const value = BigInt(s.value ?? 0);
    if (value > BigInt(sc.accounts[s.from] ?? 0)) {
      refused.set(i, "InsufficientBalance");
      return;
    }
    const arg = tuple(sig.params.map((t, k) => lit((s.args ?? {})[ep.params[k]!.name], t)));
    body.push(`let () = Test.set_source ${acct(s.from)} in`);
    const outcome = (call: string, ok: string) => [`let () = (match ${call} with`, `  | Success _ -> ${ok}`, `  | Fail (Rejected (pv_m, _)) -> Test.log ("PV", ${i}n, "err", pv_m)`, `  | Fail _ -> Test.log ("PV", ${i}n, "err", "pv_autre_echec")) in`];
    if (!sig.view) {
      // le paramètre du contrat est une somme, un constructeur par point d'entrée (même quand il n'y en a qu'un)
      const ctor = sig.fn.slice(0, 1).toUpperCase() + sig.fn.slice(1);
      body.push(...outcome(`Test.transfer_to_contract (Test.to_contract orig.addr) (${ctor} ${sig.params.length ? `(${arg})` : arg} : C parameter_of) ${value}mutez`, `Test.log ("PV", ${i}n, "ok")`));
      return;
    }
    if (value !== 0n) throw new Error("montant joint à une vue : ce banc ne le joue pas");
    const ret = ltype(sig.returns!);
    if (!p.stats.blockedNames.includes(ep.name) && usesCaller(ep)) {
      interpreted.push(i);
      body.push(`let () = Test.log ("PV", ${i}n, "val", Some (C.${sig.fn} ${sig.params.length ? `(${arg})` : arg} (Test.get_storage orig.addr))) in`);
      return;
    }
    let px = proxyOf.get(s.call);
    if (!px) {
      px = `P_${proxyOf.size}`;
      proxyOf.set(s.call, px);
      proxies.push(
        `module ${px} = struct`,
        `  type storage = ${ret} option`,
        "  [@entry]",
        `  let go (pv_q : address * ${sig.params.length > 1 ? `(${ptype(sig.params)})` : ptype(sig.params)}) (_ : storage) : operation list * storage =`,
        `    match (Tezos.call_view "${sig.fn}" pv_q.1 pv_q.0 : ${ret} option) with`,
        "    | Some pv_r -> (([] : operation list), Some pv_r)",
        '    | None -> (failwith "pv_vue_absente" : operation list * storage)',
        "end",
        "",
      );
      body.unshift(`let x_${px} = Test.originate (contract_of ${px}) (None : ${ret} option) 0tez in`);
    }
    body.push(...outcome(`Test.transfer_to_contract (Test.to_contract x_${px}.addr) (Go (c_addr, ${arg}) : ${px} parameter_of) 0mutez`, `Test.log ("PV", ${i}n, "val", Test.get_storage x_${px}.addr)`));
  });

  const file = sourceOf(p.files);
  const test = [
    "(* Écrit par src/run-tezos-gen.ts : le scénario à rejouer sur le contrat généré. *)",
    `#import "${file}" "C"`,
    "",
    ...proxies,
    "let test =",
    `  let () = Test.reset_state ${names.length + 1}n ([] : tez list) in`,
    ...names.flatMap((n, k) => [`  let a_${k} = Test.nth_bootstrap_account ${k + 1} in`, `  let () = Test.log ("PV", "acct", "@${n}", a_${k}) in`]),
    "  let orig = Test.originate (contract_of C) C.initial_storage 0tez in",
    "  let c_addr = Test.to_address orig.addr in",
    '  let () = Test.log ("PV", "acct", "@contract", c_addr) in',
    ...body.map((l) => `  ${l}`),
    '  Test.log ("PV", "fin")',
    "",
  ].join("\n");
  const dir = writeProject({ ...p.files, "scenario.mligo": test });
  try {
    const t0 = Date.now();
    const r = ligo(["run", "test", "scenario.mligo"], dir);
    const ms = Date.now() - t0;
    if (r.error) throw new Error(`ligo n'a pas pu être lancé (${ligoBin()}) : ${r.error.message}`);
    const lines = r.out.split("\n").filter((l) => l.startsWith('("PV"'));
    if (r.status !== 0 || lines[lines.length - 1] !== '("PV" , "fin")') throw new Error(`rejeu Tezos : ligo run test a échoué (code ${r.status}) :\n${(r.out + r.err).slice(-3000)}\n---\n${test}`);
    const labels = new Map<string, string>([[TEZOS_ZERO_ADDRESS, "@0"]]);
    const replies = new Map<number, { kind: string; rest: string }>();
    for (const l of lines) {
      const a = /^\("PV" , "acct" , "(@\w+)" , (\S+)\)$/.exec(l);
      if (a) labels.set(a[2]!, a[1]!);
      const s = /^\("PV" , (\d+)n , "(\w+)"(?: , (.*))?\)$/.exec(l);
      if (s) replies.set(Number(s[1]), { kind: s[2]!, rest: s[3] ?? "" });
    }
    const decode = (text: string, t: Type): J => {
      const inner = /^Some \((.*)\)$/.exec(text)?.[1];
      if (inner === undefined) {
        if (text !== "None") throw new Error(`rejeu Tezos : valeur illisible « ${text} »`);
        // clé jamais écrite : la valeur nulle du type
        return t.k === "bool" ? false : t.k === "address" ? "@0" : "0";
      }
      if (t.k === "bool") return inner === "true";
      if (t.k === "address") return labels.get(inner) ?? inner;
      return inner.replace(/n$/, "");
    };
    const balances: StepTrace["balances"] = { native: { ...Object.fromEntries(names.map((a) => [`@${a}`, BigInt(sc.accounts[a]!).toString()])), "@contract": "0" } };
    for (const [tok, holders] of Object.entries(sc.tokens ?? {})) balances[`$${tok}`] = { ...Object.fromEntries(names.map((a) => [`@${a}`, BigInt(holders[a] ?? 0).toString()])), "@contract": "0" };
    const trace = sc.steps.map((s, i): StepTrace => {
      const t: StepTrace = { step: describeStep(s), balances };
      if (refused.has(i)) return { ...t, ok: false, error: refused.get(i)! };
      const reply = replies.get(i);
      if (!reply) throw new Error(`rejeu Tezos : pas de réponse pour l'étape ${i}\n${r.out.slice(-2000)}`);
      if ("read" in s) {
        t.read = decode(reply.rest, m.state.find((x) => x.name === s.read)!.value);
        return t;
      }
      t.ok = reply.kind !== "err";
      if (!t.ok) {
        const text = /^"(.*)"$/.exec(reply.rest)?.[1] ?? reply.rest;
        t.error = p.errors[text] ?? `Revert(${text})`;
      } else {
        const sig = p.entries[s.call]!;
        if (sig.view) t.returned = decode(reply.rest, sig.returns!);
        t.events = [];
      }
      return t;
    });
    return { trace, ms, interpreted };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
