// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Comparaison du code Aiken produit (src/gen-aiken.ts) avec la machine de référence (src/vm.ts).
//
// Un scénario (suite d'appels) est joué sur la machine de référence. Pour chaque appel on écrit
// un test Aiken, ajouté au fichier du validateur produit puis exécuté par `aiken check` :
//   - appel accepté par la référence : la fonction de transition produite, partie de l'état
//     d'avant, doit calculer l'état d'après de la référence (tables comparées sans tenir compte
//     de l'ordre) ; puis le VRAI validateur (`spend`) doit accepter la transaction qui porte ce
//     nouvel état, la valeur du contrat et les paiements relevés sur la référence ;
//   - appel refusé par la référence : la transition produite doit échouer elle aussi ;
//   - contrôles : le validateur refuse la même transaction avec l'ancien état, ou sans les paiements.
// Seule la monnaie native est prise en charge (pas de jetons dans ces scénarios).
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { aikenNames, generateAiken, type AikenOptions } from "../src/gen-aiken.ts";
import type { PivotModule, Type } from "../src/ir.ts";
import { PivotVM, type Value } from "../src/vm.ts";

export interface DiffStep {
  call: string;
  /** nom d'un compte du scénario */
  from: string;
  /** arguments ; une chaîne "@nom" désigne un compte du scénario, "@0" l'adresse nulle */
  args?: Record<string, unknown>;
  value?: number | bigint;
  /** cosignataires (noms de comptes) */
  signers?: string[];
  /** heure de l'appel, en secondes */
  at?: number;
  /** ce que la référence doit répondre (vérifié avant d'écrire le test : un scénario ne se trompe pas en silence) */
  expect: "ok" | string;
}
export interface DiffScenario {
  /** comptes nommés → solde natif de départ */
  accounts: Record<string, number | bigint>;
  steps: DiffStep[];
}
export interface DiffResult {
  /** fichiers du projet Aiken, tests compris */
  files: Record<string, string>;
  tests: number;
  accepted: number;
  refused: number;
  controls: number;
}

const SCRIPT = "aa".repeat(28);
/** Adresse (empreinte de 28 octets) d'un compte nommé du scénario. */
export function accountHash(name: string): string {
  return Buffer.from(name.padEnd(28, ".").slice(0, 28), "utf8").toString("hex");
}

/** Écrit les tests de comparaison d'un scénario. Lève une exception si la référence ne répond pas ce que le scénario annonce. */
export function aikenDifferential(m: PivotModule, sc: DiffScenario, opts: AikenOptions = {}): DiffResult {
  const project = generateAiken(m, opts);
  const names = aikenNames(m);
  const self = `0x${SCRIPT}`;
  const vm = new PivotVM(m, { self });
  const addr = (n: string) => `0x${accountHash(n)}`;
  for (const [n, amount] of Object.entries(sc.accounts)) vm.fund(addr(n), BigInt(amount));

  // clés dérivées : celles de la référence (SHA-256) ne sont pas celles du code Aiken (blake2b) ; on garde leur recette
  const keys = new Map<string, string>();
  const key0 = vm.key.bind(vm);
  const keyAddr0 = vm.keyAddress.bind(vm);
  vm.key = (fn, args) => {
    const k = key0(fn, args);
    const def = m.keyFns.find((x) => x.name === fn)!;
    keys.set(k, `${names.keyFn(fn)}(${args.map((a, i) => lit(def.params[i].type, a)).join(", ")})`);
    return k;
  };
  vm.keyAddress = (key) => {
    const a = keyAddr0(key);
    keys.set(a, `builtin.blake2b_224(${lit({ k: "bytes32" }, key)})`);
    return a;
  };

  const hexLit = (h: string) => `#"${h.replace(/^0x/, "").toLowerCase()}"`;
  /** Valeur de la référence → littéral Aiken, guidé par le type pivot. */
  function lit(t: Type, v: Value): string {
    switch (t.k) {
      case "uint":
      case "int":
        return String(v);
      case "bool":
        return v === true ? "True" : "False";
      case "address":
        if (typeof v === "string" && keys.has(v)) return keys.get(v)!;
        return v === "0x0" ? '#""' : hexLit(String(v));
      case "bytes32":
      case "fbytes":
      case "bytes":
        if (typeof v === "string" && keys.has(v)) return keys.get(v)!;
        return hexLit(String(v));
      case "string":
        return `#"${Buffer.from(String(v), "utf8").toString("hex")}"`;
      case "array":
        if (t.of.k === "uint" && t.of.bits <= 8) return `#"${(v as Value[]).map((x) => Number(x).toString(16).padStart(2, "0")).join("")}"`;
        return `[${(v as Value[]).map((x) => lit(t.of, x)).join(", ")}]`;
      case "named": {
        const d = m.types.find((x) => x.name === t.name);
        if (!d) throw new Error(`type ${t.name} inconnu`);
        if (d.kind === "enum") return names.variant(d.name, String(v));
        const fields = d.fields ?? [];
        if (!fields.length) return names.type(d.name);
        return `${names.type(d.name)} { ${fields.map((f) => `${names.field(f.name)}: ${lit(f.type, (v as Record<string, Value>)[f.name])}`).join(", ")} }`;
      }
      case "opaque":
        throw new Error("type non traduit");
    }
  }
  const stateLit = (snap: ReturnType<PivotVM["snapshot"]>): string => {
    if (!m.state.length) return "State";
    const fields = m.state.map((s) => {
      if (s.layout === "value") return `${names.field(s.name)}: ${lit(s.value, snap[s.name] as Value)}`;
      const keyType: Type = s.layout === "map" ? s.key! : { k: "bytes32" };
      return `${names.field(s.name)}: [${(snap[s.name] as [Value, Value][]).map(([k, v]) => `Pair(${lit(keyType, k)}, ${lit(s.value, v)})`).join(", ")}]`;
    });
    return `State { ${fields.join(", ")} }`;
  };
  /** Argument de scénario → valeur de la référence ("@nom" → adresse). */
  const arg = (a: unknown): unknown => (a === "@0" ? "0x0" : typeof a === "string" && a.startsWith("@") ? addr(a.slice(1)) : Array.isArray(a) ? a.map(arg) : a !== null && typeof a === "object" ? Object.fromEntries(Object.entries(a).map(([k, x]) => [k, arg(x)])) : a);

  const o: string[] = [];
  o.push("", "// ───────────────────────────── comparaison avec la machine de référence (ajouté par test/aiken-diff.ts)", "");
  o.push(`const t_script: ByteArray = #"${SCRIPT}"`, "", 'const t_seed: OutputReference = OutputReference { transaction_id: #"5eed", output_index: 0 }', "", 'const t_ref: OutputReference = OutputReference { transaction_id: #"0001", output_index: 0 }', "");
  o.push("fn t_value(lovelace: Int) -> Value {", "  assets.from_lovelace(lovelace) |> assets.add(t_script, state_token, 1)", "}", "");
  o.push("fn t_state_out(value: Value, st: State) -> Output {", "  Output { address: address.from_script(t_script), value, datum: InlineDatum(st), reference_script: None }", "}", "");
  o.push("fn t_pay(to: ByteArray, lovelace: Int) -> Output {", "  Output { address: address.from_verification_key(to), value: assets.from_lovelace(lovelace), datum: transaction.NoDatum, reference_script: None }", "}", "");
  o.push("fn t_tx(before: State, held: Value, outputs: List<Output>, signers: List<ByteArray>, at: Int) -> Transaction {", "  Transaction {", "    ..transaction.placeholder,", "    inputs: [transaction.Input { output_reference: t_ref, output: t_state_out(held, before) }],", "    outputs: outputs,", "    extra_signatories: signers,", "    validity_range: interval.between(at * 1000, at * 1000 + 60000),", "  }", "}", "");
  o.push("fn t_env(before: State, call: Call, held: Int, signers: List<ByteArray>, at: Int) -> Env {", "  Env { caller: call.caller, own: t_script, attached: call.attached, held: t_value(held), tx: t_tx(before, t_value(held), [], signers, at) }", "}", "");
  o.push("/// Mêmes entrées, quel que soit leur ordre (la référence et le code produit ne rangent pas les tables pareil).", "fn t_same_pairs(a: Pairs<k, v>, b: Pairs<k, v>) -> Bool {", "  list.length(a) == list.length(b) && list.all(", "    a,", "    fn(p) {", "      let Pair(key, value) = p", "      pairs_find(b, key) == Some(value)", "    },", "  )", "}", "");
  const same = m.state.length ? m.state.map((s) => (s.layout === "value" ? `a.${names.field(s.name)} == b.${names.field(s.name)}` : `t_same_pairs(a.${names.field(s.name)}, b.${names.field(s.name)})`)) : ["True"];
  o.push("fn t_same_state(a: State, b: State) -> Bool {", m.state.length ? `  and {\n${same.map((x) => `    ${x},`).join("\n")}\n  }` : "  a == b", "}", "");

  let accepted = 0;
  let refused = 0;
  let controls = 0;
  sc.steps.forEach((step, i) => {
    const ep = m.entrypoints.find((e) => e.name === step.call);
    if (!ep) throw new Error(`point d'entrée ${step.call} inconnu`);
    const args = arg(step.args ?? {}) as Record<string, Value>;
    const before = stateLit(vm.snapshot());
    const heldBefore = vm.balanceOf(self);
    const at = step.at ?? 1000;
    vm.time = BigInt(at);
    const value = BigInt(step.value ?? 0);
    const r = vm.call(step.call, args, { caller: addr(step.from), value, signers: (step.signers ?? []).map(addr) });
    const got = r.ok ? "ok" : r.error;
    if (got !== step.expect) throw new Error(`étape ${i} (${step.call}) : la référence répond ${got}, le scénario annonçait ${step.expect}`);
    const signers = `[${[step.from, ...(step.signers ?? [])].map((n) => hexLit(addr(n))).join(", ")}]`;
    const fields = ep.params.map((p) => `${names.field(p.name)}: ${lit(p.type, vm.coerce(args[p.name], p.type))}`);
    const call = `Call { caller: ${hexLit(addr(step.from))}, attached: ${value}, action: ${names.action(ep.name)}${fields.length ? ` { ${fields.join(", ")} }` : ""} }`;
    const id = `${String(i).padStart(2, "0")}_${step.call}`;
    if (!r.ok) {
      refused++;
      o.push(`// référence : ${r.error}`, `test diff_${id}_refuse() fail {`, `  let before = ${before}`, `  let call = ${call}`, `  let (st, _) = dispatch(before, t_env(before, call, ${heldBefore}, ${signers}, ${at}), call.action)`, "  t_same_state(st, st)", "}", "");
      return;
    }
    accepted++;
    const after = stateLit(vm.snapshot());
    const heldAfter = vm.balanceOf(self);
    const owed = new Map<string, bigint>();
    for (const t of r.transfers) {
      if (t.asset !== "native") throw new Error("aiken-diff : seuls les transferts natifs sont pris en charge");
      if (t.from === self && t.to !== self) owed.set(t.to, (owed.get(t.to) ?? 0n) + t.amount);
    }
    const pays = [...owed].map(([to, amount]) => `t_pay(${hexLit(to)}, ${amount})`);
    const head = [`  let before = ${before}`, `  let call = ${call}`, `  let (st, _) = dispatch(before, t_env(before, call, ${heldBefore}, ${signers}, ${at}), call.action)`];
    const tx = (state: string, outs: string[]) => `t_tx(before, t_value(${heldBefore}), [${[`t_state_out(t_value(${heldAfter}), ${state})`, ...outs].join(", ")}], ${signers}, ${at})`;
    o.push(`test diff_${id}() {`, ...head, `  let expected = ${after}`, "  and {", "    t_same_state(st, expected),", `    ${names.validator}.spend(t_seed, Some(before), call, t_ref, ${tx("st", pays)}),`, "  }", "}", "");
    if (after !== before) {
      controls++;
      o.push(`test diff_${id}_ancien_etat_refuse() {`, ...head.slice(0, 2), `  !${names.validator}.spend(t_seed, Some(before), call, t_ref, ${tx("before", pays)})`, "}", "");
    }
    if (pays.length) {
      controls++;
      o.push(`test diff_${id}_sans_paiement_refuse() {`, ...head, `  !${names.validator}.spend(t_seed, Some(before), call, t_ref, ${tx("st", [])})`, "}", "");
    }
  });

  const file = `validators/${project.validatorName}.ak`;
  return { files: { ...project.files, [file]: project.files[file] + o.join("\n") }, tests: accepted + refused + controls, accepted, refused, controls };
}

/** Écrit le projet et lance `aiken check` ; rend le résumé (total, réussis, échoués) et le détail des échecs. */
export function aikenCheck(dir: string, files: Record<string, string>): { total: number; passed: number; failed: number; detail: string } {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  let out = "";
  let err = "";
  try {
    out = execFileSync(process.env.PIVOT_AIKEN_BIN ?? "aiken", ["check"], { cwd: dir, stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 28, env: { ...process.env, NO_COLOR: "1" } }).toString();
  } catch (e) {
    const x = e as { stdout?: Buffer; stderr?: Buffer };
    out = String(x.stdout ?? "");
    err = String(x.stderr ?? "");
  }
  try {
    const j = JSON.parse(out) as { summary: { total: number; passed: number; failed: number }; modules?: { tests?: { title: string; status: string }[] }[] };
    const bad = (j.modules ?? []).flatMap((mo) => (mo.tests ?? []).filter((t) => t.status !== "pass").map((t) => t.title));
    return { ...j.summary, detail: bad.join(", ") };
  } catch {
    return { total: 0, passed: 0, failed: -1, detail: `${err}\n${out}`.replace(/\x1b\[[0-9;]*m/g, "").slice(-4000) };
  }
}
