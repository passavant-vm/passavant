// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Module pivot écrit à la main pour les constructions que les générateurs Anchor et Aiken
// traduisent depuis peu : sous-programmes (`icall`), boucles (`while`), cosignataires (`signed`),
// textes (`concat`, `text`). Partagé par test/gen-anchor.test.ts et test/gen-aiken-diff.test.ts.
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt } from "../src/ir.ts";
import { PivotVM } from "../src/vm.ts";
import { accountHash, type DiffScenario } from "./aiken-diff.ts";

const u64 = { k: "uint", bits: 64 } as const;
const address = { k: "address" } as const;
const bool = { k: "bool" } as const;
const text = { k: "string" } as const;
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number): Expr => ({ k: "lit", type: u64, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const call = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const at = (list: string, i: Expr): Expr => ({ k: "index", of: v(list), index: i });
const len = (list: string): Expr => ({ k: "call", fn: "len", args: [v(list)] });
const TRUE: Expr = { k: "lit", type: bool, value: "true" };
const FALSE: Expr = { k: "lit", type: bool, value: "false" };

/**
 * « Atelier » : un petit registre.
 *   fee(amount)        sous-programme sans effet, avec une sortie anticipée
 *   next_id()          sous-programme qui modifie l'état et rend une valeur
 *   credit(who, n)     sous-programme appelé comme instruction, qui en appelle un autre au milieu d'une expression
 *   check_owner(who)   sous-programme qui teste une signature, `return` dans deux `if` imbriqués
 */
export function atelier(extra: PivotModule["entrypoints"] = []): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "atelier",
    source: { chain: "pivot", license: "MIT" },
    types: [],
    state: [
      { name: "owner", layout: "value", value: address },
      { name: "counter", layout: "value", value: u64 },
      { name: "total", layout: "value", value: u64 },
      { name: "note", layout: "value", value: text },
      { name: "balances", layout: "map", key: address, value: u64 },
    ],
    keyFns: [],
    events: [],
    errors: [{ name: "AlreadyInitialized" }, { name: "ZeroAmount" }, { name: "BadInput" }, { name: "NotOwner" }],
    consts: [],
    notes: [],
    warnings: [],
    functions: [
      {
        name: "fee",
        params: [{ name: "amount", type: u64 }],
        returns: u64,
        body: [
          { k: "if", cond: bin("<", v("amount"), n(100)), then: [{ k: "return", value: n(0) }] },
          { k: "return", value: bin("/", v("amount"), n(10)) },
        ],
      },
      {
        name: "next_id",
        params: [],
        returns: u64,
        body: [
          { k: "assign", target: st("counter"), op: "+", value: n(1) },
          { k: "return", value: st("counter") },
        ],
      },
      {
        name: "credit",
        params: [{ name: "who", type: address }, { name: "amount", type: u64 }],
        body: [
          { k: "require", cond: bin(">", v("amount"), n(0)), error: "ZeroAmount" },
          { k: "assign", target: { k: "mapGet", state: "balances", key: v("who") }, op: "+", value: bin("-", v("amount"), call("fee", v("amount"))) },
          { k: "assign", target: st("total"), op: "+", value: v("amount") },
        ],
      },
      {
        name: "check_owner",
        params: [{ name: "who", type: address }],
        returns: bool,
        body: [
          { k: "if", cond: { k: "signed", who: v("who") }, then: [{ k: "if", cond: bin("==", v("who"), st("owner")), then: [{ k: "return", value: TRUE }] }] },
          { k: "return", value: FALSE },
        ],
      },
    ],
    entrypoints: [
      {
        name: "init",
        params: [],
        body: [
          { k: "require", cond: bin("==", st("owner"), { k: "lit", type: address, value: "0x0" }), error: "AlreadyInitialized" },
          { k: "assign", target: st("owner"), value: { k: "caller" } },
        ],
      },
      // le montant joint à l'appel est versé au contrat (aucun transfert explicite : il ferait double emploi)
      { name: "fund", params: [], payable: true, body: [{ k: "require", cond: bin(">", { k: "value" }, n(0)), error: "ZeroAmount" }] },
      {
        name: "deposit",
        params: [{ name: "who", type: address }, { name: "amount", type: u64 }],
        body: [
          { k: "icall", fn: "credit", args: [v("who"), v("amount")] },
          { k: "let", name: "id", type: u64, init: call("next_id") },
          { k: "assign", target: st("note"), value: { k: "call", fn: "concat", args: [{ k: "lit", type: text, value: "depot #" }, { k: "call", fn: "text", args: [v("id")] }] } },
        ],
      },
      {
        name: "sum_to",
        params: [{ name: "n", type: u64 }],
        body: [
          { k: "let", name: "i", type: u64, init: n(0) },
          { k: "let", name: "acc", type: u64, init: n(0) },
          {
            k: "while",
            cond: bin("<", v("i"), v("n")),
            body: [
              { k: "assign", target: v("i"), op: "+", value: n(1) },
              { k: "assign", target: v("acc"), op: "+", value: v("i") },
            ],
          },
          { k: "assign", target: st("total"), value: v("acc") },
        ],
      },
      {
        name: "payout",
        params: [{ name: "to", type: { k: "array", of: address } }, { name: "amounts", type: { k: "array", of: u64 } }],
        body: [
          { k: "require", cond: bin("==", len("to"), len("amounts")), error: "BadInput" },
          { k: "let", name: "i", type: u64, init: n(0) },
          {
            k: "while",
            cond: bin("<", v("i"), len("to")),
            body: [
              { k: "icall", fn: "credit", args: [at("to", v("i")), at("amounts", v("i"))] },
              { k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: at("to", v("i")) }, amount: at("amounts", v("i")) },
              { k: "assign", target: v("i"), op: "+", value: n(1) },
            ],
          },
        ],
      },
      {
        name: "admin_reset",
        params: [],
        body: [
          { k: "require", cond: call("check_owner", st("owner")), error: "NotOwner" },
          { k: "assign", target: st("total"), value: n(0) },
        ],
      },
      {
        name: "spin",
        params: [{ name: "n", type: u64 }],
        body: [
          { k: "let", name: "i", type: u64, init: n(0) },
          { k: "while", cond: bin("<", v("i"), v("n")), body: [{ k: "assign", target: v("i"), op: "+", value: n(1) }] },
        ],
      },
      ...extra,
    ],
  };
}

/** Points d'entrée que les deux générateurs doivent REFUSER : les traduire changerait l'ordre ou le nombre des appels. */
export const refused: { name: string; body: Stmt[]; why: RegExp }[] = [
  // `next_id()` n'est appelé que si x > 0 : sorti de l'expression, il le serait toujours
  { name: "lazy_call", body: [{ k: "require", cond: bin("&&", bin(">", v("x"), n(0)), bin(">", call("next_id"), n(0))), error: "BadInput" }], why: /évaluée sous condition/ },
  // `total` est lu avant l'appel, qui le modifie peut-être : sorti de l'expression, l'appel passerait devant
  { name: "middle_call", body: [{ k: "assign", target: st("total"), value: bin("+", st("counter"), call("next_id")) }], why: /au milieu d'une expression/ },
];

/** Scénario commun : chaque étape annonce la réponse de la machine de référence. */
export const atelierScenario: DiffScenario = {
  accounts: { alice: 10_000_000, bob: 1_000_000, carol: 0 },
  steps: [
    { call: "init", from: "alice", expect: "ok" },
    { call: "init", from: "bob", expect: "AlreadyInitialized" },
    { call: "fund", from: "alice", value: 5000, expect: "ok" },
    // fee(250) = 25 ; next_id() = 1 ; note = "depot #1"
    { call: "deposit", from: "alice", args: { who: "@bob", amount: 250 }, expect: "ok" },
    // fee(50) = 0 : la sortie anticipée
    { call: "deposit", from: "bob", args: { who: "@carol", amount: 50 }, expect: "ok" },
    { call: "deposit", from: "bob", args: { who: "@carol", amount: 0 }, expect: "ZeroAmount" },
    { call: "sum_to", from: "bob", args: { n: 10 }, expect: "ok" },
    // boucle de zéro tour
    { call: "sum_to", from: "bob", args: { n: 0 }, expect: "ok" },
    // boucle qui appelle un sous-programme, écrit l'état et paie à chaque tour
    { call: "payout", from: "alice", args: { to: ["@bob", "@carol", "@bob"], amounts: [1000, 500, 200] }, expect: "ok" },
    { call: "payout", from: "alice", args: { to: ["@bob"], amounts: [1000, 500] }, expect: "BadInput" },
    { call: "payout", from: "alice", args: { to: ["@bob", "@carol"], amounts: [3000, 3000] }, expect: "InsufficientBalance" },
    // cosignataires : bob appelle, alice (propriétaire) doit avoir signé
    { call: "admin_reset", from: "bob", expect: "NotOwner" },
    { call: "admin_reset", from: "bob", signers: ["carol"], expect: "NotOwner" },
    { call: "admin_reset", from: "bob", signers: ["carol", "alice"], expect: "ok" },
    { call: "sum_to", from: "bob", args: { n: 3 }, expect: "ok" },
    { call: "admin_reset", from: "alice", expect: "ok" },
    // plafond de tours de la machine de référence : 100 000 passent, le suivant échoue
    { call: "spin", from: "bob", args: { n: 100_000 }, expect: "ok" },
    { call: "spin", from: "bob", args: { n: 100_001 }, expect: "OutOfGas" },
  ],
};

/**
 * Joue un scénario sur la machine de référence et rend, appel par appel, tout ce qui s'observe :
 * réponse, état, transferts. Sert à comparer deux modules censés se comporter pareil.
 */
export function replay(m: PivotModule, sc: DiffScenario): unknown[] {
  const self = `0x${"aa".repeat(28)}`;
  const addr = (name: string) => `0x${accountHash(name)}`;
  const arg = (a: unknown): unknown => (typeof a === "string" && a.startsWith("@") ? addr(a.slice(1)) : Array.isArray(a) ? a.map(arg) : a);
  const vm = new PivotVM(m, { self });
  for (const [name, amount] of Object.entries(sc.accounts)) vm.fund(addr(name), BigInt(amount));
  return sc.steps.map((step) => {
    vm.time = BigInt(step.at ?? 1000);
    const r = vm.call(step.call, Object.fromEntries(Object.entries(step.args ?? {}).map(([k, a]) => [k, arg(a)])) as never, { caller: addr(step.from), value: BigInt(step.value ?? 0), signers: (step.signers ?? []).map(addr) });
    const seen = { call: step.call, answer: r.ok ? "ok" : r.error, state: vm.snapshot(), transfers: r.ok ? r.transfers : [], held: vm.balanceOf(self) };
    return JSON.parse(JSON.stringify(seen, (_k, x) => (typeof x === "bigint" ? `${x}n` : x)));
  });
}
