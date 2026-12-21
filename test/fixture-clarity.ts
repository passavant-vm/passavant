// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Module pivot écrit à la main pour le générateur Clarity : ce que test/fixture-petit.ts ne couvre
// pas et que ce générateur écrit — virement de STX depuis le contrat (vers l'appelant, vers un
// tiers, vers lui-même, montant nul, solde insuffisant), variable locale réaffectée dans une
// branche, `let` d'une branche qui masque une variable d'avant, entiers signés (division tronquée
// vers zéro, reste du signe du dividende, bornes), `&&` qui s'arrête, décalages, conversion,
// puissance. La trace attendue est celle de la machine de référence (src/vm.ts).
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import type { Scenario } from "../src/scenario.ts";

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const u128: Type = { k: "uint", bits: 128 };
const i64: Type = { k: "int", bits: 64 };
const bool: Type = { k: "bool" };
const address: Type = { k: "address" };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const ret = (value: Expr): Stmt => ({ k: "return", value });
const pay = (to: Extract<Stmt, { k: "transfer" }>["to"]): Stmt => ({ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to, amount: v("a") });
const two = (type: Type) => [{ name: "a", type }, { name: "b", type }];

export function divers(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "divers",
    source: { chain: "pivot", license: "MIT" },
    types: [],
    keyFns: [],
    events: [],
    consts: [],
    notes: [],
    warnings: [],
    state: [{ name: "verses", layout: "value", value: u64 }],
    errors: [{ name: "Rien" }, { name: "Trop" }],
    entrypoints: [
      { name: "payer", params: [{ name: "a", type: u128 }], body: [pay({ k: "address", expr: { k: "caller" } }), { k: "assign", target: { k: "stateVal", state: "verses" }, op: "+", value: n(1) }] },
      { name: "payer_a", params: [{ name: "qui", type: address }, { name: "a", type: u128 }], body: [{ k: "require", cond: bin("<", v("a"), n(1000, u128)), error: "Trop" }, pay({ k: "address", expr: v("qui") })] },
      { name: "garder", params: [{ name: "a", type: u128 }], body: [pay({ k: "contract" })] },
      { name: "versements", view: true, params: [], returns: u64, body: [ret({ k: "stateVal", state: "verses" })] },
      {
        name: "cumul",
        view: true,
        params: [{ name: "n", type: u64 }],
        returns: u64,
        body: [
          { k: "require", cond: bin("!=", v("n"), n(0)), error: "Rien" },
          { k: "let", name: "acc", init: v("n") },
          { k: "if", cond: bin(">", v("n"), n(10)), then: [{ k: "assign", target: v("acc"), op: "*", value: n(2) }, { k: "let", name: "tmp", init: bin("+", v("acc"), n(1)) }, { k: "assign", target: v("acc"), value: v("tmp") }], else: [{ k: "if", cond: bin("==", v("n"), n(3)), then: [ret(n(333))] }] },
          { k: "let", name: "tmp", init: n(7) },
          ret(bin("+", v("acc"), v("tmp"))),
        ],
      },
      // le `let x` de la branche masque celui d'avant, puis disparaît
      { name: "masque", view: true, params: [{ name: "c", type: bool }], returns: u64, body: [{ k: "let", name: "x", init: n(1) }, { k: "if", cond: v("c"), then: [{ k: "let", name: "x", init: n(100) }, { k: "assign", target: v("x"), op: "+", value: n(1) }] }, ret(v("x"))] },
      { name: "div_signee", view: true, params: two(i64), returns: i64, body: [ret(bin("/", v("a"), v("b")))] },
      { name: "reste_signe", view: true, params: two(i64), returns: i64, body: [ret(bin("%", v("a"), v("b")))] },
      { name: "moins", view: true, params: two(i64), returns: i64, body: [ret(bin("-", v("a"), v("b")))] },
      { name: "oppose", view: true, params: [{ name: "a", type: i64 }], returns: i64, body: [ret({ k: "un", op: "-", e: v("a") })] },
      { name: "negatif", view: true, params: [{ name: "a", type: i64 }], returns: bool, body: [ret(bin("<", v("a"), n(0, i64)))] },
      { name: "court", view: true, params: two(u64), returns: bool, body: [ret(bin("&&", bin("!=", v("b"), n(0)), bin(">", bin("/", v("a"), v("b")), n(1))))] },
      { name: "gauche", view: true, params: two(u8), returns: u8, body: [ret(bin("<<", v("a"), v("b")))] },
      { name: "droite", view: true, params: two(u8), returns: u8, body: [ret(bin(">>", v("a"), v("b")))] },
      { name: "reduit", view: true, params: [{ name: "a", type: u64 }], returns: u8, body: [ret({ k: "cast", to: u8, e: v("a") })] },
      { name: "puissance", view: true, params: two(u64), returns: u64, body: [ret(bin("**", v("a"), v("b")))] },
      { name: "melange", view: true, params: two(u64), returns: u64, body: [ret(bin("|", bin("^", v("a"), v("b")), bin("&", v("a"), n(1))))] },
      { name: "choix", view: true, params: two(u64), returns: u64, body: [ret({ k: "cond", c: bin(">", v("a"), v("b")), t: bin("-", v("a"), v("b")), f: n(0) })] },
    ],
  };
}

const MIN64 = (-(1n << 63n)).toString();
const MAX64 = ((1n << 63n) - 1n).toString();

export const diversScenario: Scenario = {
  name: "Clarity : virements du contrat, variables locales, entiers signés, bits",
  accounts: { alice: 5, bob: 0, contract: 100 },
  steps: [
    { call: "payer", from: "alice", args: { a: 30 } },
    { call: "payer", from: "bob", args: { a: 0 } },
    { call: "payer", from: "bob", args: { a: 71 } },
    { call: "payer_a", from: "bob", args: { qui: "@alice", a: 20 } },
    { call: "payer_a", from: "bob", args: { qui: "@contract", a: 20 } },
    { call: "payer_a", from: "bob", args: { qui: "@contract", a: 51 } },
    { call: "payer_a", from: "bob", args: { qui: "@alice", a: 5000 } },
    { call: "garder", from: "alice", args: { a: 50 } },
    { call: "garder", from: "alice", args: { a: 51 } },
    { call: "versements", from: "alice" },
    { read: "verses" },
    { call: "cumul", from: "alice", args: { n: 0 } },
    { call: "cumul", from: "alice", args: { n: 3 } },
    { call: "cumul", from: "alice", args: { n: 4 } },
    { call: "cumul", from: "alice", args: { n: 20 } },
    { call: "masque", from: "alice", args: { c: true } },
    { call: "masque", from: "alice", args: { c: false } },
    { call: "div_signee", from: "alice", args: { a: -7, b: 2 } },
    { call: "div_signee", from: "alice", args: { a: 7, b: -2 } },
    { call: "div_signee", from: "alice", args: { a: MIN64, b: -1 } },
    { call: "div_signee", from: "alice", args: { a: 1, b: 0 } },
    { call: "reste_signe", from: "alice", args: { a: -7, b: 2 } },
    { call: "reste_signe", from: "alice", args: { a: 7, b: -2 } },
    { call: "moins", from: "alice", args: { a: MIN64, b: 1 } },
    { call: "moins", from: "alice", args: { a: -5, b: -6 } },
    { call: "oppose", from: "alice", args: { a: MIN64 } },
    { call: "oppose", from: "alice", args: { a: MAX64 } },
    { call: "negatif", from: "alice", args: { a: -1 } },
    { call: "court", from: "alice", args: { a: 9, b: 0 } },
    { call: "court", from: "alice", args: { a: 9, b: 4 } },
    { call: "gauche", from: "alice", args: { a: 255, b: 4 } },
    { call: "gauche", from: "alice", args: { a: 1, b: 200 } },
    { call: "droite", from: "alice", args: { a: 255, b: 4 } },
    { call: "droite", from: "alice", args: { a: 255, b: 130 } },
    { call: "reduit", from: "alice", args: { a: 1000 } },
    { call: "puissance", from: "alice", args: { a: 2, b: 63 } },
    { call: "puissance", from: "alice", args: { a: 2, b: 64 } },
    { call: "puissance", from: "alice", args: { a: 1, b: "18446744073709551615" } },
    { call: "puissance", from: "alice", args: { a: 0, b: 0 } },
    { call: "melange", from: "alice", args: { a: 12, b: 10 } },
    { call: "choix", from: "alice", args: { a: 9, b: 4 } },
    { call: "choix", from: "alice", args: { a: 4, b: 9 } },
  ],
};
