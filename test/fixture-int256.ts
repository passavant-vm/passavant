// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Module pivot écrit à la main pour les entiers signés de 256 bits (ceux que 14-ton-reader tire des
// entiers de la TVM) : arithmétique vérifiée, division tronquée vers zéro, reste du signe du
// dividende, puissance, décalages, conversions en complément à deux, ordre signé, état et événement.
// Partagé par test/gen-near.test.ts (type `I256` généré) et réutilisable par les autres générateurs.
import { PIVOT_VERSION, type Expr, type PivotModule, type Type } from "../src/ir.ts";
import type { Scenario, Step } from "../src/scenario.ts";

const i256: Type = { k: "int", bits: 256 };
const u256: Type = { k: "uint", bits: 256 };
const u8: Type = { k: "uint", bits: 8 };
const i64: Type = { k: "int", bits: 64 };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = i256): Expr => ({ k: "lit", type, value: String(value) });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const cast = (to: Type, e: Expr): Expr => ({ k: "cast", to, e });
const acc: Expr = { k: "stateVal", state: "acc" };
const ab = [{ name: "a", type: i256 }, { name: "b", type: i256 }];
const op2 = (name: string, op: Extract<Expr, { k: "bin" }>["op"]): PivotModule["entrypoints"][number] => ({ name, params: ab, returns: i256, body: [{ k: "return", value: bin(op, v("a"), v("b")) }] });

export const MIN256 = (-(1n << 255n)).toString();
export const MAX256 = ((1n << 255n) - 1n).toString();

export function signed256(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "signed256",
    source: { chain: "pivot", license: "MIT" },
    types: [{ kind: "struct", name: "Pair", fields: [{ name: "lo", type: i256 }, { name: "hi", type: i256 }] }],
    state: [
      { name: "acc", layout: "value", value: i256 },
      { name: "seen", layout: "map", key: i256, value: i256 },
      { name: "pair", layout: "value", value: { k: "named", name: "Pair" } },
    ],
    keyFns: [],
    events: [{ name: "Moved", fields: [{ name: "by", type: i256 }, { name: "now", type: i256 }] }],
    errors: [{ name: "Negative" }, { name: "Capped" }],
    consts: [{ name: "FLOOR", type: i256, value: n("-1000000000000000000000000000000000000000000") }],
    notes: [],
    warnings: [],
    entrypoints: [
      op2("add", "+"),
      op2("sub", "-"),
      op2("mul", "*"),
      op2("div", "/"),
      op2("rem", "%"),
      op2("and", "&"),
      op2("or", "|"),
      op2("xor", "^"),
      { name: "pow", params: [{ name: "a", type: i256 }, { name: "e", type: u8 }], returns: i256, body: [{ k: "return", value: bin("**", v("a"), v("e")) }] },
      { name: "shl", params: [{ name: "a", type: i256 }, { name: "s", type: u8 }], returns: i256, body: [{ k: "return", value: bin("<<", v("a"), v("s")) }] },
      { name: "shr", params: [{ name: "a", type: i256 }, { name: "s", type: u8 }], returns: i256, body: [{ k: "return", value: bin(">>", v("a"), v("s")) }] },
      { name: "neg", params: [{ name: "a", type: i256 }], returns: i256, body: [{ k: "return", value: { k: "un", op: "-", e: v("a") } }] },
      { name: "inv", params: [{ name: "a", type: i256 }], returns: i256, body: [{ k: "return", value: { k: "un", op: "~", e: v("a") } }] },
      { name: "less", params: ab, returns: { k: "bool" }, body: [{ k: "return", value: bin("&&", bin("<", v("a"), v("b")), bin("!=", v("a"), n(0))) }] },
      { name: "lowest", params: ab, returns: i256, body: [{ k: "return", value: { k: "call", fn: "min", args: [{ k: "call", fn: "max", args: [v("a"), { k: "const", name: "FLOOR" }] }, v("b")] } }] },
      // conversions : repli en complément à deux dans les deux sens, extension du signe
      { name: "to_u256", params: [{ name: "a", type: i256 }], returns: u256, body: [{ k: "return", value: cast(u256, v("a")) }] },
      { name: "from_u256", params: [{ name: "a", type: u256 }], returns: i256, body: [{ k: "return", value: cast(i256, v("a")) }] },
      { name: "to_i64", params: [{ name: "a", type: i256 }], returns: i64, body: [{ k: "return", value: cast(i64, v("a")) }] },
      { name: "from_i64", params: [{ name: "a", type: i64 }], returns: i256, body: [{ k: "return", value: bin("*", cast(i256, v("a")), n(3)) }] },
      { name: "to_u8", params: [{ name: "a", type: i256 }], returns: u8, body: [{ k: "return", value: cast(u8, v("a")) }] },
      // état, table à clé signée, struct, événement, opération composée avec erreur nommée
      {
        name: "move",
        params: [{ name: "by", type: i256 }],
        returns: i256,
        body: [
          { k: "assign", target: acc, op: "+", value: v("by"), checked: { error: "Capped" } },
          { k: "require", cond: bin(">=", acc, { k: "const", name: "FLOOR" }), error: "Negative" },
          { k: "assign", target: { k: "mapGet", state: "seen", key: v("by") }, op: "+", value: n(1) },
          { k: "if", cond: bin("<", v("by"), { k: "field", of: { k: "stateVal", state: "pair" }, name: "lo" }), then: [{ k: "assign", target: { k: "field", of: { k: "stateVal", state: "pair" }, name: "lo" }, value: v("by") }] },
          { k: "if", cond: bin(">", v("by"), { k: "field", of: { k: "stateVal", state: "pair" }, name: "hi" }), then: [{ k: "assign", target: { k: "field", of: { k: "stateVal", state: "pair" }, name: "hi" }, value: v("by") }] },
          { k: "emit", event: "Moved", args: [v("by"), acc] },
          { k: "return", value: bin("/", acc, n(2)) },
        ],
      },
    ],
  };
}

const call = (name: string, args: Record<string, string | number>): Step => ({ call: name, from: "alice", args });
export const signed256Scenario: Scenario = {
  name: "entiers signés de 256 bits",
  accounts: { alice: 0 },
  steps: [
    call("add", { a: MAX256, b: 1 }),
    call("add", { a: MAX256, b: -1 }),
    call("add", { a: MIN256, b: -1 }),
    call("add", { a: MIN256, b: MAX256 }),
    call("sub", { a: MIN256, b: 1 }),
    call("sub", { a: -5, b: MAX256 }),
    call("sub", { a: 0, b: MIN256 }),
    call("sub", { a: -1, b: MIN256 }),
    call("mul", { a: MIN256, b: -1 }),
    call("mul", { a: MIN256, b: 1 }),
    call("mul", { a: "-170141183460469231731687303715884105728", b: "170141183460469231731687303715884105728" }),
    call("mul", { a: "-170141183460469231731687303715884105728", b: "-170141183460469231731687303715884105728" }),
    call("mul", { a: "-340282366920938463463374607431768211456", b: "170141183460469231731687303715884105728" }),
    call("mul", { a: -7, b: 6 }),
    call("div", { a: -7, b: 2 }),
    call("div", { a: 7, b: -2 }),
    call("div", { a: -7, b: -2 }),
    call("div", { a: MIN256, b: -1 }),
    call("div", { a: MIN256, b: 1 }),
    call("div", { a: 1, b: 0 }),
    call("rem", { a: -7, b: 2 }),
    call("rem", { a: 7, b: -2 }),
    call("rem", { a: MIN256, b: -1 }),
    call("rem", { a: -7, b: 0 }),
    call("and", { a: -1, b: 255 }),
    call("or", { a: MIN256, b: 1 }),
    call("xor", { a: -1, b: MAX256 }),
    call("pow", { a: -2, e: 255 }),
    call("pow", { a: 2, e: 255 }),
    call("pow", { a: -1, e: 255 }),
    call("pow", { a: -3, e: 3 }),
    call("pow", { a: 7, e: 0 }),
    call("shl", { a: 1, s: 255 }),
    call("shl", { a: -1, s: 200 }),
    call("shl", { a: 3, s: 254 }),
    call("shr", { a: MIN256, s: 255 }),
    call("shr", { a: -5, s: 1 }),
    call("shr", { a: MAX256, s: 250 }),
    call("neg", { a: MIN256 }),
    call("neg", { a: MAX256 }),
    call("inv", { a: 0 }),
    call("inv", { a: MIN256 }),
    call("less", { a: MIN256, b: MAX256 }),
    call("less", { a: -1, b: -2 }),
    call("less", { a: 0, b: 5 }),
    call("lowest", { a: MIN256, b: 5 }),
    call("lowest", { a: 9, b: 5 }),
    call("to_u256", { a: -1 }),
    call("to_u256", { a: MIN256 }),
    call("from_u256", { a: ((1n << 256n) - 2n).toString() }),
    call("from_u256", { a: 12 }),
    call("to_i64", { a: "-9223372036854775809" }),
    call("to_i64", { a: -3 }),
    call("from_i64", { a: "-9223372036854775808" }),
    call("to_u8", { a: -2 }),
    call("move", { by: -40 }),
    call("move", { by: 100 }),
    call("move", { by: MAX256 }),
    call("move", { by: "-1000000000000000000000000000000000000000100" }),
    call("move", { by: -40 }),
    { read: "acc" },
    { read: "seen", key: -40 },
    { read: "pair" },
  ],
};
