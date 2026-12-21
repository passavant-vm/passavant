// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Module pivot écrit à la main pour ce que les exemples réels n'exercent pas aux bornes : conversions
// explicites qui replient (largeurs sans type Rust, signé ↔ non signé, 256 bits ↔ natif), index de
// 256 bits, décalages signés, opérations bit à bit et division signée sur les types natifs.
// Partagé par test/gen-cosmwasm.test.ts et test/gen-soroban.test.ts ; chaque réponse est comparée à
// celle de la machine de référence.
import { PIVOT_VERSION, type Expr, type PivotModule, type Type } from "../src/ir.ts";
import type { Scenario, Step } from "../src/scenario.ts";

const int = (bits: number): Type => ({ k: "int", bits });
const uint = (bits: number): Type => ({ k: "uint", bits });
const v = (name: string): Expr => ({ k: "var", name });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
type Ep = PivotModule["entrypoints"][number];
const conv = (name: string, from: Type, to: Type): Ep => ({ name, params: [{ name: "a", type: from }], returns: to, body: [{ k: "return", value: { k: "cast", to, e: v("a") } }] });
const op2 = (name: string, op: Extract<Expr, { k: "bin" }>["op"], t: Type, r: Type = t): Ep => ({ name, params: [{ name: "a", type: t }, { name: "b", type: r }], returns: t, body: [{ k: "return", value: bin(op, v("a"), v("b")) }] });
const pick = (name: string, index: Type): Ep => ({ name, params: [{ name: "xs", type: { k: "array", of: uint(64) } }, { name: "i", type: index }], returns: uint(64), body: [{ k: "return", value: { k: "index", of: v("xs"), index: v("i") } }] });

export function wrapping(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "wrapping",
    source: { chain: "pivot", license: "MIT" },
    types: [],
    state: [],
    keyFns: [],
    events: [],
    errors: [],
    consts: [],
    notes: [],
    warnings: [],
    entrypoints: [
      // conversions : repli en complément à deux à la largeur d'arrivée
      conv("to_i24", int(256), int(24)),
      conv("to_u120", int(256), uint(120)),
      conv("to_u200", int(256), uint(200)),
      conv("cut_u200", uint(256), uint(200)),
      conv("i64_to_u256", int(64), uint(256)),
      conv("i64_to_u200", int(64), uint(200)),
      conv("i128_to_i256", int(128), int(256)),
      conv("u128_to_i256", uint(128), int(256)),
      conv("u256_to_i64", uint(256), int(64)),
      conv("u256_to_u64", uint(256), uint(64)),
      conv("i128_to_u64", int(128), uint(64)),
      // index de 256 bits, signé ou non
      pick("pick", uint(256)),
      pick("pick_signed", int(256)),
      // types natifs signés : décalages, bit à bit, division et reste
      op2("shl64", "<<", int(64), uint(8)),
      op2("shr64", ">>", int(64), uint(8)),
      op2("and128", "&", int(128)),
      op2("xor64", "^", int(64)),
      op2("div64", "/", int(64)),
      op2("rem64", "%", int(64)),
      op2("div128", "/", int(128)),
      op2("rem128", "%", int(128)),
      // 256 bits non signés : décalages, bit à bit, complément
      op2("shl256", "<<", uint(256), uint(8)),
      op2("shr256", ">>", uint(256), uint(8)),
      op2("or256", "|", uint(256)),
      { name: "not256", params: [{ name: "a", type: uint(256) }], returns: uint(256), body: [{ k: "return", value: { k: "un", op: "~", e: v("a") } }] },
      { name: "neg128", params: [{ name: "a", type: int(128) }], returns: int(128), body: [{ k: "return", value: { k: "un", op: "-", e: v("a") } }] },
    ],
  };
}

const call = (name: string, args: Record<string, unknown>): Step => ({ call: name, from: "alice", args: args as never });
const MIN256 = (-(1n << 255n)).toString();
const MAX_U256 = ((1n << 256n) - 1n).toString();
const MIN64 = (-(1n << 63n)).toString();
const MIN128 = (-(1n << 127n)).toString();

export const wrappingScenario: Scenario = {
  name: "conversions qui replient, index et opérations aux bornes",
  accounts: { alice: 0 },
  steps: [
    call("to_i24", { a: 8388607 }),
    call("to_i24", { a: 8388608 }),
    call("to_i24", { a: -8388609 }),
    call("to_i24", { a: MIN256 }),
    call("to_i24", { a: -1 }),
    call("to_u120", { a: -1 }),
    call("to_u120", { a: (1n << 120n).toString() }),
    call("to_u120", { a: 77 }),
    call("to_u200", { a: -2 }),
    call("to_u200", { a: MIN256 }),
    call("cut_u200", { a: MAX_U256 }),
    call("cut_u200", { a: ((1n << 200n) + 5n).toString() }),
    call("i64_to_u256", { a: -1 }),
    call("i64_to_u256", { a: MIN64 }),
    call("i64_to_u256", { a: 9 }),
    call("i64_to_u200", { a: -1 }),
    call("i128_to_i256", { a: MIN128 }),
    call("u128_to_i256", { a: ((1n << 128n) - 1n).toString() }),
    call("u256_to_i64", { a: MAX_U256 }),
    call("u256_to_i64", { a: (1n << 63n).toString() }),
    call("u256_to_u64", { a: ((1n << 64n) + 3n).toString() }),
    call("i128_to_u64", { a: -1 }),
    call("pick", { xs: [10, 20, 30], i: 2 }),
    call("pick", { xs: [10, 20, 30], i: 3 }),
    call("pick", { xs: [10, 20, 30], i: (1n << 200n).toString() }),
    call("pick_signed", { xs: [10, 20, 30], i: 0 }),
    call("pick_signed", { xs: [10, 20, 30], i: -1 }),
    call("pick_signed", { xs: [10, 20, 30], i: MIN256 }),
    call("shl64", { a: 1, b: 63 }),
    call("shl64", { a: 3, b: 63 }),
    call("shl64", { a: -1, b: 64 }),
    call("shl64", { a: 5, b: 200 }),
    call("shr64", { a: MIN64, b: 63 }),
    call("shr64", { a: -5, b: 1 }),
    call("shr64", { a: -5, b: 64 }),
    call("shr64", { a: 5, b: 200 }),
    call("and128", { a: -1, b: 255 }),
    call("and128", { a: MIN128, b: -1 }),
    call("xor64", { a: -1, b: 1 }),
    call("div64", { a: -7, b: 2 }),
    call("div64", { a: MIN64, b: -1 }),
    call("div64", { a: 1, b: 0 }),
    call("rem64", { a: -7, b: 2 }),
    call("rem64", { a: 7, b: -2 }),
    call("rem64", { a: MIN64, b: -1 }),
    call("rem64", { a: 1, b: 0 }),
    call("div128", { a: MIN128, b: -1 }),
    call("div128", { a: -9, b: 2 }),
    call("rem128", { a: MIN128, b: -1 }),
    call("rem128", { a: -9, b: 2 }),
    call("shl256", { a: 1, b: 255 }),
    call("shl256", { a: 3, b: 255 }),
    call("shr256", { a: MAX_U256, b: 255 }),
    call("or256", { a: (1n << 255n).toString(), b: 1 }),
    call("not256", { a: 0 }),
    call("not256", { a: MAX_U256 }),
    call("neg128", { a: MIN128 }),
    call("neg128", { a: 5 }),
  ],
};

export default (): { m: PivotModule; sc: Scenario } => ({ m: wrapping(), sc: wrappingScenario });
