// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Module pivot écrit à la main pour le générateur Soroban : une forme de chaque sorte (largeurs
// d'entiers sans type Rust, U256, conversions, décalages, puissances, listes, octets, enum, map de
// structs, constantes, transferts de jeton depuis un tiers, boucle). Sert à vérifier que tout ce
// que le générateur sait écrire compile, et se comporte comme la machine de référence.
import { PIVOT_VERSION, type Expr, type PivotModule, type Type } from "../../src/ir.ts";

const u = (bits: number): Type => ({ k: "uint", bits });
const i = (bits: number): Type => ({ k: "int", bits });
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u(256)): Expr => ({ k: "lit", type, value: String(value) });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const ADDR: Type = { k: "address" };

export function shapes(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "shapes",
    source: { chain: "pivot", license: "MIT" },
    types: [
      { kind: "enum", name: "Phase", variants: ["Idle", "Open", "Closed"] },
      { kind: "struct", name: "Slot", fields: [{ name: "owner", type: ADDR }, { name: "level", type: u(8) }, { name: "phase", type: { k: "named", name: "Phase" } }, { name: "tag", type: { k: "fbytes", len: 4 } }, { name: "memo", type: { k: "string" } }] },
    ],
    state: [
      { name: "small", layout: "value", value: u(8) },
      { name: "wide", layout: "value", value: u(256) },
      { name: "odd", layout: "value", value: u(160) },
      { name: "signed", layout: "value", value: i(64) },
      { name: "phase", layout: "value", value: { k: "named", name: "Phase" } },
      { name: "slots", layout: "map", key: ADDR, value: { k: "named", name: "Slot" } },
      { name: "credit", layout: "map", key: ADDR, value: u(128) },
      { name: "items", layout: "value", value: { k: "array", of: u(64) } },
      { name: "blob", layout: "value", value: { k: "bytes" } },
    ],
    keyFns: [],
    events: [{ name: "Moved", fields: [{ name: "who", type: ADDR }, { name: "small", type: u(8) }, { name: "wide", type: u(256) }, { name: "phase", type: { k: "named", name: "Phase" } }] }, { name: "Ping", fields: [] }, { name: "One", fields: [{ name: "x", type: i(64) }] }],
    errors: [{ name: "TooMuch", code: 7 }, { name: "Closed", code: 8 }],
    consts: [{ name: "CAP", type: u(256), value: n("340282366920938463463374607431768211456") }, { name: "STEP", type: u(8), value: n(3, u(8)) }],
    notes: [],
    warnings: [],
    entrypoints: [
      {
        // uint8 rangé dans un u32 : la borne de 8 bits reste vérifiée ; U256 ; uint160 ; i64
        name: "bump",
        params: [{ name: "by", type: u(8) }, { name: "big", type: u(256) }, { name: "delta", type: i(64) }],
        returns: u(8),
        body: [
          { k: "assign", target: { k: "stateVal", state: "small" }, op: "+", value: v("by") },
          { k: "assign", target: { k: "stateVal", state: "small" }, value: bin("*", { k: "stateVal", state: "small" }, { k: "const", name: "STEP" }) },
          { k: "assign", target: { k: "stateVal", state: "wide" }, value: bin("+", bin("*", { k: "stateVal", state: "wide" }, n(2)), v("big")) },
          { k: "require", cond: bin("<=", { k: "stateVal", state: "wide" }, { k: "const", name: "CAP" }), error: "TooMuch" },
          { k: "assign", target: { k: "stateVal", state: "odd" }, op: "+", value: { k: "cast", to: u(160), e: v("by") } },
          { k: "assign", target: { k: "stateVal", state: "signed" }, value: bin("-", { k: "stateVal", state: "signed" }, v("delta")) },
          { k: "assign", target: { k: "stateVal", state: "signed" }, value: { k: "un", op: "-", e: { k: "stateVal", state: "signed" } } },
          { k: "emit", event: "Moved", args: [{ k: "caller" }, { k: "stateVal", state: "small" }, { k: "stateVal", state: "wide" }, { k: "stateVal", state: "phase" }] },
          { k: "emit", event: "One", args: [{ k: "stateVal", state: "signed" }] },
          { k: "emit", event: "Ping", args: [] },
          { k: "return", value: { k: "stateVal", state: "small" } },
        ],
      },
      {
        // division, reste, puissance, décalages, min/max, condition, conversions qui replient
        name: "math",
        view: true,
        params: [{ name: "a", type: u(64) }, { name: "b", type: u(64) }, { name: "w", type: u(256) }],
        returns: u(64),
        body: [
          { k: "let", name: "q", init: bin("/", v("a"), v("b")) },
          { k: "let", name: "r", init: bin("%", v("a"), v("b")) },
          { k: "let", name: "p", init: bin("**", v("b"), n(3, u(8))) },
          { k: "let", name: "s", init: bin(">>", bin("<<", v("a"), n(4, u(8))), v("b")) },
          { k: "let", name: "lo", type: u(8), init: { k: "cast", to: u(8), e: v("w") } },
          { k: "let", name: "w2", type: u(256), init: bin("/", v("w"), { k: "cast", to: u(256), e: v("b") }) },
          { k: "let", name: "low64", type: u(64), init: { k: "cast", to: u(64), e: v("w2") } },
          { k: "let", name: "m", init: { k: "call", fn: "min", args: [{ k: "call", fn: "max", args: [v("q"), v("r")] }, v("p")] } },
          { k: "let", name: "neg", type: i(64), init: { k: "cast", to: i(64), e: v("a") } },
          { k: "return", value: { k: "cond", c: bin("&&", bin(">", v("s"), n(0)), bin("!=", v("neg"), n(0, i(64)))), t: bin("+", bin("+", v("m"), { k: "cast", to: u(64), e: v("lo") }), v("low64")), f: bin("&", bin("|", v("q"), v("r")), bin("^", v("p"), n(1))) } },
        ],
      },
      {
        // map de structs, enum, octets fixes, texte, listes et octets : lecture d'un élément, longueur
        name: "claim",
        params: [{ name: "level", type: u(8) }, { name: "tag", type: { k: "fbytes", len: 4 } }, { name: "memo", type: { k: "string" } }, { name: "list", type: { k: "array", of: u(64) } }, { name: "raw", type: { k: "bytes" } }, { name: "at", type: u(32) }],
        returns: u(64),
        body: [
          { k: "require", cond: bin("!=", { k: "stateVal", state: "phase" }, { k: "lit", type: { k: "named", name: "Phase" }, value: "Closed" }), error: "Closed" },
          { k: "assign", target: { k: "mapGet", state: "slots", key: { k: "caller" } }, value: { k: "struct", name: "Slot", fields: [{ name: "owner", value: { k: "caller" } }, { name: "level", value: v("level") }, { name: "tag", value: v("tag") }, { name: "memo", value: v("memo") }] } },
          { k: "assign", target: { k: "field", of: { k: "mapGet", state: "slots", key: { k: "caller" } }, name: "phase" }, value: { k: "lit", type: { k: "named", name: "Phase" }, value: "Open" } },
          { k: "assign", target: { k: "field", of: { k: "mapGet", state: "slots", key: { k: "caller" } }, name: "level" }, op: "+", value: n(1, u(8)) },
          { k: "assign", target: { k: "stateVal", state: "phase" }, value: { k: "lit", type: { k: "named", name: "Phase" }, value: "Open" } },
          { k: "assign", target: { k: "stateVal", state: "items" }, value: v("list") },
          { k: "assign", target: { k: "stateVal", state: "blob" }, value: v("raw") },
          { k: "let", name: "first", init: { k: "index", of: v("list"), index: v("at") } },
          { k: "let", name: "byte", init: { k: "index", of: v("raw"), index: n(0, u(32)) } },
          { k: "let", name: "t0", init: { k: "index", of: v("tag"), index: n(3, u(32)) } },
          { k: "return", value: bin("+", bin("+", v("first"), { k: "cast", to: u(64), e: bin("+", v("byte"), v("t0")) }), bin("+", { k: "call", fn: "len", args: [v("list")] }, { k: "call", fn: "len", args: [v("memo")] })) },
        ],
      },
      {
        // jeton : l'appelant verse ; le contrat reverse à un tiers ; un tiers ne peut pas être débité ; boucle
        name: "fund",
        params: [{ name: "token", type: ADDR }, { name: "from", type: ADDR }, { name: "to", type: ADDR }, { name: "amount", type: u(128) }, { name: "turns", type: u(32) }],
        returns: u(128),
        body: [
          { k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("from") }, to: { k: "contract" }, amount: v("amount") },
          { k: "let", name: "k", type: u(32), init: n(0, u(32)) },
          { k: "while", cond: bin("<", v("k"), v("turns")), body: [{ k: "assign", target: { k: "mapGet", state: "credit", key: v("to") }, op: "+", value: v("amount"), checked: { error: "TooMuch" } }, { k: "assign", target: v("k"), op: "+", value: n(1, u(32)) }] },
          { k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "contract" }, to: { k: "address", expr: v("to") }, amount: bin("/", v("amount"), n(2)) },
          { k: "return", value: { k: "call", fn: "balance", args: [v("to")], asset: { kind: "fungible", token: v("token") } } },
        ],
      },
    ],
  };
}
