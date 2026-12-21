// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Modules et scénarios écrits pour éprouver ce que le générateur Solidity ne savait pas écrire (solc le
// refusait) : entier signé comparé ou combiné à un non signé, littéral dans un choix, enregistrement rangé
// sous une adresse ou un entier, enregistrement absent, erreur homonyme d'une autre déclaration, variable
// redéclarée. Chaque scénario passe par les valeurs limites ; test/gen-solidity.test.ts les rejoue sur la
// machine de référence et sur le contrat produit.
import type { BinOp, Expr, PivotModule, Stmt, Type } from "../src/ir.ts";
import type { Scenario, Step } from "../src/scenario.ts";
import { base } from "./corpus.ts";

const u = (bits: number): Type => ({ k: "uint", bits });
const i = (bits: number): Type => ({ k: "int", bits });
const u256 = u(256);
const i256 = i(256);
const bool: Type = { k: "bool" };
const addr: Type = { k: "address" };
const b32: Type = { k: "bytes32" };
const v = (name: string): Expr => ({ k: "var", name });
const lit = (value: string | number, type: Type = u256): Expr => ({ k: "lit", type, value: String(value) });
const bin = (op: BinOp, l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const ret = (value: Expr): Stmt => ({ k: "return", value });
const caller: Expr = { k: "caller" };

export const CMP_OPS: BinOp[] = ["==", "!=", "<", "<=", ">", ">="];
/** Les six comparaisons de `l` et `r` en un seul nombre : un bit par opérateur vrai, dans l'ordre de CMP_OPS. */
const mask = (l: Expr, r: Expr): Expr => CMP_OPS.map((op, n): Expr => ({ k: "cond", c: bin(op, l, r), t: lit(1 << n), f: lit(0) })).reduce((a, b) => bin("+", a, b));
/** Le même nombre, calculé ici sur des entiers mathématiques. */
export const maskOf = (l: bigint, r: bigint): string => String((l === r ? 1 : 0) + (l !== r ? 2 : 0) + (l < r ? 4 : 0) + (l <= r ? 8 : 0) + (l > r ? 16 : 0) + (l >= r ? 32 : 0));

export const I256_MIN = -(1n << 255n);
export const I256_MAX = (1n << 255n) - 1n;
export const U256_MAX = (1n << 256n) - 1n;
export const U64_MAX = (1n << 64n) - 1n;

/** Entiers signés et non signés mêlés, sans conversion écrite dans le pivot. */
export const mixedInts = (): PivotModule => ({
  ...base(),
  name: "mixed_ints",
  state: [],
  consts: [{ name: "MAX", type: i256, value: lit(10, i256) }],
  entrypoints: [
    { name: "u64_i256", view: true, params: [{ name: "a", type: u(64) }, { name: "b", type: i256 }], returns: u256, body: [ret(mask(v("a"), v("b")))] },
    { name: "i256_u64", view: true, params: [{ name: "b", type: i256 }, { name: "a", type: u(64) }], returns: u256, body: [ret(mask(v("b"), v("a")))] },
    { name: "u256_i256", view: true, params: [{ name: "a", type: u256 }, { name: "b", type: i256 }], returns: u256, body: [ret(mask(v("a"), v("b")))] },
    { name: "i8_u256", view: true, params: [{ name: "a", type: i(8) }, { name: "b", type: u256 }], returns: u256, body: [ret(mask(v("a"), v("b")))] },
    // le cas de Tact : un champ uint64 comparé à une constante `Int` (int256)
    { name: "under_cap", view: true, params: [{ name: "n", type: u(64) }], returns: bool, body: [ret(bin("<=", v("n"), { k: "const", name: "MAX" }))] },
    // littéraux hors des bornes du type d'en face
    { name: "lit_u8", view: true, params: [{ name: "x", type: u(8) }], returns: u256, body: [ret(bin("+", mask(v("x"), lit(300)), bin("*", lit(64), mask(v("x"), lit(-1, i256)))))] },
    { name: "lit_u256", view: true, params: [{ name: "x", type: u256 }], returns: u256, body: [ret(mask(lit(-1, i256), v("x")))] },
    { name: "lit_i8", view: true, params: [{ name: "x", type: i(8) }], returns: u256, body: [ret(bin("+", mask(v("x"), lit(200)), bin("*", lit(64), mask(v("x"), lit(-200, i256)))))] },
    { name: "lit_i256", view: true, params: [{ name: "x", type: i256 }], returns: u256, body: [ret(mask(v("x"), lit((1n << 255n).toString())))] },
    // calcul signé / non signé : le type signé contient l'opérande non signé
    { name: "shift", view: true, params: [{ name: "a", type: u(64) }, { name: "d", type: i256 }], returns: i256, body: [ret(bin("+", v("a"), v("d")))] },
    { name: "off", view: true, params: [{ name: "d", type: i256 }, { name: "a", type: u(64) }], returns: i256, body: [ret(bin("-", v("d"), v("a")))] },
    { name: "scaled", view: true, params: [{ name: "a", type: u(64) }, { name: "d", type: i256 }], returns: i256, body: [ret(bin("*", v("a"), v("d")))] },
    { name: "part", view: true, params: [{ name: "d", type: i256 }, { name: "a", type: u(64) }], returns: i256, body: [ret(bin("/", v("d"), v("a")))] },
    // littéral dans un choix dont l'autre branche est signée
    { name: "pick", view: true, params: [{ name: "c", type: bool }, { name: "d", type: i256 }], returns: i256, body: [ret({ k: "cond", c: v("c"), t: v("d"), f: lit(1000) })] },
    { name: "clamp", view: true, params: [{ name: "d", type: i256 }], returns: i256, body: [ret({ k: "call", fn: "max", args: [{ k: "call", fn: "min", args: [v("d"), lit(1000)] }, lit(-5, i256)] })] },
    // variable redéclarée : paramètre, même bloc, bloc intérieur ; `x_2` existe déjà
    {
      name: "shadow",
      view: true,
      params: [{ name: "x", type: u(64) }, { name: "c", type: bool }],
      returns: u(64),
      body: [
        { k: "let", name: "x_2", type: u(64), init: lit(7, u(64)) },
        { k: "let", name: "x", type: u(64), init: bin("+", v("x"), lit(1, u(64))) },
        { k: "let", name: "x", type: u(64), init: bin("*", v("x"), lit(2, u(64))) },
        { k: "if", cond: v("c"), then: [{ k: "let", name: "x", type: u(64), init: lit(0, u(64)) }, { k: "assign", target: v("x"), value: bin("+", v("x"), v("x_2")) }, { k: "require", cond: bin("==", v("x"), lit(7, u(64))), error: "TooHigh" }] },
        ret(bin("+", v("x"), v("x_2"))),
      ],
    },
    // sans type qui donne le résultat de la référence : bloqués
    { name: "no_add", view: true, params: [{ name: "a", type: u256 }, { name: "d", type: i(64) }], returns: u256, body: [ret(bin("+", v("a"), v("d")))] },
    { name: "no_min", view: true, params: [{ name: "a", type: u(64) }, { name: "d", type: i(64) }], returns: i(64), body: [ret({ k: "call", fn: "min", args: [v("a"), v("d")] })] },
  ],
  errors: [{ name: "TooHigh" }],
});

const S = (x: bigint | number): string => String(x);
const call = (name: string, args: Record<string, string | number | boolean>): Step => ({ call: name, from: "alice", args });
/** Paires (non signé, signé) aux bornes. */
const PAIRS_64: [bigint, bigint][] = [[0n, 0n], [0n, -1n], [5n, 5n], [5n, 6n], [U64_MAX, -1n], [U64_MAX, U64_MAX], [U64_MAX, U64_MAX + 1n], [0n, I256_MIN], [U64_MAX, I256_MAX], [1n, I256_MIN]];
const PAIRS_256: [bigint, bigint][] = [[0n, 0n], [0n, -1n], [U256_MAX, -1n], [U256_MAX, I256_MAX], [U256_MAX, I256_MIN], [1n << 255n, I256_MIN], [1n << 255n, I256_MAX], [I256_MAX, I256_MAX], [I256_MAX - 1n, I256_MAX], [0n, I256_MIN], [7n, 7n]];
const PAIRS_8: [bigint, bigint][] = [[-128n, 0n], [-1n, U256_MAX], [-1n, 0n], [0n, 0n], [127n, 127n], [127n, 128n], [127n, U256_MAX], [5n, 4n]];
export const mixedScenario: Scenario = {
  name: "entiers signés et non signés",
  accounts: { alice: 0 },
  steps: [
    ...PAIRS_64.flatMap(([a, b]) => [call("u64_i256", { a: S(a), b: S(b) }), call("i256_u64", { b: S(b), a: S(a) })]),
    ...PAIRS_256.map(([a, b]) => call("u256_i256", { a: S(a), b: S(b) })),
    ...PAIRS_8.map(([a, b]) => call("i8_u256", { a: S(a), b: S(b) })),
    ...[0n, 10n, 11n, U64_MAX].map((n) => call("under_cap", { n: S(n) })),
    ...[0, 255].map((x) => call("lit_u8", { x })),
    ...[0n, U256_MAX].map((x) => call("lit_u256", { x: S(x) })),
    ...[-128, 0, 127].map((x) => call("lit_i8", { x })),
    ...[I256_MIN, -1n, I256_MAX].map((x) => call("lit_i256", { x: S(x) })),
    call("shift", { a: S(U64_MAX), d: -1 }),
    call("shift", { a: 0, d: S(I256_MIN) }),
    call("shift", { a: 1, d: S(I256_MAX) }), // débordement
    call("off", { d: S(I256_MIN), a: 0 }),
    call("off", { d: S(I256_MIN), a: 1 }), // débordement
    call("off", { d: -3, a: S(U64_MAX) }),
    call("scaled", { a: S(U64_MAX), d: -2 }),
    call("scaled", { a: 2, d: S(I256_MIN) }), // débordement
    call("part", { d: -7, a: 2 }), // tronqué vers zéro
    call("part", { d: S(I256_MIN), a: 0 }), // division par zéro
    call("pick", { c: true, d: -4 }),
    call("pick", { c: false, d: -4 }),
    ...[S(I256_MIN), -6, -5, 999, 1000, S(I256_MAX)].map((d) => call("clamp", { d })),
    call("shadow", { x: 3, c: false }),
    call("shadow", { x: 3, c: true }),
    call("shadow", { x: S(U64_MAX), c: false }), // débordement à la première redéclaration
  ],
};
/** Ce que la référence doit répondre aux comparaisons du scénario (calculé ici, sur des entiers mathématiques). */
export const MIXED_MASKS: string[] = [...PAIRS_64.flatMap(([a, b]) => [maskOf(a, b), maskOf(b, a)]), ...PAIRS_256.map(([a, b]) => maskOf(a, b)), ...PAIRS_8.map(([a, b]) => maskOf(a, b))];

/** Enregistrements rangés sous une adresse, sous un entier ; enregistrement absent. */
export const keyedRecords = (): PivotModule => {
  const slot = (key: Expr): Expr => ({ k: "record", state: "slots", key });
  const amount = (key: Expr): Expr => ({ k: "field", of: slot(key), name: "amount" });
  const has = (key: Expr): Expr => ({ k: "exists", state: "slots", key });
  const who = { name: "who", type: addr };
  return {
    ...base(),
    name: "keyed_records",
    types: [{ kind: "struct", name: "slot", fields: [{ name: "amount", type: u(64) }, { name: "tag", type: u(8) }] }, { kind: "struct", name: "note", fields: [{ name: "n", type: u(64) }] }],
    state: [
      { name: "slots", layout: "records", value: { k: "named", name: "slot" } },
      { name: "by_number", layout: "records", value: { k: "named", name: "note" } },
      { name: "mixed", layout: "records", value: { k: "named", name: "note" } },
      { name: "by_signed", layout: "records", value: { k: "named", name: "note" } },
    ],
    errors: [{ name: "AlreadyOpen" }, { name: "Closed" }],
    entrypoints: [
      // sous l'adresse de l'appelant
      { name: "open", params: [], body: [{ k: "create", state: "slots", key: caller, init: [{ name: "amount", value: lit(1, u(64)) }], error: "AlreadyOpen" }] },
      // sous l'adresse convertie en bytes32 : la même clé, sur la référence comme ici
      { name: "open_for", params: [who], body: [{ k: "create", state: "slots", key: { k: "cast", to: b32, e: v("who") }, init: [{ name: "amount", value: lit(2, u(64)) }], error: "AlreadyOpen" }] },
      { name: "put", params: [who, { name: "n", type: u(64) }], body: [{ k: "assign", target: amount(v("who")), op: "+", value: v("n") }] },
      { name: "amount_of", view: true, params: [who], returns: u(64), body: [ret(amount(v("who")))] },
      { name: "has", view: true, params: [who], returns: bool, body: [ret(has(v("who")))] },
      // absent : la condition s'arrête avant la lecture ; présent : elle la fait
      { name: "rich", view: true, params: [who], returns: bool, body: [ret(bin("&&", has(v("who")), bin(">", amount(v("who")), lit(5, u(64)))))] },
      { name: "close", params: [], body: [{ k: "delete", state: "slots", key: caller }] },
      // l'enregistrement entier remplacé (champ omis : zéro) ; absent : RecordMissing
      { name: "replace", params: [who, { name: "n", type: u(64) }], body: [{ k: "assign", target: slot(v("who")), value: { k: "struct", name: "slot", fields: [{ name: "amount", value: v("n") }] } }] },
      // l'existence est acquise (require), puis perdue (delete) : la lecture qui suit échoue
      { name: "churn", params: [], returns: u(64), body: [{ k: "require", cond: has(caller), error: "Closed" }, { k: "assign", target: { k: "field", of: slot(caller), name: "tag" }, value: lit(9, u(8)) }, { k: "delete", state: "slots", key: caller }, ret(amount(caller))] },
      // la clé change entre la vérification et la lecture : rien n'est acquis
      {
        name: "hop",
        view: true,
        params: [who, { name: "next", type: addr }],
        returns: u(64),
        body: [{ k: "let", name: "k", type: addr, init: v("who") }, { k: "require", cond: has(v("k")), error: "Closed" }, { k: "assign", target: v("k"), value: v("next") }, ret(amount(v("k")))],
      },
      // sous un entier, de deux largeurs : la même clé
      { name: "number", params: [{ name: "id", type: u(64) }, { name: "n", type: u(64) }], body: [{ k: "create", state: "by_number", key: v("id"), init: [{ name: "n", value: v("n") }], error: "AlreadyOpen" }] },
      { name: "numbered", view: true, params: [{ name: "id", type: u(32) }], returns: u(64), body: [ret({ k: "field", of: { k: "record", state: "by_number", key: v("id") }, name: "n" })] },
      // le même état sous une empreinte ET sous un entier : la référence distingue 5 de 0x…05, l'accès par entier est bloqué
      { name: "mix_word", params: [{ name: "k", type: b32 }], body: [{ k: "create", state: "mixed", key: v("k"), error: "AlreadyOpen" }] },
      { name: "mix_number", params: [{ name: "id", type: u(64) }], body: [{ k: "create", state: "mixed", key: v("id"), error: "AlreadyOpen" }] },
      { name: "mix_has", view: true, params: [{ name: "k", type: b32 }], returns: bool, body: [ret({ k: "exists", state: "mixed", key: v("k") })] },
      // sous un entier signé : bloqué
      { name: "signed_key", params: [{ name: "id", type: i(64) }], body: [{ k: "create", state: "by_signed", key: v("id"), error: "AlreadyOpen" }] },
    ],
  };
};
const from = (who: string, name: string, args: Record<string, string | number> = {}): Step => ({ call: name, from: who, args });
export const keyedScenario: Scenario = {
  name: "enregistrements sous une adresse",
  accounts: { alice: 0, bob: 0, carol: 0 },
  steps: [
    from("bob", "amount_of", { who: "@alice" }), // absent
    from("bob", "put", { who: "@alice", n: 1 }), // absent
    from("bob", "replace", { who: "@alice", n: 1 }), // absent
    from("bob", "has", { who: "@alice" }),
    from("bob", "rich", { who: "@alice" }),
    { read: "slots", key: "@alice" },
    from("alice", "open"),
    from("alice", "open"), // déjà ouvert
    from("carol", "open_for", { who: "@alice" }), // la même clé : déjà ouvert
    from("carol", "open_for", { who: "@bob" }),
    from("bob", "open"), // ouvert par open_for
    from("bob", "amount_of", { who: "@bob" }),
    { read: "slots", key: "@alice" },
    { read: "slots", key: "@bob" },
    { read: "slots", key: "@carol" },
    { read: "slots", key: "@0" },
    from("bob", "put", { who: "@alice", n: 6 }),
    from("bob", "put", { who: "@alice", n: S(U64_MAX) }), // débordement
    from("bob", "amount_of", { who: "@alice" }),
    from("bob", "rich", { who: "@alice" }),
    from("bob", "rich", { who: "@bob" }),
    from("bob", "replace", { who: "@alice", n: 40 }),
    { read: "slots", key: "@alice" },
    from("carol", "churn"), // jamais ouvert
    from("alice", "churn"), // supprimé avant la lecture : tout l'appel est annulé
    { read: "slots", key: "@alice" },
    from("alice", "hop", { who: "@alice", next: "@carol" }),
    from("alice", "hop", { who: "@alice", next: "@bob" }),
    from("alice", "close"),
    from("alice", "close"), // supprimer un absent : sans effet
    from("bob", "amount_of", { who: "@alice" }),
    { read: "slots", key: "@alice" },
    from("alice", "open"),
    from("bob", "amount_of", { who: "@alice" }),
    from("alice", "number", { id: 5, n: 50 }),
    from("alice", "number", { id: 5, n: 51 }),
    from("alice", "number", { id: S(U64_MAX), n: 52 }),
    from("alice", "numbered", { id: 5 }),
    from("alice", "numbered", { id: 6 }),
    from("alice", "mix_word", { k: `0x${"00".repeat(31)}05` }),
    from("alice", "mix_has", { k: `0x${"00".repeat(31)}05` }),
    from("alice", "mix_has", { k: `0x${"00".repeat(31)}06` }),
  ],
};
export const KEYED_RESULTS = [
  ...["RecordMissing", "RecordMissing", "RecordMissing", false, false, null, "ok", "AlreadyOpen", "AlreadyOpen", "ok", "AlreadyOpen", "2"],
  ...[{ amount: "1", tag: "0" }, { amount: "2", tag: "0" }, null, null, "ok", "ArithmeticOverflow", "7", true, false, "ok", { amount: "40", tag: "0" }],
  ...["Closed", "RecordMissing", { amount: "40", tag: "0" }, "RecordMissing", "2", "ok", "ok", "RecordMissing", null, "ok", "1"],
  ...["ok", "AlreadyOpen", "ok", "50", "RecordMissing", "ok", true, false],
];

/** Erreurs dont le nom est déjà pris dans le contrat produit. */
export const clashing = (): PivotModule => {
  const closed: Expr = { k: "stateVal", state: "closed" };
  const fail = (name: string, error: string): PivotModule["entrypoints"][number] => ({ name, params: [], body: [{ k: "revert", error }] });
  return {
    ...base(),
    name: "clashing",
    state: [{ name: "closed", layout: "value", value: bool }, { name: "total", layout: "value", value: u(64) }],
    consts: [{ name: "limit", type: u(64), value: lit(3, u(64)) }],
    events: [{ name: "gone", fields: [] }],
    // dans l'ordre : homonyme d'un point d'entrée ; le nom de rechange de la précédente ; d'un événement ; mot réservé ;
    // d'une constante ; d'une lecture ajoutée ; libre
    errors: [{ name: "closed", message: "fermé" }, { name: "closedError" }, { name: "Gone" }, { name: "mapping" }, { name: "limit" }, { name: "getTotal" }, { name: "Free" }],
    entrypoints: [
      { name: "closed", view: true, params: [], returns: bool, body: [ret(closed)] },
      { name: "close", params: [], body: [{ k: "require", cond: { k: "un", op: "!", e: closed }, error: "closed" }, { k: "assign", target: closed, value: lit("true", bool) }, { k: "emit", event: "gone", args: [] }] },
      fail("again", "closedError"),
      fail("leave", "Gone"),
      fail("map", "mapping"),
      fail("cap", "limit"),
      fail("sum", "getTotal"),
      fail("free", "Free"),
    ],
  };
};
export const clashScenario: Scenario = { name: "erreurs homonymes", accounts: { alice: 0 }, steps: [from("alice", "closed"), from("alice", "close"), from("alice", "close"), from("alice", "closed"), ...["again", "leave", "map", "cap", "sum", "free"].map((n) => from("alice", n)), { read: "closed" }] };
export const CLASH_RESULTS = [false, "ok", "closed", true, "closedError", "Gone", "mapping", "limit", "getTotal", "Free", true];
export const CLASH_NAMES: [string, string][] = [["closed", "closedError_"], ["closedError", "closedError"], ["Gone", "GoneError"], ["mapping", "mappingError"], ["limit", "limitError"], ["getTotal", "getTotalError"], ["Free", "Free"]];

/** Scénarios du test de 17-sui-reader (test/reader.test.ts) pour ses deux exemples. */
export const SUI_SCENARIOS: Record<string, Scenario> = {
  counter: {
    name: "compteur",
    accounts: { alice: 0, bob: 0 },
    steps: [from("alice", "value_of"), from("alice", "create"), from("alice", "value_of"), from("alice", "add", { n: 5 }), from("alice", "value_of"), from("bob", "value_of"), from("alice", "add", { n: S(U64_MAX) }), from("alice", "value_of"), from("alice", "create"), { read: "counter", key: "@alice" }, { read: "counter", key: "@bob" }],
  },
  vault: {
    name: "coffre",
    accounts: { alice: 0, bob: 0 },
    steps: [from("alice", "create"), from("alice", "add", { n: 4 }), from("alice", "total_of"), from("alice", "add", { n: 7 }), from("bob", "add", { n: 1 }), from("alice", "add", { n: 6 }), from("alice", "total_of"), from("alice", "add", { n: 1 }), { read: "vault", key: "@alice" }, { read: "vault", key: "@bob" }],
  },
};
