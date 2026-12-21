// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Modules pivot écrits à la main pour ce que le compilateur de programmes (src/bytecode.ts) déplie :
// - `caserne` : structs dans des variables locales, en paramètre et en valeur renvoyée de sous-programmes,
//   copies état ↔ variables, égalité de structs, choix entre deux structs, struct d'un mot en paramètre
//   et en valeur renvoyée d'un point d'entrée ;
// - `archives` : octets de longueur variable (`bytes`) en paramètre, dans l'état, dans une struct, dans un
//   événement, leur longueur et leur égalité.
// Partagés par test/language.test.ts et le corpus de conformité (test/corpus.ts).
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import type { Scenario, Step } from "../src/scenario.ts";

const u64: Type = { k: "uint", bits: 64 };
const i64: Type = { k: "int", bits: 64 };
const bool: Type = { k: "bool" };
const addr: Type = { k: "address" };
const str: Type = { k: "string" };
const bytes: Type = { k: "bytes" };
const named = (name: string): Type => ({ k: "named", name });
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const yes = (b: boolean): Expr => ({ k: "lit", type: bool, value: String(b) });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const f = (of: Expr, name: string): Expr => ({ k: "field", of, name });
const lit = (name: string, fields: Record<string, Expr>): Expr => ({ k: "struct", name, fields: Object.entries(fields).map(([k, value]) => ({ name: k, value })) });
const ic = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const cond = (c: Expr, t: Expr, e: Expr): Expr => ({ k: "cond", c, t, f: e });
const len = (e: Expr): Expr => ({ k: "call", fn: "len", args: [e] });
const let_ = (name: string, type: Type, init: Expr): Stmt => ({ k: "let", name, type, init });
const set = (target: Expr, value: Expr): Stmt => ({ k: "assign", target, value });
const ret = (value: Expr): Stmt => ({ k: "return", value });
const p = (name: string, type: Type) => ({ name, type });

// ───────────────────────────── caserne : structs locales

const unit = (id: Expr): Expr => ({ k: "mapGet", state: "units", key: id });
const champion: Expr = { k: "stateVal", state: "champion" };
const home: Expr = { k: "stateVal", state: "home" };
const grave = (id: Expr): Expr => ({ k: "record", state: "graves", key: { k: "key", fn: "grave", args: [id] } });
const Pos = named("Pos");
const Unit = named("Unit");
const Count = named("Count");
const Tag = named("Tag");
const Kind = named("Kind");

export function caserne(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "caserne",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [
      { kind: "enum", name: "Kind", variants: ["Scout", "Tank"] },
      { kind: "struct", name: "Pos", fields: [p("x", i64), p("y", i64)] },
      { kind: "struct", name: "Unit", fields: [p("owner", addr), p("hp", u64), p("at", Pos), p("name", str), p("alive", bool)] },
      { kind: "struct", name: "Count", fields: [p("n", u64)] },
      { kind: "struct", name: "Tag", fields: [p("kind", Kind)] },
    ],
    state: [
      { name: "units", layout: "map", key: u64, value: Unit },
      { name: "champion", layout: "value", value: Unit },
      { name: "home", layout: "value", value: Pos },
      { name: "graves", layout: "records", value: Unit },
      { name: "kinds", layout: "map", key: u64, value: Kind },
      { name: "calls", layout: "value", value: u64 },
    ],
    keyFns: [{ name: "grave", params: [p("id", u64)], parts: [{ k: "lit", value: "grave" }, { k: "param", name: "id" }] }],
    events: [{ name: "Moved", fields: [p("id", u64), p("x", i64), p("y", i64)] }],
    errors: ["ArithmeticOverflow", "NoUnit", "AlreadyChampion", "AlreadyBuried", "RecordMissing"].map((name) => ({ name })),
    consts: [{ name: "ORIGIN", type: Pos, value: lit("Pos", {}) }],
    warnings: [],
    functions: [
      // struct en paramètre et en valeur renvoyée
      { name: "moved", params: [p("from", Pos), p("dx", i64), p("dy", i64)], returns: Pos, body: [ret(lit("Pos", { y: bin("+", f(v("from"), "y"), v("dy")), x: bin("+", f(v("from"), "x"), v("dx")) }))] },
      // struct lue dans l'état, après un contrôle
      { name: "load", params: [p("id", u64)], returns: Unit, body: [{ k: "require", cond: f(unit(v("id")), "alive"), error: "NoUnit" }, ret(unit(v("id")))] },
      // deux structs en paramètre, un mot renvoyé : un vrai appel (CALLI), les mots des structs sur la pile
      {
        name: "dist2",
        params: [p("a", Pos), p("b", Pos)],
        returns: i64,
        body: [let_("dx", i64, bin("-", f(v("a"), "x"), f(v("b"), "x"))), let_("dy", i64, bin("-", f(v("a"), "y"), f(v("b"), "y"))), ret(bin("+", bin("*", v("dx"), v("dx")), bin("*", v("dy"), v("dy"))))],
      },
      // retour anticipé, struct entière en paramètre, variable locale du même nom que chez l'appelant
      { name: "pick", params: [p("id", u64), p("fallback", Unit)], returns: Unit, body: [{ k: "if", cond: f(unit(v("id")), "alive"), then: [let_("u", Unit, unit(v("id"))), ret(v("u"))] }, ret(v("fallback"))] },
      // une clé qui appelle du code : elle ne doit être évaluée qu'une fois par copie
      { name: "next", params: [], returns: u64, body: [{ k: "assign", target: { k: "stateVal", state: "calls" }, op: "+", value: n(1) }, ret({ k: "stateVal", state: "calls" })] },
    ],
    entrypoints: [
      // littéral dans une variable locale (struct imbriquée), puis copie vers l'état
      {
        name: "spawn",
        params: [p("id", u64), p("hp", u64), p("x", i64), p("y", i64), p("name", str)],
        body: [let_("u", Unit, lit("Unit", { owner: { k: "caller" }, hp: v("hp"), at: lit("Pos", { x: v("x"), y: v("y") }), name: v("name"), alive: yes(true) })), set(unit(v("id")), v("u"))],
      },
      // sous-programmes qui renvoient une struct ; le champ modifié est lui-même une struct
      {
        name: "move",
        params: [p("id", u64), p("dx", i64), p("dy", i64)],
        body: [let_("u", Unit, ic("load", v("id"))), set(f(v("u"), "at"), ic("moved", f(v("u"), "at"), v("dx"), v("dy"))), set(unit(v("id")), v("u")), { k: "emit", event: "Moved", args: [v("id"), f(f(v("u"), "at"), "x"), f(f(v("u"), "at"), "y")] }],
      },
      // le littéral lit la variable qu'il remplace : tout est évalué avant d'écrire
      { name: "swap", params: [p("id", u64)], body: [let_("u", Unit, unit(v("id"))), set(f(v("u"), "at"), lit("Pos", { x: f(f(v("u"), "at"), "y"), y: f(f(v("u"), "at"), "x") })), set(unit(v("id")), v("u"))] },
      // la variable est une copie : l'état change ensuite sans elle
      {
        name: "heal",
        params: [p("id", u64), p("by", u64)],
        returns: u64,
        body: [let_("u", Unit, unit(v("id"))), set(f(unit(v("id")), "hp"), n(0)), { k: "assign", target: f(v("u"), "hp"), op: "+", value: v("by") }, let_("seen", u64, f(unit(v("id")), "hp")), set(unit(v("id")), v("u")), ret(v("seen"))],
      },
      // égalité de structs (variable et état), copie d'une variable et d'un de ses champs vers l'état
      { name: "crown", params: [p("id", u64)], body: [let_("u", Unit, ic("load", v("id"))), { k: "if", cond: bin("==", v("u"), champion), then: [{ k: "revert", error: "AlreadyChampion" }] }, set(champion, v("u")), set(home, f(v("u"), "at"))] },
      { name: "same_place", params: [p("a", u64), p("b", u64)], returns: bool, body: [ret(bin("==", f(unit(v("a")), "at"), f(unit(v("b")), "at")))] },
      { name: "differs", params: [p("a", u64), p("b", u64)], returns: bool, body: [ret(bin("!=", unit(v("a")), unit(v("b"))))] },
      { name: "at_origin", params: [p("id", u64)], returns: bool, body: [ret(bin("==", f(unit(v("id")), "at"), { k: "const", name: "ORIGIN" }))] },
      { name: "moved_is", params: [p("id", u64), p("dx", i64), p("x", i64), p("y", i64)], returns: bool, body: [ret(bin("==", ic("moved", f(unit(v("id")), "at"), v("dx"), n(0, i64)), lit("Pos", { x: v("x"), y: v("y") })))] },
      // structs de l'état passées à un sous-programme ; champ d'une struct calculée
      { name: "distance", params: [p("a", u64), p("b", u64)], returns: i64, body: [ret(ic("dist2", f(unit(v("a")), "at"), f(unit(v("b")), "at")))] },
      { name: "next_x", params: [p("id", u64)], returns: i64, body: [ret(f(ic("moved", f(unit(v("id")), "at"), n(1, i64), n(0, i64)), "x"))] },
      // choix entre deux structs
      { name: "best", params: [p("a", u64), p("b", u64)], returns: u64, body: [let_("u", Unit, cond(bin(">=", f(unit(v("a")), "hp"), f(unit(v("b")), "hp")), unit(v("a")), unit(v("b")))), ret(f(v("u"), "hp"))] },
      { name: "pick_name", params: [p("id", u64)], returns: str, body: [let_("u", Unit, ic("pick", v("id"), champion)), ret(f(v("u"), "name"))] },
      // struct d'un mot : renvoyée, reçue, avec un enum
      { name: "count", params: [p("id", u64)], returns: Count, body: [ret(lit("Count", { n: f(unit(v("id")), "hp") }))] },
      { name: "bump", params: [p("c", Count)], returns: Count, body: [let_("d", Count, v("c")), { k: "assign", target: f(v("d"), "n"), op: "+", value: n(1) }, ret(v("d"))] },
      { name: "set_kind", params: [p("id", u64), p("t", Tag)], body: [set({ k: "mapGet", state: "kinds", key: v("id") }, f(v("t"), "kind"))] },
      { name: "kind_of", params: [p("id", u64)], returns: Tag, body: [ret(lit("Tag", { kind: { k: "mapGet", state: "kinds", key: v("id") } }))] },
      // enregistrements : struct locale → création, enregistrement → struct locale → table, littéral vide
      {
        name: "bury",
        params: [p("id", u64)],
        body: [
          let_("u", Unit, ic("load", v("id"))),
          set(f(v("u"), "alive"), yes(false)),
          { k: "create", state: "graves", key: { k: "key", fn: "grave", args: [v("id")] }, error: "AlreadyBuried", init: [{ name: "owner", value: f(v("u"), "owner") }, { name: "hp", value: f(v("u"), "hp") }, { name: "at", value: f(v("u"), "at") }, { name: "name", value: f(v("u"), "name") }] },
          set(unit(v("id")), lit("Unit", {})),
        ],
      },
      {
        name: "exhume",
        params: [p("id", u64), p("to", u64)],
        body: [let_("g", Unit, grave(v("id"))), set(f(v("g"), "alive"), yes(true)), set(unit(v("to")), v("g")), set(grave(v("id")), lit("Unit", { name: f(v("g"), "name") })), set(grave(v("id")), cond(bin(">", f(v("g"), "hp"), n(1000)), v("g"), grave(v("id"))))],
      },
      // boucle : les variables d'une struct locale sont réécrites à chaque tour
      {
        name: "drift",
        params: [p("id", u64), p("turns", u64)],
        body: [
          let_("i", u64, n(0)),
          { k: "while", cond: bin("<", v("i"), v("turns")), body: [let_("u", Unit, unit(v("id"))), let_("q", Pos, lit("Pos", { x: f(f(v("u"), "at"), "x") })), set(f(v("u"), "at"), ic("moved", v("q"), n(1, i64), cond(bin("==", bin("%", v("i"), n(2)), n(0)), n(2, i64), n(-1, i64)))), set(unit(v("id")), v("u")), { k: "assign", target: v("i"), op: "+", value: n(1) }] },
        ],
      },
      // appel d'un sous-programme pour ses seuls contrôles : la struct renvoyée est ignorée
      { name: "check", params: [p("id", u64)], body: [{ k: "icall", fn: "load", args: [v("id")] }] },
      // la clé appelle un sous-programme qui compte ses appels : une seule évaluation par copie
      { name: "enlist", params: [], returns: u64, body: [let_("u", Unit, unit(ic("next"))), set(f(v("u"), "hp"), { k: "stateVal", state: "calls" }), set(f(v("u"), "alive"), yes(true)), set(unit({ k: "stateVal", state: "calls" }), v("u")), ret({ k: "stateVal", state: "calls" })] },
    ],
    notes: [],
  };
}

const LONG_NAME = "Régiment des éclaireurs de la vallée haute, troisième compagnie";

export function caserneScenario(): Scenario {
  const call = (name: string, args: Record<string, unknown> = {}, from = "alice") => ({ call: name, from, args }) as Step;
  return {
    name: "structs locales",
    accounts: { alice: 0, bob: 0 },
    steps: [
      call("spawn", { id: 1, hp: 30, x: -4, y: 7, name: "éclaireur" }),
      call("spawn", { id: 2, hp: 80, x: 10, y: 10, name: LONG_NAME }, "bob"),
      { read: "units", key: 1 },
      { read: "units", key: 2 },
      call("move", { id: 1, dx: 5, dy: -9 }),
      call("move", { id: 9, dx: 1, dy: 1 }), // NoUnit
      call("move", { id: 1, dx: "9223372036854775807", dy: 0 }), // dépassement dans le sous-programme
      { read: "units", key: 1 },
      call("swap", { id: 1 }),
      { read: "units", key: 1 },
      call("heal", { id: 1, by: 12 }),
      { read: "units", key: 1 },
      call("same_place", { a: 1, b: 2 }),
      call("differs", { a: 1, b: 2 }),
      call("differs", { a: 2, b: 2 }),
      call("differs", { a: 8, b: 9 }),
      call("at_origin", { id: 1 }),
      call("at_origin", { id: 9 }),
      call("moved_is", { id: 2, dx: 3, x: 13, y: 10 }),
      call("moved_is", { id: 2, dx: 3, x: 13, y: 11 }),
      call("distance", { a: 1, b: 2 }),
      call("next_x", { id: 2 }),
      call("best", { a: 1, b: 2 }),
      call("best", { a: 2, b: 1 }),
      call("pick_name", { id: 1 }),
      call("pick_name", { id: 9 }), // le champion, encore vide
      call("crown", { id: 2 }),
      call("crown", { id: 2 }), // AlreadyChampion
      call("crown", { id: 9 }), // NoUnit
      { read: "champion" },
      { read: "home" },
      call("pick_name", { id: 9 }), // le champion : un nom long
      call("count", { id: 2 }),
      call("count", { id: 9 }),
      call("bump", { c: { n: 41 } }),
      call("bump", { c: { n: "18446744073709551615" } }), // dépassement
      call("set_kind", { id: 2, t: { kind: "Tank" } }),
      call("kind_of", { id: 2 }),
      call("kind_of", { id: 1 }),
      call("bury", { id: 1 }),
      call("bury", { id: 1 }), // NoUnit : l'unité est effacée
      { read: "units", key: 1 },
      { read: "graves", key: { key: ["grave", 1] } },
      call("exhume", { id: 7, to: 3 }), // RecordMissing
      call("exhume", { id: 1, to: 3 }),
      { read: "units", key: 3 },
      { read: "graves", key: { key: ["grave", 1] } },
      call("drift", { id: 2, turns: 5 }),
      { read: "units", key: 2 },
      call("check", { id: 2 }),
      call("check", { id: 1 }), // NoUnit
      call("enlist"),
      call("enlist"),
      { read: "units", key: 0 },
      { read: "units", key: 1 },
      { read: "units", key: 2 },
      { read: "calls" },
    ],
  };
}

// ───────────────────────────── archives : octets de longueur variable

const note = (id: Expr): Expr => ({ k: "mapGet", state: "notes", key: id });
const blob: Expr = { k: "stateVal", state: "blob" };
const docKey = (id: Expr): Expr => ({ k: "key", fn: "doc", args: [id] });
const doc = (id: Expr): Expr => ({ k: "record", state: "docs", key: docKey(id) });
const Doc = named("Doc");
const b = (hex: string): Expr => ({ k: "lit", type: bytes, value: hex });

/** 14 octets : le plus long qui tienne dans un mot (texte « 0x » + 28 chiffres = 30 caractères). */
export const SHORT_BYTES = "0x000102030405060708090a0b0c0d";
/** 39 octets (une condition PREIMAGE-SHA-256 de XRPL) : au-delà d'un mot, porté comme un texte long. */
export const LONG_BYTES = "0xa02580200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20810120";
/** Sceau écrit par le programme lui-même : 40 octets. */
export const SEAL = `0x${"5ea1".repeat(20)}`;

export function archives(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "archives",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [{ kind: "struct", name: "Doc", fields: [p("owner", addr), p("data", bytes), p("size", u64)] }],
    state: [
      { name: "blob", layout: "value", value: bytes },
      { name: "notes", layout: "map", key: u64, value: bytes },
      { name: "docs", layout: "records", value: Doc },
    ],
    keyFns: [{ name: "doc", params: [p("id", u64)], parts: [{ k: "lit", value: "doc" }, { k: "param", name: "id" }] }],
    events: [{ name: "Stored", fields: [p("id", u64), p("data", bytes), p("size", u64)] }],
    errors: ["ArithmeticOverflow", "AlreadyFiled", "RecordMissing", "Empty"].map((name) => ({ name })),
    consts: [{ name: "MAGIC", type: bytes, value: b("0xdeadbeef") }],
    warnings: [],
    functions: [{ name: "longer", params: [p("a", bytes), p("b", bytes)], returns: bytes, body: [ret(cond(bin(">=", len(v("a")), len(v("b"))), v("a"), v("b")))] }],
    entrypoints: [
      { name: "put", params: [p("id", u64), p("data", bytes)], body: [{ k: "require", cond: bin(">", len(v("data")), n(0)), error: "Empty" }, set(note(v("id")), v("data")), { k: "emit", event: "Stored", args: [v("id"), v("data"), len(v("data"))] }] },
      // jamais écrit : la suite vide, de longueur nulle
      { name: "size", params: [p("id", u64)], returns: u64, body: [ret(len(note(v("id"))))] },
      { name: "is_empty", params: [p("id", u64)], returns: bool, body: [ret(bin("==", note(v("id")), b("0x")))] },
      { name: "same", params: [p("id", u64), p("data", bytes)], returns: bool, body: [ret(bin("==", note(v("id")), v("data")))] },
      { name: "is_magic", params: [p("data", bytes)], returns: bool, body: [ret(bin("==", v("data"), { k: "const", name: "MAGIC" }))] },
      // littéral de plus d'un mot, écrit dans l'état puis comparé
      { name: "seal", params: [], body: [set(blob, b(SEAL))] },
      { name: "sealed_with", params: [p("data", bytes)], returns: bool, body: [ret(bin("&&", bin("==", blob, v("data")), bin("==", len(blob), n(40))))] },
      // sous-programme qui reçoit et renvoie des octets
      { name: "keep", params: [p("a", bytes), p("b", bytes)], returns: u64, body: [set(blob, ic("longer", v("a"), v("b"))), ret(len(blob))] },
      // octets dans une struct : enregistrement créé, copié par une variable locale, champ jamais écrit
      { name: "file", params: [p("id", u64), p("data", bytes)], body: [{ k: "create", state: "docs", key: docKey(v("id")), error: "AlreadyFiled", init: [{ name: "owner", value: { k: "caller" } }, { name: "data", value: v("data") }, { name: "size", value: len(v("data")) }] }] },
      { name: "blank", params: [p("id", u64)], body: [{ k: "create", state: "docs", key: docKey(v("id")), error: "AlreadyFiled", init: [{ name: "owner", value: { k: "caller" } }] }] },
      {
        name: "copy",
        params: [p("from", u64), p("to", u64)],
        returns: u64,
        body: [let_("d", Doc, doc(v("from"))), { k: "create", state: "docs", key: docKey(v("to")), error: "AlreadyFiled", init: [{ name: "owner", value: { k: "caller" } }, { name: "data", value: f(v("d"), "data") }, { name: "size", value: len(f(v("d"), "data")) }] }, ret(len(f(v("d"), "data")))],
      },
      { name: "same_doc", params: [p("a", u64), p("b", u64)], returns: bool, body: [let_("x", Doc, doc(v("a"))), ret(bin("==", f(v("x"), "data"), f(doc(v("b")), "data")))] },
      { name: "fresh_size", params: [], returns: u64, body: [let_("d", Doc, lit("Doc", { owner: { k: "caller" } })), ret(bin("+", len(f(v("d"), "data")), len(b("0x00ff"))))] },
      { name: "remove", params: [p("id", u64)], body: [{ k: "delete", state: "docs", key: docKey(v("id")) }] },
    ],
    notes: [],
  };
}

/**
 * `full` : avec la suite la plus longue qui passe (511 octets, soit 1 024 caractères de texte). Le corpus
 * de conformité s'en passe : un argument de cette taille dépasse ce que certaines chaînes prennent par appel.
 */
export function archivesScenario(full = false): Scenario {
  const call = (name: string, args: Record<string, unknown> = {}, from = "alice") => ({ call: name, from, args }) as Step;
  const sc: Scenario = {
    name: "octets de longueur variable",
    accounts: { alice: 0, bob: 0 },
    steps: [
      call("size", { id: 1 }),
      call("is_empty", { id: 1 }),
      { read: "notes", key: 1 },
      { read: "blob" },
      call("put", { id: 1, data: "0x" }), // Empty
      call("put", { id: 1, data: "0xDEADBEEF" }), // majuscules : la même suite d'octets
      call("put", { id: 2, data: SHORT_BYTES }),
      call("put", { id: 3, data: LONG_BYTES }),
      call("put", { id: 4, data: `0x${"ab".repeat(511)}` }), // le plus long : 1 024 caractères de texte
      { read: "notes", key: 1 },
      { read: "notes", key: 2 },
      { read: "notes", key: 3 },
      call("size", { id: 1 }),
      call("size", { id: 2 }),
      call("size", { id: 3 }),
      call("size", { id: 4 }),
      call("is_empty", { id: 3 }),
      call("same", { id: 1, data: "0xdeadbeef" }),
      call("same", { id: 1, data: "0xdeadbe" }),
      call("same", { id: 3, data: LONG_BYTES.toUpperCase().replace("0X", "0x") }),
      call("same", { id: 3, data: LONG_BYTES.replace(/20$/, "21") }),
      call("same", { id: 9, data: "0x" }),
      call("is_magic", { data: "0xdeadbeef" }),
      call("is_magic", { data: "0xdeadbeef00" }),
      call("sealed_with", { data: SEAL }),
      call("seal"),
      call("sealed_with", { data: SEAL }),
      call("sealed_with", { data: LONG_BYTES }),
      { read: "blob" },
      call("keep", { a: "0x0102", b: LONG_BYTES }),
      call("keep", { a: SHORT_BYTES, b: "0x01" }),
      call("keep", { a: "0x", b: "0x" }),
      { read: "blob" },
      call("file", { id: 1, data: LONG_BYTES }),
      call("file", { id: 1, data: "0x00" }, "bob"), // AlreadyFiled
      call("blank", { id: 2 }, "bob"),
      { read: "docs", key: { key: ["doc", 1] } },
      { read: "docs", key: { key: ["doc", 2] } },
      call("copy", { from: 1, to: 3 }, "bob"),
      call("copy", { from: 2, to: 4 }),
      call("copy", { from: 9, to: 5 }), // RecordMissing
      { read: "docs", key: { key: ["doc", 3] } },
      { read: "docs", key: { key: ["doc", 4] } },
      call("same_doc", { a: 1, b: 3 }),
      call("same_doc", { a: 1, b: 2 }),
      call("same_doc", { a: 2, b: 4 }),
      call("fresh_size"),
      call("remove", { id: 1 }),
      { read: "docs", key: { key: ["doc", 1] } },
      call("file", { id: 1, data: "0x00" }, "bob"),
      { read: "docs", key: { key: ["doc", 1] } },
    ],
  };
  return full ? sc : { ...sc, steps: sc.steps.filter((s) => !("call" in s) || (s.args as { id?: number } | undefined)?.id !== 4) };
}
