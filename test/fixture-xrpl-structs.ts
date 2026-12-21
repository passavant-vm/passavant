// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Module pivot écrit à la main pour les structs : variables locales de type struct, états `value`
// et `map` dont la valeur est un struct, enregistrements lus et réécrits en entier. Chaque point
// d'entrée vise une forme précise ; plusieurs sont faits pour piéger une lecture d'état gardée trop
// longtemps (deux clés qui désignent la même entrée, variable de clé modifiée, écriture dans une branche).
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import type { Scenario } from "../src/scenario.ts";

const A: Type = { k: "address" };
const U64: Type = { k: "uint", bits: 64 };
const U32: Type = { k: "uint", bits: 32 };
const B: Type = { k: "bool" };
const H: Type = { k: "bytes32" };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number, type: Type = U64): Expr => ({ k: "lit", type, value: String(value) });
const f = (of: Expr, name: string): Expr => ({ k: "field", of, name });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const caller: Expr = { k: "caller" };
const config: Expr = { k: "stateVal", state: "config" };
const compte = (key: Expr): Expr => ({ k: "mapGet", state: "comptes", key });
const fiche = (id: Expr): Expr => ({ k: "record", state: "fiches", key: { k: "key", fn: "fiche", args: [id] } });
const set = (target: Expr, value: Expr, op?: "+" | "-"): Stmt => ({ k: "assign", target, value, ...(op ? { op } : {}) });
const req = (cond: Expr, error: string): Stmt => ({ k: "require", cond, error });
const ret = (value: Expr): Stmt => ({ k: "return", value });

export function carnet(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "carnet",
    source: { chain: "pivot", license: "MIT" },
    types: [
      { kind: "struct", name: "Config", fields: [{ name: "owner", type: A }, { name: "step", type: U64 }, { name: "paused", type: B }] },
      { kind: "struct", name: "Compte", fields: [{ name: "solde", type: U64 }, { name: "depots", type: U32 }, { name: "dernier", type: A }, { name: "ouvert", type: B }] },
      { kind: "struct", name: "Fiche", fields: [{ name: "auteur", type: A }, { name: "total", type: U64 }, { name: "note", type: H }] },
    ],
    state: [
      { name: "config", layout: "value", value: { k: "named", name: "Config" } },
      { name: "comptes", layout: "map", key: A, value: { k: "named", name: "Compte" } },
      { name: "fiches", layout: "records", value: { k: "named", name: "Fiche" } },
    ],
    keyFns: [{ name: "fiche", params: [{ name: "id", type: U32 }], parts: [{ k: "lit", value: "fiche" }, { k: "param", name: "id" }] }],
    events: [],
    errors: [{ name: "NotOwner", code: 1 }, { name: "Paused", code: 2 }, { name: "Insufficient", code: 3 }, { name: "AlreadyOpen", code: 4 }, { name: "AlreadySet", code: 5 }],
    consts: [],
    notes: [],
    warnings: [],
    entrypoints: [
      {
        // struct construit dans une variable, puis rangé en entier dans un état `value`
        name: "init",
        params: [{ name: "step", type: U64 }],
        body: [req(bin("==", f(config, "step"), n(0)), "AlreadySet"), { k: "let", name: "c", type: { k: "named", name: "Config" }, init: { k: "struct", name: "Config", fields: [{ name: "owner", value: caller }, { name: "step", value: v("step") }] } }, set(config, v("c"))],
      },
      {
        // état `value` chargé dans une variable, un champ modifié, le tout réécrit
        name: "set_step",
        params: [{ name: "step", type: U64 }],
        body: [{ k: "let", name: "c", type: { k: "named", name: "Config" }, init: config }, req(bin("==", f(v("c"), "owner"), caller), "NotOwner"), set(f(v("c"), "step"), v("step")), set(config, v("c"))],
      },
      {
        // champ d'un état `value` écrit directement
        name: "pause",
        params: [{ name: "on", type: B }],
        body: [req(bin("==", f(config, "owner"), caller), "NotOwner"), set(f(config, "paused"), v("on"))],
      },
      {
        // champs d'un élément de `map` modifiés un par un (dont `+=`), puis relus
        name: "deposit",
        params: [{ name: "amount", type: U64 }],
        returns: U64,
        body: [
          req({ k: "un", op: "!", e: f(config, "paused") }, "Paused"),
          set(f(compte(caller), "solde"), bin("*", v("amount"), f(config, "step"))),
          set(f(compte(caller), "solde"), bin("+", f(compte(caller), "solde"), n(0))),
          set(f(compte(caller), "depots"), n(1, U32), "+"),
          set(f(compte(caller), "ouvert"), { k: "lit", type: B, value: "true" }),
          ret(f(compte(caller), "solde")),
        ],
      },
      {
        // deux éléments de `map` chargés dans des variables, modifiés, réécrits en entier ;
        // de soi à soi, la seconde écriture écrase la première (comme la machine de référence)
        name: "move",
        params: [{ name: "to", type: A }, { name: "amount", type: U64 }],
        body: [
          { k: "let", name: "a", type: { k: "named", name: "Compte" }, init: compte(caller) },
          { k: "let", name: "b", type: { k: "named", name: "Compte" }, init: compte(v("to")) },
          req(bin(">=", f(v("a"), "solde"), v("amount")), "Insufficient"),
          set(f(v("a"), "solde"), v("amount"), "-"),
          set(f(v("b"), "solde"), v("amount"), "+"),
          set(f(v("b"), "dernier"), caller),
          set(compte(caller), v("a")),
          set(compte(v("to")), v("b")),
        ],
      },
      { name: "open_fiche", params: [{ name: "id", type: U32 }, { name: "note", type: H }], body: [{ k: "create", state: "fiches", key: { k: "key", fn: "fiche", args: [v("id")] }, error: "AlreadyOpen", init: [{ name: "auteur", value: caller }, { name: "note", value: v("note") }] }] },
      {
        // enregistrement chargé en entier dans une variable, modifié, réécrit en entier
        name: "bump",
        params: [{ name: "id", type: U32 }, { name: "by", type: U64 }],
        body: [{ k: "let", name: "x", type: { k: "named", name: "Fiche" }, init: fiche(v("id")) }, set(f(v("x"), "total"), bin("+", f(v("x"), "total"), v("by"))), set(fiche(v("id")), v("x"))],
      },
      {
        // enregistrement remplacé par un struct construit (champ absent : zéro) ; absent : RecordMissing
        name: "replace",
        params: [{ name: "id", type: U32 }, { name: "total", type: U64 }],
        body: [set(fiche(v("id")), { k: "struct", name: "Fiche", fields: [{ name: "auteur", value: caller }, { name: "total", value: v("total") }] })],
      },
      { name: "copy", params: [{ name: "from_id", type: U32 }, { name: "to_id", type: U32 }], body: [set(fiche(v("to_id")), fiche(v("from_id")))] },
      {
        // boucle sur une liste : le même enregistrement peut y revenir, chaque tour doit le relire
        name: "bump_all",
        params: [{ name: "ids", type: { k: "array", of: U32 } }, { name: "by", type: U64 }],
        returns: U64,
        body: [
          { k: "let", name: "i", type: U64, init: n(0) },
          { k: "let", name: "sum", type: U64, init: n(0) },
          {
            k: "while",
            cond: bin("<", v("i"), { k: "call", fn: "len", args: [v("ids")] }),
            body: [
              set(f(fiche({ k: "index", of: v("ids"), index: v("i") }), "total"), v("by"), "+"),
              set(v("sum"), bin("+", v("sum"), f(fiche({ k: "index", of: v("ids"), index: v("i") }), "total"))),
              set(v("i"), bin("+", v("i"), n(1))),
            ],
          },
          ret(v("sum")),
        ],
      },
      {
        // lecture, écriture par une AUTRE clé (peut-être la même entrée), relecture
        name: "alias",
        params: [{ name: "a", type: A }, { name: "b", type: A }, { name: "x", type: U64 }],
        returns: U64,
        body: [{ k: "let", name: "before", type: U64, init: f(compte(v("a")), "solde") }, set(f(compte(v("b")), "solde"), v("x")), ret(bin("+", bin("*", v("before"), n(1000)), f(compte(v("a")), "solde")))],
      },
      {
        // la variable qui sert de clé change entre deux lectures
        name: "walk",
        params: [{ name: "a", type: A }, { name: "b", type: A }],
        returns: U64,
        body: [{ k: "let", name: "k", type: A, init: v("a") }, { k: "let", name: "s1", type: U64, init: f(compte(v("k")), "solde") }, set(v("k"), v("b")), ret(bin("+", bin("*", v("s1"), n(1000)), f(compte(v("k")), "solde")))],
      },
      {
        // écriture dans une branche seulement, relecture après la branche
        name: "branch",
        params: [{ name: "a", type: A }, { name: "flag", type: B }, { name: "x", type: U64 }],
        returns: U64,
        body: [{ k: "let", name: "before", type: U64, init: f(compte(v("a")), "solde") }, { k: "if", cond: v("flag"), then: [set(f(compte(caller), "solde"), v("x"))] }, ret(bin("+", bin("*", v("before"), n(1000)), f(compte(v("a")), "solde")))],
      },
      {
        // une entrée lue AVANT une boucle, relue dans la boucle, écrite par une autre clé plus bas dans le corps :
        // chaque tour doit la relire, et la lecture d'après la boucle aussi
        name: "spin",
        params: [{ name: "a", type: A }, { name: "b", type: A }, { name: "turns", type: U64 }],
        returns: U64,
        body: [
          { k: "let", name: "before", type: U64, init: f(compte(v("a")), "solde") },
          { k: "let", name: "i", type: U64, init: n(0) },
          { k: "let", name: "sum", type: U64, init: n(0) },
          {
            k: "while",
            cond: bin("&&", bin("<", v("i"), v("turns")), bin("<", v("i"), n(8))),
            body: [set(v("sum"), bin("+", v("sum"), f(compte(v("a")), "solde"))), set(f(compte(v("b")), "solde"), n(1), "+"), set(v("i"), bin("+", v("i"), n(1)))],
          },
          ret(bin("+", bin("+", bin("*", v("before"), n(1000000)), bin("*", v("sum"), n(1000))), f(compte(v("a")), "solde"))),
        ],
      },
      { name: "total", params: [{ name: "id", type: U32 }], view: true, returns: U64, body: [ret(f(fiche(v("id")), "total"))] },
      // un struct ne se renvoie pas : un Hook ne rend qu'un code entier
      { name: "get_config", params: [], view: true, returns: { k: "named", name: "Config" }, body: [ret(config)] },
    ],
  };
}

const NOTE = `0x${"ab".repeat(32)}`;

/** Suite d'appels qui passe par chaque forme, avec ses refus. */
export const carnetScenario: Scenario = {
  name: "carnet : structs en variable, en état value, en map et en enregistrement",
  accounts: { alice: 0, bob: 0, carol: 0 },
  steps: [
    { call: "init", from: "alice", args: { step: 3 } },
    { call: "init", from: "bob", args: { step: 9 } },
    { read: "config" },
    { call: "set_step", from: "bob", args: { step: 5 } },
    { call: "set_step", from: "alice", args: { step: 2 } },
    { read: "config" },
    { call: "pause", from: "alice", args: { on: true } },
    { call: "deposit", from: "bob", args: { amount: 10 } },
    { call: "pause", from: "bob", args: { on: false } },
    { call: "pause", from: "alice", args: { on: false } },
    { call: "deposit", from: "bob", args: { amount: 10 } },
    { call: "deposit", from: "bob", args: { amount: 4 } },
    { call: "deposit", from: "alice", args: { amount: 50 } },
    { call: "deposit", from: "alice", args: { amount: "18446744073709551615" } },
    { read: "comptes", key: "@bob" },
    { read: "comptes", key: "@alice" },
    { read: "comptes", key: "@carol" },
    { call: "move", from: "alice", args: { to: "@carol", amount: 30 } },
    { call: "move", from: "alice", args: { to: "@carol", amount: 71 } },
    { call: "move", from: "carol", args: { to: "@carol", amount: 5 } },
    { read: "comptes", key: "@alice" },
    { read: "comptes", key: "@carol" },
    { call: "open_fiche", from: "alice", args: { id: 1, note: NOTE } },
    { call: "open_fiche", from: "bob", args: { id: 1, note: NOTE } },
    { call: "open_fiche", from: "bob", args: { id: 2, note: `0x${"00".repeat(31)}07` } },
    { call: "bump", from: "carol", args: { id: 1, by: 40 } },
    { call: "bump", from: "carol", args: { id: 1, by: 2 } },
    { call: "bump", from: "carol", args: { id: 9, by: 2 } },
    { read: "fiches", key: { key: ["fiche", 1] } },
    { call: "total", from: "carol", args: { id: 1 } },
    { call: "total", from: "carol", args: { id: 9 } },
    { call: "replace", from: "carol", args: { id: 9, total: 1 } },
    { call: "replace", from: "carol", args: { id: 2, total: 77 } },
    { read: "fiches", key: { key: ["fiche", 2] } },
    { read: "fiches", key: { key: ["fiche", 9] } },
    { call: "copy", from: "bob", args: { from_id: 1, to_id: 2 } },
    { call: "copy", from: "bob", args: { from_id: 1, to_id: 9 } },
    { call: "copy", from: "bob", args: { from_id: 9, to_id: 1 } },
    { read: "fiches", key: { key: ["fiche", 2] } },
    { call: "bump_all", from: "bob", args: { ids: [1, 2, 1, 1], by: 10 } },
    { call: "bump_all", from: "bob", args: { ids: [], by: 10 } },
    { call: "bump_all", from: "bob", args: { ids: [2, 9], by: 10 } },
    { read: "fiches", key: { key: ["fiche", 1] } },
    { read: "fiches", key: { key: ["fiche", 2] } },
    { call: "alias", from: "bob", args: { a: "@bob", b: "@alice", x: 7 } },
    { call: "alias", from: "bob", args: { a: "@bob", b: "@bob", x: 9 } },
    { call: "walk", from: "bob", args: { a: "@bob", b: "@alice" } },
    { call: "walk", from: "bob", args: { a: "@carol", b: "@carol" } },
    { call: "branch", from: "bob", args: { a: "@bob", flag: false, x: 3 } },
    { call: "branch", from: "bob", args: { a: "@bob", flag: true, x: 3 } },
    { call: "branch", from: "bob", args: { a: "@alice", flag: true, x: 4 } },
    { call: "spin", from: "carol", args: { a: "@bob", b: "@bob", turns: 3 } },
    { call: "spin", from: "carol", args: { a: "@bob", b: "@alice", turns: 2 } },
    { call: "spin", from: "carol", args: { a: "@bob", b: "@bob", turns: 0 } },
    { read: "comptes", key: "@bob" },
    { read: "comptes", key: "@alice" },
    { call: "get_config", from: "bob" },
    { read: "config" },
  ],
};
