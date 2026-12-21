// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Petits modules pivot écrits à la main pour les petits générateurs (Aptos, Sui, Cairo, Tezos,
// Algorand, Internet Computer, Solana natif, Clarity) : seulement ce qu'ils savent tous écrire
// ou presque, mais avec les cas où une traduction paresseuse se trompe en silence — débordement à
// la largeur du type pivot (un uint8 déborde à 255, pas à 2^64), division par zéro, `return` au
// milieu d'un corps, affectation composée, enregistrement créé deux fois, lu absent, supprimé absent.
// Chaque scénario se joue sur la machine de référence (src/vm.ts) ; la trace attendue vient d'elle.
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import type { Scenario } from "../src/scenario.ts";

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const bool: Type = { k: "bool" };
const address: Type = { k: "address" };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const set = (target: Expr, value: Expr): Stmt => ({ k: "assign", target, value });
const base = (name: string): Pick<PivotModule, "pivot" | "name" | "source" | "types" | "keyFns" | "events" | "consts" | "notes" | "warnings"> => ({ pivot: PIVOT_VERSION, name, source: { chain: "pivot", license: "MIT" }, types: [], keyFns: [], events: [], consts: [], notes: [], warnings: [] });

export const MAX64 = ((1n << 64n) - 1n).toString();

/** Variables d'état seulement : un total sur 64 bits, un petit compteur sur 8 bits, un verrou. */
export function compteur(): PivotModule {
  return {
    ...base("compteur"),
    consts: [{ name: "PLAFOND", type: u64, value: n(1000) }],
    state: [
      { name: "total", layout: "value", value: u64 },
      { name: "petit", layout: "value", value: u8 },
      { name: "ferme", layout: "value", value: bool },
    ],
    errors: [{ name: "Zero", code: 11 }, { name: "Ferme", code: 12 }, { name: "TropGrand", code: 13 }],
    entrypoints: [
      { name: "ajouter", params: [{ name: "n", type: u64 }], body: [{ k: "require", cond: bin(">", v("n"), n(0)), error: "Zero" }, { k: "require", cond: { k: "un", op: "!", e: st("ferme") }, error: "Ferme" }, set(st("total"), bin("+", st("total"), v("n")))] },
      { name: "retirer", params: [{ name: "n", type: u64 }], body: [{ k: "assign", target: st("total"), op: "-", value: v("n") }] },
      { name: "doubler", params: [], body: [set(st("total"), bin("*", st("total"), n(2)))] },
      // un `return` au milieu : rien n'est écrit après lui
      { name: "ajouter_sauf_zero", params: [{ name: "n", type: u64 }], body: [{ k: "if", cond: bin("==", v("n"), n(0)), then: [{ k: "return" }] }, set(st("total"), bin("+", st("total"), v("n")))] },
      { name: "plafonner", params: [], body: [{ k: "if", cond: bin(">", st("total"), { k: "const", name: "PLAFOND" }), then: [set(st("total"), { k: "const", name: "PLAFOND" })], else: [{ k: "revert", error: "TropGrand" }] }] },
      // uint8 : 200 + 100 déborde, même si la cible calcule sur 64 ou 128 bits
      { name: "pousser", params: [{ name: "n", type: u8 }], body: [set(st("petit"), bin("+", st("petit"), v("n")))] },
      { name: "fermer", params: [{ name: "oui", type: bool }], body: [set(st("ferme"), v("oui"))] },
      { name: "lire", view: true, params: [], returns: u64, body: [{ k: "return", value: st("total") }] },
      { name: "lire_petit", view: true, params: [], returns: u8, body: [{ k: "return", value: st("petit") }] },
      { name: "quotient", view: true, params: [{ name: "a", type: u64 }, { name: "b", type: u64 }], returns: u64, body: [{ k: "return", value: bin("/", v("a"), v("b")) }] },
      { name: "reste", view: true, params: [{ name: "a", type: u64 }, { name: "b", type: u64 }], returns: u64, body: [{ k: "return", value: bin("%", v("a"), v("b")) }] },
      { name: "plus_grand", view: true, params: [{ name: "a", type: u64 }, { name: "b", type: u64 }], returns: u64, body: [{ k: "if", cond: bin(">=", v("a"), v("b")), then: [{ k: "return", value: v("a") }], else: [{ k: "return", value: v("b") }] }] },
    ],
  };
}

export const compteurScenario: Scenario = {
  name: "petit compteur : bornes, division, retour anticipé",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "lire", from: "alice" },
    { call: "ajouter", from: "alice", args: { n: 0 } },
    { call: "ajouter", from: "alice", args: { n: 40 } },
    { call: "retirer", from: "bob", args: { n: 41 } },
    { call: "retirer", from: "bob", args: { n: 15 } },
    { call: "doubler", from: "alice" },
    { call: "lire", from: "bob" },
    { call: "ajouter_sauf_zero", from: "alice", args: { n: 0 } },
    { call: "ajouter_sauf_zero", from: "alice", args: { n: 5 } },
    { call: "lire", from: "bob" },
    { call: "plafonner", from: "alice" },
    { call: "ajouter", from: "alice", args: { n: MAX64 } },
    { call: "ajouter", from: "alice", args: { n: 2000 } },
    { call: "plafonner", from: "alice" },
    { call: "lire", from: "bob" },
    { read: "total" },
    { call: "pousser", from: "alice", args: { n: 200 } },
    { call: "pousser", from: "alice", args: { n: 100 } },
    { call: "pousser", from: "alice", args: { n: 55 } },
    { call: "lire_petit", from: "alice" },
    { call: "pousser", from: "alice", args: { n: 1 } },
    { read: "petit" },
    { call: "quotient", from: "alice", args: { a: 17, b: 5 } },
    { call: "reste", from: "alice", args: { a: 17, b: 5 } },
    { call: "quotient", from: "alice", args: { a: 17, b: 0 } },
    { call: "reste", from: "alice", args: { a: 17, b: 0 } },
    { call: "plus_grand", from: "alice", args: { a: 3, b: 9 } },
    { call: "plus_grand", from: "alice", args: { a: 9, b: 3 } },
    { call: "fermer", from: "bob", args: { oui: true } },
    { call: "ajouter", from: "alice", args: { n: 1 } },
    { read: "ferme" },
    { call: "fermer", from: "bob", args: { oui: false } },
    { call: "ajouter", from: "alice", args: { n: 1 } },
    { call: "doubler", from: "alice" },
    { call: "lire", from: "alice" },
  ],
};

/** Une table adresse → uint64, tenue par l'appelant. */
export function soldes(): PivotModule {
  const mine: Expr = { k: "mapGet", state: "soldes", key: { k: "caller" } };
  const of = (who: Expr): Expr => ({ k: "mapGet", state: "soldes", key: who });
  return {
    ...base("soldes"),
    state: [
      { name: "soldes", layout: "map", key: address, value: u64 },
      { name: "depots", layout: "value", value: u64 },
    ],
    errors: [{ name: "Insuffisant", code: 21 }, { name: "ASoiMeme", code: 22 }],
    entrypoints: [
      { name: "deposer", params: [{ name: "n", type: u64 }], body: [{ k: "assign", target: mine, op: "+", value: v("n") }, { k: "assign", target: st("depots"), op: "+", value: n(1) }] },
      {
        name: "donner",
        params: [{ name: "a", type: address }, { name: "n", type: u64 }],
        body: [
          { k: "require", cond: bin("!=", v("a"), { k: "caller" }), error: "ASoiMeme" },
          { k: "require", cond: bin(">=", mine, v("n")), error: "Insuffisant" },
          set(mine, bin("-", mine, v("n"))),
          set(of(v("a")), bin("+", of(v("a")), v("n"))),
        ],
      },
      { name: "solde_de", view: true, params: [{ name: "qui", type: address }], returns: u64, body: [{ k: "return", value: of(v("qui")) }] },
      { name: "le_mien", view: true, params: [], returns: u64, body: [{ k: "return", value: mine }] },
    ],
  };
}

export const soldesScenario: Scenario = {
  name: "petite table : dépôts, dons, appelant",
  accounts: { alice: 0, bob: 0, carol: 0 },
  steps: [
    { call: "solde_de", from: "alice", args: { qui: "@bob" } },
    { call: "deposer", from: "alice", args: { n: 50 } },
    { call: "deposer", from: "alice", args: { n: 7 } },
    { call: "le_mien", from: "alice" },
    { call: "le_mien", from: "bob" },
    { call: "donner", from: "alice", args: { a: "@alice", n: 1 } },
    { call: "donner", from: "bob", args: { a: "@alice", n: 1 } },
    { call: "donner", from: "alice", args: { a: "@bob", n: 58 } },
    { call: "donner", from: "alice", args: { a: "@bob", n: 20 } },
    { call: "solde_de", from: "carol", args: { qui: "@alice" } },
    { call: "solde_de", from: "carol", args: { qui: "@bob" } },
    { read: "soldes", key: "@bob" },
    { call: "deposer", from: "bob", args: { n: MAX64 } },
    { read: "depots" },
  ],
};

/** Des enregistrements rangés sous l'adresse de l'appelant (ressource Aptos, objet Sui). */
export function fiches(): PivotModule {
  const mine: Expr = { k: "record", state: "fiche", key: { k: "caller" } };
  const of = (who: Expr): Expr => ({ k: "record", state: "fiche", key: who });
  const f = (rec: Expr, name: string): Expr => ({ k: "field", of: rec, name });
  return {
    ...base("fiches"),
    types: [{ kind: "struct", name: "Fiche", fields: [{ name: "points", type: u64 }, { name: "niveau", type: u8 }, { name: "actif", type: bool }] }],
    state: [{ name: "fiche", layout: "records", value: { k: "named", name: "Fiche" } }],
    errors: [{ name: "DejaOuverte", code: 31 }, { name: "Inactive", code: 32 }],
    entrypoints: [
      { name: "ouvrir", params: [{ name: "points", type: u64 }], body: [{ k: "create", state: "fiche", key: { k: "caller" }, error: "DejaOuverte", init: [{ name: "points", value: v("points") }, { name: "actif", value: { k: "lit", type: bool, value: "true" } }] }] },
      { name: "gagner", params: [{ name: "n", type: u64 }], body: [{ k: "require", cond: f(mine, "actif"), error: "Inactive" }, { k: "assign", target: f(mine, "points"), op: "+", value: v("n") }] },
      { name: "monter", params: [{ name: "n", type: u8 }], body: [set(f(mine, "niveau"), bin("+", f(mine, "niveau"), v("n")))] },
      { name: "geler", params: [], body: [set(f(mine, "actif"), { k: "lit", type: bool, value: "false" })] },
      { name: "fermer", params: [], body: [{ k: "delete", state: "fiche", key: { k: "caller" } }] },
      { name: "points_de", view: true, params: [{ name: "qui", type: address }], returns: u64, body: [{ k: "return", value: f(of(v("qui")), "points") }] },
      { name: "niveau_de", view: true, params: [{ name: "qui", type: address }], returns: u8, body: [{ k: "return", value: f(of(v("qui")), "niveau") }] },
      { name: "ouverte", view: true, params: [{ name: "qui", type: address }], returns: bool, body: [{ k: "return", value: { k: "exists", state: "fiche", key: v("qui") } }] },
    ],
  };
}

export const fichesScenario: Scenario = {
  name: "petites fiches : créée deux fois, lue absente, supprimée absente",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "ouverte", from: "alice", args: { qui: "@alice" } },
    { call: "points_de", from: "alice", args: { qui: "@alice" } },
    { call: "gagner", from: "alice", args: { n: 1 } },
    { call: "ouvrir", from: "alice", args: { points: 10 } },
    { call: "ouvrir", from: "alice", args: { points: 99 } },
    { call: "ouverte", from: "bob", args: { qui: "@alice" } },
    { call: "gagner", from: "alice", args: { n: 5 } },
    { call: "points_de", from: "bob", args: { qui: "@alice" } },
    { call: "gagner", from: "alice", args: { n: MAX64 } },
    { call: "monter", from: "alice", args: { n: 200 } },
    { call: "monter", from: "alice", args: { n: 56 } },
    { call: "niveau_de", from: "bob", args: { qui: "@alice" } },
    { call: "fermer", from: "bob" },
    { call: "geler", from: "alice" },
    { call: "gagner", from: "alice", args: { n: 1 } },
    { call: "fermer", from: "alice" },
    { call: "ouverte", from: "bob", args: { qui: "@alice" } },
    { call: "fermer", from: "alice" },
    { call: "ouvrir", from: "alice", args: { points: 3 } },
    { call: "points_de", from: "bob", args: { qui: "@alice" } },
  ],
};
