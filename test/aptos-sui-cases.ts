// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Cas partagés par test/gen-aptos.test.ts et test/gen-sui.test.ts : ce que les deux générateurs Move
// doivent REFUSER d'écrire (avec la raison), et les scénarios des exemples des lecteurs Move.
import { PIVOT_VERSION, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import type { Scenario } from "../src/scenario.ts";

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });

export function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "pivot" }, types: [], state: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}

const one = (name: string, ep: Partial<Entrypoint> & { body: Stmt[] }, over: Partial<PivotModule> = {}): PivotModule =>
  mod({ name, state: [{ name: "total", layout: "value", value: u64 }, { name: "petit", layout: "value", value: u8 }], entrypoints: [{ name: "f", params: [], ...ep }], ...over });

/** Chaque module a un seul point d'entrée, `f`, qui doit être bloqué pour cette raison. */
export const REFUSED: { title: string; m: PivotModule; why: RegExp; only?: "aptos" | "sui" }[] = [
  { title: "entier signé", m: one("signe", { params: [{ name: "x", type: { k: "int", bits: 64 } }], body: [] }), why: /int64 : entier signé/ },
  { title: "largeur que Move n'a pas", m: one("large", { params: [{ name: "x", type: { k: "uint", bits: 24 } }], body: [] }), why: /uint24 : Move n'a pas cette largeur/ },
  { title: "transfert", m: one("envoi", { body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: n(1) }] }), why: /transfert/ },
  { title: "montant joint", m: one("joint", { payable: true, body: [] }), why: /montant natif joint/ },
  { title: "montant lu", m: one("joint_lu", { body: [{ k: "let", name: "x", init: { k: "value" } }] }), why: /montant natif joint/ },
  { title: "heure", m: one("heure", { body: [{ k: "require", cond: bin(">", { k: "now" }, n(5)), error: "TropTot" }] }, { errors: [{ name: "TropTot" }] }), why: /heure du bloc/ },
  { title: "événement", m: one("evenement", { body: [{ k: "emit", event: "Fait", args: [] }] }, { events: [{ name: "Fait", fields: [] }] }), why: /événement/ },
  { title: "sous-programme", m: one("sous", { body: [{ k: "icall", fn: "g", args: [] }] }, { functions: [{ name: "g", params: [], body: [] }] }), why: /sous-programme/ },
  { title: "opérateur de bits", m: one("bits", { body: [{ k: "assign", target: st("total"), value: bin("&", st("total"), n(3)) }] }), why: /opérateur & : pas encore écrit/ },
  { title: "négation", m: one("moins", { body: [{ k: "assign", target: st("total"), value: { k: "un", op: "-", e: st("total") } }] }), why: /négation/ },
  { title: "littéral hors du type de l'opération", m: one("trois_cents", { body: [{ k: "assign", target: st("petit"), value: bin("+", st("petit"), n(300, u8)) }] }), why: /littéral 300 hors des bornes de uint8/ },
  { title: "valeur plus large que la cible", m: one("etroit", { body: [{ k: "assign", target: st("petit"), value: st("total") }] }), why: /uint64 là où uint8 est attendu/ },
  { title: "chemin sans valeur de retour", m: one("sans_retour", { returns: u64, body: [{ k: "if", cond: bin(">", st("total"), n(1)), then: [{ k: "return", value: n(1) }] }] }), why: /ne renvoie pas de valeur/ },
  { title: "constante non écrite", m: one("constante", { body: [{ k: "assign", target: st("total"), value: { k: "const", name: "K" } }] }, { consts: [{ name: "K", type: u64, value: bin("+", n(1), n(2)) }] }), why: /constante K : pas écrite/ },
  { title: "élément opaque", m: one("opaque", { body: [{ k: "opaque", lang: "x", text: "…", reason: "raison du lecteur" }] }), why: /raison du lecteur/ },
  { title: "état non représentable", m: one("texte", { body: [{ k: "assign", target: st("nom"), value: { k: "lit", type: { k: "string" }, value: "a" } }] }, { state: [{ name: "nom", layout: "value", value: { k: "string" } }] }), why: /type string : pas encore écrit en Move|état nom/ },
  {
    title: "enregistrement créé sous une autre adresse que l'appelant",
    only: "aptos",
    m: one("ailleurs", { params: [{ name: "qui", type: { k: "address" } }], body: [{ k: "create", state: "fiche", key: v("qui") }] }, { types: [{ kind: "struct", name: "Fiche", fields: [{ name: "x", type: u64 }] }], state: [{ name: "fiche", layout: "records", value: { k: "named", name: "Fiche" } }] }),
    why: /`move_to` ne publie que sous le signataire/,
  },
  {
    title: "enregistrement dont la clé n'est pas une adresse",
    only: "aptos",
    m: one("numero", { params: [{ name: "id", type: u64 }], returns: { k: "bool" }, view: true, body: [{ k: "return", value: { k: "exists", state: "fiche", key: v("id") } }] }, { types: [{ kind: "struct", name: "Fiche", fields: [{ name: "x", type: u64 }] }], state: [{ name: "fiche", layout: "records", value: { k: "named", name: "Fiche" } }] }),
    why: /une ressource Aptos vit sous une adresse/,
  },
  { title: "adresse du contrat", only: "sui", m: one("moi", { returns: { k: "address" }, view: true, body: [{ k: "return", value: { k: "self" } }] }), why: /un paquet Sui n'a pas d'adresse de compte/ },
];

/** Exemple `counter.move` du lecteur Aptos : `add` crée la ressource au premier appel. */
export const aptosCounterScenario: Scenario = {
  name: "compteur Aptos",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "value_of", from: "alice", args: { addr: "@alice" } },
    { call: "add", from: "alice", args: { n: 5 } },
    { call: "add", from: "alice", args: { n: 7 } },
    { call: "value_of", from: "bob", args: { addr: "@alice" } },
    { call: "value_of", from: "bob", args: { addr: "@bob" } },
    { call: "add", from: "alice", args: { n: "18446744073709551610" } },
    { call: "value_of", from: "bob", args: { addr: "@alice" } },
  ],
};
/** Exemple `vault.move` du lecteur Aptos : plafond de 10. */
export const aptosVaultScenario: Scenario = {
  name: "coffre Aptos",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "add", from: "alice", args: { n: 4 } },
    { call: "add", from: "alice", args: { n: 7 } },
    { call: "add", from: "alice", args: { n: 6 } },
    { call: "add", from: "alice", args: { n: 1 } },
    { call: "total_of", from: "bob", args: { addr: "@alice" } },
    { call: "total_of", from: "bob", args: { addr: "@bob" } },
  ],
};
/** Exemple `counter.move` du lecteur Sui : `create` d'abord, une seule fois par appelant. */
export const suiCounterScenario: Scenario = {
  name: "compteur Sui",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "value_of", from: "alice" },
    { call: "add", from: "alice", args: { n: 5 } },
    { call: "create", from: "alice" },
    { call: "create", from: "alice" },
    { call: "add", from: "alice", args: { n: 5 } },
    { call: "add", from: "alice", args: { n: 7 } },
    { call: "value_of", from: "alice" },
    { call: "value_of", from: "bob" },
    { call: "create", from: "bob" },
    { call: "value_of", from: "bob" },
    { call: "add", from: "alice", args: { n: "18446744073709551610" } },
  ],
};
/** Exemple `vault.move` du lecteur Sui : plafond de 10. */
export const suiVaultScenario: Scenario = {
  name: "coffre Sui",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "add", from: "alice", args: { n: 1 } },
    { call: "create", from: "alice" },
    { call: "add", from: "alice", args: { n: 4 } },
    { call: "add", from: "alice", args: { n: 7 } },
    { call: "add", from: "alice", args: { n: 6 } },
    { call: "create", from: "alice" },
    { call: "total_of", from: "alice" },
    { call: "total_of", from: "bob" },
  ],
};
