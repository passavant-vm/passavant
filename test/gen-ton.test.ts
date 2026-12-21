// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur pivot → TON (FunC).
//
// Deux niveaux de vérification :
// 1. toujours : assertions sur le texte, le manifeste et le rapport ;
// 2. avec PIVOT_TON=1 (paquets de ton-host/node_modules) : le FunC généré est compilé par func-js,
//    déposé dans l'émulateur `@ton/sandbox`, et le scénario rejoué sur ce contrat donne la même
//    trace que la machine de référence. Sans la variable, rien de ton-host n'est chargé.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateTon, packCells, tonKey } from "../src/gen-ton.ts";
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { corpusCase } from "./corpus.ts";
import { atelier, atelierScenario, refused } from "./fixture-atelier.ts";
import { ordered, readWith, SPL_SCENARIOS, splScenario, splToken, tally, tallying, TALLYING_RESULTS } from "./fixture-calls.ts";
import { escrow } from "./fixture-escrow.ts";

const here = import.meta.dirname;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gen-ton-"));
const ton = process.env.PIVOT_TON === "1";
const SANDBOX = { timeout: 600_000, skip: !ton && "PIVOT_TON=1 pour l'activer (func-js et @ton/sandbox de ton-host)" };

/** Pivot d'un exemple Solana, produit par le lecteur de 05-solana-to-evm-porter. */
function solanaPivot(name: string): PivotModule {
  const root = path.join(here, "../../05-solana-to-evm-porter");
  const out = path.join(tmp, `${name}.pivot.json`);
  execFileSync(process.execPath, [path.join(root, "src/cli.ts"), "pivot", path.join(root, `examples/${name}/programs/${name}`), "-o", out], { stdio: "pipe" });
  return JSON.parse(fs.readFileSync(out, "utf8")) as PivotModule;
}

/** Corps FunC d'un point d'entrée. */
function epBody(fc: string, name: string): string {
  const m = fc.match(new RegExp(`\\(\\) ep::${name}\\(slice body\\) impure inline_ref \\{\\n([\\s\\S]*?)\\n\\}\\n`));
  assert.ok(m, `point d'entrée ${name} introuvable`);
  return m[1];
}

/** Rejoue le scénario sur le contrat généré et sur la machine de référence ; rend les différences et le gaz. */
async function replay(m: PivotModule, sc: Scenario, tweaks: { noApproval?: (step: number) => boolean; textChunk?: number; listChunk?: number } = {}) {
  const { runOnTonGenerated } = await import("../src/run-ton-gen.ts");
  const run = await runOnTonGenerated(m, sc, { tweaks });
  const ref = await runOnVm(m, sc);
  console.log(`  gaz TVM — ${m.name} : ${run.calls.map((c) => `${c.step.split("(")[0].split("→ ")[1]}=${c.sent ? c.gasUsed : "non émis"}`).join(", ")} ; code : ${run.code.cells} cellules, ${run.code.bits} bits`);
  return { diffs: compare(ref, run.trace), run, ref };
}

const u = (bits: number): Type => ({ k: "uint", bits });
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u(256)): Expr => ({ k: "lit", type, value: String(value) });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });

/**
 * Caisse commune écrite à la main : valeurs d'état, map, struct, enum, arithmétique vérifiée,
 * division signée, puissance, décalages, boucle, condition paresseuse, valeur renvoyée, lecture.
 */
function caisse(): PivotModule {
  const bal = (who: Expr): Expr => ({ k: "mapGet", state: "balances", key: who });
  const caller: Expr = { k: "caller" };
  const cfg: Expr = { k: "stateVal", state: "config" };
  return {
    pivot: PIVOT_VERSION,
    name: "caisse",
    source: { chain: "pivot", license: "MIT" },
    types: [
      { kind: "enum", name: "Phase", variants: ["Open", "Closed"] },
      { kind: "struct", name: "Config", fields: [{ name: "owner", type: { k: "address" } }, { name: "phase", type: { k: "named", name: "Phase" } }, { name: "cap", type: u(64) }, { name: "frozen", type: { k: "bool" } }] },
    ],
    state: [
      { name: "config", layout: "value", value: { k: "named", name: "Config" } },
      { name: "total", layout: "value", value: u(128) },
      { name: "drift", layout: "value", value: { k: "int", bits: 64 } },
      { name: "balances", layout: "map", key: { k: "address" }, value: u(128) },
    ],
    keyFns: [],
    events: [{ name: "Deposited", fields: [{ name: "who", type: { k: "address" } }, { name: "amount", type: u(128) }, { name: "big", type: { k: "bool" } }] }],
    errors: [{ name: "Closed" }, { name: "TooMuch" }, { name: "NotOwner" }, { name: "Empty" }],
    consts: [{ name: "FEE", type: u(64), value: n(2, u(64)) }],
    notes: [],
    warnings: [],
    entrypoints: [
      {
        name: "open",
        params: [{ name: "cap", type: u(64) }],
        body: [{ k: "assign", target: cfg, value: { k: "struct", name: "Config", fields: [{ name: "owner", value: caller }, { name: "cap", value: v("cap") }] } }],
      },
      {
        name: "deposit",
        params: [],
        payable: true,
        body: [
          { k: "require", cond: bin("==", { k: "field", of: cfg, name: "phase" }, { k: "lit", type: { k: "named", name: "Phase" }, value: "Open" }), error: "Closed" },
          { k: "require", cond: bin("<=", { k: "value" }, { k: "field", of: cfg, name: "cap" }), error: "TooMuch" },
          { k: "assign", target: bal(caller), op: "+", value: { k: "value" } },
          { k: "assign", target: { k: "stateVal", state: "total" }, op: "+", value: { k: "value" }, checked: { error: "TooMuch" } },
          { k: "emit", event: "Deposited", args: [caller, { k: "cast", to: u(128), e: { k: "value" } }, bin(">", { k: "value" }, n(10))] },
        ],
      },
      {
        name: "withdraw",
        params: [{ name: "amount", type: u(128) }],
        returns: u(128),
        body: [
          // paresseux : le solde n'est lu que si le montant est non nul
          { k: "require", cond: bin("&&", bin(">", v("amount"), n(0)), bin(">=", bal(caller), v("amount"))), error: "Empty" },
          { k: "assign", target: bal(caller), op: "-", value: v("amount") },
          { k: "assign", target: { k: "stateVal", state: "total" }, op: "-", value: v("amount") },
          { k: "let", name: "fee", init: { k: "cond", c: bin(">", v("amount"), n(10)), t: { k: "const", name: "FEE" }, f: n(0, u(64)) } },
          { k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: caller }, amount: bin("-", v("amount"), v("fee")) },
          { k: "if", cond: bin(">", v("fee"), n(0)), then: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "field", of: cfg, name: "owner" } }, amount: v("fee") }] },
          { k: "return", value: bal(caller) },
        ],
      },
      {
        name: "close",
        params: [],
        body: [
          { k: "require", cond: bin("==", caller, { k: "field", of: cfg, name: "owner" }), error: "NotOwner" },
          { k: "assign", target: { k: "field", of: cfg, name: "phase" }, value: { k: "lit", type: { k: "named", name: "Phase" }, value: "Closed" } },
          { k: "assign", target: { k: "field", of: cfg, name: "frozen" }, value: { k: "un", op: "!", e: { k: "field", of: cfg, name: "frozen" } } },
        ],
      },
      {
        name: "maths",
        params: [{ name: "a", type: { k: "int", bits: 64 } }, { name: "b", type: { k: "int", bits: 64 } }, { name: "e", type: u(8) }],
        returns: { k: "int", bits: 64 },
        body: [
          // somme de 1 à e, puis a / b tronquée vers zéro, a % b, a ** e, décalages
          { k: "let", name: "i", type: u(8), init: n(0, u(8)) },
          { k: "let", name: "sum", type: u(64), init: n(0, u(64)) },
          { k: "while", cond: bin("<", v("i"), v("e")), body: [{ k: "assign", target: v("i"), op: "+", value: n(1, u(8)) }, { k: "assign", target: v("sum"), op: "+", value: { k: "cast", to: u(64), e: v("i") } }] },
          { k: "let", name: "q", init: bin("/", v("a"), v("b")) },
          { k: "let", name: "r", init: bin("%", v("a"), v("b")) },
          { k: "let", name: "p", init: bin("**", v("a"), v("e")) },
          { k: "let", name: "s", init: bin(">>", bin("<<", v("a"), n(3, u(8))), n(1, u(8))) },
          { k: "assign", target: { k: "stateVal", state: "drift" }, value: bin("+", bin("+", v("q"), v("r")), { k: "un", op: "-", e: v("s") }) },
          { k: "return", value: bin("+", bin("+", bin("*", v("q"), n(1000, { k: "int", bits: 64 })), v("p")), { k: "cast", to: { k: "int", bits: 64 }, e: v("sum") }) },
        ],
      },
      { name: "double_cap", params: [{ name: "times", type: u(64) }], view: true, returns: u(64), body: [{ k: "return", value: bin("*", { k: "field", of: cfg, name: "cap" }, v("times")) }] },
      { name: "narrow", params: [{ name: "x", type: u(256) }], returns: { k: "int", bits: 8 }, body: [{ k: "return", value: { k: "cast", to: { k: "int", bits: 8 }, e: v("x") } }] },
    ],
  };
}

const caisseScenario: Scenario = {
  name: "caisse : dépôts, retraits, clôture, arithmétique",
  accounts: { alice: 1000, bob: 500, carol: 0 },
  steps: [
    { call: "deposit", from: "alice", value: 5 },
    { call: "open", from: "carol", args: { cap: 100 } },
    { read: "config" },
    { call: "deposit", from: "alice", value: 60 },
    { call: "deposit", from: "bob", value: 101 },
    { call: "deposit", from: "bob", value: 7 },
    { read: "balances", key: "@alice" },
    { read: "total" },
    { call: "withdraw", from: "alice", args: { amount: 0 } },
    { call: "withdraw", from: "alice", args: { amount: 61 } },
    { call: "withdraw", from: "alice", args: { amount: 25 } },
    { call: "withdraw", from: "bob", args: { amount: 7 } },
    { call: "withdraw", from: "bob", args: { amount: 1 } },
    { read: "balances", key: "@bob" },
    { call: "close", from: "alice" },
    { call: "close", from: "carol" },
    { read: "config" },
    { call: "deposit", from: "alice", value: 1 },
    { call: "maths", from: "bob", args: { a: -17, b: 5, e: 3 } },
    { read: "drift" },
    { call: "maths", from: "bob", args: { a: 17, b: -5, e: 2 } },
    { call: "maths", from: "bob", args: { a: 3, b: 0, e: 2 } },
    { call: "maths", from: "bob", args: { a: 3000000, b: 1, e: 9 } },
    { call: "maths", from: "bob", args: { a: -1, b: 1, e: 255 } },
    { call: "double_cap", from: "bob", args: { times: 4 } },
    { call: "double_cap", from: "bob", args: { times: "18446744073709551615" } },
    { call: "narrow", from: "bob", args: { x: 200 } },
    { call: "narrow", from: "bob", args: { x: "115792089237316195423570985008687907853269984665640564039457584007913129639935" } },
    { call: "open", from: "bob", args: { cap: 1 }, value: 1 },
  ],
};

const KEY_A = `0x${"00".repeat(31)}0a`;
const KEY_B = `0x${"00".repeat(31)}0b`;
const counterScenario: Scenario = {
  name: "counter (Anchor) : création, pas, garde d'autorité, bornes",
  accounts: { alice: 10, bob: 10 },
  steps: [
    { call: "increment", from: "alice", args: { counter_key: KEY_A } },
    { call: "initialize", from: "alice", args: { counter_key: KEY_A, start: 5 }, at: 100 },
    { call: "initialize", from: "bob", args: { counter_key: KEY_A, start: 9 }, at: 101 },
    { read: "counter", key: KEY_A },
    { call: "increment", from: "alice", args: { counter_key: KEY_A }, at: 200 },
    { call: "increment", from: "bob", args: { counter_key: KEY_A }, at: 201 },
    { call: "add", from: "alice", args: { counter_key: KEY_A, amount: 1001 }, at: 202 },
    { call: "add", from: "alice", args: { counter_key: KEY_A, amount: 1000 }, at: 203 },
    { call: "decrement", from: "alice", args: { counter_key: KEY_A }, at: 300 },
    { read: "counter", key: KEY_A },
    { call: "initialize", from: "bob", args: { counter_key: KEY_B, start: "18446744073709551615" }, at: 301 },
    { call: "increment", from: "bob", args: { counter_key: KEY_B }, at: 302 },
    { call: "reset", from: "bob", args: { counter_key: KEY_B }, at: 303 },
    { call: "decrement", from: "bob", args: { counter_key: KEY_B }, at: 304 },
    { call: "increment", from: "bob", args: { counter_key: KEY_B }, value: 1, at: 305 },
    { read: "counter", key: KEY_B },
  ],
};

// ───────────────────────────── tests

describe("génération TON : séquestre natif", () => {
  const m = escrow();
  const r = generateTon(m);
  const fc = r.contract;

  it("renvoie le contrat FunC, son manifeste et le rapport de portage", () => {
    assert.deepEqual(validate(m), []);
    assert.deepEqual(Object.keys(r.files).sort(), ["native_escrow.PORTAGE.md", "native_escrow.fc", "native_escrow.ton.json"]);
    assert.equal(r.files["native_escrow.fc"], fc);
    assert.deepEqual(JSON.parse(r.files["native_escrow.ton.json"]), JSON.parse(JSON.stringify(r.manifest)));
    assert.match(r.files["native_escrow.PORTAGE.md"], /\*\*2\/3 point\(s\) d'entrée traduits sans TODO\.\*\*/);
    assert.match(r.files["native_escrow.PORTAGE.md"], /Licence du programme d'origine : \*\*MIT\*\*/);
  });

  it("un opcode de 32 bits par point d'entrée, aiguillage dans recv_internal", () => {
    const ops = r.manifest.entrypoints.map((e) => e.opcode);
    assert.equal(new Set(ops).size, 3);
    for (const e of r.manifest.entrypoints) {
      assert.match(fc, new RegExp(`const int op::${e.name} = 0x${e.opcode.toString(16).padStart(8, "0")};`));
      assert.match(fc, new RegExp(`if \\(op == op::${e.name}\\) \\{\\n    ep::${e.name}\\(in_msg_body\\);\\n    return \\(\\);`));
    }
    assert.match(fc, /\(\) recv_internal\(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body\) impure \{/);
    assert.match(fc, /throw\(0xffff\);\n\}/);
  });

  it("disposition des messages : en-tête commun, puis les paramètres (pour encoder un appel)", () => {
    assert.equal(r.manifest.header, "op:uint32 query_id:uint64 attached:Coins");
    const create = r.manifest.entrypoints[0];
    assert.deepEqual(create.params.fields.map((f) => [f.name, f.enc, f.bits]), [["payee", "uint", 256], ["seq", "uint", 32], ["finish_after", "uint", 64]]);
    assert.deepEqual(create.params.cells, [3]);
    assert.equal(create.payable, true);
    assert.match(epBody(fc, "escrow_create"), /int payee = body~load_uint\(256\);\n  int seq = body~load_uint\(32\);\n  int finish_after = body~load_uint\(64\);/);
    // plus de 3 mots de 256 bits : la suite passe dans une cellule en référence
    assert.deepEqual(packCells([{ enc: "uint", bits: 256 }, { enc: "uint", bits: 256 }, { enc: "uint", bits: 256 }, { enc: "uint", bits: 256 }], 220), [3, 1]);
  });

  it("état : cellule persistante, un dictionnaire par table, méthodes de lecture", () => {
    assert.deepEqual(r.manifest.storage.fields.map((f) => [f.name, f.enc]), [["funds", "coins"], ["escrow", "dict"]]);
    assert.match(fc, /\(\) load_data\(\) impure inline_ref \{\n  slice s = get_data\(\)\.begin_parse\(\);\n  storage::funds = s~load_coins\(\);\n  storage::escrow = s~load_dict\(\);\n\}/);
    assert.match(fc, /set_data\(begin_cell\(\)\.store_coins\(storage::funds\)\.store_dict\(storage::escrow\)\.end_cell\(\)\);/);
    // l'enregistrement dépasse ce qu'une feuille de dictionnaire porte avec sa clé : le dernier champ va en référence
    assert.match(fc, /storage::escrow = storage::escrow\.udict_set_builder\(256, key, begin_cell\(\)\.store_uint\(payer, 256\)\.store_uint\(payee, 256\)\.store_ref\(begin_cell\(\)\.store_uint\(amount, 256\)\.store_uint\(finish_after, 64\)\.end_cell\(\)\)\);/);
    assert.match(fc, /\(int, int, int, int, int\) get_escrow\(int key\) method_id \{/);
    assert.match(fc, /int get_funds\(\) method_id \{/);
  });

  it("caller = hash de l'expéditeur, now = heure du bloc, clé dérivée = SHA-256", () => {
    assert.match(fc, /\(int wc, int caller\) = parse_std_addr\(sender\);\n  throw_unless\(err::UnknownAddress, wc == 0\);/);
    assert.match(epBody(fc, "escrow_create"), /int escrow_key = key::escrow\(ctx::caller, seq\);/);
    assert.match(epBody(fc, "escrow_finish"), /throw_unless\(err::TooEarly, \(now\(\) >= _finish_after\d+\)\);/);
    assert.match(fc, /int key::escrow\(int payer, int seq\) inline \{\n  return string_hash\(begin_cell\(\)\.store_uint\(0x[0-9a-f]{64}, 256\)\.store_uint\(payer, 256\)\.store_uint\(seq, 256\)\.end_cell\(\)\.begin_parse\(\)\);/);
    // le client calcule la même clé
    assert.match(tonKey(m, "escrow", [5n, 7n]), /^0x[0-9a-f]{64}$/);
    assert.notEqual(tonKey(m, "escrow", [5n, 7n]), tonKey(m, "escrow", [5n, 8n]));
  });

  it("monnaie native : montant annoncé gardé, surplus rendu, paiement par message sortant", () => {
    const create = epBody(fc, "escrow_create");
    assert.match(create, /^  storage::funds \+= ctx::attached;/);
    const finish = epBody(fc, "escrow_finish");
    assert.match(finish, /^  throw_if\(err::NotPayable, ctx::attached > 0\);/);
    assert.match(finish, /transfer_native\(ctx::self, payee, amount\);/);
    // la suppression précède le paiement, comme dans le pivot
    assert.ok(finish.indexOf("escrow::del(") < finish.indexOf("transfer_native("));
    assert.match(fc, /throw_unless\(err::InsufficientGas, msg_value >= ctx::attached \+ MIN_GAS\);/);
    assert.match(fc, /raw_reserve\(ctx::balance - ctx::msg_value \+ ctx::attached - ctx::paid, 2\);/);
    assert.match(fc, /store_uint\(op::excesses, 32\)\.store_uint\(ctx::query_id, 64\)\.end_cell\(\), 130\);/);
  });

  it("erreurs → codes de sortie documentés ; événements → messages sortants externes", () => {
    assert.match(fc, /const int err::TooEarly = 1000;/);
    assert.equal(r.manifest.errors["1000"], "TooEarly");
    assert.equal(r.manifest.errors["65535"], "UnknownOp");
    assert.ok(Object.values(r.manifest.errors).includes("RecordMissing"));
    assert.match(fc, /\(\) emit::EscrowFinished\(int payee, int amount\) impure inline_ref \{\n  send_raw_message\(begin_cell\(\)\.store_uint\(0x30, 6\)\.store_uint\(0, 96\)\.store_uint\(1, 2\)\.store_ref\(begin_cell\(\)\.store_uint\(event::EscrowFinished, 32\)/);
    assert.equal(r.manifest.events[0].name, "EscrowFinished");
  });

  it("un élément opaque bloque le point d'entrée (NotPorted en première instruction), et il est compté", () => {
    assert.match(epBody(fc, "escrow_cancel"), /^  ;; TODO\(port\) \[ton\] \[xrpl\] exemple d'élément non traduit\n  throw\(err::NotPorted\);$/);
    assert.deepEqual(r.stats, { entrypoints: 3, blocked: 1, blockedNames: ["escrow_cancel"] });
    assert.deepEqual(r.entrypoints.map((e) => [e.name, e.ported]), [["escrow_create", true], ["escrow_finish", true], ["escrow_cancel", false]]);
  });

  it("signale les écarts de modèle (adresses, montant annoncé, sorties asynchrones)", () => {
    const w = r.warnings.join("\n");
    assert.match(w, /chaîne de travail 0/);
    assert.match(w, /ASYNCHRONES/);
    assert.match(w, /MIN_GAS/);
  });

  it("compilé et rejoué dans l'émulateur : même trace que la machine de référence", SANDBOX, async () => {
    const sc = JSON.parse(fs.readFileSync(path.join(here, "scenarios/native_escrow.json"), "utf8")) as Scenario;
    const { diffs, run } = await replay(m, sc);
    assert.deepEqual(diffs, []);
    // des réussites, des refus du contrat, et un appel que le portefeuille n'émet pas
    assert.deepEqual(run.calls.map((c) => (c.sent ? c.exitCode : "non émis")), [0, 1001, "non émis", 1000, 901, "non émis", 0, 1002, 900]);
    assert.ok(run.cost.every((g) => g < 1_000_000));
  });
});

describe("génération TON : programmes Solana (counter, vault)", { skip: !fs.existsSync(path.join(here, "../../05-solana-to-evm-porter/src/cli.ts")) && "dépôt lecteur 05-solana-to-evm-porter absent à côté de ce dossier" }, () => {
  const counter = solanaPivot("counter");
  const vault = solanaPivot("vault");

  it("counter : 5/5 points d'entrée, arithmétique vérifiée, erreur nommée du dépassement", () => {
    const r = generateTon(counter);
    assert.deepEqual(r.stats, { entrypoints: 5, blocked: 0, blockedNames: [] });
    assert.match(epBody(r.contract, "increment"), /math::add\(_count\d+, 1, 0, 0xffffffffffffffff, err::Overflow\)/);
    assert.match(epBody(r.contract, "add"), /throw_unless\(err::StepTooLarge, \(amount <= 1000\)\);/);
    assert.match(epBody(r.contract, "initialize"), /emit::CounterInitialized\(_authority\d+, start\);/);
    assert.match(r.contract, /int math::add\(int a, int b, int lo, int hi, int error\) impure inline_ref \{\n  \(int v, int nan\) = qadd\(a, b\);/);
    assert.doesNotMatch(r.contract, /transfer_native/); // aucun transfert : pas de code de paiement
  });

  it("vault : les jetons sont asynchrones sur TON → dépôt et retrait bloqués, avec la raison", () => {
    const r = generateTon(vault);
    assert.deepEqual(r.entrypoints.map((e) => [e.name, e.ported]), [["initialize_vault", true], ["deposit", false], ["withdraw", false], ["close_vault", true]]);
    assert.match(r.entrypoints[1].todos.join(), /jettons de TON sont asynchrones/);
    assert.match(epBody(r.contract, "deposit"), /^  ;; TODO\(port\) \[ton\] transfert de jetons[^\n]*\n  throw\(err::NotPorted\);$/);
    assert.deepEqual(r.stats.blockedNames, ["deposit", "withdraw"]);
    assert.match(r.warnings.join("\n"), /keyAddr/);
  });

  it("counter rejoué dans l'émulateur : même trace que la machine de référence", SANDBOX, async () => {
    const { diffs, run } = await replay(counter, counterScenario);
    assert.deepEqual(diffs, []);
    assert.ok(run.trace.filter((t) => t.ok).length >= 6 && run.trace.filter((t) => t.ok === false).length >= 6);
  });

  it("vault compile ; ses points d'entrée bloqués répondent NotPorted, le reste comme la référence", SANDBOX, async () => {
    const sc: Scenario = {
      name: "vault sur TON : ce qui touche aux jetons est refusé",
      accounts: { alice: 10 },
      steps: [
        { call: "deposit", from: "alice", args: { mint: "@alice", amount: 5 } },
        { call: "withdraw", from: "alice", args: { mint: "@alice", amount: 5 } },
        { call: "close_vault", from: "alice", args: { mint: "@alice" } },
      ],
    };
    const { diffs, run, ref } = await replay(vault, sc);
    // le contrat refuse ce que le générateur a bloqué ; la référence, elle, exécute le module complet
    assert.deepEqual(run.trace.map((t) => t.error), ["NotPorted", "NotPorted", "AccountNotInitialized"]);
    assert.deepEqual(ref.map((t) => t.error), ["AccountNotInitialized", "AccountNotInitialized", "AccountNotInitialized"]);
    assert.deepEqual(diffs.map((d) => [d.index, d.what]), [[0, "erreur"], [1, "erreur"]]);
  });
});

describe("génération TON : valeurs, map, struct, arithmétique (caisse écrite à la main)", () => {
  const m = caisse();
  const r = generateTon(m);

  it("7/7 points d'entrée ; valeurs d'état en variables globales, map en dictionnaire", () => {
    assert.deepEqual(validate(m), []);
    assert.deepEqual(r.stats, { entrypoints: 7, blocked: 0, blockedNames: [] });
    assert.deepEqual(r.manifest.storage.fields.map((f) => [f.name, f.enc, f.bits]), [["funds", "coins", 124], ["config.owner", "uint", 256], ["config.phase", "uint", 8], ["config.cap", "uint", 64], ["config.frozen", "bool", 1], ["total", "uint", 128], ["drift", "int", 64], ["balances", "dict", 256]]);
    assert.match(r.contract, /int balances::get\(int key\) impure inline_ref \{\n  \(slice v, int ok\) = storage::balances\.udict_get\?\(256, key\);\n  ifnot \(ok\) \{\n    return 0;/);
  });

  it("condition paresseuse, division tronquée, valeur renvoyée dans le message `result`", () => {
    const w = epBody(r.contract, "withdraw");
    assert.match(w, /int _t\d+ = \(amount > 0\);\n  if \(_t\d+\) \{\n    _t\d+ = \(balances::get\(ctx::caller\) >= amount\);\n  \}\n  throw_unless\(err::Empty, _t\d+\);/);
    assert.match(w, /reply::result\(balances::get\(ctx::caller\)\);\n  return \(\);/);
    assert.match(epBody(r.contract, "maths"), /math::sdiv\(a, b, \(-9223372036854775808\), 0x7fffffffffffffff, err::ArithmeticOverflow\)/);
    assert.match(r.contract, /store_uint\(op::result, 32\)\.store_uint\(ctx::query_id, 64\)\.store_int\(result, 257\)/);
  });

  it("un point d'entrée `view` sans effet est aussi une méthode de lecture", () => {
    assert.equal(r.manifest.entrypoints.find((e) => e.name === "double_cap")!.getter, "double_cap");
    assert.match(r.contract, /int double_cap\(int times\) method_id \{\n  load_data\(\);/);
    assert.equal(r.manifest.entrypoints.find((e) => e.name === "withdraw")!.getter, undefined);
  });

  it("rejouée dans l'émulateur : même trace que la machine de référence", SANDBOX, async () => {
    const { diffs, ref } = await replay(m, caisseScenario);
    assert.deepEqual(diffs, []);
    // le scénario passe bien par les erreurs visées
    for (const e of ["Closed", "TooMuch", "Empty", "NotOwner", "DivisionByZero", "ArithmeticOverflow", "NotPayable"]) assert.ok(ref.some((t) => t.error === e), e);
    assert.deepEqual(ref.filter((t) => t.returned !== undefined).map((t) => t.returned), ["35", "0", "-7907", "-2708", "31639", "400", "-56", "-1"]);
  });
});

describe("génération TON : ne jamais deviner", () => {
  const base = (): PivotModule => ({ pivot: PIVOT_VERSION, name: "edge", source: { chain: "evm" }, types: [], state: [], keyFns: [], events: [], errors: [{ name: "Nope" }], consts: [], notes: [], warnings: [], entrypoints: [] });
  const todo = (body: Stmt[], extra: Partial<PivotModule> = {}, params: { name: string; type: Type }[] = []): string => {
    const m = { ...base(), ...extra };
    m.entrypoints = [{ name: "f", params, body }];
    const r = generateTon(m);
    assert.equal(r.stats.blocked, 1);
    assert.match(epBody(r.contract, "f"), /throw\(err::NotPorted\);$/);
    return r.entrypoints[0].todos.join(" | ");
  };
  const tok: Expr = { k: "lit", type: { k: "address" }, value: "0x01" };

  it("jetons, solde d'un tiers, appel d'un autre contrat : asynchrones sur TON → bloqués", () => {
    assert.match(todo([{ k: "transfer", asset: { kind: "fungible", token: tok }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: n(1) }]), /transfert de jetons/);
    assert.match(todo([{ k: "let", name: "b", init: { k: "call", fn: "balance", args: [], asset: { kind: "fungible", token: tok } } }]), /solde en jetons/);
    assert.match(todo([{ k: "let", name: "b", init: { k: "call", fn: "balance", args: [{ k: "caller" }], asset: { kind: "native" } } }]), /solde natif d'un tiers/);
    assert.match(todo([{ k: "let", name: "x", init: { k: "xcall", target: tok, iface: "I", fn: "g", args: [], returns: u(64) } }]), /asynchrone sur TON/);
  });

  it("listes de textes ou de structs, clé de table non scalaire, indexation d'octets, hash : bloqués avec la raison", () => {
    assert.match(todo([], {}, [{ name: "labels", type: { k: "array", of: { k: "string" } } }]), /paramètre labels de type string\[\]/);
    assert.match(todo([], {}, [{ name: "grid", type: { k: "array", of: { k: "array", of: u(8) } } }]), /paramètre grid de type uint8\[\]\[\]/);
    assert.match(todo([{ k: "let", name: "b", init: { k: "index", of: v("raw"), index: n(0) } }], {}, [{ name: "raw", type: { k: "bytes" } }]), /indexation d'une valeur de type bytes/);
    assert.match(todo([{ k: "let", name: "h", init: { k: "call", fn: "hash", args: [n(1), n(2), n(3), n(4)] } }]), /plus de 3 mots/);
    assert.match(todo([{ k: "assign", target: { k: "mapGet", state: "by_name", key: { k: "lit", type: { k: "string" }, value: "x" } }, value: n(1) }], { state: [{ name: "by_name", layout: "map", key: { k: "string" }, value: u(256) }] }), /état by_name : clé de type string non traduite/);
    // cosignataires : bloqués seulement sur demande (le défaut est l'accord préalable)
    const m = { ...base(), entrypoints: [{ name: "f", params: [], body: [{ k: "require", cond: { k: "signed", who: tok }, error: "Nope" } as Stmt] }] };
    assert.match(generateTon(m, { cosigners: "block" }).entrypoints[0].todos.join(" "), /cosignataires/);
    assert.equal(generateTon(m).stats.blocked, 0);
  });

  it("textes et listes : formes documentées dans le manifeste (bytes, list), texte reçu remis en forme canonique", () => {
    const m = base();
    m.state = [{ name: "note", layout: "value", value: { k: "string" } }, { name: "scores", layout: "value", value: { k: "array", of: u(64) } }];
    m.events = [{ name: "Noted", fields: [{ name: "text", type: { k: "string" } }] }];
    m.entrypoints = [
      { name: "f", params: [{ name: "label", type: { k: "string" } }, { name: "xs", type: { k: "array", of: u(64) } }], returns: { k: "string" }, body: [
        { k: "require", cond: bin("!=", v("label"), { k: "lit", type: { k: "string" }, value: "" }), error: "Nope" },
        { k: "assign", target: { k: "stateVal", state: "note" }, value: v("label") },
        { k: "assign", target: { k: "stateVal", state: "scores" }, value: v("xs") },
        { k: "emit", event: "Noted", args: [{ k: "lit", type: { k: "string" }, value: "é" }] },
        { k: "return", value: { k: "stateVal", state: "note" } },
      ] },
    ];
    const r = generateTon(m);
    assert.equal(r.stats.blocked, 0);
    const f = r.manifest.entrypoints[0];
    assert.deepEqual(f.params.fields.map((x) => [x.name, x.enc, x.item ?? null]), [["label", "bytes", null], ["xs", "list", { enc: "uint", bits: 64 }]]);
    assert.deepEqual(f.returnsLayout?.fields.map((x) => x.enc), ["bytes"]);
    assert.deepEqual(r.manifest.storage.fields.map((x) => x.enc), ["coins", "bytes", "list"]);
    const body = epBody(r.contract, "f");
    assert.match(body, /cell label = body~load_dict\(\);\n  tuple xs = list::load\(body~load_dict\(\), 64, false\);\n  label = bytes::canon\(label\);/);
    assert.match(body, /throw_unless\(err::Nope, \(~ bytes::eq\(label, bytes::none\(\)\)\)\);/);
    assert.match(body, /emit::Noted\(begin_cell\(\)\.store_slice\("c3a9"s\)\.end_cell\(\)\);/);
    assert.match(body, /reply::value\(begin_cell\(\)\.store_dict\(storage::note\)\.end_cell\(\)\);/);
    assert.match(r.contract, /global cell storage::note;\nglobal tuple storage::scores;/);
    // un contrat sans texte ni liste n'en porte aucune trace
    assert.doesNotMatch(generateTon(escrow()).contract, /bytes::|list::|cosign/);
  });

  it("cosignataires : accord préalable (cosign::op_approve) consommé par l'appel, comme l'interpréteur TON", () => {
    const m = base();
    m.entrypoints = [{ name: "approve", params: [{ name: "who", type: { k: "address" } }], body: [{ k: "require", cond: { k: "signed", who: v("who") }, error: "Nope" }] }];
    const r = generateTon(m);
    assert.equal(r.stats.blocked, 0);
    assert.equal(r.manifest.cosign?.approve, 0x50560003);
    assert.equal(r.manifest.entrypoints[0].cosigners, true);
    assert.deepEqual(r.manifest.entrypoints[0].params.fields.map((x) => x.name), ["$cosigners", "who"]);
    assert.equal(r.manifest.storage.fields.at(-1)?.name, "$approvals");
    assert.match(epBody(r.contract, "approve"), /ctx::cosigners = body~load_dict\(\);\n  int who = body~load_uint\(256\);\n  cosign::check\(\);\n  throw_unless\(err::Nope, cosign::signed\(who\)\);/);
    assert.match(r.contract, /\(cell rest, int found\) = ctx::approvals\.udict_delete\?\(256, approval_key\(ctx::call_hash, ctx::caller, who\)\);\n      throw_unless\(err::BadSignature, found\);/);
    assert.match(r.contract, /if \(op == cosign::op_approve\) \{/);
  });

  it("sous-programmes : dépliés ; ce qui changerait l'ordre ou le nombre des appels est bloqué avec la raison", () => {
    assert.equal(generateTon(atelier()).stats.blocked, 0);
    const r = generateTon({ ...atelier(refused.map((x) => ({ name: x.name, params: [{ name: "x", type: u(64) }], body: x.body }))), name: "atelier_refus" });
    assert.deepEqual(r.stats.blockedNames, refused.map((x) => x.name));
    for (const x of refused) assert.match(r.entrypoints.find((e) => e.name === x.name)!.todos.join(" "), x.why, x.name);
    const o = generateTon(ordered());
    assert.deepEqual(o.stats.blockedNames, ["before", "twice", "nested"]);
    for (const e of o.entrypoints) assert.match(e.todos.join(" "), /au milieu d'une expression/, e.name);
  });

  it("méthodes de lecture : jamais le nom d'une primitive (now), d'un mot de Fift (count) ni du lecteur d'un état", () => {
    const m = base();
    m.state = [{ name: "count", layout: "value", value: u(64) }];
    const st: Expr = { k: "stateVal", state: "count" };
    m.entrypoints = [
      { name: "bump", params: [], body: [{ k: "assign", target: st, op: "+", value: n(5, u(64)) }] },
      { name: "now", params: [], view: true, returns: u(64), body: [{ k: "return", value: { k: "now" } }] },
      { name: "count", params: [], view: true, returns: u(64), body: [{ k: "return", value: bin("+", st, n(1, u(64))) }] },
      { name: "get_count", params: [], view: true, returns: u(64), body: [{ k: "return", value: bin("+", st, n(2, u(64))) }] },
    ];
    const r = generateTon(m);
    assert.deepEqual(r.manifest.entrypoints.map((e) => e.getter), [undefined, "now", "count", "view_get_count"]);
    assert.match(r.contract, /int view::now\(\) method_id\(\d+\) \{/);
    assert.match(r.contract, /int view::count\(\) method_id\(\d+\) \{/);
    assert.match(r.contract, /int view_get_count\(\) method_id \{/);
    assert.match(r.contract, /int get_count\(\) method_id \{\n  load_data\(\);\n  return storage::count;/);
  });

  it("`signed` peut être écrit `x == caller` sur demande, avec un avertissement", () => {
    const m = base();
    m.entrypoints = [{ name: "f", params: [{ name: "who", type: { k: "address" } }], body: [{ k: "require", cond: { k: "signed", who: v("who") }, error: "Nope" }] }];
    const r = generateTon(m, { cosigners: "caller-only" });
    assert.equal(r.stats.blocked, 0);
    assert.match(epBody(r.contract, "f"), /throw_unless\(err::Nope, \(who == ctx::caller\)\);/);
    assert.match(r.warnings.join("\n"), /plus strict que la machine de référence/);
  });

  it("le solde natif du contrat est ce qu'il doit au programme, pas son solde réel (gaz, loyer)", () => {
    const m = base();
    m.entrypoints = [{ name: "f", params: [], returns: u(256), body: [{ k: "return", value: { k: "call", fn: "balance", args: [], asset: { kind: "native" } } }] }];
    assert.match(epBody(generateTon(m).contract, "f"), /reply::result\(storage::funds\);/);
  });

  it("les cas bloqués compilent quand même (le reste du contrat est déposable)", SANDBOX, async () => {
    const { compileFunC } = await import("../src/run-ton-gen.ts");
    const m = base();
    m.state = [{ name: "note", layout: "value", value: { k: "string" } }];
    m.entrypoints = [
      { name: "a", params: [{ name: "label", type: { k: "string" } }], body: [] },
      { name: "b", params: [], body: [{ k: "transfer", asset: { kind: "fungible", token: tok }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: n(1) }] },
      { name: "c", params: [], returns: u(256), body: [{ k: "return", value: { k: "call", fn: "balance", args: [], asset: { kind: "native" } } }] },
    ];
    const r = generateTon(m);
    // `a` (texte en paramètre, texte en état) est traduit depuis que les textes le sont ; `b` (jetons) reste bloqué
    assert.deepEqual(r.stats.blockedNames, ["b"]);
    assert.ok((await compileFunC(r.contract)).length > 100);
  });
});

// ───────────────────────────── constructions récentes, prouvées dans l'émulateur

describe("génération TON : sous-programmes, cosignataires, textes, listes, structs renvoyés — rejoués dans l'émulateur", () => {
  const here14 = new URL("../../", import.meta.url).pathname;
  const same = async (m: PivotModule, sc: Scenario, tweaks = {}) => {
    const r = await replay(m, sc, tweaks);
    assert.deepEqual(r.diffs, []);
    return r;
  };

  it("méthodes de lecture au nom délicat (now, count, get_count) : compilées, appelées par leur nom", SANDBOX, async () => {
    const m: PivotModule = { pivot: PIVOT_VERSION, name: "names", source: { chain: "pivot" }, types: [], state: [{ name: "count", layout: "value", value: u(64) }], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], entrypoints: [] };
    const st: Expr = { k: "stateVal", state: "count" };
    m.entrypoints = [
      { name: "bump", params: [], body: [{ k: "assign", target: st, op: "+", value: n(5, u(64)) }] },
      { name: "now", params: [], view: true, returns: u(64), body: [{ k: "return", value: { k: "now" } }] },
      { name: "count", params: [], view: true, returns: u(64), body: [{ k: "return", value: bin("+", st, n(1, u(64))) }] },
      { name: "get_count", params: [], view: true, returns: u(64), body: [{ k: "return", value: bin("+", st, n(2, u(64))) }] },
    ];
    const { run } = await same(m, { name: "noms", accounts: { alice: 0 }, steps: [{ call: "bump", from: "alice", at: 77 }, { call: "count", from: "alice" }, { call: "now", from: "alice", at: 78 }, { read: "count" }] });
    assert.deepEqual([await run.get("count"), await run.get("get_count"), await run.get("view_get_count"), await run.get("now")], [6n, 5n, 7n, 78n]);
  });

  // sans les deux étapes du plafond de tours : il est propre à la machine de référence (sur TON, le gaz borne une boucle)
  const atelierSteps: Scenario = { name: "atelier", accounts: Object.fromEntries(Object.entries(atelierScenario.accounts).map(([k, x]) => [k, x.toString()])), steps: atelierScenario.steps.filter((s) => s.call !== "spin") as Scenario["steps"] };
  it("atelier : sous-programmes dépliés, boucles, listes en paramètre, textes, cosignataires — même trace que la référence", SANDBOX, async () => {
    const { run } = await same(atelier(), atelierSteps);
    assert.deepEqual(run.trace.map((t) => t.error ?? "ok"), atelierSteps.steps.map((s) => (s as { expect?: string }).expect));
    // listes envoyées un élément par cellule : même résultat
    await same(atelier(), atelierSteps, { listChunk: 1 });
  });

  for (const name of ["textes", "signataires", "formes", "calculs"]) {
    it(`corpus « ${name} » : même trace que la machine de référence`, SANDBOX, async () => {
      const { m, sc } = corpusCase(name).build();
      const g = generateTon(m);
      // la référence joue le module tel que TON le porte : un point d'entrée bloqué y est un élément opaque
      const ported: PivotModule = { ...m, entrypoints: m.entrypoints.map((ep) => (g.stats.blockedNames.includes(ep.name) ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: "bloqué pour TON" }] } : ep)) };
      console.log(`  corpus ${name} sur TON : ${g.stats.entrypoints - g.stats.blocked}/${g.stats.entrypoints} points d'entrée${g.stats.blocked ? ` (bloqués : ${g.entrypoints.filter((e) => !e.ported).map((e) => `${e.name} — ${e.todos[0]}`).join(" ; ")})` : ""}`);
      const { runOnTonGenerated } = await import("../src/run-ton-gen.ts");
      const run = await runOnTonGenerated(m, sc);
      assert.deepEqual(compare(await runOnVm(ported, sc), run.trace), []);
      // textes envoyés par morceaux de 5 octets : le contrat les remet en forme, même trace
      if (name === "textes") assert.deepEqual(compare(await runOnVm(ported, sc), (await runOnTonGenerated(m, sc, { tweaks: { textChunk: 5 } })).trace), []);
    });
  }

  const t = tally();
  it("tally (Rust natif Solana, lu par 09-solana-native-reader) : signature du propriétaire, par l'appelant ou par un accord préalable", { ...SANDBOX, skip: SANDBOX.skip || (!t && "09-solana-native-reader absent") }, async () => {
    const { run } = await same(t!, tallying);
    assert.deepEqual(run.trace.filter((x) => x.ok !== undefined).map((x) => x.error ?? "ok"), TALLYING_RESULTS);
  });

  it("tally : un accord ne sert qu'une fois — le même appel refait sans nouvel accord est refusé (BadSignature)", { ...SANDBOX, skip: SANDBOX.skip || (!t && "09-solana-native-reader absent") }, async () => {
    const cosigned = tallying.steps[7];
    const sc: Scenario = { ...tallying, steps: [...tallying.steps.slice(0, 7), cosigned, cosigned, cosigned, { read: "tallys", key: "@t1" }] };
    const ref = await runOnVm(t!, sc);
    // étape 8 : aucun accord envoyé (celui de l'étape 7 est consommé) ; étape 9 : accord neuf
    const r = await replay(t!, sc, { noApproval: (i) => i === 8 });
    assert.deepEqual(ref.slice(7, 10).map((x) => x.error ?? "ok"), ["ok", "ok", "ok"]);
    assert.deepEqual(r.run.trace.slice(7, 10).map((x) => x.error ?? "ok"), ["ok", "BadSignature", "ok"]);
    assert.equal((r.run.trace[10].read as { count: string }).count, "702");
  });

  const spl = splToken();
  for (const name of SPL_SCENARIOS) {
    it(`SPL Token (lu par 09-solana-native-reader), scénario ${name} : même trace que la référence`, { ...SANDBOX, timeout: 1_800_000, skip: SANDBOX.skip || (!spl && "09-solana-native-reader absent") }, async () => {
      const g = generateTon(spl!);
      const ported: PivotModule = { ...spl!, entrypoints: spl!.entrypoints.map((ep) => (g.stats.blockedNames.includes(ep.name) ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: "bloqué pour TON" }] } : ep)) };
      const sc = splScenario(name);
      const { runOnTonGenerated } = await import("../src/run-ton-gen.ts");
      const run = await runOnTonGenerated(spl!, sc, { generated: generateTon(spl!, { minGas: 10_000_000n }) });
      assert.deepEqual(compare(await runOnVm(ported, sc), run.trace), []);
      console.log(`  SPL ${name} sur TON : ${run.trace.filter((x) => x.ok).length} appels réussis, ${run.trace.filter((x) => x.error === "NotPorted").length} NotPorted, ${run.trace.filter((x) => x.ok === false && x.error !== "NotPorted").length} autres refus ; gaz max ${Math.max(...run.cost)}`);
    });
  }

  const readers: [string, string, string[], string[]][] = [
    ["14-ton-reader", "FunC → TON (aller-retour)", ["examples/counter.fc", "examples/escrow.fc", "examples/jar.fc", "examples/escrow.fc"], ["counter", "escrow", "jar", "escrow_refund"]],
    ["11-cosmwasm-reader", "CosmWasm → TON (textes en état, structs renvoyés)", ["examples/counter", "examples/escrow", "examples/vault"], ["counter", "escrow", "vault"]],
    ["12-near-reader", "NEAR → TON", ["examples/counter", "examples/donation-jar", "examples/escrow"], ["counter", "donation-jar", "escrow"]],
    ["08-evm-reader", "Solidity → TON (textes, concat)", ["examples/Nft.sol", "examples/Coin.sol", "examples/RoleCoin.sol"], ["nft", "coin", "role_coin"]],
  ];
  for (const [reader, label, examples, scenarios] of readers)
    examples.forEach((ex, i) => {
      const file = `${here14}${reader}/test/scenarios/${scenarios[i]}.json`;
      const m = fs.existsSync(file) ? readWith(reader, [`${here14}${reader}/${ex}`]) : undefined;
      it(`${label} : ${ex}, scénario ${scenarios[i]} — même trace que la référence`, { ...SANDBOX, timeout: 1_800_000, skip: SANDBOX.skip || (!m && `${reader} absent`) }, async () => {
        const whole = JSON.parse(fs.readFileSync(file, "utf8")) as Scenario;
        // l'émulateur refuse de remonter le temps : le scénario s'arrête à la première étape datée avant la précédente
        let clock = 0;
        const stop = whole.steps.findIndex((s) => "call" in s && s.at !== undefined && (s.at < clock || ((clock = s.at), false)));
        const sc: Scenario = stop < 0 ? whole : { ...whole, steps: whole.steps.slice(0, stop) };
        const g = generateTon(m!);
        const ported: PivotModule = { ...m!, entrypoints: m!.entrypoints.map((ep) => (g.stats.blockedNames.includes(ep.name) ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: "bloqué pour TON" }] } : ep)) };
        const { runOnTonGenerated } = await import("../src/run-ton-gen.ts");
        const run = await runOnTonGenerated(m!, sc);
        assert.deepEqual(compare(await runOnVm(ported, sc), run.trace), []);
        console.log(`  ${reader} ${ex} sur TON : ${g.stats.entrypoints - g.stats.blocked}/${g.stats.entrypoints} points d'entrée, ${sc.steps.length}/${whole.steps.length} étapes, ${run.trace.filter((x) => x.ok).length} appels réussis, ${run.trace.filter((x) => x.error === "NotPorted").length} NotPorted`);
      });
    });
});
