// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur CosmWasm. La compilation et l'exécution Rust sont optionnelles :
//   PIVOT_COSMWASM=1 [PIVOT_COSMWASM_TARGET=/dossier/de/compilation] node --test test/gen-cosmwasm.test.ts
// Avec le drapeau, chaque contrat GÉNÉRÉ est compilé, puis un scénario y est rejoué dans
// cw-multi-test et sa trace comparée à celle de la machine de référence.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateCosmwasm } from "../src/gen-cosmwasm.ts";
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { cosmwasmTargetDir, runOnGeneratedCosmwasm, writeCosmwasmCrate } from "../src/run-gen-cosmwasm.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { corpusCase } from "./corpus.ts";
import { atelier, atelierScenario, refused } from "./fixture-atelier.ts";
import { minting, nativeMint, ordered, readWith, spinner, spinning, SPL_SCENARIOS, splScenario, splToken, tally, tallying, TALLYING_RESULTS } from "./fixture-calls.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256, signed256Scenario } from "./fixture-int256.ts";
import { wrapping, wrappingScenario } from "./fixture-wrap.ts";

const here = (p: string) => new URL(p, import.meta.url).pathname;
const cargoOff = !process.env.PIVOT_COSMWASM;
const T = { timeout: 1_800_000 };

// ── petit langage pour écrire le module d'essai
const u = (bits: number): Type => ({ k: "uint", bits });
const ADDR: Type = { k: "address" };
const STR: Type = { k: "string" };
const BOOL: Type = { k: "bool" };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u(256)): Expr => ({ k: "lit", type, value: String(value) });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const caller: Expr = { k: "caller" };
const sv = (state: string): Expr => ({ k: "stateVal", state });
const mg = (state: string, key: Expr): Expr => ({ k: "mapGet", state, key });
const ret = (value: Expr): Stmt => ({ k: "return", value });

/** Module d'essai : état `value` et `map`, arithmétique vérifiée, conversions, textes, lectures, boucle, natif. */
export function ledger(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "ledger",
    source: { chain: "pivot", license: "MIT" },
    types: [
      { kind: "enum", name: "Status", variants: ["Open", "Closed"] },
      { kind: "struct", name: "Info", fields: [{ name: "owner", type: ADDR }, { name: "label", type: STR }, { name: "hits", type: u(32) }] },
    ],
    state: [
      { name: "total", layout: "value", value: u(128) },
      { name: "status", layout: "value", value: { k: "named", name: "Status" } },
      { name: "info", layout: "value", value: { k: "named", name: "Info" } },
      { name: "small", layout: "value", value: u(8) },
      { name: "balances", layout: "map", key: ADDR, value: u(128) },
      { name: "names", layout: "map", key: u(64), value: STR },
    ],
    keyFns: [],
    events: [
      { name: "Deposited", fields: [{ name: "who", type: ADDR }, { name: "amount", type: u(128) }, { name: "memo", type: STR }, { name: "first", type: BOOL }] },
      { name: "StatusChanged", fields: [{ name: "status", type: { k: "named", name: "Status" } }] },
    ],
    errors: [{ name: "Zero", message: "montant nul" }, { name: "TooMuch" }, { name: "NotOwner" }, { name: "IsClosed" }],
    consts: [
      { name: "FEE_BPS", type: u(64), value: n(250, u(64)) },
      { name: "BIG", type: u(256), value: n((1n << 200n).toString()) },
    ],
    notes: [],
    warnings: [],
    entrypoints: [
      { name: "claim", params: [{ name: "label", type: STR }], body: [{ k: "assign", target: { k: "field", of: sv("info"), name: "owner" }, value: caller }, { k: "assign", target: { k: "field", of: sv("info"), name: "label" }, value: v("label") }] },
      {
        name: "deposit",
        params: [{ name: "memo", type: STR }],
        payable: true,
        body: [
          { k: "require", cond: bin("!=", sv("status"), { k: "lit", type: { k: "named", name: "Status" }, value: "Closed" }), error: "IsClosed" },
          { k: "require", cond: bin(">", { k: "value" }, n(0)), error: "Zero" },
          { k: "let", name: "first", init: bin("==", mg("balances", caller), n(0)) },
          { k: "assign", target: mg("balances", caller), op: "+", value: { k: "value" } },
          { k: "assign", target: sv("total"), op: "+", value: { k: "value" } },
          { k: "assign", target: { k: "field", of: sv("info"), name: "hits" }, op: "+", value: n(1) },
          { k: "emit", event: "Deposited", args: [caller, { k: "value" }, v("memo"), v("first")] },
        ],
      },
      {
        name: "withdraw",
        params: [{ name: "amount", type: u(128) }],
        body: [
          { k: "require", cond: bin(">=", mg("balances", caller), v("amount")), error: "TooMuch" },
          { k: "assign", target: mg("balances", caller), op: "-", value: v("amount") },
          { k: "assign", target: sv("total"), op: "-", value: v("amount") },
          { k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: caller }, amount: v("amount") },
          ret(mg("balances", caller)),
        ],
        returns: u(128),
      },
      {
        name: "close",
        params: [],
        body: [
          { k: "require", cond: bin("==", caller, { k: "field", of: sv("info"), name: "owner" }), error: "NotOwner" },
          { k: "assign", target: sv("status"), value: { k: "lit", type: { k: "named", name: "Status" }, value: "Closed" } },
          { k: "emit", event: "StatusChanged", args: [sv("status")] },
        ],
      },
      { name: "scale", params: [{ name: "x", type: u(8) }], body: [{ k: "assign", target: sv("small"), value: bin("+", bin("*", sv("small"), v("x")), n(1)) }] },
      { name: "set_name", params: [{ name: "id", type: u(64) }, { name: "name", type: STR }], body: [{ k: "assign", target: mg("names", v("id")), value: { k: "call", fn: "concat", args: [v("name"), { k: "lit", type: STR, value: "-" }, { k: "call", fn: "text", args: [v("id")] }] } }] },
      { name: "fee", view: true, params: [{ name: "amount", type: u(128) }], returns: u(128), body: [ret(bin("/", bin("*", v("amount"), { k: "const", name: "FEE_BPS" }), n(10000)))] },
      { name: "div", view: true, params: [{ name: "a", type: u(64) }, { name: "b", type: u(64) }], returns: u(64), body: [ret(bin("+", bin("/", v("a"), v("b")), bin("%", v("a"), v("b"))))] },
      {
        name: "sum_to",
        view: true,
        params: [{ name: "limit", type: u(64) }],
        returns: u(64),
        body: [
          { k: "let", name: "i", type: u(64), init: n(0) },
          { k: "let", name: "acc", type: u(64), init: n(0) },
          { k: "while", cond: bin("<", v("i"), v("limit")), body: [{ k: "assign", target: v("i"), op: "+", value: n(1) }, { k: "assign", target: v("acc"), op: "+", value: v("i") }] },
          ret(v("acc")),
        ],
      },
      { name: "name_len", view: true, params: [{ name: "id", type: u(64) }], returns: u(64), body: [ret({ k: "call", fn: "len", args: [mg("names", v("id"))] })] },
      { name: "wrap8", view: true, params: [{ name: "x", type: u(64) }], returns: u(8), body: [ret({ k: "cast", to: u(8), e: bin("+", v("x"), n(250)) })] },
      { name: "pick", view: true, params: [{ name: "a", type: u(64) }, { name: "b", type: u(64) }], returns: u(64), body: [ret({ k: "cond", c: bin("&&", bin(">", v("a"), v("b")), { k: "un", op: "!", e: bin("==", v("b"), n(0)) }), t: { k: "call", fn: "min", args: [v("a"), v("b")] }, f: { k: "call", fn: "max", args: [v("a"), v("b")] } })] },
      { name: "big", view: true, params: [{ name: "x", type: u(128) }], returns: u(256), body: [ret(bin("+", { k: "const", name: "BIG" }, v("x")))] },
      { name: "shift", view: true, params: [{ name: "x", type: u(32) }, { name: "by", type: u(32) }], returns: u(32), body: [ret(bin("|", bin("<<", v("x"), v("by")), bin(">>", v("x"), v("by"))))] },
      { name: "held", view: true, params: [], returns: u(128), body: [ret({ k: "call", fn: "balance", args: [] })] },
      { name: "is_closed", view: true, params: [], returns: BOOL, body: [ret(bin("==", sv("status"), { k: "lit", type: { k: "named", name: "Status" }, value: "Closed" }))] },
    ],
  };
}

const LEDGER_SCENARIO: Scenario = {
  name: "module d'essai : dépôts, retraits, arithmétique, lectures",
  accounts: { alice: 1000, bob: 50 },
  steps: [
    { call: "deposit", from: "alice", args: { memo: "début" }, value: 0 },
    { call: "claim", from: "alice", args: { label: "caisse" } },
    { call: "deposit", from: "alice", args: { memo: "un" }, value: 300, at: 10 },
    { call: "deposit", from: "alice", args: { memo: "deux" }, value: 25 },
    { call: "deposit", from: "bob", args: { memo: "trop" }, value: 51 },
    { call: "deposit", from: "bob", args: { memo: "bob" }, value: 50 },
    { read: "balances", key: "@alice" },
    { read: "balances", key: "@contract" },
    { read: "total" },
    { read: "info" },
    { call: "held", from: "bob" },
    { call: "withdraw", from: "bob", args: { amount: 51 } },
    { call: "withdraw", from: "bob", args: { amount: 20 } },
    { call: "withdraw", from: "alice", args: { amount: 0 } },
    { call: "withdraw", from: "bob", args: { amount: 5 }, value: 1 },
    { read: "total" },
    { call: "scale", from: "bob", args: { x: 200 } },
    { call: "scale", from: "bob", args: { x: 200 } },
    { call: "scale", from: "bob", args: { x: 200 } },
    { read: "small" },
    { call: "set_name", from: "bob", args: { id: 7, name: "héron" } },
    { read: "names", key: 7 },
    { read: "names", key: 8 },
    { call: "name_len", from: "bob", args: { id: 7 } },
    { call: "set_name", from: "bob", args: { id: 9, name: "x".repeat(1023) } },
    { call: "fee", from: "bob", args: { amount: "1000000000000000000000000" } },
    { call: "fee", from: "bob", args: { amount: "340282366920938463463374607431768211455" } },
    { call: "div", from: "bob", args: { a: 17, b: 5 } },
    { call: "div", from: "bob", args: { a: 17, b: 0 } },
    { call: "sum_to", from: "bob", args: { limit: 100 } },
    { call: "wrap8", from: "bob", args: { x: 10 } },
    { call: "wrap8", from: "bob", args: { x: "18446744073709551615" } },
    { call: "pick", from: "bob", args: { a: 9, b: 4 } },
    { call: "pick", from: "bob", args: { a: 3, b: 4 } },
    { call: "pick", from: "bob", args: { a: 3, b: 0 } },
    { call: "big", from: "bob", args: { x: 5 } },
    { call: "shift", from: "bob", args: { x: 4042322160, by: 4 } },
    { call: "shift", from: "bob", args: { x: 4042322160, by: 40 } },
    { call: "is_closed", from: "bob" },
    { call: "close", from: "bob" },
    { call: "close", from: "alice" },
    { call: "is_closed", from: "bob" },
    { read: "status" },
    { call: "deposit", from: "alice", args: { memo: "fermé" }, value: 1 },
  ],
};

const COUNTER_KEY = `0x${"11".repeat(32)}`;
const COUNTER_SCENARIO: Scenario = {
  name: "compteur Solana : création, pas, bornes, autorité",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "increment", from: "alice", args: { counter_key: COUNTER_KEY } },
    { call: "initialize", from: "alice", args: { counter_key: COUNTER_KEY, start: 5 }, at: 100 },
    { call: "initialize", from: "bob", args: { counter_key: COUNTER_KEY, start: 9 } },
    { read: "counter", key: COUNTER_KEY },
    { call: "increment", from: "alice", args: { counter_key: COUNTER_KEY }, at: 200 },
    { call: "increment", from: "bob", args: { counter_key: COUNTER_KEY } },
    { call: "add", from: "alice", args: { counter_key: COUNTER_KEY, amount: 1001 } },
    { call: "add", from: "alice", args: { counter_key: COUNTER_KEY, amount: 1000 } },
    { call: "decrement", from: "alice", args: { counter_key: COUNTER_KEY } },
    { read: "counter", key: COUNTER_KEY },
    { call: "reset", from: "alice", args: { counter_key: COUNTER_KEY } },
    { call: "decrement", from: "alice", args: { counter_key: COUNTER_KEY } },
    { call: "add", from: "alice", args: { counter_key: COUNTER_KEY, amount: 1 }, value: 0 },
    { read: "counter", key: COUNTER_KEY },
    { read: "counter", key: `0x${"22".repeat(32)}` },
  ],
};

describe("génération CosmWasm", () => {
  const p = generateCosmwasm(escrow());
  const src = p.files["src/contract.rs"];

  it("produit un crate CosmWasm complet", () => {
    for (const f of ["Cargo.toml", "src/lib.rs", "src/contract.rs", "src/msg.rs", "src/state.rs", "src/error.rs", "PORTING_NOTES.md"]) assert.ok(p.files[f], f);
    assert.equal(p.crateName, "native_escrow_cosmwasm");
    assert.match(p.files["Cargo.toml"], /cosmwasm-std = "2\.2"/);
    assert.match(p.files["Cargo.toml"], /cw-multi-test = "2"/);
    assert.match(p.files["Cargo.toml"], /overflow-checks = true/);
    assert.match(p.files["PORTING_NOTES.md"], /Licence du programme d'origine : \*\*MIT\*\*/);
    assert.match(src, /pub fn instantiate\(deps: DepsMut, _env: Env, _info: MessageInfo, msg: InstantiateMsg\) -> Result<Response, ContractError>/);
    assert.match(src, /pub fn execute\(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg\)/);
    assert.match(src, /pub fn query\(deps: Deps, env: Env, msg: QueryMsg\)/);
  });

  it("messages : un variant par point d'entrée, les adresses arrivent en texte et sont validées", () => {
    const msg = p.files["src/msg.rs"];
    assert.match(msg, /pub struct InstantiateMsg \{[^}]*pub denom: String,/);
    assert.match(msg, /pub enum ExecuteMsg \{\n\s+EscrowCreate \{\n\s+payee: String,\n\s+seq: u32,\n\s+finish_after: u64,\n\s+\},\n\s+EscrowFinish \{\n\s+escrow_key: HexBinary,\n\s+\},\n\s+EscrowCancel \{\},/);
    assert.match(msg, /#\[returns\(Option<Escrow>\)\]\n\s+GetEscrow \{/);
    assert.match(src, /let payee: Addr = address_arg\(deps.api, &payee\)\?;/);
  });

  it("records → Map<&[u8], T> ; clés → SHA-256 des parties", () => {
    assert.match(p.files["src/state.rs"], /pub const ESCROW: Map<&\[u8\], Escrow> = Map::new\("escrow"\);/);
    assert.match(p.files["src/state.rs"], /pub struct Escrow \{\n\s+pub payer: Addr,\n\s+pub payee: Addr,\n\s+pub amount: Uint256,\n\s+pub finish_after: u64,\n\}/);
    assert.match(src, /pub fn derive_escrow_key\(payer: &Addr, seq: u32\) -> HexBinary \{/);
    assert.match(src, /HexBinary::from\(Sha256::digest\(&data\)\.to_vec\(\)\)/);
    assert.match(src, /ESCROW\.remove\(deps\.storage, escrow_key\.as_slice\(\)\);/);
    assert.match(src, /if ESCROW\.has\(deps\.storage, escrow_key\.as_slice\(\)\) \{\n\s+return Err\(ContractError::AlreadyExists\);/);
  });

  it("monnaie native : info.funds à l'entrée, BankMsg::Send à la sortie, refus des pièces ailleurs", () => {
    assert.match(src, /let value_: Uint128 = info\.funds\.iter\(\)\.find\(\|c\| c\.denom == denom_\)\.map\(\|c\| c\.amount\)\.unwrap_or_default\(\);/);
    assert.match(src, /resp = resp\.add_message\(BankMsg::Send \{ to_address: to_2\.to_string\(\), amount: vec!\[Coin \{ denom: denom_\.clone\(\), amount: amount_1 \}\] \}\);/);
    assert.match(src, /if !info\.funds\.is_empty\(\) \{\n\s+return Err\(ContractError::NotPayable\);/);
    assert.match(src, /env\.block\.time\.seconds\(\)/);
  });

  it("erreurs typées, événements en attributs", () => {
    assert.match(p.files["src/error.rs"], /#\[derive\(Error, Debug, PartialEq\)\]\npub enum ContractError \{\n\s+#\[error\("\{0\}"\)\]\n\s+Std\(#\[from\] StdError\),/);
    assert.match(p.files["src/error.rs"], /#\[error\("TooEarly"\)\]\n\s+TooEarly,/);
    assert.match(src, /resp = resp\.add_event\(Event::new\("EscrowFinished"\)\.add_attribute\("payee", payee\.to_string\(\)\)\.add_attribute\("amount", amount\.to_string\(\)\)\);/);
  });

  it("un élément opaque bloque la fonction (NotPorted) au lieu d'être deviné, et la raison est comptée", () => {
    assert.match(src, /pub fn execute_escrow_cancel\(deps: DepsMut, env: Env, info: MessageInfo\) -> Result<Response, ContractError> \{\n\s+return Err\(ContractError::NotPorted\);/);
    assert.deepEqual(p.stats, { entrypoints: 3, blocked: 1, blockedNames: ["escrow_cancel"], reasons: { escrow_cancel: ["[xrpl] exemple d'élément non traduit"] } });
    assert.match(p.files["PORTING_NOTES.md"], /Bloqué par `NotPorted` : `escrow_cancel`/);
  });

  it("ce que CosmWasm ne sait pas représenter est bloqué, pas approximé", () => {
    const m: PivotModule = escrow();
    m.types.push({ kind: "struct", name: "Odd", fields: [{ name: "x", type: { k: "opaque", text: "Timestamp" } }] });
    m.entrypoints.push(
      { name: "pull", params: [{ name: "to", type: ADDR }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: v("to") }, to: { k: "contract" }, amount: n(1, u(64)) }] },
      { name: "cosigned", params: [{ name: "who", type: ADDR }], body: [{ k: "require", cond: { k: "signed", who: v("who") }, error: "NotFound" }] },
      { name: "peek", view: true, params: [], returns: ADDR, body: [ret(caller)] },
      { name: "late", params: [{ name: "to", type: ADDR }], returns: u(128), body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: v("to") }, amount: n(1, u(64)) }, ret({ k: "call", fn: "balance", args: [] })] },
      { name: "signed_math", params: [{ name: "x", type: { k: "int", bits: 256 } }], body: [{ k: "let", name: "y", init: bin("+", v("x"), n(1, { k: "int", bits: 256 })) }] },
      { name: "fixed", params: [], body: [{ k: "let", name: "who", type: ADDR, init: { k: "lit", type: ADDR, value: "0x00000000000000000000000000000000000000aa" } }] },
    );
    assert.deepEqual(validate(m), []);
    const q = generateCosmwasm(m);
    // cosignataires, arithmétique signée de 256 bits et adresse fixe de 20 octets sont désormais écrits
    assert.deepEqual(q.stats.blockedNames, ["escrow_cancel", "pull", "peek", "late"]);
    assert.match(q.stats.reasons.pull[0], /transfert natif depuis un tiers/);
    assert.match(q.stats.reasons.peek[0], /appelant dans une lecture/);
    assert.match(q.stats.reasons.late[0], /solde lu après un transfert/);
    assert.match(q.files["src/contract.rs"], /let y: Int256 = x\.checked_add\(Int256::from\(1i128\)\)\?;/);
    assert.match(q.files["src/contract.rs"], /deps\.api\.addr_humanize\(&CanonicalAddr::from\(vec!\[0x00u8, [^\]]*0xaau8\]\)\)\?/);
    assert.match(q.files["PORTING_NOTES.md"], /Adresse littérale `0x00000000000000000000000000000000000000aa`/);
    // ce qui reste sans équivalent : « a-t-il signé ? » dans une lecture, adresse fixe qui n'a ni 20 ni 32 octets, appel d'un autre contrat
    const r = escrow();
    r.entrypoints.push(
      { name: "seen_by", view: true, params: [{ name: "who", type: ADDR }], returns: { k: "bool" }, body: [ret({ k: "signed", who: v("who") })] },
      { name: "odd", params: [], body: [{ k: "let", name: "who", type: ADDR, init: { k: "lit", type: ADDR, value: "0xaabb" } }] },
      { name: "far", params: [{ name: "to", type: ADDR }], body: [{ k: "let", name: "p", type: u(64), init: { k: "xcall", target: v("to"), iface: "IOracle", fn: "read", args: [], returns: u(64) } as Expr }] },
    );
    const rq = generateCosmwasm(r);
    assert.deepEqual(rq.stats.blockedNames, ["escrow_cancel", "seen_by", "odd", "far"]);
    assert.match(rq.stats.reasons.seen_by[0], /cosignataires dans une lecture/);
    assert.match(rq.stats.reasons.odd[0], /adresse littérale 0xaabb \(ni 20 ni 32 octets/);
    assert.match(rq.stats.reasons.far[0], /appel à un autre contrat \(xcall\)/);
    assert.match(q.files["src/contract.rs"], /TODO\(port\): transfert natif depuis un tiers/);
    assert.match(q.files["PORTING_NOTES.md"], /type source non traduit : Timestamp/);
    assert.match(q.files["src/state.rs"], /pub x: Binary,/);
  });

  it("largeurs sans type Rust : élargies et signalées", () => {
    const m: PivotModule = escrow();
    m.types[0].fields!.push({ name: "fee_bps", type: u(24) });
    const q = generateCosmwasm(m);
    assert.match(q.files["src/state.rs"], /pub fee_bps: u32,/);
    assert.match(q.files["PORTING_NOTES.md"], /uint24 est élargi à u32/);
  });

  it("module d'essai : tout est traduit, arithmétique vérifiée, boucle écrite", () => {
    const m = ledger();
    assert.deepEqual(validate(m), []);
    const q = generateCosmwasm(m);
    assert.deepEqual(q.stats.blockedNames, []);
    const c = q.files["src/contract.rs"];
    assert.match(q.files["src/state.rs"], /pub const BALANCES: Map<&Addr, Uint128> = Map::new\("balances"\);/);
    assert.match(q.files["src/state.rs"], /pub const TOTAL: Item<Uint128> = Item::new\("total"\);/);
    assert.match(c, /\.checked_add\(value_\)\?;/);
    assert.match(c, /\.checked_mul\(x\)\.ok_or\(ContractError::ArithmeticOverflow\)\?/);
    assert.match(c, /while \(i < limit\) \{/);
    assert.match(c, /QueryMsg::Fee \{ amount \} => Ok\(to_json_binary\(&query_fee\(deps, env, amount\)\?\)\?\),/);
    assert.match(c, /return Ok\(resp\.set_data\(to_json_binary\(&/);
  });

  // Solana → pivot → CosmWasm et XRPL → pivot → CosmWasm : les programmes d'exemple des autres lecteurs.
  const solCli = here("../../05-solana-to-evm-porter/src/cli.ts");
  const xrplCli = here("../../07-xrpl-to-evm-porter/src/cli.ts");
  const solana = (ex: string): PivotModule => {
    const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sol-")), `${ex}.pivot.json`);
    execFileSync(process.execPath, [solCli, "pivot", here(`../../05-solana-to-evm-porter/examples/${ex}`), "-o", f], { stdio: "ignore" });
    return JSON.parse(fs.readFileSync(f, "utf8")) as PivotModule;
  };
  const dareskro = (): PivotModule => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-xrpl-"));
    execFileSync(process.execPath, [xrplCli, "pivot", here("../../07-xrpl-to-evm-porter/examples/dareskro-xrpl"), "-o", out], { stdio: "ignore" });
    const f = fs.readdirSync(out, { recursive: true }).map(String).find((x) => x.endsWith("dareskro.pivot.json"));
    assert.ok(f, "pivot dareskro introuvable");
    return JSON.parse(fs.readFileSync(path.join(out, f), "utf8")) as PivotModule;
  };

  it("Solana counter et vault : entièrement traduits (jetons → messages CW20)", { skip: !fs.existsSync(solCli) }, () => {
    const counter = generateCosmwasm(solana("counter"));
    assert.deepEqual(counter.stats, { entrypoints: 5, blocked: 0, blockedNames: [], reasons: {} });
    assert.match(counter.files["src/contract.rs"], /rec_\d+\.count = rec_\d+\.count\.checked_add\(1u64\)\.ok_or\(ContractError::Overflow\)\?;/);
    const vault = generateCosmwasm(solana("vault"));
    assert.deepEqual(vault.stats, { entrypoints: 4, blocked: 0, blockedNames: [], reasons: {} });
    assert.match(vault.files["src/contract.rs"], /Cw20ExecuteMsg::TransferFrom \{ owner: from_\d+\.to_string\(\), recipient: to_\d+\.to_string\(\), amount: amount_\d+ \}/);
    assert.match(vault.files["src/contract.rs"], /Cw20ExecuteMsg::Transfer \{ recipient: to_\d+\.to_string\(\), amount: amount_\d+ \}/);
    assert.match(vault.files["src/msg.rs"], /pub enum Cw20ExecuteMsg \{/);
  });

  it("XRPL dareskro : 5 points d'entrée traduits, 3 bloqués avec la raison du lecteur", { skip: !fs.existsSync(xrplCli) }, () => {
    const q = generateCosmwasm(dareskro());
    assert.equal(q.stats.entrypoints, 8);
    assert.deepEqual(q.stats.blockedNames, ["escrow_finish", "signer_list_set", "batch"]);
    assert.match(q.stats.reasons.batch[0], /XLS-56/);
  });

  // ── avec cargo : compilation, puis le scénario rejoué sur le contrat généré

  /** La trace du contrat généré, dans cw-multi-test, est celle de la machine de référence. */
  const sameAsReference = async (m: PivotModule, sc: Scenario): Promise<void> => {
    const reference = await runOnVm(m, sc);
    const run = await runOnGeneratedCosmwasm(m, sc);
    assert.deepEqual(compare(reference, run.trace), []);
    assert.equal(run.trace.length, sc.steps.length);
  };

  it("séquestre natif : le contrat généré donne la trace de la référence (PIVOT_COSMWASM=1)", { skip: cargoOff, ...T }, async () => {
    const sc = JSON.parse(fs.readFileSync(here("./scenarios/native_escrow.json"), "utf8")) as Scenario;
    const reference = await runOnVm(escrow(), sc);
    // le scénario exerce bien les refus attendus (sinon la comparaison ne prouverait rien)
    assert.deepEqual(reference.map((t) => t.error ?? (t.read !== undefined ? "lu" : "ok")), ["ok", "lu", "AlreadyExists", "InsufficientBalance", "TooEarly", "NotPayable", "InsufficientBalance", "ok", "lu", "NotFound", "NotPorted"]);
    await sameAsReference(escrow(), sc);
  });

  it("Solana vault (jetons CW20) : même trace que la référence (PIVOT_COSMWASM=1)", { skip: cargoOff || !fs.existsSync(solCli), ...T }, async () => {
    await sameAsReference(solana("vault"), JSON.parse(fs.readFileSync(here("../../05-solana-to-evm-porter/test/scenarios/vault.json"), "utf8")) as Scenario);
  });

  it("Solana counter : même trace que la référence (PIVOT_COSMWASM=1)", { skip: cargoOff || !fs.existsSync(solCli), ...T }, async () => {
    await sameAsReference(solana("counter"), COUNTER_SCENARIO);
  });

  it("module d'essai (tables, arithmétique, conversions, textes, lectures, boucle) : même trace que la référence (PIVOT_COSMWASM=1)", { skip: cargoOff, ...T }, async () => {
    const reference = await runOnVm(ledger(), LEDGER_SCENARIO);
    const errors = reference.flatMap((t) => (t.error ? [t.error] : []));
    for (const e of ["Zero", "InsufficientBalance", "TooMuch", "NotPayable", "ArithmeticOverflow", "TextTooLong", "DivisionByZero", "NotOwner", "IsClosed"]) assert.ok(errors.includes(e), `le scénario devrait provoquer ${e}`);
    await sameAsReference(ledger(), LEDGER_SCENARIO);
  });

  it("XRPL dareskro : le crate généré compile, points d'entrée bloqués compris (PIVOT_COSMWASM=1)", { skip: cargoOff || !fs.existsSync(xrplCli), ...T }, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-gen-cosmwasm-"));
    writeCosmwasmCrate(dir, generateCosmwasm(dareskro()));
    const r = spawnSync("cargo", ["check", "--tests"], { cwd: dir, env: { ...process.env, CARGO_TARGET_DIR: cosmwasmTargetDir() }, encoding: "utf8", maxBuffer: 1 << 26 });
    assert.equal(r.status, 0, (r.stdout + r.stderr).slice(-3000));
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

// Sous-programmes, cosignataires, entiers signés de 256 bits, adresses fixes : ce que le générateur
// écrit, et — avec PIVOT_COSMWASM=1 — la preuve que le contrat généré se comporte comme la machine de
// référence, sur des modules d'essai et sur des programmes réels lus par les lecteurs voisins.
describe("génération CosmWasm : sous-programmes, cosignataires, entiers signés", () => {
  const sameAsReference = async (m: PivotModule, sc: Scenario, results?: unknown[]): Promise<void> => {
    const g = generateCosmwasm(m);
    // la référence joue le module tel que la cible le porte : un point d'entrée bloqué y est un élément opaque
    const ported: PivotModule = { ...m, entrypoints: m.entrypoints.map((ep) => (g.stats.blockedNames.includes(ep.name) ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: "bloqué pour CosmWasm" }] } : ep)) };
    const reference = await runOnVm(ported, sc);
    const run = await runOnGeneratedCosmwasm(m, sc);
    assert.deepEqual(compare(reference, run.trace), []);
    assert.equal(run.trace.length, sc.steps.length);
    if (results) assert.deepEqual(run.trace.filter((t) => t.ok !== undefined).map((t) => t.returned ?? t.error ?? "ok"), results);
  };

  it("sous-programmes : dépliés ; ce qui changerait l'ordre ou le nombre des appels est bloqué avec la raison", () => {
    const a = generateCosmwasm(atelier());
    assert.deepEqual(a.stats.blockedNames, []);
    assert.doesNotMatch(a.files["src/contract.rs"], /non déplié|TODO\(port\)/);
    const r = generateCosmwasm({ ...atelier(refused.map((x) => ({ name: x.name, params: [{ name: "x", type: u(64) }], body: x.body }))), name: "atelier_refus" });
    assert.deepEqual(r.stats.blockedNames, refused.map((x) => x.name));
    for (const x of refused) assert.match(r.stats.reasons[x.name].join(" "), x.why, x.name);
    const o = generateCosmwasm(ordered());
    assert.deepEqual(o.stats.blockedNames, ["before", "twice", "nested"]);
    for (const name of o.stats.blockedNames) assert.match(o.stats.reasons[name][0], /au milieu d'une expression/, name);
  });

  it("cosignataires : champ `cosignatures`, empreinte à signer, vérification secp256k1, usage unique", () => {
    const g = generateCosmwasm(corpusCase("signataires").build().m);
    assert.equal(g.stats.blocked, 0);
    const c = g.files["src/contract.rs"];
    assert.match(g.files["src/msg.rs"], /#\[serde\(default\)\]\n\s+cosignatures: Vec<HexBinary>,/);
    assert.match(g.files["src/msg.rs"], /CosignDigest \{\n\s+caller: String,\n\s+attached: Uint128,\n\s+nonce: HexBinary,\n\s+call: ExecuteMsg,/);
    assert.match(c, /pub fn execute\(mut deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg\) -> Result<Response, ContractError> \{\n.*\n\s+let cosigners_: Vec<Addr> = cosigners\(deps\.storage, deps\.api, &env, &info, &msg\)\?;/);
    assert.match(c, /if COSIGN_USED\.has\(storage, &once\[\.\.\]\) \|\| !matches!\(api\.secp256k1_verify\(&digest, signature, key\), Ok\(true\)\) \{\n\s+return Err\(ContractError::BadSignature\);/);
    assert.match(c, /COSIGN_USED\.save\(storage, &once\[\.\.\], &true\)\?;/);
    assert.match(c, /== info\.sender \|\| cosigners_\.contains\(&who_\d+\)/);
    assert.match(g.files["Cargo.toml"], /ripemd = /);
    assert.deepEqual(Object.values(g.cosign.fields).every((f) => f === "cosignatures") && g.cosign.digest, "cosign_digest");
    assert.match(g.files["PORTING_NOTES.md"], /Une cosignature ne sert qu'une fois/);
    // un module sans `signed` n'en porte aucune trace
    const plain = generateCosmwasm(escrow());
    assert.doesNotMatch(plain.files["src/contract.rs"] + plain.files["src/msg.rs"] + plain.files["src/state.rs"] + plain.files["Cargo.toml"], /cosign|COSIGN|ripemd/);
    assert.match(plain.files["src/contract.rs"], /pub fn execute\(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg\)/);
  });

  it("entiers signés de 256 bits : Int256, division tronquée, reste du signe du dividende, conversions par le mot de 256 bits", () => {
    const g = generateCosmwasm(signed256());
    assert.equal(g.stats.blocked, 0);
    const c = g.files["src/contract.rs"];
    assert.match(c, /if r_\d+ == Int256::zero\(\) \{ return Err\(ContractError::DivisionByZero\); \} l_\d+\.checked_div\(r_\d+\)\.ok\(\)\.ok_or\(ContractError::ArithmeticOverflow\)\?/);
    assert.match(c, /if r_\d+ == Int256::from\(-1i8\) \{ Int256::zero\(\) \} else \{ l_\d+\.checked_rem\(r_\d+\)\? \}/);
    assert.match(c, /Uint256::from_be_bytes\(\(?a\)?\.to_be_bytes\(\)\)/);
    assert.match(c, /fn wrap_bits\(mut w: \[u8; 32\], bits: usize, signed: bool\) -> \[u8; 32\]/);
    assert.match(g.files["src/state.rs"], /pub const SEEN: Map<&\[u8\], Int256>/);
  });

  const C = { skip: cargoOff && "PIVOT_COSMWASM=1 pour l'activer", ...T };
  it("atelier (sous-programmes dépliés, boucles, cosignataires, plafond de tours) : même trace que la référence (PIVOT_COSMWASM=1)", C, async () => {
    const sc = { name: "atelier", ...atelierScenario } as unknown as Scenario;
    const run = await runOnGeneratedCosmwasm(atelier(), sc);
    assert.deepEqual(compare(await runOnVm(atelier(), sc), run.trace), []);
    assert.deepEqual(run.trace.map((t) => t.error ?? "ok"), atelierScenario.steps.map((s) => s.expect));
  });

  it("conseil (corpus « signataires ») et corpus « sous-programmes » : même trace que la référence (PIVOT_COSMWASM=1)", C, async () => {
    for (const name of ["signataires", "sous-programmes"]) {
      const { m, sc } = corpusCase(name).build();
      assert.equal(generateCosmwasm(m).stats.blocked, 0, name);
      await sameAsReference(m, sc);
    }
  });

  it("boucles : 100 000 tours passent, le suivant arrête l'appel (OutOfGas) ; adresse littérale : comme la référence (PIVOT_COSMWASM=1)", C, async () => {
    await sameAsReference(spinner(), spinning);
    await sameAsReference(nativeMint(), minting, [true, false, false]);
  });

  it("entiers signés de 256 bits : débordements, division, reste, puissances, décalages, conversions, comme la référence (PIVOT_COSMWASM=1)", C, async () => {
    const reference = await runOnVm(signed256(), signed256Scenario);
    const errors = reference.flatMap((t) => (t.error ? [t.error] : []));
    for (const e of ["ArithmeticOverflow", "DivisionByZero", "Capped", "Negative"]) assert.ok(errors.includes(e), `le scénario devrait provoquer ${e}`);
    await sameAsReference(signed256(), signed256Scenario);
  });

  it("conversions qui replient (largeurs sans type Rust, signé ↔ non signé), index de 256 bits, décalages et divisions signés aux bornes : comme la référence (PIVOT_COSMWASM=1)", C, async () => {
    assert.equal(generateCosmwasm(wrapping()).stats.blocked, 0);
    const reference = await runOnVm(wrapping(), wrappingScenario);
    const errors = reference.flatMap((x) => (x.error ? [x.error] : []));
    for (const e of ["ArithmeticOverflow", "DivisionByZero", "IndexOutOfBounds"]) assert.ok(errors.includes(e), `le scénario devrait provoquer ${e}`);
    await sameAsReference(wrapping(), wrappingScenario);
  });

  const t = tally();
  const noReader = (x: unknown, reader: string) => (cargoOff ? "PIVOT_COSMWASM=1 pour l'activer" : !x && `${reader} absent de cette machine`);
  it("tally (Rust natif Solana, lu par 09-solana-native-reader) : signature du propriétaire, par l'appelant ou un cosignataire (PIVOT_COSMWASM=1)", { ...T, skip: noReader(t, "09-solana-native-reader") }, async () => {
    assert.equal(generateCosmwasm(t!).stats.blocked, 0);
    const reference = await runOnVm(t!, tallying);
    const run = await runOnGeneratedCosmwasm(t!, tallying);
    assert.deepEqual(compare(reference, run.trace), []);
    assert.deepEqual(run.trace.filter((x) => x.ok !== undefined).map((x) => x.error ?? "ok"), TALLYING_RESULTS);
  });

  it("tally : une cosignature ne sert qu'une fois, et seulement pour l'appel signé (BadSignature) (PIVOT_COSMWASM=1)", { ...T, skip: noReader(t, "09-solana-native-reader") }, async () => {
    const cosigned = tallying.steps[7] as Extract<Scenario["steps"][number], { call: string }>;
    const other = { ...cosigned, args: { ...cosigned.args, amount: 2 } };
    const sc: Scenario = { ...tallying, steps: [...tallying.steps.slice(0, 7), cosigned, cosigned, other, cosigned, other, { read: "tallys", key: "@t1" }] };
    const reference = await runOnVm(t!, sc);
    // étape 7 : cosignée ; 8 : la même cosignature rejouée ; 9 : la même encore, pour d'autres arguments ;
    // 10 et 11 : cosignatures neuves (même appel, puis autres arguments)
    const run = await runOnGeneratedCosmwasm(t!, sc, { replay: [8, 9] });
    assert.deepEqual(reference.slice(7, 12).map((x) => x.error ?? "ok"), ["ok", "ok", "ok", "ok", "ok"]);
    assert.deepEqual(run.trace.slice(7, 12).map((x) => x.error ?? "ok"), ["ok", "BadSignature", "BadSignature", "ok", "ok"]);
    // les deux appels refusés n'ont rien écrit : 700 + 1 + 1 + 2
    assert.equal((run.trace[12].read as { count: string }).count, "704");
  });

  const spl = splToken();
  for (const name of SPL_SCENARIOS) {
    it(`SPL Token (lu par 09-solana-native-reader), scénario ${name} : même trace que la référence, points d'entrée non lus compris (PIVOT_COSMWASM=1)`, { ...T, skip: noReader(spl, "09-solana-native-reader") }, async () => {
      // seuls restent bloqués les deux points d'entrée que le LECTEUR n'a pas lus
      assert.deepEqual(generateCosmwasm(spl!).stats.blockedNames, ["amount_to_ui_amount", "ui_amount_to_amount"]);
      await sameAsReference(spl!, splScenario(name));
    });
  }

  for (const [ex, scName] of [["counter", "counter"], ["escrow", "escrow"], ["escrow", "escrow_refund"], ["jar", "jar"]]) {
    const root = new URL("../../14-ton-reader/", import.meta.url).pathname;
    const m = readWith("14-ton-reader", [`${root}examples/${ex}.fc`]);
    it(`FunC ${ex}.fc (lu par 14-ton-reader), scénario ${scName} : entiers de la TVM en Int256, même trace que la référence (PIVOT_COSMWASM=1)`, { ...T, skip: noReader(m, "14-ton-reader") }, async () => {
      assert.equal(generateCosmwasm(m!).stats.blocked, 0);
      await sameAsReference(m!, JSON.parse(fs.readFileSync(`${root}test/scenarios/${scName}.json`, "utf8")) as Scenario);
    });
  }

  // Programmes réels des autres lecteurs, avec leurs propres scénarios : entiers signés de 128 bits (Aiken, Soroban),
  // cosignataires (Aiken, Soroban counter), sous-programmes (Soroban escrow), opérations bit à bit sur 256 bits (GridDuel).
  const neighbours: [string, string, string[], string][] = [
    ...["coffre", "hello_world", "tirelire", "vente"].map((n): [string, string, string[], string] => ["Aiken", "10-cardano-aiken-reader", [`examples/${n}/validators/${n}.ak`], n]),
    ...["counter", "escrow", "timelock"].map((n): [string, string, string[], string] => ["Soroban", "13-soroban-reader", [`examples/${n}`], n]),
    ["Solidity", "08-evm-reader", ["examples/GridDuel.sol"], "grid_duel"],
  ];
  for (const [lang, reader, args, scName] of neighbours) {
    const root = new URL(`../../${reader}/`, import.meta.url).pathname;
    const m = readWith(reader, args.map((a) => root + a));
    it(`${lang} ${scName} (lu par ${reader}) : tout est traduit, même trace que la référence (PIVOT_COSMWASM=1)`, { ...T, skip: noReader(m, reader) }, async () => {
      assert.equal(generateCosmwasm(m!).stats.blocked, 0);
      await sameAsReference(m!, JSON.parse(fs.readFileSync(`${root}test/scenarios/${scName}.json`, "utf8")) as Scenario);
    });
  }
});
