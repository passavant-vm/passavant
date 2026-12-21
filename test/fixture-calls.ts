// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Programmes d'essai des générateurs (gen-solidity, gen-odra) pour les constructions que le corpus de
// conformité ne met pas assez à l'épreuve côté traduction : ordre d'évaluation autour des appels de
// sous-programmes, plafond de tours des boucles, adresse littérale.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Expr, PivotModule, Type } from "../src/ir.ts";
import type { Neighbour, Scenario, Step } from "../src/scenario.ts";
import { base } from "./corpus.ts";

const u256: Type = { k: "uint", bits: 256 };
const u64: Type = { k: "uint", bits: 64 };
const v = (name: string): Expr => ({ k: "var", name });
const n = (x: number, type: Type = u256): Expr => ({ k: "lit", type, value: String(x) });
const bin = (op: "+" | "*" | "<" | "==" | "%", l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const ic = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const counter: Expr = { k: "stateVal", state: "counter" };

/** Un compteur que `bump` augmente et renvoie : l'ordre d'évaluation d'une expression se voit dans le résultat. */
export const ordered = (): PivotModule => ({
  ...base(),
  name: "ordered",
  state: [{ name: "counter", layout: "value", value: u256 }, { name: "seen", layout: "map", key: u256, value: u256 }],
  events: [{ name: "Pair", fields: [{ name: "a", type: u256 }, { name: "b", type: u256 }] }],
  errors: [{ name: "Odd" }],
  functions: [
    { name: "bump", params: [], returns: u256, body: [{ k: "assign", target: counter, op: "+", value: n(1) }, { k: "return", value: counter }] },
    { name: "add", params: [{ name: "a", type: u256 }, { name: "b", type: u256 }], returns: u256, body: [{ k: "return", value: bin("+", v("a"), v("b")) }] },
    { name: "even", params: [{ name: "x", type: u256 }], body: [{ k: "require", cond: bin("==", bin("%", v("x"), n(2)), n(0)), error: "Odd" }] },
  ],
  entrypoints: [
    // lecture de l'état AVANT l'appel qui le modifie : 10 × compteur + bump()
    { name: "before", params: [], returns: u256, body: [{ k: "return", value: bin("+", bin("*", counter, n(10)), ic("bump")) }] },
    // deux appels dans la même expression, puis une lecture APRÈS : 100 × bump() + 10 × bump() + compteur
    { name: "twice", params: [], returns: u256, body: [{ k: "return", value: bin("+", bin("+", bin("*", ic("bump"), n(100)), bin("*", ic("bump"), n(10))), counter) }] },
    // appels en arguments d'un appel et d'un événement, clé de table calculée après la valeur
    { name: "nested", params: [], returns: u256, body: [
      { k: "emit", event: "Pair", args: [ic("bump"), counter] },
      { k: "assign", target: { k: "mapGet", state: "seen", key: counter }, value: ic("add", ic("bump"), bin("*", ic("bump"), n(10))) },
      { k: "icall", fn: "even", args: [counter] },
      { k: "return", value: { k: "mapGet", state: "seen", key: counter } },
    ] },
  ],
});
export const ordering: Scenario = {
  name: "ordre d'évaluation",
  accounts: { alice: 0 },
  steps: [{ call: "before", from: "alice" }, { call: "twice", from: "alice" }, { call: "nested", from: "alice" }, { read: "counter" }, { call: "nested", from: "alice" }, { call: "before", from: "alice" }, { call: "nested", from: "alice" }, { read: "seen", key: 9 }],
};
/** Ce que la machine de référence répond à `ordering` : avant = 10×0 + 1 ; deux fois = 100×2 + 10×3 + 3 ; emboîtés = (5 + 60) sous la clé 6, puis (9 + 100) sous la clé 10 ; l'essai refusé (Odd) n'a rien laissé. */
export const ORDERING_RESULTS = ["1", "233", "65", "6", "Odd", "67", "109", "0"];

/** Boucles simples et emboîtées, pour le plafond de tours de la machine de référence. */
export const spinner = (): PivotModule => ({
  ...base(),
  name: "spinner",
  state: [{ name: "total", layout: "value", value: u64 }],
  errors: [],
  entrypoints: [
    { name: "spin", params: [{ name: "turns", type: u64 }], returns: u64, body: [
      { k: "let", name: "i", type: u64, init: n(0, u64) },
      { k: "while", cond: bin("<", v("i"), v("turns")), body: [{ k: "assign", target: v("i"), value: bin("+", v("i"), n(1, u64)) }] },
      { k: "assign", target: { k: "stateVal", state: "total" }, value: v("i") },
      { k: "return", value: v("i") },
    ] },
    { name: "grid", params: [{ name: "rows", type: u64 }, { name: "cols", type: u64 }], returns: u64, body: [
      { k: "let", name: "cells", type: u64, init: n(0, u64) },
      { k: "let", name: "i", type: u64, init: n(0, u64) },
      { k: "while", cond: bin("<", v("i"), v("rows")), body: [
        { k: "let", name: "j", type: u64, init: n(0, u64) },
        { k: "while", cond: bin("<", v("j"), v("cols")), body: [{ k: "assign", target: v("cells"), value: bin("+", v("cells"), n(1, u64)) }, { k: "assign", target: v("j"), value: bin("+", v("j"), n(1, u64)) }] },
        { k: "assign", target: v("i"), value: bin("+", v("i"), n(1, u64)) },
      ] },
      { k: "return", value: v("cells") },
    ] },
  ],
});
/** Le plafond est par boucle : 100 000 tours passent, le 100 001ᵉ arrête l'appel (`OutOfGas`), sans rien laisser. */
export const spinning: Scenario = {
  name: "plafond de tours",
  accounts: { alice: 0 },
  steps: [
    { call: "spin", from: "alice", args: { turns: 3 } },
    { call: "spin", from: "alice", args: { turns: 100000 } },
    { call: "spin", from: "alice", args: { turns: 100001 } },
    { read: "total" },
    { call: "grid", from: "alice", args: { rows: 3, cols: 4 } },
    { call: "grid", from: "alice", args: { rows: 2, cols: 100001 } },
    { call: "grid", from: "alice", args: { rows: 0, cols: 100001 } },
  ],
};
export const SPINNING_RESULTS = ["3", "100000", "OutOfGas", "100000", "12", "OutOfGas", "0"];

/** Une adresse écrite dans le programme (le « mint natif » du programme SPL Token lu par 09-solana-native-reader). */
export const NATIVE_MINT = "0x4618c035dac439dc1aeb3b5598a0f00000000001";
export const nativeMint = (): PivotModule => ({
  ...base(),
  name: "native_mint",
  state: [],
  errors: [],
  entrypoints: [{ name: "is_native", params: [{ name: "mint", type: { k: "address" } }], returns: { k: "bool" }, body: [{ k: "return", value: { k: "bin", op: "==", l: v("mint"), r: { k: "lit", type: { k: "address" }, value: NATIVE_MINT } } }] }],
});
export const minting: Scenario = { name: "adresse littérale", accounts: { alice: 0 }, steps: [{ call: "is_native", from: "alice", args: { mint: NATIVE_MINT } }, { call: "is_native", from: "alice", args: { mint: "@alice" } }, { call: "is_native", from: "alice", args: { mint: "@0" } }] };

// ───────────────────────────── exemples réels, lus par les lecteurs des dépôts voisins

const ROOT = new URL("../../", import.meta.url).pathname;
/** Lance le lecteur d'un dépôt voisin (`node <dépôt>/src/cli.ts pivot …`) ; `undefined` si ce dépôt n'est pas sur la machine. */
export function readWith(reader: string, args: string[]): PivotModule | undefined {
  const cli = path.join(ROOT, reader, "src/cli.ts");
  if (!fs.existsSync(cli)) return undefined;
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pivot-read-")), "out.pivot.json");
  execFileSync(process.execPath, [cli, "pivot", ...args, "-o", out], { stdio: "ignore" });
  return JSON.parse(fs.readFileSync(out, "utf8")) as PivotModule;
}

const NATIVE_READER = "09-solana-native-reader";
const nativeExample = (...p: string[]) => path.join(ROOT, NATIVE_READER, "examples", ...p);
/** Le programme SPL Token (Rust natif Solana), tel que le lit 09-solana-native-reader (mêmes fichiers que son test). */
export const splToken = (): PivotModule | undefined =>
  readWith(NATIVE_READER, [...["program/src/processor.rs", "program/src/lib.rs", "interface/src/state.rs", "interface/src/instruction.rs", "interface/src/error.rs", "interface/src/native_mint.rs"].map((f) => nativeExample("spl-token", f)), "--name", "spl_token", "--license", "Apache-2.0"]);
/** Les scénarios de ce dépôt pour SPL Token : jeton ordinaire, multisignature (35 appels cosignés), jeton natif enveloppé. */
export const SPL_SCENARIOS = ["spl_token", "spl_multisig", "spl_native"] as const;
export const splScenario = (name: string): Scenario => JSON.parse(fs.readFileSync(path.join(ROOT, NATIVE_READER, "test/scenarios", `${name}.json`), "utf8")) as Scenario;

/** `tally`, le petit programme natif Solana de 09-solana-native-reader, et le scénario de son test. */
export const tally = (): PivotModule | undefined => readWith(NATIVE_READER, [nativeExample("tally"), "--name", "tally"]);
const tallyCall = (name: string, from: string, args: Record<string, string | number | boolean>): Step => ({ call: name, from, args: { tally: "@t1", owner: "@alice", ...args } });
export const tallying: Scenario = {
  name: "tally",
  accounts: { alice: 2_000_000, bob: 100, t1: 2_000_000 },
  steps: [
    { call: "create_account", from: "t1", value: 1_259_760, args: { space: 53 } },
    tallyCall("add", "alice", { amount: 5 }),
    tallyCall("open", "bob", {}),
    tallyCall("open", "bob", {}),
    tallyCall("add", "bob", { amount: 5 }),
    tallyCall("add", "bob", { owner: "@bob", amount: 5 }),
    tallyCall("add", "alice", { amount: 700 }),
    // bob appelle, alice cosigne : la signature exigée est celle du propriétaire
    { ...tallyCall("add", "bob", { amount: 1 }), signers: ["alice"] },
    tallyCall("add", "alice", { amount: 301 }),
    tallyCall("add", "alice", { amount: "18446744073709551615" }),
    tallyCall("reset", "alice", { confirm: false }),
    { read: "tallys", key: "@t1" },
    tallyCall("reset", "alice", { confirm: true }),
    { read: "tallys", key: "@t1" },
  ],
};
export const TALLYING_RESULTS = ["ok", "UninitializedAccount", "ok", "AlreadyOpen", "MissingRequiredSignature", "IllegalOwner", "ok", "ok", "CapExceeded", "CapExceeded", "ok", "ok"];

/** `Shop` appelle `PriceFeed` (08-evm-reader/examples) : un appel d'interface depuis une lecture (`quote`) et depuis un achat (`buy`). */
export const shop = (): { m: PivotModule; neighbour: Neighbour } | undefined => {
  const ex = (f: string) => path.join(ROOT, "08-evm-reader/examples", f);
  const m = readWith("08-evm-reader", [ex("Shop.sol")]);
  const feed = readWith("08-evm-reader", [ex("PriceFeed.sol")]);
  if (!m || !feed) return undefined;
  return { m, neighbour: { m: feed, name: "feed", ifaces: ["IPriceFeed"], steps: [{ call: "init", from: "alice" }, { call: "set_price", from: "alice", args: { new_price: 7 } }] } };
};
export const shopping: Scenario = {
  name: "boutique et source de prix",
  accounts: { alice: 1000, bob: 1000 },
  steps: [
    { call: "init", from: "alice", args: { feed_: "@feed" } },
    { call: "init", from: "bob", args: { feed_: "@bob" } },
    { call: "quote", from: "bob", args: { units: 3 } },
    { call: "buy", from: "bob", args: { units: 3 }, value: 21 },
    { call: "buy", from: "bob", args: { units: 2 }, value: 5 },
    { read: "revenue" },
    { read: "bought", key: "@bob" },
    { call: "collect", from: "bob" },
    { call: "collect", from: "alice" },
    { call: "collect", from: "alice" },
  ],
};
export const SHOPPING_RESULTS = ["ok", "AlreadyInitialized", "21", "ok", "WrongPayment", "21", "3", "NotSeller", "ok", "NothingToCollect"];
