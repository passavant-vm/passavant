// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur Casper (Odra) : entiers signés de 128 et 256 bits (`I128`, `I256`), arithmétique de la machine
// de référence sur tous les entiers, appels à un autre contrat (`xcall`). Chaque construction est PROUVÉE
// quand cargo est là :
//   PIVOT_CARGO=1 [PIVOT_CARGO_LOCK=/chemin/Cargo.lock] [PIVOT_CARGO_TARGET=/dossier] node --test test/gen-odra-ints.test.ts
// Le contrat produit est compilé et joué dans la VM de test d'Odra ; chaque étape du scénario doit y donner le
// résultat de la machine de référence (test/gen-odra-run.ts). Sans cargo, seuls les tests sur le texte tournent.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { generateOdra, odraAbi, odraInterface, odraModuleFile } from "../src/gen-odra.ts";
import type { Expr, PivotModule, Type } from "../src/ir.ts";
import { runOnVm, type Neighbour, type Scenario, type Step } from "../src/scenario.ts";
import { base, corpusCase } from "./corpus.ts";
import { readWith, shop, shopping, SHOPPING_RESULTS } from "./fixture-calls.ts";
import { signed256, signed256Scenario } from "./fixture-int256.ts";
import { wrapping, wrappingScenario } from "./fixture-wrap.ts";
import { cargoTestFlow, odraFlows, withNeighbour } from "./gen-odra-run.ts";

const cargoOff = !process.env.PIVOT_CARGO;
const C = { timeout: 1_800_000, skip: cargoOff && "PIVOT_CARGO=1 pour l'activer" };
const ROOT = new URL("../../", import.meta.url).pathname;
const rust = (m: PivotModule, p = generateOdra(m)) => p.files[`src/${odraModuleFile(m)}.rs`];

/** Le contrat produit, joué dans la VM de test d'Odra, répond à chaque étape comme la machine de référence (événements compris). */
async function prove(m: PivotModule, sc: Scenario): Promise<string> {
  const ref = await runOnVm(m, sc);
  const p = generateOdra(m);
  assert.deepEqual(p.stats.blockedNames, []);
  const out = cargoTestFlow(p.files, odraFlows(m, p, [{ sc, ref, name: "same_results_as_the_reference_machine" }], { events: true }));
  assert.match(out, /test same_results_as_the_reference_machine \.\.\. ok/);
  assert.match(out, new RegExp(`étapes vérifiées : ${sc.steps.length}\\b`));
  return out;
}

// ───────────────────────────── ce que les deux jeux d'essai partagés n'exercent pas

const int = (bits: number): Type => ({ k: "int", bits });
const uint = (bits: number): Type => ({ k: "uint", bits });
const v = (name: string): Expr => ({ k: "var", name });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const n = (value: number | string, type: Type): Expr => ({ k: "lit", type, value: String(value) });
type Ep = PivotModule["entrypoints"][number];
const op2 = (name: string, op: Extract<Expr, { k: "bin" }>["op"], a: Type, b: Type, returns: Type): Ep => ({ name, params: [{ name: "a", type: a }, { name: "b", type: b }], returns, body: [{ k: "return", value: bin(op, v("a"), v("b")) }] });
const op1 = (name: string, op: "-" | "~", a: Type): Ep => ({ name, params: [{ name: "a", type: a }], returns: a, body: [{ k: "return", value: { k: "un", op, e: v("a") } }] });
const bool: Type = { k: "bool" };

/**
 * Bornes des types plus étroits que leur type Rust (uint16 dans un u32, int8 dans un i32), entier signé face à un
 * non signé, puissances et décalages démesurés, négation d'un non signé, élément de liste écrit hors bornes,
 * empreinte ↔ entier, constante calculée.
 */
export function edges(): PivotModule {
  return {
    ...base(),
    name: "edges",
    state: [{ name: "small", layout: "value", value: uint(16) }],
    errors: [{ name: "Capped" }],
    consts: [{ name: "KILO", type: uint(64), value: bin("+", bin("**", n(2, uint(64)), n(10, uint(64))), n(5, uint(64))) }, { name: "LOW", type: int(64), value: { k: "un", op: "-", e: n(7, int(64)) } }],
    entrypoints: [
      op2("add16", "+", uint(16), uint(16), uint(16)),
      op2("mul16", "*", uint(16), uint(16), uint(16)),
      op2("shl16", "<<", uint(16), uint(8), uint(16)),
      op1("not16", "~", uint(16)),
      op2("sub8", "-", int(8), int(8), int(8)),
      op2("div8", "/", int(8), int(8), int(8)),
      op2("pow8", "**", int(8), uint(8), int(8)),
      op1("neg8", "-", int(8)),
      op1("neg64", "-", uint(64)),
      // entier signé face à un non signé : comparaison exacte dans les deux sens, calcul dans le signé quand il est le plus large
      op2("lt_i64_u64", "<", int(64), uint(64), bool),
      op2("eq_i64_u64", "==", int(64), uint(64), bool),
      op2("ge_u256_i256", ">=", uint(256), int(256), bool),
      op2("ne_u128_i128", "!=", uint(128), int(128), bool),
      op2("add_i256_u64", "+", int(256), uint(64), int(256)),
      op2("mul_u64_i128", "*", uint(64), int(128), int(128)),
      // puissances et décalages : exposant ou nombre de bits bien au-delà de la largeur du type
      op2("pow64", "**", int(64), uint(64), int(64)),
      op2("pow256", "**", uint(256), uint(256), uint(256)),
      op2("pow128", "**", int(128), uint(256), int(128)),
      op2("shl256", "<<", uint(256), uint(64), uint(256)),
      op2("shr128", ">>", int(128), uint(64), int(128)),
      // opération composée avec erreur nommée sur un type étroit, puis lecture de l'état
      { name: "bump", params: [{ name: "by", type: uint(16) }], returns: uint(16), body: [{ k: "assign", target: { k: "stateVal", state: "small" }, op: "+", value: v("by"), checked: { error: "Capped" } }, { k: "return", value: { k: "stateVal", state: "small" } }] },
      { name: "halve", params: [{ name: "by", type: uint(16) }], returns: uint(16), body: [{ k: "assign", target: { k: "stateVal", state: "small" }, op: "/", value: v("by"), checked: { error: "Capped" } }, { k: "return", value: { k: "stateVal", state: "small" } }] },
      // liste : élément écrit, hors bornes compris
      { name: "set_at", params: [{ name: "xs", type: { k: "array", of: uint(64) } }, { name: "i", type: int(128) }, { name: "x", type: uint(64) }], returns: { k: "array", of: uint(64) }, body: [{ k: "assign", target: { k: "index", of: v("xs"), index: v("i") }, value: v("x") }, { k: "return", value: v("xs") }] },
      // empreinte lue comme un entier, entier écrit comme une empreinte
      { name: "word", params: [{ name: "a", type: uint(64) }], returns: { k: "bytes32" }, body: [{ k: "return", value: { k: "cast", to: { k: "bytes32" }, e: v("a") } }] },
      { name: "unword", params: [{ name: "h", type: { k: "bytes32" } }], returns: int(128), body: [{ k: "return", value: { k: "cast", to: int(128), e: v("h") } }] },
      // constantes : expression calculée par le générateur, littéral négatif
      { name: "kilo", params: [{ name: "a", type: int(64) }], returns: int(64), body: [{ k: "return", value: bin("+", bin("*", v("a"), { k: "const", name: "LOW" }), { k: "cast", to: int(64), e: { k: "const", name: "KILO" } }) }] },
    ],
  };
}
const call = (name: string, args: Record<string, unknown>): Step => ({ call: name, from: "alice", args: args as never });
const MAX_U256 = ((1n << 256n) - 1n).toString();
const MIN128 = (-(1n << 127n)).toString();
const MIN64 = (-(1n << 63n)).toString();
export const edging: Scenario = {
  name: "bornes des types étroits, signé face à non signé, puissances, listes",
  accounts: { alice: 0 },
  steps: [
    call("add16", { a: 65535, b: 0 }),
    call("add16", { a: 65535, b: 1 }),
    call("mul16", { a: 256, b: 256 }),
    call("mul16", { a: 255, b: 257 }),
    call("shl16", { a: 3, b: 15 }),
    call("shl16", { a: 65535, b: 16 }),
    call("shl16", { a: 1, b: 200 }),
    call("not16", { a: 0 }),
    call("not16", { a: 65535 }),
    call("sub8", { a: -128, b: 1 }),
    call("sub8", { a: -127, b: 1 }),
    call("div8", { a: -128, b: -1 }),
    call("div8", { a: -128, b: 0 }),
    call("div8", { a: -7, b: 2 }),
    call("pow8", { a: -2, b: 7 }),
    call("pow8", { a: 2, b: 7 }),
    call("neg8", { a: -128 }),
    call("neg8", { a: 127 }),
    call("neg64", { a: 0 }),
    call("neg64", { a: 5 }),
    call("lt_i64_u64", { a: -1, b: "18446744073709551615" }),
    call("lt_i64_u64", { a: 5, b: 5 }),
    call("lt_i64_u64", { a: MIN64, b: 0 }),
    call("eq_i64_u64", { a: -1, b: "18446744073709551615" }),
    call("eq_i64_u64", { a: 7, b: 7 }),
    call("ge_u256_i256", { a: 0, b: -1 }),
    call("ge_u256_i256", { a: MAX_U256, b: ((1n << 255n) - 1n).toString() }),
    call("ge_u256_i256", { a: 4, b: 5 }),
    call("ne_u128_i128", { a: ((1n << 128n) - 1n).toString(), b: -1 }),
    call("ne_u128_i128", { a: 9, b: 9 }),
    call("add_i256_u64", { a: -5, b: "18446744073709551615" }),
    call("add_i256_u64", { a: ((1n << 255n) - 1n).toString(), b: 1 }),
    call("mul_u64_i128", { a: 3, b: -4 }),
    call("mul_u64_i128", { a: 2, b: MIN128 }),
    call("pow64", { a: -1, b: "18446744073709551615" }),
    call("pow64", { a: -1, b: "18446744073709551614" }),
    call("pow64", { a: -2, b: 63 }),
    call("pow64", { a: 2, b: 63 }),
    call("pow64", { a: 0, b: "9999999999" }),
    call("pow256", { a: 1, b: MAX_U256 }),
    call("pow256", { a: 2, b: 255 }),
    call("pow256", { a: 2, b: 256 }),
    call("pow128", { a: -1, b: ((1n << 200n) + 1n).toString() }),
    call("pow128", { a: -2, b: 127 }),
    call("pow128", { a: -2, b: 128 }),
    call("shl256", { a: 1, b: 300 }),
    call("shl256", { a: 1, b: 255 }),
    call("shr128", { a: MIN128, b: 5000 }),
    call("shr128", { a: MIN128, b: 126 }),
    call("bump", { by: 65000 }),
    call("bump", { by: 536 }),
    call("bump", { by: 535 }),
    call("halve", { by: 0 }),
    call("halve", { by: 5 }),
    { read: "small" },
    call("set_at", { xs: [1, 2, 3], i: 2, x: 9 }),
    call("set_at", { xs: [1, 2, 3], i: 3, x: 9 }),
    call("set_at", { xs: [1, 2, 3], i: -1, x: 9 }),
    call("word", { a: 258 }),
    call("unword", { h: `0x${"ff".repeat(32)}` }),
    call("unword", { h: `0x${"00".repeat(31)}2a` }),
    call("kilo", { a: 3 }),
  ],
};

describe("génération Casper (Odra) : entiers signés de 128 et 256 bits", () => {
  it("int256 → type `I256` écrit dans le contrat ; pour Casper c'est un U256 en complément à deux (dit dans le résultat, pivot-abi.json et PORTING_NOTES.md)", () => {
    const m = signed256();
    const p = generateOdra(m);
    const src = rust(m, p);
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(src, /pub struct I256\(pub U256\);/);
    assert.match(src, /impl odra::casper_types::CLTyped for I256 \{\n\s+fn cl_type\(\) -> odra::casper_types::CLType \{\n\s+odra::casper_types::CLType::U256/);
    // un type qui ne sert pas n'est pas écrit
    assert.ok(!/struct I128/.test(src));
    // état, table à clé signée, struct, événement, arguments et valeur renvoyée
    assert.match(src, /acc: Var<I256>,\n\s+seen: Mapping<I256, I256>,/);
    assert.match(src, /pub struct Pair \{\n\s+pub lo: I256,/);
    assert.match(src, /pub fn add\(&mut self, a: I256, b: I256\) -> I256 \{\n\s+return self\.pivot_ok_\(a\.checked_add\(b\)\);/);
    assert.match(src, /pub fn div\(&mut self, a: I256, b: I256\) -> I256 \{\n\s+return self\.pivot_ok_\(a\.checked_div\(self\.pivot_nz_\(b\)\)\);/);
    assert.match(src, /ArithmeticOverflow = \d+,\n(?:[^\n]*\n)?\s+DivisionByZero = \d+,/);
    // l'ABI : le type Rust, le CLType que Casper voit, et la largeur du signé qu'il porte
    assert.deepEqual(p.abi.add, { entry: "add", args: [{ name: "a", rust: "I256", cl: "U256", signed: 256 }, { name: "b", rust: "I256", cl: "U256", signed: 256 }], returns: { rust: "I256", cl: "U256", signed: 256 } });
    assert.deepEqual(p.abi.to_i64.returns, { rust: "i64", cl: "I64" });
    assert.deepEqual(p.abi.move.entry, "move_");
    assert.deepEqual(JSON.parse(p.files["pivot-abi.json"]).entrypoints, odraAbi(m));
    const notes = p.files["PORTING_NOTES.md"];
    assert.match(notes, /## Entiers signés larges/);
    assert.match(notes, /un `I128` est pour Casper un `U128`, un `I256` un `U256`[^\n]*complément à deux/);
    assert.match(notes, /`add` : argument `a` — `I256`, transmis comme `U256`\./);
  });

  it("int128 → type `I128` (un i128 de Rust, U128 pour Casper) ; conversions repliées à la largeur du type pivot", () => {
    const m = wrapping();
    const p = generateOdra(m);
    const src = rust(m, p);
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(src, /pub struct I128\(pub i128\);/);
    assert.match(src, /CLType::U128/);
    // int24 rangé dans un i32 : replié sur 24 bits ; uint200 dans un U256 : masqué
    assert.match(src, /pub fn to_i24\(&mut self, a: I256\) -> i32 \{\n\s+return \(\(\(a\.0\.low_u64\(\) as i32\) << 8u32\) >> 8u32\);/);
    assert.match(src, /pub fn cut_u200\(&mut self, a: U256\) -> U256 \{\n\s+return \(a & U256::from_dec_str\("1606938044258990275541962092341162602522202993782792835301375"\)\.unwrap_or_default\(\)\);/);
    assert.match(src, /pub fn rem128\(&mut self, a: I128, b: I128\) -> I128 \{\n\s+return a\.wrapping_rem\(self\.pivot_nz_\(b\)\);/);
    assert.deepEqual(p.abi.div128.args[0], { name: "a", rust: "I128", cl: "U128", signed: 128 });
  });

  it("type étroit, signé face à non signé, constante calculée : le texte produit", () => {
    const m = edges();
    const p = generateOdra(m);
    const src = rust(m, p);
    assert.deepEqual(p.stats.blockedNames, []);
    // uint16 rangé dans un u32 : le résultat reste borné à 16 bits
    assert.match(src, /return self\.pivot_ok_\(Some\(self\.pivot_ok_\(a\.checked_add\(b\)\)\)\.filter\(\|v_\| \*v_ <= 65535u32\)\);/);
    assert.match(src, /pub const KILO: u64 = 1029u64;/);
    assert.match(src, /pub const LOW: i64 = \(-7i64\);/);
    // un négatif est plus petit que tout non signé : la comparaison ne passe pas par une conversion qui le replierait
    assert.match(src, /if l_ < 0i64 \{ true \} else \{ \(l_ as u64\) < r_ \}/);
    assert.match(p.files["PORTING_NOTES.md"], /uint16 est élargi à u32[^\n]*les calculs restent bornés à 16 bits/);
  });

  it("entiers signés de 256 bits : mêmes résultats et mêmes événements que la machine de référence (test/fixture-int256.ts, PIVOT_CARGO=1)", C, async () => {
    const out = await prove(signed256(), signed256Scenario);
    assert.match(out, /événements vérifiés : 3\b/);
  });

  it("conversions qui replient, index et opérations aux bornes : mêmes résultats que la référence (test/fixture-wrap.ts, PIVOT_CARGO=1)", C, async () => {
    await prove(wrapping(), wrappingScenario);
  });

  it("types étroits, signé face à non signé, puissances, listes, empreintes : mêmes résultats que la référence (PIVOT_CARGO=1)", C, async () => {
    const ref = await runOnVm(edges(), edging);
    // la référence refuse bien ce que le scénario veut voir refusé
    assert.deepEqual(ref.filter((t) => t.ok === false).map((t) => t.error), ["ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "DivisionByZero", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "Capped", "DivisionByZero", "IndexOutOfBounds", "IndexOutOfBounds"]);
    await prove(edges(), edging);
  });
});

// Les modules que la largeur des entiers bloquait : relus par leur lecteur, traduits, rejoués sur les scénarios du
// test de ce lecteur dans la VM de test d'Odra (dépôt absent : test sauté).
describe("génération Casper (Odra) : exemples Aiken et FunC, rejoués contre la machine de référence", () => {
  const dirOf = (reader: string) => path.join(ROOT, reader);
  const skip = (reader: string, example: string) => (cargoOff ? "PIVOT_CARGO=1 pour l'activer" : !(fs.existsSync(path.join(dirOf(reader), "src/cli.ts")) && fs.existsSync(path.join(dirOf(reader), "examples", example))) && "dépôt du lecteur absent de cette machine");
  const scenario = (reader: string, name: string) => JSON.parse(fs.readFileSync(path.join(dirOf(reader), "test/scenarios", `${name}.json`), "utf8")) as Scenario;
  const CASES: [string, string, string, string[]][] = [
    ["Aiken", "10-cardano-aiken-reader", "coffre", ["coffre"]],
    ["Aiken", "10-cardano-aiken-reader", "tirelire", ["tirelire"]],
    ["Aiken", "10-cardano-aiken-reader", "vente", ["vente"]],
    ["FunC", "14-ton-reader", "counter.fc", ["counter"]],
    ["FunC", "14-ton-reader", "escrow.fc", ["escrow", "escrow_refund"]],
    ["FunC", "14-ton-reader", "jar.fc", ["jar"]],
  ];
  for (const [language, reader, example, scenarios] of CASES) {
    it(`${language} ${example} → Casper : aucun point d'entrée bloqué, mêmes résultats que la référence sur ${scenarios.length > 1 ? "les scénarios" : "le scénario"} du lecteur (PIVOT_CARGO=1)`, { timeout: 1_800_000, skip: skip(reader, example) }, async () => {
      const m = readWith(reader, [path.join(dirOf(reader), "examples", example)])!;
      const p = generateOdra(m);
      assert.deepEqual(p.stats.blockedNames, []);
      const runs = [];
      for (const name of scenarios) runs.push({ sc: scenario(reader, name), ref: await runOnVm(m, scenario(reader, name)), name: `scenario_${name}` });
      const out = cargoTestFlow(p.files, odraFlows(m, p, runs));
      for (const r of runs) {
        assert.match(out, new RegExp(`test ${r.name} \\.\\.\\. ok`));
        assert.match(out, new RegExp(`${r.name} : étapes vérifiées : ${r.sc.steps.length}\\b`));
      }
    });
  }
});

// ───────────────────────────── appels à un autre contrat

describe("génération Casper (Odra) : appels à un autre contrat (`xcall`)", () => {
  const duo = () => corpusCase("appel-entre-programmes").build();
  const ifaces = (nb: Neighbour) => Object.fromEntries((nb.ifaces ?? []).map((i) => [i, odraInterface(nb.m)]));

  it("appel → `call_contract` à l'adresse visée ; les noms des arguments viennent de l'option `interfaces`", () => {
    const { m, neighbour } = duo();
    assert.deepEqual(odraInterface(neighbour!.m).read_price, { entry: "read_price", args: ["limit"] });
    const p = generateOdra(m, { interfaces: ifaces(neighbour!) });
    const src = rust(m, p);
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(src, /let call_0_: U256 = \{ let target_ = where_; let mut args_ = RuntimeArgs::new\(\); let _ = args_\.insert\("limit", limit\); self\.pivot_xcall_::<U256>\(target_, "read_price", true, args_\) \};/);
    // sans valeur renvoyée : l'appel vaut 0, comme sur la machine de référence
    assert.match(src, /self\.pivot_xcall_::<\(\)>\(target_, "refund", true, args_\); U256::zero\(\) \};/);
    assert.match(src, /fn pivot_xcall_<T: FromBytes>\(&self, target: Address, entry: &str, mutable: bool, mut args: RuntimeArgs\) -> T \{\n\s+if !target\.is_contract\(\) \{\n\s+self\.env\(\)\.revert\(Error::UnknownProgram\);/);
    assert.match(src, /if depth >= 8u8 \{\n\s+self\.env\(\)\.revert\(Error::CallTooDeep\);/);
    assert.match(src, /UnknownProgram = \d+,\n(?:[^\n]*\n)?\s+CallTooDeep = \d+,/);
    const notes = p.files["PORTING_NOTES.md"];
    assert.match(notes, /## Appels à d'autres contrats/);
    assert.match(notes, /Erreur de l'appelé[^\n]*CODE de l'appelé/);
    // un contrat sans appel ne reçoit ni l'aide ni la section
    const q = generateOdra(neighbour!.m);
    assert.ok(!/pivot_xcall_/.test(rust(neighbour!.m, q)));
    assert.ok(!/Appels à d'autres contrats/.test(q.files["PORTING_NOTES.md"]));
  });

  it("`init` n'est plus le constructeur d'Odra : `init_`, appelable après le dépôt comme sur la machine de référence", () => {
    const m: PivotModule = { ...base(), name: "starter", state: [{ name: "owner", layout: "value", value: { k: "address" } }], errors: [], entrypoints: [{ name: "init", params: [], body: [{ k: "assign", target: { k: "stateVal", state: "owner" }, value: { k: "caller" } }] }] };
    const p = generateOdra(m);
    assert.deepEqual(p.renamed, { init: "init_" });
    assert.match(rust(m, p), /pub fn init_\(&mut self\) \{/);
    assert.match(p.files["PORTING_NOTES.md"], /Point d'entrée `init` : il s'appelle `init_` côté Casper — sous le nom « init », Odra en ferait le constructeur/);
    assert.deepEqual(odraInterface(m).init, { entry: "init_", args: [] });
  });

  it("module dont le nom est un mot réservé de Rust (`loop`) : le fichier et le module s'appellent `loop_`", () => {
    const { m } = corpusCase("recursion").build();
    const p = generateOdra(m, { interfaces: { ISelf: odraInterface(m) } });
    assert.ok(p.files["src/loop_.rs"]);
    assert.match(p.files["src/lib.rs"], /pub mod loop_;/);
    assert.match(p.files["Odra.toml"], /fqn = "loop_::LoopContract"/);
  });

  const s = cargoOff ? undefined : shop();
  it("Shop + PriceFeed (Solidity) → deux contrats Casper : mêmes résultats et événements que la référence, adresse sans contrat refusée (PIVOT_CARGO=1)", { timeout: 1_800_000, skip: cargoOff ? "PIVOT_CARGO=1 pour l'activer" : !s && "dépôt du lecteur absent de cette machine" }, async () => {
    const { m, neighbour } = s!;
    // `latest()` n'a pas d'argument : l'appel se traduit sans l'option `interfaces`
    const p = generateOdra(m);
    const q = generateOdra(neighbour.m);
    assert.deepEqual(p.stats.blockedNames, []);
    const reader = JSON.parse(fs.readFileSync(path.join(ROOT, "08-evm-reader/test/scenarios/shop.json"), "utf8")) as Scenario;
    const runs = [
      { sc: shopping, ref: await runOnVm(m, shopping, { neighbour }), name: "shopping" },
      { sc: reader, ref: await runOnVm(m, reader, { neighbour }), name: "reader_scenario" },
    ];
    assert.deepEqual(runs[0].ref.map((t) => t.returned ?? t.error ?? t.read ?? "ok"), SHOPPING_RESULTS);
    // le scénario du lecteur achète avant `init` : la source de prix est encore l'adresse nulle
    assert.equal(runs[1].ref[0].error, "UnknownProgram");
    const out = cargoTestFlow(withNeighbour(p, q, neighbour.m), odraFlows(m, p, runs, { neighbour: { n: neighbour, p: q }, events: true }));
    for (const r of runs) {
      assert.match(out, new RegExp(`test ${r.name} \\.\\.\\. ok`));
      assert.match(out, new RegExp(`${r.name} : étapes vérifiées : ${r.sc.steps.length}\\b`));
    }
  });

  it("client + oracle (corpus « appel-entre-programmes ») : valeur renvoyée, appelant vu par l'appelé, échec de l'appelé, compte pris pour un contrat (PIVOT_CARGO=1)", C, async () => {
    const { m, sc, neighbour } = duo();
    const ref = await runOnVm(m, sc, { neighbour });
    assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read ?? "ok"), ["42", "TooHigh", "42", "@contract", "@contract", "UnknownProgram", "InsufficientBalance", "ok", "InsufficientBalance", "ok"]);
    const p = generateOdra(m, { interfaces: ifaces(neighbour!) });
    const q = generateOdra(neighbour!.m);
    const out = cargoTestFlow(withNeighbour(p, q, neighbour!.m), odraFlows(m, p, [{ sc, ref, name: "duo" }], { neighbour: { n: neighbour!, p: q }, events: true }));
    assert.match(out, /test duo \.\.\. ok/);
    assert.match(out, new RegExp(`duo : étapes vérifiées : ${sc.steps.length}\\b`));
  });

  it("un contrat qui se rappelle sans fin : `CallTooDeep` au-delà de 8 appels emboîtés (corpus « recursion », PIVOT_CARGO=1)", C, async () => {
    const { m, sc, neighbour } = corpusCase("recursion").build();
    const ref = await runOnVm(m, sc, { neighbour });
    assert.deepEqual(ref.map((t) => t.error), ["CallTooDeep"]);
    const p = generateOdra(m, { interfaces: { ISelf: odraInterface(m) } });
    assert.deepEqual(p.stats.blockedNames, []);
    const out = cargoTestFlow(p.files, odraFlows(m, p, [{ sc, ref, name: "recursion" }], { neighbour: { n: neighbour!, p } }));
    assert.match(out, /test recursion \.\.\. ok/);
  });

  it("profondeur d'appel : 8 appels emboîtés passent, le neuvième est refusé, comme sur la machine de référence (PIVOT_CARGO=1)", C, async () => {
    // `descend(n)` se rappelle n fois et rend n
    const u64 = uint(64);
    const where = v("where");
    const m: PivotModule = {
      ...base(),
      name: "ladder",
      state: [],
      errors: [],
      entrypoints: [{ name: "descend", params: [{ name: "where", type: { k: "address" } }, { name: "n", type: u64 }], returns: u64, body: [
        { k: "if", cond: bin("==", v("n"), n(0, u64)), then: [{ k: "return", value: n(0, u64) }] },
        { k: "let", name: "r", type: u64, init: { k: "xcall", target: where, iface: "ISelf", fn: "descend", args: [where, bin("-", v("n"), n(1, u64))], returns: u64 } },
        { k: "return", value: bin("+", v("r"), n(1, u64)) },
      ] }],
    };
    const neighbour: Neighbour = { m, steps: [], ifaces: ["ISelf"] };
    const sc: Scenario = { name: "échelle", accounts: { alice: 0 }, steps: [{ call: "descend", from: "alice", args: { where: "@contract", n: 0 } }, { call: "descend", from: "alice", args: { where: "@contract", n: 8 } }, { call: "descend", from: "alice", args: { where: "@contract", n: 9 } }, { call: "descend", from: "alice", args: { where: "@alice", n: 1 } }] };
    const ref = await runOnVm(m, sc, { neighbour });
    assert.deepEqual(ref.map((t) => t.returned ?? t.error), ["0", "8", "CallTooDeep", "UnknownProgram"]);
    const p = generateOdra(m, { interfaces: { ISelf: odraInterface(m) } });
    assert.deepEqual(p.stats.blockedNames, []);
    const out = cargoTestFlow(p.files, odraFlows(m, p, [{ sc, ref, name: "ladder" }], { neighbour: { n: neighbour, p } }));
    assert.match(out, /test ladder \.\.\. ok/);
    assert.match(out, /ladder : étapes vérifiées : 4\b/);
  });
});
