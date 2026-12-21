// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Constructions que le compilateur refusait et qu'il déplie désormais en instructions existantes :
// aucun interpréteur n'a changé, donc chacun doit donner la même trace que la machine de référence.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { compileProgram } from "../src/bytecode.ts";
import { E, PIVOT_VERSION, T, type Expr, type PivotModule, type Stmt } from "../src/ir.ts";
import { runOnCardanoHost } from "../src/run-cardano.ts";
import { runOnCasperHost } from "../src/run-casper.ts";
import { runOnCosmwasmHost } from "../src/run-cosmwasm.ts";
import { runOnHost } from "../src/run-evm.ts";
import { runOnNearHost } from "../src/run-near.ts";
import { runOnSorobanHost } from "../src/run-soroban.ts";
import { runOnTonHost } from "../src/run-ton.ts";
import { runOnSolanaHost } from "../src/run-solana.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { archives, archivesScenario, caserne, caserneScenario, LONG_BYTES, SEAL } from "./fixture-structs.ts";

const u64 = T.u(64);
const i64: { k: "int"; bits: number } = { k: "int", bits: 64 };
const i8: { k: "int"; bits: number } = { k: "int", bits: 8 };
const v = E.v;
const n = (x: number, t = u64): Expr => E.lit(x, t);
const set = (target: Expr, value: Expr): Stmt => ({ k: "assign", target, value });
const ret = (value: Expr): Stmt => ({ k: "return", value });
const pos = { k: "named" as const, name: "Pos" };
const unit = { k: "named" as const, name: "Unit" };
const at = (state: string, key: Expr): Expr => ({ k: "mapGet", state, key });
const field = (of: Expr, name: string): Expr => ({ k: "field", of, name });

/** Unités de jeu : une struct qui en contient une autre, rangée dans une table et dans une valeur. */
export function langue(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "langue",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [
      { kind: "struct", name: "Pos", fields: [{ name: "x", type: i64 }, { name: "y", type: i64 }] },
      { kind: "struct", name: "Unit", fields: [{ name: "hp", type: u64 }, { name: "at", type: pos }, { name: "level", type: u64 }] },
    ],
    state: [
      { name: "units", layout: "map", key: u64, value: unit },
      { name: "champion", layout: "value", value: unit },
      { name: "home", layout: "value", value: pos },
    ],
    keyFns: [],
    events: [],
    errors: ["ArithmeticOverflow", "TooStrong"].map((name) => ({ name })),
    consts: [],
    warnings: [],
    functions: [],
    entrypoints: [
      {
        name: "spawn",
        params: [{ name: "id", type: u64 }, { name: "hp", type: u64 }, { name: "x", type: i64 }, { name: "y", type: i64 }],
        body: [set(at("units", v("id")), { k: "struct", name: "Unit", fields: [{ name: "hp", value: v("hp") }, { name: "at", value: { k: "struct", name: "Pos", fields: [{ name: "x", value: v("x") }, { name: "y", value: v("y") }] } }, { name: "level", value: n(1) }] })],
      },
      // copies de structs entières : table → table, table → valeur, champ struct → valeur, valeur → champ struct
      { name: "clone", params: [{ name: "from", type: u64 }, { name: "to", type: u64 }], body: [set(at("units", v("to")), at("units", v("from")))] },
      { name: "crown", params: [{ name: "id", type: u64 }], body: [set({ k: "stateVal", state: "champion" }, at("units", v("id"))), set({ k: "stateVal", state: "home" }, field(at("units", v("id")), "at"))] },
      { name: "recall", params: [{ name: "id", type: u64 }], body: [set(field(at("units", v("id")), "at"), { k: "stateVal", state: "home" })] },
      // la copie est une copie : modifier l'original ne touche pas la copie
      { name: "hurt", params: [{ name: "id", type: u64 }, { name: "by", type: u64 }], body: [set(field(at("units", v("id")), "hp"), E.bin("-", field(at("units", v("id")), "hp"), v("by")))] },
      { name: "hp", params: [{ name: "id", type: u64 }], returns: u64, body: [ret(field(at("units", v("id")), "hp"))] },
      { name: "x", params: [{ name: "id", type: u64 }], returns: i64, body: [ret(field(field(at("units", v("id")), "at"), "x"))] },
      { name: "champion_y", params: [], returns: i64, body: [ret(field(field({ k: "stateVal", state: "champion" }, "at"), "y"))] },
      // puissance d'un entier signé
      { name: "pow", params: [{ name: "b", type: i64 }, { name: "e", type: u64 }], returns: i64, body: [ret(E.bin("**", v("b"), v("e")))] },
      { name: "pow8", params: [{ name: "b", type: i8 }, { name: "e", type: u64 }], returns: i8, body: [ret(E.bin("**", v("b"), v("e")))] },
    ],
    notes: [],
  };
}

export function langueScenario(): Scenario {
  const call = (name: string, args: Record<string, number | string>) => ({ call: name, from: "alice", args });
  return {
    name: "langue",
    accounts: { alice: 0 },
    steps: [
      call("spawn", { id: 1, hp: 30, x: -4, y: 7 }),
      call("clone", { from: 1, to: 2 }),
      call("hurt", { id: 1, by: 12 }),
      call("hp", { id: 1 }),
      call("hp", { id: 2 }),
      call("x", { id: 2 }),
      call("crown", { id: 2 }),
      call("champion_y", {}),
      { read: "home" },
      call("spawn", { id: 3, hp: 5, x: 100, y: -100 }),
      call("recall", { id: 3 }),
      call("x", { id: 3 }),
      call("hp", { id: 3 }),
      // une unité jamais créée se copie comme une unité vide
      call("clone", { from: 9, to: 1 }),
      call("hp", { id: 1 }),
      // puissances : signes, exposant nul, bornes exactes, dépassements
      call("pow", { b: -3, e: 3 }),
      call("pow", { b: -3, e: 4 }),
      call("pow", { b: 7, e: 0 }),
      call("pow", { b: 0, e: 0 }),
      call("pow", { b: -1, e: "18446744073709551615" }),
      call("pow", { b: 1, e: "18446744073709551614" }),
      call("pow", { b: 0, e: "9000000000000000000" }),
      call("pow", { b: -2, e: 63 }), // exactement le plus petit entier de 64 bits
      call("pow", { b: 2, e: 63 }), // un de trop
      call("pow", { b: -2, e: 64 }),
      call("pow", { b: 3037000500, e: 2 }), // dépasse de peu
      call("pow", { b: 3037000499, e: 2 }),
      call("pow", { b: -2147483648, e: 2 }),
      call("pow8", { b: -2, e: 7 }),
      call("pow8", { b: 2, e: 7 }),
      call("pow8", { b: -11, e: 2 }),
      call("pow8", { b: 11, e: 2 }),
      call("pow8", { b: -128, e: 1 }),
    ],
  };
}

describe("langage : constructions dépliées par le compilateur", () => {
  it("copie d'une struct entière dans l'état et puissance d'un entier signé : référence et interpréteur EVM identiques", { timeout: 300_000 }, async () => {
    const m = langue();
    assert.deepEqual(validate(m), []);
    assert.deepEqual(compileProgram(m).stats.blockedNames, []);
    const t = await runOnVm(m, langueScenario());
    const shown = t.map((x) => x.error ?? x.returned ?? x.read ?? "ok");
    // unités : la copie garde 30 quand l'original tombe à 18 ; la position suit ; l'unité vide remet tout à zéro
    assert.deepEqual(shown.slice(3, 9).map(String), ["18", "30", "-4", "ok", "7", String(shown[8])]);
    assert.deepEqual(shown[8], { x: "-4", y: "7" });
    assert.deepEqual(shown.slice(11, 15).map(String), ["-4", "5", "ok", "0"]);
    // puissances
    assert.deepEqual(shown.slice(15).map(String), ["-27", "81", "1", "1", "-1", "1", "0", "-9223372036854775808", "ArithmeticOverflow", "ArithmeticOverflow", "ArithmeticOverflow", "9223372030926249001", "4611686018427387904", "-128", "ArithmeticOverflow", "121", "121", "-128"]);
    assert.deepEqual(compare(t, (await runOnHost(m, langueScenario())).trace), []);
  });

  it("ce qui reste refusé l'est avec sa raison", () => {
    const m = langue();
    m.entrypoints.push({ name: "neg", params: [{ name: "b", type: i64 }, { name: "e", type: i64 }], returns: i64, body: [ret(E.bin("**", v("b"), v("e")))] });
    m.entrypoints.push({ name: "mix", params: [{ name: "id", type: u64 }], body: [set({ k: "stateVal", state: "home" }, at("units", v("id")))] });
    const p = compileProgram(m);
    assert.deepEqual(p.stats.blockedNames, ["neg", "mix"]);
    assert.match(p.entries.find((e) => e.name === "neg")!.reason!, /exposant doit être un entier non signé/);
    assert.match(p.entries.find((e) => e.name === "mix")!.reason!, /de même type/);
  });

  it("structs locales, en paramètre et renvoyées par un sous-programme, égalité de structs : référence et interpréteur EVM identiques", { timeout: 300_000 }, async () => {
    const m = caserne();
    assert.deepEqual(validate(m), []);
    const p = compileProgram(m);
    assert.deepEqual(p.stats.blockedNames, []);
    // un mot par champ : la struct `Unit` (6 mots) tient dans 6 variables locales ; aucune entrée n'en demande beaucoup
    const code = Buffer.from(p.code.slice(2), "hex");
    const locals = m.entrypoints.map((_, i) => code[4 + 6 * i + 3]);
    assert.ok(Math.max(...locals) <= 32, String(Math.max(...locals)));
    const sc = caserneScenario();
    const t = await runOnVm(m, sc);
    const shown = (name: string) => t.filter((_, i) => "call" in sc.steps[i] && (sc.steps[i] as { call: string }).call === name).map((x) => x.error ?? x.returned ?? "ok");
    // sous-programmes qui renvoient une struct, erreurs comprises
    assert.deepEqual(shown("move"), ["ok", "NoUnit", "ArithmeticOverflow"]);
    assert.deepEqual(t[4].events, [{ name: "Moved", args: ["1", "1", "-2"] }]);
    // le littéral lit la variable qu'il remplace ; la variable est une copie de l'état
    assert.deepEqual((t[9].read as { at: unknown }).at, { x: "-2", y: "1" });
    assert.deepEqual([shown("heal"), (t[11].read as { hp: unknown }).hp], [["0"], "42"]);
    // égalités, sous-programme à structs en paramètre, choix
    assert.deepEqual([shown("same_place"), shown("differs"), shown("at_origin"), shown("moved_is")], [[false], [true, false, false], [false, true], [true, false]]);
    assert.deepEqual([shown("distance"), shown("next_x"), shown("best")], [["225"], ["11"], ["80", "80"]]);
    assert.deepEqual(shown("crown"), ["ok", "AlreadyChampion", "NoUnit"]);
    // struct d'un mot en paramètre et en valeur renvoyée d'un point d'entrée
    assert.deepEqual([shown("count"), shown("bump"), shown("kind_of")], [[{ n: "80" }, { n: "0" }], [{ n: "42" }, "ArithmeticOverflow"], [{ kind: "Tank" }, { kind: "Scout" }]]);
    // une clé qui appelle un sous-programme n'est évaluée qu'une fois par copie
    assert.deepEqual([shown("enlist"), t[t.length - 1].read], [["1", "2"], "2"]);
    assert.deepEqual(shown("drift"), ["ok"]);
    assert.deepEqual(compare(t, (await runOnHost(m, caserneScenario())).trace), []);
  });

  it("octets de longueur variable, portés comme le texte de leur écriture : référence et interpréteur EVM identiques", { timeout: 300_000 }, async () => {
    const m = archives();
    assert.deepEqual(validate(m), []);
    const p = compileProgram(m);
    assert.deepEqual(p.stats.blockedNames, []);
    // disposition annoncée aux pilotes : un texte (ils relisent donc les textes longs), marqué `bytes`
    assert.deepEqual(p.state.docs.words.map((w) => [w.path, w.type.k]), [["owner", "address"], ["data", "string"], ["size", "uint"]]);
    const sc = archivesScenario(true);
    const t = await runOnVm(m, sc);
    const shown = (name: string) => t.filter((_, i) => "call" in sc.steps[i] && (sc.steps[i] as { call: string }).call === name).map((x) => x.error ?? x.returned ?? "ok");
    assert.deepEqual(shown("size"), ["0", "4", "14", "39", "511"]);
    assert.deepEqual(shown("same"), [true, false, true, false, true]);
    assert.deepEqual([shown("is_empty"), shown("is_magic"), shown("sealed_with")], [[true, false], [true, false], [false, true, false]]);
    assert.deepEqual([shown("keep"), shown("copy"), shown("same_doc"), shown("fresh_size")], [["39", "14", "0"], ["39", "0", "RecordMissing"], [true, false, true], ["2"]]);
    assert.deepEqual(t.filter((x) => x.read !== undefined).slice(0, 2).map((x) => x.read), ["0x", "0x"]);
    assert.ok(t.some((x) => x.read === SEAL) && t.some((x) => (x.read as { data?: string } | null)?.data === LONG_BYTES));
    assert.deepEqual(compare(t, (await runOnHost(m, archivesScenario(true))).trace), []);
  });

  it("structs et octets : ce qui reste refusé l'est avec sa raison", () => {
    const Unit = { k: "named" as const, name: "Unit" };
    const Pos = { k: "named" as const, name: "Pos" };
    const m = caserne();
    // une struct de plusieurs mots ne sort pas d'un point d'entrée et n'y entre pas (un mot par paramètre et par retour)
    m.entrypoints.push({ name: "get_unit", params: [{ name: "id", type: u64 }], returns: Unit, body: [ret(at("units", v("id")))] });
    m.entrypoints.push({ name: "put_pos", params: [{ name: "at", type: Pos }], body: [set({ k: "stateVal", state: "home" }, v("at"))] });
    // une struct d'un mot dont le mot est une adresse : chaque pilote traduit les adresses lui-même, d'après le type déclaré
    m.types.push({ kind: "struct", name: "Who", fields: [{ name: "who", type: T.address }] });
    m.entrypoints.push({ name: "who", params: [], returns: { k: "named", name: "Who" }, body: [ret({ k: "struct", name: "Who", fields: [{ name: "who", value: { k: "caller" } }] })] });
    // types mêlés, struct employée comme un mot
    m.entrypoints.push({ name: "mix", params: [{ name: "id", type: u64 }], body: [{ k: "let", name: "p", type: Pos, init: at("units", v("id")) }] });
    m.entrypoints.push({ name: "word", params: [{ name: "id", type: u64 }], returns: u64, body: [{ k: "let", name: "u", type: Unit, init: at("units", v("id")) }, ret(v("u"))] });
    m.entrypoints.push({ name: "order", params: [{ name: "id", type: u64 }], returns: T.bool, body: [ret(E.bin("<", at("units", v("id")), { k: "stateVal", state: "champion" }))] });
    const p = compileProgram(m);
    const reason = (name: string) => p.entries.find((e) => e.name === name)!.reason ?? "";
    assert.deepEqual(p.stats.blockedNames, ["get_unit", "put_pos", "who", "mix", "word", "order"]);
    assert.match(reason("get_unit"), /struct Unit en valeur renvoyée d'un point d'entrée : 6 mots/);
    assert.match(reason("put_pos"), /struct Pos en paramètre d'un point d'entrée : 2 mots/);
    assert.match(reason("who"), /son mot est de type address/);
    assert.match(reason("mix"), /de même type/);
    assert.match(reason("word"), /struct utilisée comme une valeur entière/);
    assert.match(reason("order"), /opérateur < sur des structs/);

    const a = archives();
    const bytes = T.bytes;
    a.entrypoints.push({ name: "get", params: [{ name: "id", type: u64 }], returns: bytes, body: [ret(at("notes", v("id")))] });
    a.entrypoints.push({ name: "as_word", params: [{ name: "id", type: u64 }], returns: T.bytes32, body: [ret({ k: "cast", to: T.bytes32, e: at("notes", v("id")) })] });
    a.entrypoints.push({ name: "mixed", params: [{ name: "id", type: u64 }, { name: "h", type: T.bytes32 }], returns: T.bool, body: [ret(E.bin("==", at("notes", v("id")), v("h")))] });
    a.entrypoints.push({ name: "byte", params: [{ name: "id", type: u64 }], returns: T.u(8), body: [ret({ k: "index", of: at("notes", v("id")), index: n(0) })] });
    a.entrypoints.push({ name: "many", params: [{ name: "all", type: { k: "array", of: bytes } }], body: [] });
    const q = compileProgram(a);
    const why = (name: string) => q.entries.find((e) => e.name === name)!.reason ?? "";
    assert.deepEqual(q.stats.blockedNames, ["get", "as_word", "mixed", "byte", "many"]);
    assert.match(why("get"), /valeur renvoyée de type bytes/);
    assert.match(why("as_word"), /conversion entre des octets de longueur variable/);
    assert.match(why("mixed"), /comparés à une valeur d'un autre type/);
    assert.match(why("byte"), /indexation d'octets/);
    assert.match(why("many"), /pas un mot de 256 bits/);
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost], ["CosmWasm", "PIVOT_COSMWASM", runOnCosmwasmHost], ["Soroban", "PIVOT_SOROBAN", runOnSorobanHost], ["NEAR", "PIVOT_NEAR", runOnNearHost], ["TON", "PIVOT_TON", runOnTonHost]] as const) {
    it(`les mêmes sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const h = await run(langue(), langueScenario());
      const diff = compare(await runOnVm(langue(), langueScenario()), h.trace);
      if (label !== "TON") return assert.deepEqual(diff, []);
      // TON : 1 000 000 de gaz par transaction. Les trois puissances à exposant de 64 bits (64 tours de
      // boucle dépliée) le dépassent : OutOfGas, rien n'est écrit. Tout le reste est identique.
      assert.deepEqual([...new Set(diff.map((d) => d.index))], [19, 20, 21]);
      assert.deepEqual(diff.filter((d) => d.what === "erreur").map((d) => d.chain), ["OutOfGas", "OutOfGas", "OutOfGas"]);
    });
  }
});
