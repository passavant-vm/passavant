// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur Casper (Odra) : sous-programmes (`icall`), boucles (`while`), cosignataires (`signed`),
// textes assemblés, adresses littérales. Chaque construction est PROUVÉE quand cargo est là :
//   PIVOT_CARGO=1 [PIVOT_CARGO_LOCK=/chemin/Cargo.lock] [PIVOT_CARGO_TARGET=/dossier] node --test test/gen-odra-calls.test.ts
// Le contrat produit est compilé et joué dans la VM de test d'Odra ; chaque étape du scénario doit y
// donner le résultat de la machine de référence (test/gen-odra-run.ts). Sans cargo, seuls les tests sur
// le texte produit tournent.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { generateOdra, ODRA_MAX_LOOP_TURNS, ODRA_MAX_TEXT_LENGTH, odraEntryName, odraStateGetters } from "../src/gen-odra.ts";
import type { Expr, PivotModule, Type } from "../src/ir.ts";
import { runOnVm, type Scenario } from "../src/scenario.ts";
import { MAX_LOOP_TURNS, MAX_TEXT_LENGTH } from "../src/vm.ts";
import { base, corpusCase } from "./corpus.ts";
import { minting, nativeMint, ordered, ordering, ORDERING_RESULTS, readWith, spinner, spinning, SPINNING_RESULTS, SPL_SCENARIOS, splScenario, splToken, tally, tallying, TALLYING_RESULTS } from "./fixture-calls.ts";
import { cargoTestFlow, odraFlow, odraFlows } from "./gen-odra-run.ts";

const pick = (name: string) => corpusCase(name).build();
const cargoOff = !process.env.PIVOT_CARGO;
const C = { timeout: 1_800_000, skip: cargoOff && "PIVOT_CARGO=1 pour l'activer" };
const u256: Type = { k: "uint", bits: 256 };
const v = (name: string): Expr => ({ k: "var", name });
const ic = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const source = (m: PivotModule) => {
  const p = generateOdra(m);
  return { p, src: Object.entries(p.files).filter(([f]) => f.startsWith("src/") && f !== "src/lib.rs").map(([, c]) => c).join("\n") };
};

/** Le contrat produit, joué dans la VM de test d'Odra, répond à chaque étape comme la machine de référence. */
async function prove(m: PivotModule, sc: Scenario, results?: unknown[]): Promise<string> {
  const ref = await runOnVm(m, sc);
  if (results) assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read), results);
  const p = generateOdra(m);
  assert.deepEqual(p.stats.blockedNames, []);
  const out = cargoTestFlow(p.files, odraFlow(m, p, sc, ref));
  assert.match(out, /test same_results_as_the_reference_machine \.\.\. ok/);
  assert.match(out, new RegExp(`same_results_as_the_reference_machine : étapes vérifiées : ${sc.steps.length}\\b`));
  return out;
}

describe("génération Casper (Odra) : sous-programmes, boucles, cosignataires", () => {
  it("les plafonds écrits dans le contrat sont ceux de la machine de référence", () => {
    assert.equal(ODRA_MAX_LOOP_TURNS, MAX_LOOP_TURNS);
    assert.equal(ODRA_MAX_TEXT_LENGTH, MAX_TEXT_LENGTH);
  });

  it("texte assemblé (concat, text) : le générateur ne s'arrête plus sur une exception", () => {
    // forme lue dans 08-evm-reader/examples/Nft.sol (tokenURI) : condition dont une branche assemble un texte
    const str: Type = { k: "string" };
    const m: PivotModule = {
      ...base(),
      name: "uris",
      state: [{ name: "base_uri", layout: "value", value: str }],
      errors: [],
      entrypoints: [{ name: "token_uri", view: true, params: [{ name: "id", type: u256 }], returns: str, body: [
        { k: "let", name: "b", type: str, init: { k: "stateVal", state: "base_uri" } },
        { k: "return", value: { k: "cond", c: { k: "bin", op: ">", l: { k: "call", fn: "len", args: [v("b")] }, r: { k: "lit", type: u256, value: "0" } }, t: { k: "call", fn: "concat", args: [v("b"), { k: "call", fn: "text", args: [v("id")] }] }, f: { k: "lit", type: str, value: "" } } },
      ] }],
    };
    const { p, src } = source(m);
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(src, /self\.pivot_text_\(\[b\.clone\(\), id\.to_string\(\)\]\.concat\(\)\)/);
    assert.match(src, /TextTooLong = \d+,/);
  });

  it("boucle → while avec le plafond de tours de la référence ; sous-programme → méthode privée", () => {
    const { p, src } = source(pick("sous-programmes").m);
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(src, /let mut turns_: u32 = 0;\n\s+while \(i < \(members\.len\(\) as u64\)\) \{\n\s+turns_ \+= 1;\n\s+if turns_ > 100000u32 \{\n\s+self\.env\(\)\.revert\(Error::OutOfGas\);/);
    assert.match(src, /\n    fn sub_twice\(&self, n: u64\) -> u64 \{/);
    // un sous-programme qui écrit l'état prend `&mut self` ; celui qui consulte les cosignataires reçoit leur liste
    assert.match(src, /\n    fn sub_note\(&mut self, id: U256, n: u64\) \{/);
    assert.match(src, /\n    fn sub_count_signed\(&self, members: Vec<Address>, cosigners_: &\[Address\]\) -> u64 \{/);
    // les cosignatures : un argument de plus, sur le seul point d'entrée qui les consulte
    assert.match(src, /pub fn decide\(&mut self, id: U256, members: Vec<Address>, threshold: u64, cosignatures: Vec<Bytes>\) -> u64/);
    assert.match(src, /pub fn quadruple\(&mut self, x: u64\) -> u64/);
    assert.match(src, /self\.env\(\)\.verify_signature\(/);
    assert.match(p.files["PORTING_NOTES.md"], /argument de plus `cosignatures`/);
  });

  it("sous-programme non traduisible : il est bloqué, et tout point d'entrée qui l'appelle aussi", () => {
    const m = ordered();
    m.functions!.push({ name: "broken", params: [], returns: u256, body: [{ k: "opaque", lang: "rust", text: "unsafe { … }", reason: "bloc unsafe" }] });
    m.functions!.push({ name: "uses_broken", params: [], returns: u256, body: [{ k: "return", value: ic("broken") }] });
    m.entrypoints.push({ name: "direct", params: [], returns: u256, body: [{ k: "return", value: ic("broken") }] });
    m.entrypoints.push({ name: "indirect", params: [], returns: u256, body: [{ k: "return", value: ic("uses_broken") }] });
    m.entrypoints.push({ name: "unknown", params: [], body: [{ k: "icall", fn: "later", args: [] }] });
    // un point d'entrée en lecture seule (`&self`) ne peut pas appeler un sous-programme qui écrit l'état
    m.entrypoints.push({ name: "peek", view: true, params: [], returns: u256, body: [{ k: "return", value: ic("bump") }] });
    const { p, src } = source(m);
    assert.deepEqual(p.stats.blockedNames, ["direct", "indirect", "unknown", "peek"]);
    assert.match(src, /TODO\(port\): sous-programme broken : élément non traduit/);
    assert.match(src, /TODO\(port\): sous-programme uses_broken : sous-programme broken/);
    assert.match(src, /TODO\(port\): sous-programme later inconnu/);
    assert.match(src, /TODO\(port\): sous-programme bump : il modifie l'état/);
  });

  it("ce qui reste bloqué l'est avec sa raison : appel avec arguments sans les noms de l'appelé, entier signé de plus de 256 bits", () => {
    // sans l'option `interfaces`, seul l'appel sans argument (`reader`) est traduit : Casper nomme les arguments
    const { p, src } = source(pick("appel-entre-programmes").m);
    assert.deepEqual(p.stats.blockedNames, ["pull", "take"]);
    assert.match(src, /TODO\(port\): appel à un autre contrat \(IOracle\.read_price\) : Casper nomme les arguments d'un appel et le pivot ne donne pas les noms des paramètres de l'appelé/);
    const m = nativeMint();
    m.entrypoints.push({ name: "wide", params: [{ name: "x", type: { k: "int", bits: 512 } }], returns: { k: "bool" }, body: [{ k: "return", value: { k: "bin", op: ">", l: v("x"), r: { k: "lit", type: { k: "int", bits: 512 }, value: "0" } } }] });
    const q = source(m);
    assert.deepEqual(q.p.stats.blockedNames, ["wide"]);
    assert.match(q.src, /TODO\(port\): entier signé de 512 bits \(au-delà de 256 bits : aucun type ne le porte ici\)/);
    // l'adresse littérale, elle, est écrite : le compte dont le hash a ces octets
    assert.match(q.src, /Address::Account\(AccountHash::new\(\[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46, 0x18, /);
    assert.match(q.p.files["PORTING_NOTES.md"], /Adresse littérale `0x4618c035dac439dc1aeb3b5598a0f00000000001`/);
  });

  it("sous-programmes : mêmes résultats que la machine de référence (corpus « sous-programmes », PIVOT_CARGO=1)", C, async () => {
    const { m, sc } = pick("sous-programmes");
    await prove(m, sc, ["NotEnoughSignatures", "4", "8", "22", "122", "502"]);
  });

  it("cosignataires et listes : mêmes résultats que la référence (corpus « signataires », PIVOT_CARGO=1)", C, async () => {
    const { m, sc } = pick("signataires");
    const ref = await runOnVm(m, sc);
    assert.deepEqual(ref.filter((t) => t.ok !== undefined).map((t) => t.returned ?? t.error), ["NotEnoughSignatures", "2", "4", "NotEnoughSignatures", "2", "0", "3", true, false, true, false, "@carol", "IndexOutOfBounds", "NotEnoughSignatures"]);
    await prove(m, sc);
  });

  it("une cosignature ne sert qu'une fois, et seulement pour l'appel signé (PIVOT_CARGO=1)", C, () => {
    const p = generateOdra(pick("signataires").m);
    const flow = new URL("./odra/council_cosign_flow.rs", import.meta.url);
    const out = cargoTestFlow(p.files, fs.readFileSync(flow, "utf8"));
    assert.match(out, /test a_cosignature_is_used_once_and_only_for_the_signed_call \.\.\. ok/);
  });

  it("ordre d'évaluation autour des appels : mêmes résultats que la référence (PIVOT_CARGO=1)", C, async () => {
    await prove(ordered(), ordering, ORDERING_RESULTS);
  });

  it("boucles : 100 000 tours passent, le suivant arrête l'appel (OutOfGas), comme la référence (PIVOT_CARGO=1)", C, async () => {
    await prove(spinner(), spinning, SPINNING_RESULTS);
  });

  it("textes : concaténation, nombre en texte, longueur, plafond de 1 024 octets, comme la référence (corpus « textes », PIVOT_CARGO=1)", C, async () => {
    const { m, sc } = pick("textes");
    const ref = await runOnVm(m, sc);
    assert.equal(ref[ref.length - 1].error, "TextTooLong");
    await prove(m, sc);
  });

  it("adresse littérale : mêmes résultats que la référence (PIVOT_CARGO=1)", C, async () => {
    await prove(nativeMint(), minting, [true, false, false]);
  });
});

// Les mêmes constructions dans des programmes RÉELS, lus par 09-solana-native-reader (absent : tests sautés).
describe("génération Casper (Odra) : exemples réels, rejoués contre la machine de référence", () => {
  const skip = (x: unknown) => (cargoOff ? "PIVOT_CARGO=1 pour l'activer" : !x && "dépôt du lecteur absent de cette machine");

  const spl = cargoOff ? undefined : splToken();
  it("SPL Token (Rust natif Solana) → Casper : jeton, multisignature (appels cosignés) et jeton natif, mêmes résultats que la référence (PIVOT_CARGO=1)", { timeout: 1_800_000, skip: skip(spl) }, async () => {
    const p = generateOdra(spl!);
    // seuls restent bloqués les deux points d'entrée que le LECTEUR n'a pas lus
    assert.deepEqual(p.stats.blockedNames, ["amount_to_ui_amount", "ui_amount_to_amount"]);
    const runs = [];
    for (const name of SPL_SCENARIOS) runs.push({ sc: splScenario(name), ref: await runOnVm(spl!, splScenario(name)), name });
    const out = cargoTestFlow(p.files, odraFlows(spl!, p, runs));
    for (const r of runs) {
      assert.match(out, new RegExp(`test ${r.name} \\.\\.\\. ok`));
      assert.match(out, new RegExp(`${r.name} : étapes vérifiées : ${r.sc.steps.length}\\b`));
    }
  });

  const t = cargoOff ? undefined : tally();
  it("tally (Rust natif Solana) → Casper : signature du propriétaire exigée, donnée par l'appelant ou par un cosignataire (PIVOT_CARGO=1)", { timeout: 1_800_000, skip: skip(t) }, async () => {
    const ref = await runOnVm(t!, tallying);
    assert.deepEqual(ref.filter((x) => x.ok !== undefined).map((x) => x.error ?? "ok"), TALLYING_RESULTS);
    await prove(t!, tallying);
  });
});

// ───────────────────────────── noms réservés par Odra, lecture homonyme d'un point d'entrée, fin de corps sans valeur

const u64: Type = { k: "uint", bits: 64 };
const addr: Type = { k: "address" };
const st = (state: string): Expr => ({ k: "stateVal", state });
const lit64 = (x: number): Expr => ({ k: "lit", type: u64, value: String(x) });
/**
 * Un contrat dont les noms gênent Odra : points d'entrée `new` et `address` (fonctions des références
 * qu'Odra produit), argument `gas` (porté par chaque appel), et `get_count` homonyme de la lecture de `count`.
 */
const reservedNames = (): PivotModule => ({
  ...base(),
  name: "reserved_names",
  state: [{ name: "owner", layout: "value", value: addr }, { name: "count", layout: "value", value: u64 }],
  errors: [{ name: "AlreadySet" }],
  entrypoints: [
    { name: "new", params: [{ name: "owner", type: addr }, { name: "gas", type: u64 }], body: [{ k: "require", cond: { k: "bin", op: "==", l: st("count"), r: lit64(0) }, error: "AlreadySet" }, { k: "assign", target: st("owner"), value: v("owner") }, { k: "assign", target: st("count"), value: v("gas") }] },
    { name: "address", view: true, params: [], returns: addr, body: [{ k: "return", value: st("owner") }] },
    { name: "get_count", view: true, params: [], returns: u64, body: [{ k: "return", value: { k: "bin", op: "+", l: st("count"), r: lit64(1) } }] },
  ],
});
const reserving: Scenario = {
  name: "noms réservés",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { call: "new", from: "alice", args: { owner: "@alice", gas: 5 } },
    { call: "new", from: "bob", args: { owner: "@bob", gas: 6 } },
    { call: "address", from: "bob" },
    { call: "get_count", from: "bob" },
    { read: "count" },
    { read: "owner" },
  ],
};
// `new` accepté ne renvoie rien
const RESERVING_RESULTS = [undefined, "AlreadySet", "@alice", "6", "5", "@alice"];

describe("génération Casper (Odra) : noms réservés par Odra, lecture homonyme, point d'entrée bloqué qui renvoie une valeur", () => {
  it("point d'entrée `new` ou `address` → `new_`, `address_` ; argument `gas` → `gas_arg` ; dit dans le résultat et dans PORTING_NOTES.md", () => {
    const m = reservedNames();
    const { p, src } = source(m);
    assert.deepEqual(p.stats.blockedNames, []);
    assert.deepEqual(p.renamed, { new: "new_", address: "address_" });
    assert.equal(odraEntryName(m, "new"), "new_");
    assert.equal(odraEntryName(m, "get_count"), "get_count");
    assert.match(src, /\/\/\/ Point d'entrée `new` du pivot : « new » est un nom réservé par Odra, la fonction s'appelle `new_`\.\n\s+pub fn new_\(&mut self, owner: Address, gas_arg: u64\) \{\n\s+let gas: u64 = gas_arg;/);
    assert.match(src, /pub fn address_\(&self\) -> Address \{/);
    assert.ok(!/pub fn (new|address)\(/.test(src), src);
    const notes = p.files["PORTING_NOTES.md"];
    assert.match(notes, /Point d'entrée `new` : il s'appelle `new_` côté Casper/);
    assert.match(notes, /Point d'entrée `address` : il s'appelle `address_` côté Casper/);
    assert.match(notes, /`new` : le paramètre `gas` s'appelle `gas_arg` côté Casper \(« gas » est un nom d'argument réservé par Odra\)/);
    // le nom de remplacement est lui-même pris par un autre point d'entrée : un `_` de plus
    const twice: PivotModule = { ...m, entrypoints: [...m.entrypoints, { name: "new_", params: [], body: [] }] };
    assert.deepEqual(generateOdra(twice).renamed, { new: "new__", address: "address_" });
  });

  it("lecture d'état homonyme d'un point d'entrée : le point d'entrée garde son nom, la lecture devient get_<nom>_state", () => {
    const m = reservedNames();
    const { p, src } = source(m);
    assert.deepEqual([...odraStateGetters(m)], [["owner", "get_owner"], ["count", "get_count_state"]]);
    assert.deepEqual(p.getters, { owner: "get_owner", count: "get_count_state" });
    assert.match(src, /pub fn get_count_state\(&self\) -> u64 \{\n\s+self\.count\.get\(\)\.unwrap_or_default\(\)/);
    // l'addition est vérifiée : hors bornes, `ArithmeticOverflow` comme sur la machine de référence
    assert.match(src, /pub fn get_count\(&self\) -> u64 \{\n\s+return self\.pivot_ok_\(self\.count\.get\(\)\.unwrap_or_default\(\)\.checked_add\(1u64\)\);/);
    assert.equal((src.match(/pub fn get_count\(/g) ?? []).length, 1);
    assert.match(p.files["PORTING_NOTES.md"], /État `count` : sa lecture s'appelle `get_count_state`/);
  });

  it("point d'entrée bloqué qui renvoie une valeur : la fin du corps est un arrêt, jamais un `if` sans valeur (E0308)", () => {
    // forme lue dans 14-ton-reader/examples/jar.fc (get_donation) : une branche du `if` final n'est pas traduite (ici : entier signé de 512 bits)
    const i256: Type = { k: "int", bits: 512 };
    const m: PivotModule = {
      ...base(),
      name: "tails",
      state: [{ name: "count", layout: "value", value: u64 }],
      errors: [],
      entrypoints: [
        { name: "blocked_tail", view: true, params: [{ name: "found", type: { k: "bool" } }], returns: u64, body: [{ k: "if", cond: v("found"), then: [{ k: "let", name: "wide", type: i256, init: { k: "lit", type: i256, value: "0" } }, { k: "return", value: { k: "cast", to: u64, e: v("wide") } }], else: [{ k: "return", value: st("count") }] }] },
        // traduit en entier, mais un chemin se termine sans `return` : la valeur nulle du type, comme pour un sous-programme
        { name: "open_tail", view: true, params: [{ name: "found", type: { k: "bool" } }], returns: u64, body: [{ k: "if", cond: v("found"), then: [{ k: "return", value: st("count") }] }] },
      ],
    };
    const { p, src } = source(m);
    assert.deepEqual(p.stats.blockedNames, ["blocked_tail"]);
    assert.match(src, /pub fn blocked_tail\(&self, found: bool\) -> u64 \{\n\s+self\.env\(\)\.revert\(Error::NotPorted\); \/\/ des éléments[^\n]*\n(?:[^\n]*\n)*?\s+\}\n\s+self\.env\(\)\.revert\(Error::NotPorted\)\n {4}\}/);
    assert.match(src, /pub fn open_tail\(&self, found: bool\) -> u64 \{\n\s+if found \{\n\s+return self\.count\.get\(\)\.unwrap_or_default\(\);\n\s+\}\n\s+return 0u64;\n {4}\}/);
    assert.match(p.files["PORTING_NOTES.md"], /`open_tail` : le corps peut se terminer sans `return`/);
  });

  it("noms réservés et lecture renommée : mêmes résultats que la machine de référence (PIVOT_CARGO=1)", C, async () => {
    await prove(reservedNames(), reserving, RESERVING_RESULTS);
  });

  it("fins de corps sans valeur : le contrat compile et répond comme la référence là où elle renvoie une valeur (PIVOT_CARGO=1)", C, async () => {
    const i256: Type = { k: "int", bits: 512 };
    const m: PivotModule = {
      ...base(),
      name: "tails",
      state: [{ name: "count", layout: "value", value: u64 }],
      errors: [],
      entrypoints: [
        { name: "set", params: [{ name: "n", type: u64 }], body: [{ k: "assign", target: st("count"), value: v("n") }] },
        { name: "blocked_tail", view: true, params: [{ name: "found", type: { k: "bool" } }], returns: u64, body: [{ k: "if", cond: v("found"), then: [{ k: "let", name: "wide", type: i256, init: { k: "lit", type: i256, value: "0" } }, { k: "return", value: { k: "cast", to: u64, e: v("wide") } }], else: [{ k: "return", value: st("count") }] }] },
        { name: "open_tail", view: true, params: [{ name: "found", type: { k: "bool" } }], returns: u64, body: [{ k: "if", cond: v("found"), then: [{ k: "return", value: st("count") }] }] },
      ],
    };
    const sc: Scenario = { name: "fins de corps", accounts: { alice: 0 }, steps: [{ call: "set", from: "alice", args: { n: 9 } }, { call: "open_tail", from: "alice", args: { found: true } }, { read: "count" }] };
    const ref = await runOnVm(m, sc);
    assert.deepEqual(ref.map((t) => t.returned ?? t.read ?? "ok"), ["ok", "9", "9"]);
    const p = generateOdra(m);
    assert.deepEqual(p.stats.blockedNames, ["blocked_tail"]);
    const out = cargoTestFlow(p.files, odraFlow(m, p, sc, ref));
    assert.match(out, /same_results_as_the_reference_machine : étapes vérifiées : 3\b/);
  });
});

// Les modules NEAR et FunC que `cargo check` refusait : relus par leur lecteur, traduits, rejoués sur le scénario du test
// de ce lecteur dans la VM de test d'Odra (dépôt absent : test sauté).
describe("génération Casper (Odra) : exemples NEAR et FunC, rejoués contre la machine de référence", () => {
  const ROOT = new URL("../../", import.meta.url).pathname;
  const dirOf = (reader: string) => path.join(ROOT, reader);
  const skip = (reader: string, example: string) => (cargoOff ? "PIVOT_CARGO=1 pour l'activer" : !(fs.existsSync(path.join(dirOf(reader), "src/cli.ts")) && fs.existsSync(path.join(dirOf(reader), "examples", example))) && "dépôt du lecteur absent de cette machine");
  const scenario = (reader: string, name: string) => JSON.parse(fs.readFileSync(path.join(dirOf(reader), "test/scenarios", `${name}.json`), "utf8")) as Scenario;

  // `new` (initialisation near-sdk) est un nom réservé par Odra : le point d'entrée s'appelle `new_`, le scénario l'appelle sous ce nom
  for (const [example, blocked] of [["counter", []], ["donation-jar", []], ["escrow", ["get_deal"]]] as [string, string[]][]) {
    it(`NEAR ${example} → Casper : \`new\` → \`new_\`, mêmes résultats que la référence sur le scénario du lecteur (PIVOT_CARGO=1)`, { timeout: 1_800_000, skip: skip("12-near-reader", example) }, async () => {
      const m = readWith("12-near-reader", [path.join(dirOf("12-near-reader"), "examples", example)])!;
      const sc = scenario("12-near-reader", example);
      assert.ok(sc.steps.some((s) => "call" in s && s.call === "new"), "le scénario appelle `new`");
      const ref = await runOnVm(m, sc);
      const p = generateOdra(m);
      // seul reste bloqué ce que le LECTEUR n'a pas lu
      assert.deepEqual(p.stats.blockedNames, blocked);
      assert.deepEqual(p.renamed, { new: "new_" });
      const out = cargoTestFlow(p.files, odraFlow(m, p, sc, ref));
      assert.match(out, /test same_results_as_the_reference_machine \.\.\. ok/);
      assert.match(out, new RegExp(`étapes vérifiées : ${sc.steps.length}\\b`));
    });
  }

  // FunC jar, jadis bloqué par ses entiers signés de 257 bits : rejoué en entier dans test/gen-odra-ints.test.ts.
  it("FunC jar → Casper : plus aucun point d'entrée bloqué ; un point d'entrée et la lecture d'état homonymes gardent chacun leur nom", { skip: !fs.existsSync(path.join(dirOf("14-ton-reader"), "src/cli.ts")) && "dépôt du lecteur absent de cette machine" }, () => {
    const m = readWith("14-ton-reader", [path.join(dirOf("14-ton-reader"), "examples", "jar.fc")])!;
    const p = generateOdra(m);
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(p.files["src/jar.rs"], /pub fn get_donation\(&self, donor: Address\) -> GetDonationResult \{/);
    assert.deepEqual(p.getters, { owner: "get_owner", total: "get_total_state", donors: "get_donors" });
  });
});
