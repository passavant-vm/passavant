// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur Solidity : sous-programmes (`icall`), cosignataires (`signed`), appels à d'autres contrats
// (`xcall`), adresses littérales. Chaque construction est PROUVÉE : le contrat produit est compilé par
// solc, déployé dans une EVM en mémoire, et sa trace sur un scénario est comparée à celle de la machine
// de référence (test/gen-solidity-run.ts). Les programmes viennent du corpus de conformité (test/corpus.ts),
// le même que rejouent les interpréteurs.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { getAddress, keccak256 } from "ethers";
import { checksumAddress, errorNames, generateSolidity, hoistCalls, keccak256Hex, renameRedeclared, stateGetters } from "../src/gen-solidity.ts";
import type { Expr, PivotModule, Stmt, Type } from "../src/ir.ts";
import { compileSolidity } from "../src/run-evm.ts";
import { compare, runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { base, corpusCase } from "./corpus.ts";
import { minting, nativeMint, ordered, ordering, ORDERING_RESULTS, readWith, shop, shopping, SHOPPING_RESULTS, SPL_SCENARIOS, splScenario, splToken, tally, tallying, TALLYING_RESULTS } from "./fixture-calls.ts";
import { clashing, CLASH_NAMES, CLASH_RESULTS, clashScenario, KEYED_RESULTS, keyedRecords, keyedScenario, MIXED_MASKS, mixedInts, mixedScenario, SUI_SCENARIOS } from "./fixture-solidity-fixes.ts";
import { runGenerated } from "./gen-solidity-run.ts";

const T = { timeout: 600_000 };
const pick = (name: string) => corpusCase(name).build();
const u256: Type = { k: "uint", bits: 256 };
const v = (name: string): Expr => ({ k: "var", name });
const n = (x: number): Expr => ({ k: "lit", type: u256, value: String(x) });
const bin = (op: "+" | "*", l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const ic = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const blockedIn = (src: string): string[] => [...src.matchAll(/revert NotPorted\("([^"]*)"\); \/\/ des éléments/g)].map((x) => x[1]);

describe("génération Solidity : sous-programmes, cosignataires, appels entre contrats", () => {
  it("sous-programmes → fonctions internes : même trace que la machine de référence (corpus « sous-programmes »)", T, async () => {
    const { m, sc } = pick("sous-programmes");
    const ref = await runOnVm(m, sc);
    const run = await runGenerated(m, sc);
    assert.deepEqual(blockedIn(run.source), []);
    assert.match(run.source, /function _fnTwice\(uint64 n\) internal view returns \(uint64\)/);
    // un sous-programme qui écrit l'état n'est pas `view` ; celui qui consulte les cosignataires reçoit leur liste
    assert.match(run.source, /function _fnNote\(uint256 id, uint64 n\) internal \{/);
    assert.match(run.source, /function _fnCountSigned\(address\[\] memory members, address\[\] memory pivotCosigners_\) internal view returns \(uint64\)/);
    assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read), ["NotEnoughSignatures", "4", "8", "22", "122", "502"]);
    assert.deepEqual(compare(ref, run.trace), []);
  });

  it("cosignataires → signatures jointes, vérifiées par ecrecover : même trace que la référence (corpus « signataires »)", T, async () => {
    const { m, sc } = pick("signataires");
    const ref = await runOnVm(m, sc);
    const run = await runGenerated(m, sc);
    assert.deepEqual(blockedIn(run.source), []);
    assert.deepEqual(ref.filter((t) => t.ok !== undefined).map((t) => t.returned ?? t.error), ["NotEnoughSignatures", "2", "4", "NotEnoughSignatures", "2", "0", "3", true, false, true, false, "@carol", "IndexOutOfBounds", "NotEnoughSignatures"]);
    assert.deepEqual(compare(ref, run.trace), []);
  });

  it("une cosignature ne sert qu'une fois, et seulement pour l'appel signé", T, async () => {
    const { m } = pick("signataires");
    const decide = (from: string, id: number, signers?: string[]): Step => ({ call: "decide", from, ...(signers ? { signers } : {}), args: { id, members: ["@alice", "@bob", "@carol"], threshold: 2 } });
    const sc: Scenario = { name: "cosignatures", accounts: { alice: 1000, bob: 1000, carol: 1000 }, steps: [decide("alice", 1, ["bob"]), decide("alice", 1), decide("alice", 2), decide("carol", 1), decide("alice", 1), decide("alice", 1, ["bob"]), decide("alice", 1, ["bob"]), decide("alice", 1, ["bob"])] };
    let bobs: string[] = [];
    const run = await runGenerated(m, sc, {
      cosign: (call, records) => {
        if (call === 0) bobs = records; // la cosignature de bob pour l'appel n° 0
        if (call === 5) return [records[0].slice(0, -2) + "00"]; // signature abîmée
        if (call === 6) return [records[0], records[0]]; // la même, deux fois dans l'appel
        if (call === 7) return records; // une nouvelle signature de bob : acceptée
        return call === 0 ? records : bobs; // rejouée telle quelle
      },
    });
    assert.deepEqual(
      run.trace.map((t) => t.returned ?? t.error),
      // acceptée ; rejouée à l'identique ; pour d'autres arguments ; par un autre appelant ; rejouée encore ; abîmée ; doublée ; neuve
      ["2", "BadSignature", "NotEnoughSignatures", "NotEnoughSignatures", "BadSignature", "BadSignature", "BadSignature", "2"],
    );
  });

  it("ordre d'évaluation : les appels et les lectures qui les précèdent gardent l'ordre de la référence", T, async () => {
    const m = ordered();
    assert.deepEqual(validate(m), []);
    const ref = await runOnVm(m, ordering);
    assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read), ORDERING_RESULTS);
    assert.deepEqual(ref[2].events, [{ name: "Pair", args: ["4", "4"] }]);
    const run = await runGenerated(m, ordering);
    assert.deepEqual(blockedIn(run.source), []);
    assert.deepEqual(compare(ref, run.trace), []);
  });

  it("hoistCalls : chaque appel seul à droite d'un `let`, dans l'ordre de la référence ; appel sous condition refusé", () => {
    let k = 0;
    const scope = new Map<string, Type>();
    const h = { typeOf: (e: Expr): Type | undefined => (e.k === "var" ? scope.get(e.name) : u256), fresh: () => `t${k++}`, declare: (name: string, t: Type) => void scope.set(name, t), fail: (message: string): never => { throw new Error(message); } };
    const out = hoistCalls({ k: "return", value: bin("+", { k: "stateVal", state: "counter" }, bin("*", ic("bump"), v("x"))) }, h);
    assert.deepEqual(out.map((s) => (s.k === "let" ? `${s.name}=${s.init.k}` : s.k)), ["t0=stateVal", "t1=icall", "return"]);
    assert.deepEqual((out[2] as Extract<Stmt, { k: "return" }>).value, bin("+", v("t0"), bin("*", v("t1"), v("x"))));
    // sans appel : instruction inchangée
    const plain: Stmt = { k: "return", value: bin("+", v("a"), v("b")) };
    assert.deepEqual(hoistCalls(plain, h), [plain]);
    assert.throws(() => hoistCalls({ k: "require", cond: { k: "bin", op: "&&", l: v("a"), r: ic("ok") }, error: "E" }, h), /sous condition/);
    assert.throws(() => hoistCalls({ k: "while", cond: ic("ok"), body: [] }, h), /condition d'une boucle/);
  });

  it("sous-programme non traduisible : il est bloqué, et tout point d'entrée qui l'appelle aussi", () => {
    const m = ordered();
    m.functions!.push({ name: "broken", params: [], returns: u256, body: [{ k: "opaque", lang: "rust", text: "unsafe { … }", reason: "bloc unsafe" }] });
    m.functions!.push({ name: "uses_broken", params: [], returns: u256, body: [{ k: "return", value: ic("broken") }] });
    m.entrypoints.push({ name: "direct", params: [], returns: u256, body: [{ k: "return", value: ic("broken") }] });
    m.entrypoints.push({ name: "indirect", params: [], returns: u256, body: [{ k: "return", value: ic("uses_broken") }] });
    // un sous-programme déclaré plus loin (ou lui-même) : pas de récursion
    m.entrypoints.push({ name: "unknown", params: [], body: [{ k: "icall", fn: "later", args: [] }] });
    // un point d'entrée en lecture seule ne peut pas appeler un sous-programme qui écrit
    m.entrypoints.push({ name: "peek", view: true, params: [], returns: u256, body: [{ k: "return", value: ic("bump") }] });
    const src = generateSolidity(m);
    assert.deepEqual(blockedIn(src), ["direct", "indirect", "unknown", "peek"]);
    assert.match(src, /TODO\(port\): sous-programme broken : élément non traduit/);
    assert.match(src, /TODO\(port\): sous-programme uses_broken : sous-programme broken/);
    assert.match(src, /TODO\(port\): sous-programme later inconnu/);
    assert.match(src, /TODO\(port\): sous-programme bump : il modifie l'état/);
    compileSolidity({ "ordered.sol": src });
  });

  it("appel d'un autre contrat → appel d'interface : même trace que la référence (oracle et client du corpus)", T, async () => {
    const { m, neighbour } = pick("appel-entre-programmes");
    // valeur renvoyée, erreur de l'appelé remontée, appelant vu par l'appelé, adresse sans programme
    const sc: Scenario = {
      name: "un contrat en appelle un autre",
      accounts: { alice: 1000, bob: 0 },
      steps: [
        { call: "pull", from: "bob", args: { where: "@oracle", limit: 100 } },
        { call: "pull", from: "bob", args: { where: "@oracle", limit: 10 } },
        { read: "seen" },
        { call: "who_read", from: "bob", args: { where: "@oracle" } },
        { call: "me", from: "bob" },
        { call: "pull", from: "bob", args: { where: "@alice", limit: 100 } },
        { call: "pull", from: "alice", args: { where: "@oracle", limit: 21 } },
      ],
    };
    const ref = await runOnVm(m, sc, { neighbour });
    assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read), ["42", "TooHigh", "42", "@contract", "@contract", "UnknownProgram", "42"]);
    const run = await runGenerated(m, sc, { neighbour });
    assert.deepEqual(blockedIn(run.source), []);
    assert.match(run.source, /interface IOracle \{\n\s+function readPrice\(uint256 a0\) external returns \(uint256\);/);
    assert.deepEqual(compare(ref, run.trace), []);
  });

  it("un contrat qui se rappelle sans fin : profondeur bornée à 8, `CallTooDeep` comme la référence (corpus « recursion »)", T, async () => {
    const { m, sc, neighbour } = pick("recursion");
    const ref = await runOnVm(m, sc, { neighbour });
    assert.deepEqual(ref.map((t) => t.error), ["CallTooDeep"]);
    assert.deepEqual(compare(ref, (await runGenerated(m, sc)).trace), []);
  });

  it("adresse littérale de 20 octets : écrite avec sa somme de contrôle (EIP-55), solc l'accepte", () => {
    for (const len of [0, 1, 135, 136, 137, 300]) {
      const d = new Uint8Array(len).map((_, i) => (i * 7) & 0xff);
      assert.equal(`0x${keccak256Hex(d)}`, keccak256(d));
    }
    for (const a of ["0x4618c035dac439dc1aeb3b5598a0f00000000001", "0x52908400098527886e0f7030069857d2e4169ee7", "0xde709f2102306220921060314715629080e2fb77", "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"]) assert.equal(checksumAddress(a), getAddress(a));
    const m = nativeMint();
    const src = generateSolidity(m);
    assert.match(src, /0x4618c035DAc439DC1aEb3b5598a0F00000000001/);
    compileSolidity({ "native_mint.sol": src });
  });

  it("adresse littérale : même trace que la référence", T, async () => {
    const ref = await runOnVm(nativeMint(), minting);
    assert.deepEqual(ref.map((t) => t.returned), [true, false, false]);
    assert.deepEqual(compare(ref, (await runGenerated(nativeMint(), minting)).trace), []);
  });
});

// Les mêmes constructions dans des programmes RÉELS, lus par les lecteurs des dépôts voisins (absents : tests sautés).
describe("génération Solidity : exemples réels des lecteurs, rejoués contre la machine de référence", () => {
  const spl = splToken();
  const absent = (x: unknown) => !x && "dépôt du lecteur absent de cette machine";

  for (const name of SPL_SCENARIOS) {
    it(`SPL Token (Rust natif Solana) → Solidity : scénario ${name}, même trace que la référence`, { ...T, skip: absent(spl) }, async () => {
      const sc = splScenario(name);
      const ref = await runOnVm(spl!, sc);
      const run = await runGenerated(spl!, sc);
      // seuls restent bloqués les deux points d'entrée que le LECTEUR n'a pas lus
      assert.deepEqual(blockedIn(run.source), ["amount_to_ui_amount", "ui_amount_to_amount"]);
      assert.match(run.source, /function _fnValidateOwner\(address expectedOwner, address ownerAccount, address\[\] memory signers, address\[\] memory pivotCosigners_\) internal view \{/);
      assert.deepEqual(compare(ref, run.trace), []);
    });
  }

  it("SPL Token : le scénario multisignature exerce bien les cosignatures (appels cosignés acceptés et refusés)", { skip: absent(spl) }, async () => {
    const sc = splScenario("spl_multisig");
    const ref = await runOnVm(spl!, sc);
    const cosigned = sc.steps.map((s, i) => ("call" in s && s.signers?.length ? ref[i] : undefined)).filter((t) => t !== undefined);
    assert.ok(cosigned.filter((t) => t.ok).length >= 10, "appels cosignés acceptés");
    assert.ok(ref.some((t) => t.error === "MissingRequiredSignature"), "signature manquante refusée");
  });

  const t = tally();
  it("tally (Rust natif Solana) → Solidity : signature du propriétaire exigée, donnée par l'appelant ou par un cosignataire", { ...T, skip: absent(t) }, async () => {
    const ref = await runOnVm(t!, tallying);
    assert.deepEqual(ref.filter((x) => x.ok !== undefined).map((x) => x.error ?? "ok"), TALLYING_RESULTS);
    const run = await runGenerated(t!, tallying);
    assert.deepEqual(blockedIn(run.source), []);
    assert.deepEqual(compare(ref, run.trace), []);
  });

  const s = shop();
  it("Shop → PriceFeed (Solidity) : appel d'interface depuis une lecture (staticcall) et depuis un achat, même trace que la référence", { ...T, skip: absent(s) }, async () => {
    const ref = await runOnVm(s!.m, shopping, { neighbour: s!.neighbour });
    assert.deepEqual(ref.map((x) => x.returned ?? x.error ?? x.read ?? "ok"), SHOPPING_RESULTS);
    const run = await runGenerated(s!.m, shopping, { neighbour: s!.neighbour });
    assert.deepEqual(blockedIn(run.source), []);
    assert.match(run.source, /function quote\(uint256 units\) external view returns \(uint256\)/);
    assert.match(run.source, /target\.staticcall\(/);
    assert.deepEqual(compare(ref, run.trace), []);
  });
});

// ───────────────────────────── entiers signés là où un non signé est attendu, lecture homonyme d'un point d'entrée

const i128: Type = { k: "int", bits: 128 };
const i64: Type = { k: "int", bits: 64 };
const addr: Type = { k: "address" };
const st = (state: string): Expr => ({ k: "stateVal", state });
/**
 * Des montants signés (i128 de Soroban, entiers de 257 bits de FunC) arrivent tels quels dans des
 * transferts ; `total` est une variable d'état ET `get_total` un point d'entrée (qui rend autre chose).
 */
const signedAmounts = (): PivotModule => ({
  ...base(),
  name: "signed_amounts",
  state: [{ name: "total", layout: "value", value: u256 }, { name: "last", layout: "value", value: u256 }],
  errors: [],
  entrypoints: [
    // natif, appelant → contrat : le montant joint doit être égal au montant signé
    { name: "deposit", payable: true, params: [{ name: "amount", type: i128 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: v("amount") }, { k: "assign", target: st("total"), op: "+", value: { k: "cast", to: u256, e: v("amount") } }] },
    // natif, contrat → appelant
    { name: "pay_out", params: [{ name: "amount", type: i128 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }] },
    // jeton, appelant → tiers
    { name: "send", params: [{ name: "token", type: addr }, { name: "to", type: addr }, { name: "amount", type: i64 }], body: [{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: { k: "caller" } }, to: { k: "address", expr: v("to") }, amount: v("amount") }] },
    // conversion ÉCRITE dans le programme : repli en complément à deux, sur la référence comme ici
    { name: "wrap", view: true, params: [{ name: "x", type: i128 }], returns: u256, body: [{ k: "return", value: { k: "cast", to: u256, e: v("x") } }] },
    // pas de conversion écrite : un signé rangé dans une case non signée, un non signé rendu comme signé
    { name: "store", params: [{ name: "x", type: i128 }], body: [{ k: "assign", target: st("last"), value: v("x") }] },
    { name: "narrow", view: true, params: [{ name: "x", type: u256 }], returns: i64, body: [{ k: "return", value: v("x") }] },
    // homonyme de la lecture ajoutée pour `total` ; rend autre chose qu'elle
    { name: "get_total", view: true, params: [], returns: u256, body: [{ k: "return", value: bin("+", st("total"), n(1)) }] },
  ],
});
const U256_MAX = (1n << 256n) - 1n;
const signedScenario: Scenario = {
  name: "montants signés",
  accounts: { alice: 1000, bob: 0 },
  tokens: { USD: { alice: 50 } },
  steps: [
    { call: "deposit", from: "alice", value: 40, args: { amount: 40 } },
    { call: "deposit", from: "alice", value: 5, args: { amount: 6 } },
    { call: "deposit", from: "alice", args: { amount: -1 } },
    { call: "pay_out", from: "alice", args: { amount: 15 } },
    { call: "pay_out", from: "alice", args: { amount: -15 } },
    { call: "pay_out", from: "alice", args: { amount: "-170141183460469231731687303715884105728" } },
    { call: "pay_out", from: "alice", args: { amount: 0 } },
    { call: "send", from: "alice", args: { token: "$USD", to: "@bob", amount: 20 } },
    { call: "send", from: "alice", args: { token: "$USD", to: "@bob", amount: -20 } },
    { call: "send", from: "alice", args: { token: "$USD", to: "@bob", amount: 31 } },
    { call: "wrap", from: "alice", args: { x: 7 } },
    { call: "wrap", from: "alice", args: { x: -1 } },
    { call: "wrap", from: "alice", args: { x: "-170141183460469231731687303715884105728" } },
    { call: "store", from: "alice", args: { x: 12 } },
    { read: "last" },
    { call: "narrow", from: "alice", args: { x: "9223372036854775807" } },
    { call: "get_total", from: "alice" },
    { read: "total" },
  ],
};
const SIGNED_RESULTS = ["ok", "IncorrectNativeAmount", "ArithmeticOverflow", "ok", "ArithmeticOverflow", "ArithmeticOverflow", "ok", "ok", "ArithmeticOverflow", "InsufficientBalance", "7", String(U256_MAX), String(U256_MAX - (1n << 127n) + 1n), "ok", "12", "9223372036854775807", "41", "40"];

describe("génération Solidity : entier signé là où un non signé est attendu, lecture homonyme d'un point d'entrée", () => {
  it("montant signé d'un transfert : conversion vérifiée, un montant négatif arrête l'appel comme sur la référence (ArithmeticOverflow)", T, async () => {
    const m = signedAmounts();
    assert.deepEqual(validate(m), []);
    const ref = await runOnVm(m, signedScenario);
    assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read ?? "ok"), SIGNED_RESULTS);
    const run = await runGenerated(m, signedScenario);
    assert.deepEqual(blockedIn(run.source), []);
    // jamais de réinterprétation des bits d'un montant : la conversion passe par l'aide vérifiée
    assert.match(run.source, /if \(msg\.value != _pivotToUint\(amount, type\(uint256\)\.max\)\) revert IncorrectNativeAmount\(\);/);
    assert.match(run.source, /payable\(msg\.sender\)\.call\{value: _pivotToUint\(amount, type\(uint256\)\.max\)\}\(""\)/);
    assert.match(run.source, /IERC20\(token\)\.safeTransferFrom\(msg\.sender, to, _pivotToUint\(amount, type\(uint256\)\.max\)\);/);
    assert.match(run.source, /function _pivotToUint\(int256 v, uint256 max\) private pure returns \(uint256\) \{\n\s+if \(v < 0 \|\| uint256\(v\) > max\) _pivotOverflow\(\);/);
    // la conversion écrite dans le programme (`cast`) garde son repli
    assert.match(run.source, /return uint256\(uint256\(int256\(x\)\)\);/);
    assert.deepEqual(compare(ref, run.trace), []);
  });

  it("signé rangé dans une case non signée, non signé rendu comme signé : hors bornes, l'appel s'arrête (jamais de valeur repliée)", T, async () => {
    // La machine de référence ne type pas ses cases : elle garderait -5 dans `last` (uint256) et rendrait 2^63 pour un
    // int64, ce qu'aucune chaîne ne peut écrire. Le contrat produit refuse l'appel, par la panique d'un débordement.
    const m = signedAmounts();
    const sc: Scenario = {
      name: "hors bornes",
      accounts: { alice: 0 },
      steps: [
        { call: "store", from: "alice", args: { x: 12 } },
        { call: "store", from: "alice", args: { x: -5 } },
        { read: "last" },
        { call: "narrow", from: "alice", args: { x: "9223372036854775808" } },
        { call: "narrow", from: "alice", args: { x: String(U256_MAX) } },
        { call: "narrow", from: "alice", args: { x: 3 } },
      ],
    };
    const ref = await runOnVm(m, sc);
    assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read ?? "ok"), ["ok", "ok", "-5", "9223372036854775808", String(U256_MAX), "3"]);
    const run = await runGenerated(m, sc);
    assert.match(run.source, /_last = _pivotToUint\(x, type\(uint256\)\.max\);/);
    assert.match(run.source, /return int64\(_pivotToInt\(x, type\(int64\)\.max\)\);/);
    assert.deepEqual(run.trace.map((t) => t.returned ?? t.error ?? t.read ?? "ok"), ["ok", "ArithmeticOverflow", "12", "ArithmeticOverflow", "ArithmeticOverflow", "3"]);
  });

  it("lecture d'état homonyme d'un point d'entrée : le point d'entrée garde son nom, la lecture devient get<Nom>State", () => {
    const m = signedAmounts();
    assert.deepEqual([...stateGetters(m)], [["total", "getTotalState"], ["last", "getLast"]]);
    const src = generateSolidity(m);
    assert.match(src, /\/\/\/ @dev Lecture de l'état `total`, nommée `getTotalState` : `getTotal` est déjà une fonction de ce contrat[^\n]*\n\s+function getTotalState\(\) external view returns \(uint256\) \{\n\s+return _total;/);
    assert.match(src, /function getTotal\(\) external view returns \(uint256\) \{\n\s+return \(_total \+ 1\);/);
    assert.equal((src.match(/function getTotal\(/g) ?? []).length, 1);
    assert.match(src, /function getLast\(\) external view returns \(uint256\)/);
    compileSolidity({ "signed_amounts.sol": src });
    // le nouveau nom est lui-même pris : il reçoit un `_` final ; une table ou des enregistrements suivent la même règle
    const twice: PivotModule = { ...m, state: [...m.state, { name: "book", layout: "map", key: addr, value: u256 }], entrypoints: [...m.entrypoints, { name: "get_total_state", view: true, params: [], returns: u256, body: [{ k: "return", value: n(0) }] }, { name: "get_book", view: true, params: [{ name: "who", type: addr }], returns: u256, body: [{ k: "return", value: { k: "mapGet", state: "book", key: v("who") } }] }] };
    assert.deepEqual([...stateGetters(twice)], [["total", "getTotalState_"], ["last", "getLast"], ["book", "getBookState"]]);
    compileSolidity({ "signed_amounts.sol": generateSolidity(twice) });
  });
});

// Les modules des quatre lecteurs récents (CosmWasm, NEAR, Soroban, FunC) que solc refusait : chacun est relu par son
// lecteur, traduit, et rejoué sur le scénario du test de ce lecteur (dépôt absent : test sauté).
describe("génération Solidity : exemples CosmWasm, NEAR, Soroban et FunC, rejoués contre la machine de référence", () => {
  const ROOT = new URL("../../", import.meta.url).pathname;
  const CASES: { reader: string; example: string; scenarios: string[]; source: RegExp[] }[] = [
    { reader: "11-cosmwasm-reader", example: "counter", scenarios: ["counter"], source: [/function getCount\(\) external view returns \(CountResponse memory\)/, /function getCountState\(\) external view returns \(uint64\)/, /function getConfigState\(\) external view returns \(Config memory\)/] },
    { reader: "12-near-reader", example: "counter", scenarios: ["counter"], source: [/function getCountState\(\) external view returns \(uint64\)/, /function getOwnerState\(\) external view returns \(address\)/, /function new_\(address owner, uint64 step\) external/] },
    { reader: "13-soroban-reader", example: "counter", scenarios: ["counter"], source: [/function getCountState\(\) external view returns \(uint32\)/] },
    { reader: "13-soroban-reader", example: "escrow", scenarios: ["escrow"], source: [/safeTransferFrom\(msg\.sender, address\(this\), _pivotToUint\(amount, type\(uint256\)\.max\)\)/, /safeTransfer\(deal\.seller, _pivotToUint\(deal\.amount, type\(uint256\)\.max\)\)/] },
    { reader: "13-soroban-reader", example: "timelock", scenarios: ["timelock"], source: [/safeTransfer\(msg\.sender, _pivotToUint\(amount, type\(uint256\)\.max\)\)/] },
    { reader: "14-ton-reader", example: "counter.fc", scenarios: ["counter"], source: [/function getCounter\(\) external view returns \(int256\)/, /function getCounterState\(\) external view returns \(uint64\)/] },
    { reader: "14-ton-reader", example: "escrow.fc", scenarios: ["escrow", "escrow_refund"], source: [/payable\(beneficiary\)\.call\{value: _pivotToUint\(amount, type\(uint256\)\.max\)\}/] },
    { reader: "14-ton-reader", example: "jar.fc", scenarios: ["jar"], source: [/function getTotal\(\) external view returns \(int256\)/, /function getTotalState\(\) external view returns \(uint120\)/, /payable\(owner\)\.call\{value: _pivotToUint\(/] },
  ];
  for (const c of CASES) {
    const dir = path.join(ROOT, c.reader);
    const present = fs.existsSync(path.join(dir, "src/cli.ts")) && fs.existsSync(path.join(dir, "examples", c.example));
    it(`${c.reader} ${c.example} → Solidity : solc l'accepte, même trace que la référence (${c.scenarios.join(", ")})`, { ...T, skip: !present && "dépôt du lecteur absent de cette machine" }, async () => {
      const m = readWith(c.reader, [path.join(dir, "examples", c.example)])!;
      assert.deepEqual(validate(m), []);
      for (const name of c.scenarios) {
        const sc = JSON.parse(fs.readFileSync(path.join(dir, "test/scenarios", `${name}.json`), "utf8")) as Scenario;
        const ref = await runOnVm(m, sc);
        assert.ok(ref.some((t) => t.ok === true) && ref.some((t) => t.ok === false), `${name} : le scénario doit contenir des appels acceptés et refusés`);
        const run = await runGenerated(m, sc);
        assert.deepEqual(blockedIn(run.source), []);
        for (const re of c.source) assert.match(run.source, re);
        assert.deepEqual(compare(ref, run.trace), [], name);
      }
    });
  }
});

// ───────────────────────────── ce que solc refusait : clé d'enregistrement, signé contre non signé, noms en double

const shortTrace = (trace: { returned?: unknown; error?: string; read?: unknown }[]): unknown[] => trace.map((t) => t.returned ?? t.error ?? (t.read !== undefined ? t.read : "ok"));

describe("génération Solidity : enregistrement sous une adresse, enregistrement absent, signé contre non signé, noms en double", () => {
  it("enregistrement rangé sous une adresse : la même clé que la référence (adresse = adresse convertie en bytes32), absent → RecordMissing", T, async () => {
    const m = keyedRecords();
    assert.deepEqual(validate(m), []);
    const ref = await runOnVm(m, keyedScenario);
    assert.deepEqual(shortTrace(ref), KEYED_RESULTS);
    const run = await runGenerated(m, keyedScenario);
    // la clé est le mot de 32 octets de l'adresse ; l'accès qui lit ou modifie passe par la vérification d'existence
    assert.match(run.source, /if \(_slots\[bytes32\(uint256\(uint160\(msg\.sender\)\)\)\]\._exists\) revert AlreadyOpen\(\);/);
    assert.match(run.source, /return _pivotLiveSlot\(_slots\[bytes32\(uint256\(uint160\(who\)\)\)\]\)\.amount;/);
    assert.match(run.source, /_pivotLiveSlot\(_slots\[bytes32\(uint256\(uint160\(who\)\)\)\]\)\.amount \+= n;/);
    assert.match(run.source, /function _pivotLiveSlot\(Slot storage r\) private view returns \(Slot storage\) \{\n\s+if \(!r\._exists\) revert RecordMissing\(\);/);
    // `exists` ne vérifie rien, et l'existence acquise par un `require` dispense de la vérification jusqu'au `delete`
    assert.match(run.source, /return _slots\[bytes32\(uint256\(uint160\(who\)\)\)\]\._exists;/);
    assert.match(run.source, /revert Closed\(\);\n\s+_slots\[bytes32\(uint256\(uint160\(msg\.sender\)\)\)\]\.tag = 9;\n\s+delete _slots\[[^\n]*\n\s+return _pivotLiveSlot\(/);
    // l'enregistrement entier remplacé : la valeur d'abord, puis l'existence, comme la référence
    assert.match(run.source, /Slot memory rec_0_ = Slot\(\{amount: n, tag: 0, _exists: true\}\);\n\s+if \(!_slots\[bytes32\(uint256\(uint160\(who\)\)\)\]\._exists\) revert RecordMissing\(\);/);
    // sous un entier non signé : son mot de 32 octets, quelle que soit sa largeur
    assert.match(run.source, /return _pivotLiveNote\(_byNumber\[bytes32\(uint256\(id\)\)\]\)\.n;/);
    assert.deepEqual(compare(ref, run.trace), []);
  });

  it("clé qu'un mapping(bytes32) ne rendrait pas fidèlement : le point d'entrée est bloqué, avec sa raison", () => {
    const src = generateSolidity(keyedRecords());
    // un état adressé par entier ET par empreinte : seul l'accès par entier est refusé ; une clé signée l'est toujours
    assert.deepEqual(blockedIn(src), ["mix_number", "signed_key"]);
    assert.match(src, /TODO\(port\): état `mixed` : enregistrements rangés tantôt sous un entier, tantôt sous une empreinte ou une adresse/);
    assert.match(src, /TODO\(port\): état `by_signed` : clé d'enregistrement de type int64/);
    compileSolidity({ "keyed_records.sol": src });
  });

  it("entier signé comparé à un non signé : le résultat de la référence pour toute valeur, bornes et négatifs compris", T, async () => {
    const m = mixedInts();
    assert.deepEqual(validate(m), []);
    const ref = await runOnVm(m, mixedScenario);
    // la référence compare des entiers mathématiques : les masques attendus sont calculés indépendamment d'elle
    assert.deepEqual(ref.slice(0, MIXED_MASKS.length).map((t) => t.returned), MIXED_MASKS);
    assert.deepEqual(shortTrace(ref).slice(MIXED_MASKS.length, MIXED_MASKS.length + 4), [true, true, false, false]);
    const run = await runGenerated(m, mixedScenario);
    // non signé de moins de 256 bits : les deux côtés dans int256 ; de 256 bits : `_pivotCmp` ; jamais de repli des bits
    assert.match(run.source, /return \(int256\(uint256\(n\)\) <= MAX\);/);
    assert.match(run.source, /\(int256\(uint256\(a\)\) < b\)/);
    assert.match(run.source, /\(0 < _pivotCmp\(b, a\)\)/);
    assert.match(run.source, /\(_pivotCmp\(int256\(a\), b\) >= 0\)/);
    assert.match(run.source, /function _pivotCmp\(int256 s, uint256 u\) private pure returns \(int256\) \{\n\s+if \(s < 0\) return -1;/);
    // littéral hors des bornes du type d'en face
    assert.match(run.source, /\(uint256\(x\) < uint256\(300\)\)/);
    assert.match(run.source, /\(int256\(uint256\(x\)\) > int256\(-1\)\)/);
    assert.match(run.source, /\(int256\(x\) < int256\(200\)\)/);
    // calcul : dans le type signé qui contient l'opérande non signé ; littéral d'un choix écrit dans le type du résultat
    assert.match(run.source, /return \(int256\(int256\(uint256\(a\)\)\) \+ d\);/);
    assert.match(run.source, /return \(\(c\) \? \(d\) : \(int256\(1000\)\)\);/);
    assert.deepEqual(compare(ref, run.trace), []);
    // sans type de Solidity qui donne le résultat de la référence : bloqué, avec sa raison
    assert.deepEqual(blockedIn(run.source), ["no_add", "no_min"]);
    assert.match(run.source, /TODO\(port\): opération \+ entre uint256 et int64 : un entier signé et un non signé/);
    assert.match(run.source, /TODO\(port\): min\(\) entre uint64 et int64 : un entier signé et un non signé/);
  });

  it("variable redéclarée : un nom à elle, le premier libre, et la table des renommages", T, async () => {
    const ep = mixedInts().entrypoints.find((e) => e.name === "shadow")!;
    const r = renameRedeclared(ep.params, ep.body);
    // `x_2` existe déjà dans le corps : les redéclarations de `x` (paramètre, même bloc, bloc intérieur) partent de `x_3`
    assert.deepEqual(r.renamed, [{ from: "x", to: "x_3" }, { from: "x", to: "x_4" }, { from: "x", to: "x_5" }]);
    // rien à renommer : le corps est rendu tel quel
    const plain = mixedInts().entrypoints[0];
    assert.equal(renameRedeclared(plain.params, plain.body).body, plain.body);
    const src = generateSolidity(mixedInts());
    assert.match(src, /uint64 x2 = 7;\n\s+\/\/ `x` redéclarée[^\n]*`x3`\n\s+uint64 x3 = \(x \+ 1\);\n\s+\/\/[^\n]*\n\s+uint64 x4 = \(x3 \* 2\);/);
    assert.match(src, /uint64 x5 = 0;\n\s+x5 = \(x5 \+ x2\);/);
    assert.match(src, /return \(x4 \+ x2\);/);
    // le comportement est comparé à la référence dans le scénario des entiers (appels `shadow`)
    assert.deepEqual(shortTrace(await runOnVm(mixedInts(), mixedScenario)).slice(-3), ["15", "15", "ArithmeticOverflow"]);
  });

  it("erreur homonyme d'une autre déclaration : c'est l'erreur qui change de nom, la table est exposée, la trace garde le nom du pivot", T, async () => {
    const m = clashing();
    assert.deepEqual(validate(m), []);
    assert.deepEqual([...errorNames(m)], CLASH_NAMES);
    // déterministe : deux appels, la même table
    assert.deepEqual([...errorNames(m)], [...errorNames(clashing())]);
    const ref = await runOnVm(m, clashScenario);
    assert.deepEqual(shortTrace(ref), CLASH_RESULTS);
    const run = await runGenerated(m, clashScenario);
    assert.deepEqual(blockedIn(run.source), []);
    assert.match(run.source, /\/\/\/ @dev Erreur `closed` du programme d'origine, nommée `closedError_`[^\n]*\n\s+error closedError_\(\);/);
    assert.match(run.source, /function closed\(\) external view returns \(bool\)/);
    assert.match(run.source, /if \(!\(!\(_closed\)\)\) revert closedError_\(\);/);
    for (const [, sol] of CLASH_NAMES) assert.equal((run.source.match(new RegExp(`error ${sol}\\(\\);`, "g")) ?? []).length, 1, sol);
    assert.deepEqual(compare(ref, run.trace), []);
  });
});

// Les modules des lecteurs Move (Aptos, Sui), Tact et Vyper que solc refusait, et leurs contrats d'épreuve : relus par
// leur lecteur, traduits, rejoués sur le scénario du test de ce lecteur (dépôt absent : test sauté).
describe("génération Solidity : exemples Move (Aptos, Sui), Tact et Vyper, rejoués contre la machine de référence", () => {
  const ROOT = new URL("../../", import.meta.url).pathname;
  const liveAt = (state: string, key: string, field: string) => new RegExp(`_pivotLive${state}\\(_${state.toLowerCase()}\\[bytes32\\(uint256\\(uint160\\(${key}\\)\\)\\)\\]\\)\\.${field}`);
  const CASES: { reader: string; file: string; scenario: string | Scenario; source: RegExp[]; errors: string[]; blocked?: string[] }[] = [
    // enregistrement rangé sous une adresse (ressource Move du compte) ; lu absent : RecordMissing
    { reader: "16-aptos-reader", file: "examples/counter.move", scenario: "test/probes/counter.json", source: [liveAt("Counter", "addr", "value_")], errors: ["RecordMissing", "ArithmeticOverflow"] },
    { reader: "16-aptos-reader", file: "examples/vault.move", scenario: "test/probes/vault.json", source: [liveAt("Vault", "addr", "total"), /if \(_vault\[bytes32\(uint256\(uint160\(msg\.sender\)\)\)\]\._exists\) revert already_exists\(\);/], errors: ["RecordMissing", "err_1"] },
    { reader: "16-aptos-reader", file: "test/probes/ledger.move", scenario: "test/probes/ledger.json", source: [/bytes32\(uint256\(uint160\(/], errors: ["RecordMissing", "err_3"] },
    { reader: "16-aptos-reader", file: "test/probes/order.move", scenario: "test/probes/order.json", source: [/bytes32\(uint256\(uint160\(/], errors: ["RecordMissing", "err_7"] },
    { reader: "16-aptos-reader", file: "test/probes/alias.move", scenario: "test/probes/alias.json", source: [/bytes32\(uint256\(uint160\(/], errors: ["already_exists"] },
    // variable redéclarée (`let x = 1; … let x = x + 10;`)
    { reader: "16-aptos-reader", file: "test/probes/ints.move", scenario: "test/probes/ints.json", source: [/uint64 x = 1;/, /uint64 x3 = \(x \+ 10\);\n\s+return x3;/], errors: ["ArithmeticOverflow"] },
    // enregistrement rangé sous l'adresse de l'appelant (objet Sui possédé)
    { reader: "17-sui-reader", file: "examples/counter.move", scenario: SUI_SCENARIOS.counter, source: [liveAt("Counter", "msg\\.sender", "value_")], errors: ["RecordMissing", "ArithmeticOverflow", "already_exists"] },
    { reader: "17-sui-reader", file: "examples/vault.move", scenario: SUI_SCENARIOS.vault, source: [liveAt("Vault", "msg\\.sender", "total")], errors: ["RecordMissing", "err_1"] },
    // champ uint64 et constante `Int` (int256)
    { reader: "24-tact-reader", file: "examples/vault.tact", scenario: "test/scenarios/vault.json", source: [/int256 public constant MAX = 10;/, /<= MAX\)\) revert plafond\(\);/], errors: ["plafond"] },
    // littéral dans un `min` dont l'autre côté est signé
    { reader: "24-tact-reader", file: "test/cas/tirelire.tact", scenario: "test/scenarios/tirelire.json", source: [/\? int256\(int256\(uint256\(lock\)\)\) : int256\(1000\)\)/], errors: ["trop_tot", "CellOverflow"] },
    // erreur `closed` (motif d'un assert) et point d'entrée `closed` (variable publique)
    { reader: "20-vyper-reader", file: "examples/tirelire.vy", scenario: "test/scenarios/tirelire.json", source: [/error closedError\(\);/, /if \(!\(!\(_closed\)\)\) revert closedError\(\);/, /function closed\(\) external view returns \(bool\) \{\n\s+return _closed;/], errors: ["closed", "too_much", "not_owner", "Revert"], blocked: ["kick"] },
  ];
  for (const c of CASES) {
    const dir = path.join(ROOT, c.reader);
    const present = fs.existsSync(path.join(dir, "src/cli.ts")) && fs.existsSync(path.join(dir, c.file)) && (typeof c.scenario !== "string" || fs.existsSync(path.join(dir, c.scenario)));
    it(`${c.reader} ${c.file} → Solidity : solc l'accepte, même trace que la référence`, { ...T, skip: !present && "dépôt du lecteur absent de cette machine" }, async () => {
      const m = readWith(c.reader, [path.join(dir, c.file)])!;
      assert.deepEqual(validate(m), []);
      const sc = typeof c.scenario === "string" ? (JSON.parse(fs.readFileSync(path.join(dir, c.scenario), "utf8")) as Scenario) : c.scenario;
      const ref = await runOnVm(m, sc);
      assert.ok(ref.some((t) => t.ok === true), "le scénario doit contenir des appels acceptés");
      // le scénario passe bien par les cas visés
      for (const e of c.errors) assert.ok(ref.some((t) => t.error === e), `la référence doit répondre ${e} au moins une fois`);
      const run = await runGenerated(m, sc);
      // seul reste bloqué ce que le LECTEUR n'a pas lu
      assert.deepEqual(blockedIn(run.source), c.blocked ?? []);
      for (const re of c.source) assert.match(run.source, re);
      assert.deepEqual(compare(ref, run.trace), []);
    });
  }

  it("Vyper tirelire : la table des erreurs renommées ne touche que `closed`", { skip: !fs.existsSync(path.join(ROOT, "20-vyper-reader/src/cli.ts")) && "dépôt du lecteur absent de cette machine" }, () => {
    const m = readWith("20-vyper-reader", [path.join(ROOT, "20-vyper-reader/examples/tirelire.vy")])!;
    assert.deepEqual([...errorNames(m)].filter(([pivot, sol]) => pivot !== sol), [["closed", "closedError"]]);
  });
});
