// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// `hash` dans le code PRODUIT : même empreinte que la machine de référence (src/vm.ts, `hashWords` de
// src/wots.ts : SHA-256 des arguments, chacun sur un mot de 32 octets, poids fort d'abord).
//
// Deux preuves, chacune par exécution et comparaison de traces, pas par lecture du source :
//   1. un module écrit à la main qui passe à `hash` chaque sorte d'argument admise (entiers non
//      signés de toutes largeurs, booléens, bytes32, empreinte d'une empreinte, littéraux, 1 à 4 mots) ;
//   2. les deux vrais modules XRPL lus par ../07-xrpl-to-evm-porter (`dareskro`, `xrpl_dev_portal`) :
//      `escrow_finish` y vérifie SHA-256(secret) contre l'empreinte d'une condition PREIMAGE-SHA-256.
//
// Solidity : toujours (solc et EVM en mémoire). FunC : PIVOT_TON=1 (func-js et bac à sable TON).
// Aiken : PIVOT_AIKEN=1 (et PIVOT_AIKEN_BIN). Anchor : PIVOT_CARGO=1, `cargo check` seulement — le
// code Anchor produit n'est exécuté nulle part ici, son `hash_words` n'est donc prouvé que par le compilateur.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { generateAiken } from "../src/gen-aiken.ts";
import { generateAnchor } from "../src/gen-anchor.ts";
import { generateSolidity } from "../src/gen-solidity.ts";
import { generateTon } from "../src/gen-ton.ts";
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { hashWords } from "../src/wots.ts";
import { aikenCheck, aikenDifferential, type DiffScenario } from "./aiken-diff.ts";
import { runGenerated } from "./gen-solidity-run.ts";

const here = import.meta.dirname;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-hash-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const u = (bits: number): Type => ({ k: "uint", bits });
const b32: Type = { k: "bytes32" };
const bool: Type = { k: "bool" };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, bits = 256): Expr => ({ k: "lit", type: u(bits), value: String(value) });
const hash = (...args: Expr[]): Expr => ({ k: "call", fn: "hash", args });
const set = (state: string, value: Expr): Stmt => ({ k: "assign", target: { k: "stateVal", state }, value });

/** Chaque sorte d'argument que `hash` admet, et son résultat gardé dans l'état (lu ensuite par le scénario). */
function empreintes(): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "empreintes",
    source: { chain: "pivot", license: "MIT" },
    types: [],
    state: [
      { name: "last", layout: "value", value: b32 },
      { name: "num", layout: "value", value: u(256) },
      { name: "small", layout: "value", value: u(64) },
      { name: "count", layout: "value", value: u(64) },
    ],
    keyFns: [],
    events: [],
    errors: [{ name: "Mismatch" }],
    consts: [],
    notes: [],
    warnings: [],
    entrypoints: [
      { name: "un", params: [{ name: "x", type: u(256) }], body: [set("last", hash(v("x")))] },
      { name: "mixte", params: [{ name: "a", type: u(64) }, { name: "ok", type: bool }, { name: "h", type: b32 }], body: [set("last", hash(v("a"), v("ok"), v("h")))] },
      // empreinte lue comme un entier (ce que fait `escrow_finish`), entière puis réduite à 64 bits
      { name: "trois", params: [{ name: "a", type: u(8) }, { name: "b", type: u(256) }, { name: "c", type: u(128) }], body: [set("num", { k: "cast", to: u(256), e: hash(v("a"), v("b"), v("c")) }), set("small", { k: "cast", to: u(64), e: hash(v("a"), v("b"), v("c")) })] },
      { name: "garde", params: [{ name: "x", type: u(256) }, { name: "h", type: b32 }], body: [{ k: "require", cond: { k: "bin", op: "==", l: hash(v("x")), r: v("h") }, error: "Mismatch" }, set("count", { k: "bin", op: "+", l: { k: "stateVal", state: "count" }, r: n(1, 64) })] },
      { name: "chaine", params: [{ name: "x", type: u(256) }], body: [set("last", hash(hash(v("x")), v("x")))] },
      { name: "fixe", params: [], body: [set("last", hash(n(7), { k: "lit", type: bool, value: "true" }, n(0, 8)))] },
      { name: "quatre", params: ["a", "b", "c", "d"].map((name) => ({ name, type: u(256) })), body: [set("last", hash(v("a"), v("b"), v("c"), v("d")))] },
    ],
  };
}

const MAX = ((1n << 256n) - 1n).toString();
const H = `0x${"ab".repeat(31)}01`;
const reads = [{ read: "last" }, { read: "num" }, { read: "small" }, { read: "count" }];
function empreintesScenario(withFour: boolean): Scenario {
  return {
    name: "empreintes",
    accounts: { alice: 1_000_000_000 },
    steps: [
      { call: "un", from: "alice", args: { x: 0 } },
      ...reads,
      { call: "un", from: "alice", args: { x: 1 } },
      ...reads,
      { call: "un", from: "alice", args: { x: MAX } },
      ...reads,
      { call: "mixte", from: "alice", args: { a: "18446744073709551615", ok: true, h: H } },
      ...reads,
      { call: "mixte", from: "alice", args: { a: 0, ok: false, h: `0x${"00".repeat(32)}` } },
      ...reads,
      { call: "trois", from: "alice", args: { a: 255, b: MAX, c: ((1n << 128n) - 1n).toString() } },
      ...reads,
      { call: "trois", from: "alice", args: { a: 0, b: 0, c: 0 } },
      ...reads,
      { call: "garde", from: "alice", args: { x: 5, h: hashWords(["0x5"]) } },
      { call: "garde", from: "alice", args: { x: 5, h: hashWords(["0x6"]) } },
      ...reads,
      { call: "chaine", from: "alice", args: { x: 42 } },
      ...reads,
      { call: "fixe", from: "alice" },
      ...reads,
      ...(withFour ? [{ call: "quatre", from: "alice", args: { a: 1, b: 2, c: 3, d: MAX } }, ...reads] : []),
    ],
  };
}

/** Pivot des exemples XRPL, par le lecteur voisin. */
function xrplPivot(example: string, module: string): PivotModule {
  const root = path.join(here, "../../07-xrpl-to-evm-porter");
  const out = path.join(tmp, example);
  execFileSync(process.execPath, [path.join(root, "src/cli.ts"), "pivot", path.join(root, "examples", example), "-o", out], { stdio: "pipe", cwd: tmp });
  return JSON.parse(fs.readFileSync(path.join(out, `${module}.pivot.json`), "utf8")) as PivotModule;
}
const XRPL: [string, string][] = [["dareskro-xrpl", "dareskro"], ["xrpl-dev-portal", "xrpl_dev_portal"]];
const hasXrplReader = fs.existsSync(path.join(here, "../../07-xrpl-to-evm-porter/src/cli.ts"));

const sha = (hex: string) => createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex");
/** Condition PREIMAGE-SHA-256 (DER, 39 octets) d'un secret de 32 octets, et le fulfillment qui la remplit. */
const condition = (secret: string) => `0xa0258020${sha(secret)}810120`;
const fulfillment = (secret: string) => `0xa0228020${secret}`;
// secrets choisis pour les bords : octets de tête nuls (bourrage du mot), bit de poids fort à 1
const SECRETS = ["11".repeat(32), `${"00".repeat(31)}01`, "ff".repeat(32), `80${"00".repeat(31)}`];

/** Séquestres à condition : mauvais secret, fulfillment vide ou trop long, puis le bon secret, puis une seconde libération. */
function conditionScenario(): Scenario {
  const steps: Scenario["steps"] = [];
  SECRETS.forEach((s, i) => steps.push({ call: "escrow_create", from: "alice", args: { destination: "@bob", token: "@0", amount: 1000 + i, condition: condition(s), finish_after: 0, cancel_after: 0 }, value: 1000 + i }));
  const finish = (seq: number, f: string) => steps.push({ call: "escrow_finish", from: "carol", args: { owner: "@alice", offer_sequence: seq, fulfillment: f } });
  finish(1, fulfillment(SECRETS[1]));
  finish(1, "0x");
  finish(1, `${fulfillment(SECRETS[0])}00`);
  SECRETS.forEach((s, i) => finish(i + 1, fulfillment(s)));
  finish(1, fulfillment(SECRETS[0]));
  return { name: "condition", accounts: { alice: 100_000, bob: 0, carol: 10 }, steps };
}
const EXPECTED = ["ok", "ok", "ok", "ok", "CryptoconditionError", "CryptoconditionError", "CryptoconditionError", "ok", "ok", "ok", "ok", "NoTarget"];

describe("hash dans le code produit : même empreinte que la machine de référence", () => {
  const m = empreintes();

  it("le module d'essai est valide et la référence calcule bien SHA-256 sur des mots de 32 octets", async () => {
    assert.deepEqual(validate(m), []);
    const ref = await runOnVm(m, empreintesScenario(true));
    assert.ok(ref.every((t) => t.ok !== false || t.error === "Mismatch"));
    assert.equal(ref.filter((t) => t.error === "Mismatch").length, 1);
    // un(0), relu : SHA-256 de 32 octets nuls
    assert.equal(ref[1].read, `0x${sha("00".repeat(32))}`);
  });

  it("Solidity : traces identiques (module d'essai, 1 à 4 mots)", { timeout: 600_000 }, async () => {
    const sc = empreintesScenario(true);
    assert.doesNotMatch(generateSolidity(m), /NotPorted\("/);
    assert.deepEqual(compare(await runOnVm(m, sc), (await runGenerated(m, sc)).trace), []);
  });

  for (const [example, module] of XRPL) {
    it(`Solidity : ${module}.escrow_finish, condition à secret — traces identiques`, { timeout: 600_000, skip: !hasXrplReader && "lecteur 07 absent" }, async () => {
      const x = xrplPivot(example, module);
      const sc = conditionScenario();
      const ref = await runOnVm(x, sc);
      assert.deepEqual(ref.map((t) => (t.ok ? "ok" : t.error)), EXPECTED);
      const run = await runGenerated(x, sc);
      assert.match(run.source, /sha256\(abi\.encodePacked\(bytes32\(uint256\(preimage\)\)\)\)/);
      assert.deepEqual(compare(ref, run.trace), []);
    });
  }

  it("FunC : au plus trois mots ; le quatrième bloque le point d'entrée, avec sa raison", () => {
    const g = generateTon(m);
    assert.deepEqual(g.entrypoints.filter((e) => !e.ported).map((e) => e.name), ["quatre"]);
    assert.match(g.entrypoints.find((e) => e.name === "quatre")!.todos.join(" "), /plus de 3 mots/);
  });

  it("FunC : traces identiques (optionnel : PIVOT_TON=1)", { timeout: 900_000, skip: process.env.PIVOT_TON !== "1" && "PIVOT_TON=1 pour l'activer" }, async () => {
    const { runOnTonGenerated } = await import("../src/run-ton-gen.ts");
    const sc = empreintesScenario(false);
    assert.deepEqual(compare(await runOnVm(m, sc), (await runOnTonGenerated(m, sc)).trace), []);
  });

  it("Aiken : traduit en entier, empreinte lue comme un entier comprise", () => {
    const g = generateAiken(m);
    assert.deepEqual(g.stats.blockedNames, [], g.files["PORTING_NOTES.md"]);
    const src = g.files[`validators/${g.validatorName}.ak`];
    assert.match(src, /word_int\(hash_words\(\[word32\(a\), word32\(b\), word32\(c\)\]\)\)/);
    assert.match(src, /hash_words\(\[word32\(a\), word32\(if ok \{ 1 \} else \{ 0 \}\), word_ba\(h\)\]\)/);
  });

  const withAiken = { timeout: 1_800_000, skip: !process.env.PIVOT_AIKEN && "PIVOT_AIKEN=1 pour l'activer" };
  const diffStep = (s: Scenario["steps"][number], expect: string) => ("call" in s ? [{ call: s.call, from: s.from, ...(s.args ? { args: s.args } : {}), ...(s.value !== undefined ? { value: Number(s.value) } : {}), expect }] : []);
  /** Même scénario pour test/aiken-diff.ts : chaque appel devient un test Aiken qui compare l'état à celui de la référence. */
  async function toDiff(x: PivotModule, sc: Scenario): Promise<DiffScenario> {
    const ref = await runOnVm(x, sc);
    return { accounts: Object.fromEntries(Object.entries(sc.accounts).map(([k, a]) => [k, Number(a)])), steps: sc.steps.flatMap((s, i) => diffStep(s, ref[i].ok ? "ok" : String(ref[i].error))) };
  }
  function proven(x: PivotModule, d: DiffScenario, dir: string): void {
    const diff = aikenDifferential(x, d);
    const r = aikenCheck(path.join(tmp, dir), diff.files);
    assert.deepEqual([r.total, r.passed, r.failed], [diff.tests, diff.tests, 0], `aiken check : ${r.detail}`);
  }

  it("Aiken : même état que la référence après chaque appel (optionnel : PIVOT_AIKEN=1)", withAiken, async () => {
    proven(m, await toDiff(m, empreintesScenario(true)), "empreintes");
  });

  for (const [example, module] of XRPL) {
    it(`Aiken : ${module}.escrow_create et escrow_finish, condition à secret (optionnel : PIVOT_AIKEN=1)`, { ...withAiken, skip: withAiken.skip || (!hasXrplReader && "lecteur 07 absent") }, async () => {
      const x = xrplPivot(example, module);
      const g = generateAiken(x);
      assert.ok(!g.stats.blockedNames.includes("escrow_create") && !g.stats.blockedNames.includes("escrow_finish"), g.files["PORTING_NOTES.md"]);
      const d = await toDiff(x, conditionScenario());
      assert.deepEqual(d.steps.map((s) => s.expect), EXPECTED);
      proven(x, d, module);
    });
  }

  // Aiken n'a pas d'opérateur bit à bit sur les entiers : `band`, `bor`, `bxor` sont des fonctions récursives du code produit.
  it("Aiken : et, ou, ou exclusif bit à bit — même état que la référence (optionnel : PIVOT_AIKEN=1)", withAiken, async () => {
    const bits: PivotModule = {
      ...empreintes(),
      name: "bits",
      state: [{ name: "et", layout: "value", value: u(256) }, { name: "ou", layout: "value", value: u(256) }, { name: "xou", layout: "value", value: u(256) }, { name: "petit", layout: "value", value: u(8) }],
      errors: [],
      entrypoints: [
        { name: "grand", params: [{ name: "a", type: u(256) }, { name: "b", type: u(256) }], body: ([["et", "&"], ["ou", "|"], ["xou", "^"]] as const).map(([st, op]) => set(st, { k: "bin", op, l: v("a"), r: v("b") })) },
        { name: "octet", params: [{ name: "a", type: u(8) }, { name: "b", type: u(8) }], body: [set("petit", { k: "bin", op: "^", l: { k: "bin", op: "&", l: v("a"), r: n(240, 8) }, r: { k: "bin", op: "|", l: v("b"), r: n(1, 8) } })] },
      ],
    };
    assert.deepEqual(validate(bits), []);
    assert.deepEqual(generateAiken(bits).stats.blockedNames, []);
    const pairs: [string, string][] = [["0", "0"], ["0", MAX], [MAX, MAX], ["12345678901234567890123456789", "98765432109876543210"], [(1n << 255n).toString(), "1"], ["6", "3"]];
    const sc: Scenario = { name: "bits", accounts: { alice: 1_000_000 }, steps: [...pairs.map(([a, b]) => ({ call: "grand", from: "alice", args: { a, b } })), ...[[0, 0], [255, 255], [170, 85], [15, 240]].map(([a, b]) => ({ call: "octet", from: "alice", args: { a, b } }))] };
    proven(bits, await toDiff(bits, sc), "bits");
  });

  it("Anchor : `hash_words` écrit pour chaque sorte d'argument", () => {
    const g = generateAnchor(m);
    assert.deepEqual(g.entrypoints.filter((e) => !e.ported).map((e) => `${e.name} : ${e.todos.join(" ; ")}`), ["trois : conversion [u8; 32] → u128 ; conversion [u8; 32] → u64"]);
    const src = Object.values(g.files).join("\n");
    assert.match(src, /fn hash_words\(words: &\[\[u8; 32\]\]\) -> \[u8; 32\]/);
    assert.match(src, /solana_sha256_hasher::hashv\(&parts\)\.to_bytes\(\)/);
    assert.match(src, /\nsolana-sha256-hasher = "3"\n/);
  });

  it("Anchor : le module produit passe `cargo check` (optionnel : PIVOT_CARGO=1)", { timeout: 3_600_000, skip: process.env.PIVOT_CARGO !== "1" && "PIVOT_CARGO=1 pour l'activer" }, (t) => {
    const g = generateAnchor(m);
    const ws = path.join(tmp, "anchor");
    for (const [rel, content] of Object.entries(g.files)) {
      if (rel === "Anchor.toml") continue;
      fs.mkdirSync(path.dirname(path.join(ws, rel)), { recursive: true });
      fs.writeFileSync(path.join(ws, rel), content);
    }
    const lock = path.join(here, "../../05-solana-to-evm-porter/examples/vault/Cargo.lock");
    if (fs.existsSync(lock)) fs.copyFileSync(lock, path.join(ws, "Cargo.lock"));
    // hors ligne seulement : cet essai ne télécharge rien
    const r = spawnSync("cargo", ["check", "--offline"], { cwd: ws, encoding: "utf8", maxBuffer: 1 << 28, env: { ...process.env, CARGO_TARGET_DIR: process.env.PIVOT_CARGO_TARGET_DIR ?? path.join(os.tmpdir(), "pivot-anchor-target") } });
    if (r.error || (r.status !== 0 && /offline|failed to (download|get|select)|no matching package/i.test(r.stderr ?? ""))) return t.skip("cargo ou les dépendances Anchor ne sont pas en cache");
    assert.equal(r.status, 0, (r.stderr ?? "").split("\n").filter((l) => /^(error|warning: unused)/.test(l)).slice(0, 20).join("\n") + (r.stderr ?? "").slice(-3000));
  });
});
