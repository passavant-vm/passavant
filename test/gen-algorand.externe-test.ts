// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur TEAL (Algorand).
//   node --test test/gen-algorand.test.ts                      → ce que le générateur écrit et ce qu'il bloque
//   PIVOT_ALGORAND=1 node --test test/gen-algorand.test.ts     → en plus : `goal clerk compile` sur les programmes
//     générés, et les scénarios rejoués sur le programme GÉNÉRÉ, déposé sur le nœud algod privé de
//     algorand-host/node.ts (src/run-algorand-gen.ts) ; trace comparée à celle de la machine de référence.
//     PIVOT_GOAL=1 (le drapeau de la matrice) fait la même chose.
// Sans le drapeau, les essais qui lancent goal ou algod sont sautés (jamais « réussis » sans avoir tourné).
// Le nœud est pris par `acquireNode()` et rendu dans un `finally` : le dernier à le rendre l'arrête.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateAlgorand } from "../src/gen-algorand.ts";
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { compare, runOnVm, type Scenario, type StepTrace } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { readCairo } from "../../18-cairo-reader/src/read-cairo.ts";
import { calc, notebook, vault } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";
import { compteur, compteurScenario, fiches, soldes } from "./fixture-petit.ts";

const flag = process.env.PIVOT_ALGORAND === "1" || process.env.PIVOT_GOAL === "1";
const goal = process.env.PIVOT_GOAL_BIN ?? path.join(os.homedir(), ".cache/pivot-tools/algorand/node-5.1.1/bin/goal");
const tool = flag && fs.existsSync(goal);
const skip = tool ? false : flag ? `goal introuvable : ${goal}` : "PIVOT_ALGORAND=1 pour lancer goal et le nœud privé";
const T = { timeout: 1_800_000, skip };

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const bool: Type = { k: "bool" };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const ret = (value: Expr): Stmt => ({ k: "return", value });
const two = (type: Type) => [{ name: "a", type }, { name: "b", type }];

function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "state" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "pivot" }, types: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}
const tealOf = (m: PivotModule) => {
  const p = generateAlgorand(m);
  return { p, teal: p.files[`${p.moduleName}.teal`]! };
};

/** Ce que le petit compteur ne couvre pas : `&&` qui s'arrête, choix, conversion, boucle, portées, `return` dans une boucle. */
const tours = (): PivotModule =>
  mod({
    name: "tours",
    state: [{ name: "dernier", layout: "value", value: u64 }],
    errors: [{ name: "Vide" }, { name: "Jamais" }],
    entrypoints: [
      { name: "court", view: true, params: two(u64), returns: bool, body: [ret(bin("&&", bin("!=", v("b"), n(0)), bin(">", bin("/", v("a"), v("b")), n(1))))] },
      { name: "ou", view: true, params: two(u64), returns: bool, body: [ret(bin("||", bin("==", v("b"), n(0)), bin(">", bin("/", v("a"), v("b")), n(1))))] },
      { name: "ecart", view: true, params: two(u64), returns: u64, body: [ret({ k: "cond", c: bin(">", v("a"), v("b")), t: bin("-", v("a"), v("b")), f: bin("-", v("b"), v("a")) })] },
      { name: "reduit", view: true, params: [{ name: "a", type: u64 }], returns: u8, body: [ret({ k: "cast", to: u8, e: v("a") })] },
      // deux `return` à la suite : seul le premier atteint compte
      { name: "premier", view: true, params: [{ name: "c", type: bool }], returns: u64, body: [{ k: "if", cond: v("c"), then: [ret(n(1))] }, ret(n(2))] },
      {
        name: "somme",
        params: [{ name: "n", type: u8 }],
        returns: u64,
        body: [
          { k: "require", cond: bin(">", v("n"), n(0, u8)), error: "Vide" },
          { k: "let", name: "i", type: u8, init: n(0, u8) },
          { k: "let", name: "acc", type: u64, init: n(0) },
          { k: "while", cond: bin("<", v("i"), v("n")), body: [{ k: "assign", target: v("i"), op: "+", value: n(1, u8) }, { k: "let", name: "acc2", init: bin("+", v("acc"), { k: "cast", to: u64, e: v("i") }) }, { k: "assign", target: v("acc"), value: v("acc2") }, { k: "if", cond: bin(">", v("acc"), n(40)), then: [{ k: "assign", target: st("dernier"), value: v("acc") }, ret(v("acc"))] }] },
          { k: "assign", target: st("dernier"), value: v("acc") },
          ret(v("acc")),
        ],
      },
      { name: "masque", view: true, params: [{ name: "c", type: bool }], returns: u64, body: [{ k: "let", name: "x", init: n(1) }, { k: "if", cond: v("c"), then: [{ k: "let", name: "x", init: n(100) }, { k: "assign", target: v("x"), op: "+", value: n(1) }] }, ret(v("x"))] },
      { name: "refus", params: [], body: [{ k: "revert", error: "Jamais" }] },
    ],
  });

const toursScenario: Scenario = {
  name: "TEAL : court-circuit, choix, conversion, boucle, portées",
  accounts: { alice: 0 },
  steps: [
    { call: "court", from: "alice", args: { a: 9, b: 0 } },
    { call: "court", from: "alice", args: { a: 9, b: 4 } },
    { call: "ou", from: "alice", args: { a: 9, b: 0 } },
    { call: "ou", from: "alice", args: { a: 9, b: 9 } },
    { call: "ecart", from: "alice", args: { a: 9, b: 4 } },
    { call: "ecart", from: "alice", args: { a: 4, b: 9 } },
    { call: "reduit", from: "alice", args: { a: 1000 } },
    { call: "premier", from: "alice", args: { c: true } },
    { call: "premier", from: "alice", args: { c: false } },
    { call: "somme", from: "alice", args: { n: 0 } },
    { call: "somme", from: "alice", args: { n: 5 } },
    { read: "dernier" },
    { call: "somme", from: "alice", args: { n: 20 } },
    { read: "dernier" },
    { call: "masque", from: "alice", args: { c: true } },
    { call: "masque", from: "alice", args: { c: false } },
    { call: "refus", from: "alice" },
  ],
};

describe("générateur TEAL : ce qui est écrit", () => {
  it("petit compteur : tout est écrit, la table des erreurs est en tête", () => {
    const { p, teal } = tealOf(compteur());
    assert.deepEqual(p.stats.blockedNames, []);
    assert.deepEqual(Object.keys(p.files), ["compteur.teal", "compteur.clear.teal"]);
    assert.deepEqual(p.schema, { globalInts: 3, globalBytes: 0 });
    assert.deepEqual(p.errors, { 1: "NotPorted", 2: "ArithmeticOverflow", 3: "DivisionByZero", 4: "BadArguments", 5: "UnknownEntry", 6: "NotNoOp", 11: "Zero", 12: "Ferme", 13: "TropGrand" });
    assert.match(teal, /\/\/ Erreurs : 1 NotPorted, 2 ArithmeticOverflow, 3 DivisionByZero, 4 BadArguments, 5 UnknownEntry, 6 NotNoOp, 11 Zero, 12 Ferme, 13 TropGrand\./);
    assert.match(teal, /byte "total"\napp_global_get/);
  });

  it("seul un appel NoOp atteint un point d'entrée ; un appel sans argument n'est plus une réussite", () => {
    const { teal } = tealOf(compteur());
    assert.match(teal, /txn ApplicationID\nbz create\ntxn OnCompletion\nint NoOp\n==\nbnz ok_1\npushint 6 \/\/ NotNoOp\nerr\nok_1:\ntxn NumAppArgs\nbnz ok_2\npushint 5 \/\/ UnknownEntry\nerr/);
    assert.doesNotMatch(teal, /txn NumAppArgs\nint 0\n==\nbnz success/);
  });

  it("chaque calcul est revérifié à la largeur du type pivot, la division par zéro avant de diviser", () => {
    const { teal } = tealOf(compteur());
    // uint8 : petit + n, puis borne 255
    assert.match(teal, /byte "petit"\napp_global_get\nload 0\naddw\nswap\n!\nbnz ok_\d+\npushint 2 \/\/ ArithmeticOverflow\nerr\nok_\d+:\ndup\nint 255\n<=\nbnz ok_\d+\npushint 2 \/\/ ArithmeticOverflow\nerr/);
    assert.match(teal, /dup2\n>=\nbnz ok_\d+\npushint 2 \/\/ ArithmeticOverflow\nerr\nok_\d+:\n-/);
    assert.match(teal, /mulw\nswap\n!/);
    assert.match(teal, /load 0\nload 1\ndup\nbnz ok_\d+\npushint 3 \/\/ DivisionByZero\nerr\nok_\d+:\n\//);
    // un argument : 8 octets exactement, et dans la largeur de son type
    assert.match(teal, /txna ApplicationArgs 1\ndup\nlen\nint 8\n==\nbnz ok_\d+\npushint 4 \/\/ BadArguments\nerr\nok_\d+:\nbtoi\ndup\nint 255\n<=\nbnz ok_\d+\npushint 4/);
  });

  it("`return` quitte le point d'entrée, `&&` s'arrête au premier faux", () => {
    const { p, teal } = tealOf(tours());
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(teal, /int 1\nitob\nlog\nb success\nb endif_\d+\nelse_\d+:\nendif_\d+:\nint 2\nitob\nlog\nb success/);
    assert.match(teal, /!=\ndup\nbz and_\d+\npop\n/);
    assert.match(teal, /==\ndup\nbnz or_\d+\npop\n/);
  });

  it("deux noms qui ne diffèrent que par la ponctuation restent deux clés et deux points d'entrée", () => {
    const { p, teal } = tealOf(mod({ name: "noms", state: [{ name: "a_b", layout: "value", value: u64 }, { name: "a.b", layout: "value", value: u64 }], entrypoints: [{ name: "set-x", params: [], body: [{ k: "assign", target: st("a.b"), value: n(1) }] }, { name: "setx", params: [], body: [{ k: "assign", target: st("a_b"), value: n(2) }] }] }));
    assert.deepEqual(p.stats.blockedNames, []);
    assert.notEqual(p.stateKeys["a_b"], p.stateKeys["a.b"]);
    assert.notEqual(p.selectors["set-x"], p.selectors.setx);
    assert.match(teal, /byte 0x612e62\nint 1\napp_global_put/);
    assert.match(teal, /byte "a_b"\nint 2\napp_global_put/);
    assert.match(teal, /byte 0x7365742d78\n==\nbnz ep_0/);
  });

  it("ce qui ne tient pas dans l'AVM est bloqué avec sa raison, jamais deviné", () => {
    const e = generateAlgorand(escrow());
    assert.deepEqual([e.stats.entrypoints, e.stats.blocked], [3, 3]);
    assert.match(e.stats.reasons.escrow_create![0]!, /montant natif joint/);
    assert.match(e.stats.reasons.escrow_finish![0]!, /bytes32/);
    assert.match(e.stats.reasons.escrow_cancel![0]!, /exemple d'élément non traduit/);
    assert.match(e.files["native_escrow.teal"]!, /\/\/ TODO\(port\): montant natif joint[^\n]*\npushint 1 \/\/ NotPorted\nerr/);
    for (const m of [soldes(), fiches()]) {
      const p = generateAlgorand(m);
      assert.equal(p.stats.translatedNames.length, 0, m.name);
    }
    assert.match(generateAlgorand(soldes()).stats.reasons.deposer![0]!, /table|adresse/);
    const i64: Type = { k: "int", bits: 64 };
    const u256: Type = { k: "uint", bits: 256 };
    const { p } = tealOf(
      mod({
        name: "refus",
        state: [{ name: "x", layout: "value", value: u64 }],
        entrypoints: [
          { name: "signe", view: true, params: [{ name: "a", type: i64 }], returns: i64, body: [ret(v("a"))] },
          { name: "oppose", view: true, params: [{ name: "a", type: u64 }], returns: u64, body: [ret({ k: "un", op: "-", e: v("a") })] },
          { name: "large", view: true, params: [{ name: "a", type: u256 }], returns: u256, body: [ret(v("a"))] },
          { name: "large_lit", params: [], body: [{ k: "assign", target: st("x"), value: n((1n << 64n).toString(), u256) }] },
          { name: "petit_lit", params: [], body: [{ k: "assign", target: st("x"), value: n(5, u256) }] }, // la valeur tient : accepté
          { name: "qui", view: true, params: [], returns: bool, body: [ret(bin("==", { k: "caller" }, { k: "self" }))] },
          { name: "heure", view: true, params: [], returns: u64, body: [ret({ k: "now" })] },
          { name: "decale", view: true, params: two(u64), returns: u64, body: [ret(bin("<<", v("a"), v("b")))] },
          { name: "donne", params: [], payable: true, body: [] },
          { name: "propre", params: [], body: [{ k: "assign", target: st("x"), op: "+", value: n(1), checked: { error: "Plein" } }] },
        ],
      }),
    );
    assert.deepEqual(p.stats.translatedNames, ["petit_lit"]);
    assert.match(p.stats.reasons.signe![0]!, /entier signé/);
    assert.match(p.stats.reasons.oppose![0]!, /négation/);
    assert.match(p.stats.reasons.large![0]!, /uint256/);
    assert.match(p.stats.reasons.large_lit![0]!, /64 bits/);
    assert.match(p.stats.reasons.qui![0]!, /adresse|type address/);
    assert.match(p.stats.reasons.heure![0]!, /heure/);
    assert.match(p.stats.reasons.decale![0]!, /opérateur <</);
    assert.match(p.stats.reasons.donne![0]!, /montant natif joint/);
    assert.match(p.stats.reasons.propre![0]!, /sa propre erreur/);
  });
});

function examples(): [string, PivotModule][] {
  const here = (p: string) => new URL(p, import.meta.url).pathname;
  return ["counter", "vault", "balances"].map((name) => [`cairo/${name}`, readCairo([{ path: `${name}.cairo`, text: fs.readFileSync(here(`../../18-cairo-reader/examples/${name}.cairo`), "utf8") }]).module]);
}

/** La trace de référence sans les soldes : le rejeu TEAL ne les rend pas (frais ; aucun point d'entrée écrit ne déplace de fonds). */
const noBalances = (t: StepTrace[]): StepTrace[] => t.map((x) => ({ ...x, balances: {} }));

describe("générateur TEAL : le vrai outil (PIVOT_ALGORAND=1)", () => {
  it("`goal clerk compile` assemble chaque programme généré, points d'entrée bloqués compris", T, async () => {
    const { AlgoNode } = await import("../algorand-host/node.ts");
    const all: [string, PivotModule][] = [["compteur", compteur()], ["soldes", soldes()], ["fiches", fiches()], ["tours", tours()], ["escrow", escrow()], ["calc", calc()], ["vault", vault()], ["notebook", notebook()], ...examples()];
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-teal-test-"));
    let translated = 0;
    try {
      for (const [name, m] of all) {
        const p = generateAlgorand(m);
        translated += p.stats.translatedNames.length;
        for (const [f, text] of Object.entries(p.files)) {
          const file = path.join(dir, `${name.replace(/\W/g, "_")}-${f}`);
          fs.writeFileSync(file, text);
          assert.ok(AlgoNode.assemble(file).length > 0, `${name} ${f}`); // lève le message de goal en cas de refus
        }
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    assert.ok(translated >= 25, `${translated} points d'entrée traduits`);
  });

  it("comportement sur le nœud privé = machine de référence : petit compteur, puis court-circuit, boucle et portées", T, async () => {
    const { acquireNode, releaseNode, runOnGeneratedAlgorand } = await import("../src/run-algorand-gen.ts");
    await acquireNode(); // un seul nœud pour les deux scénarios
    try {
      for (const [m, sc] of [[compteur(), compteurScenario], [tours(), toursScenario]] as [PivotModule, Scenario][]) {
        assert.deepEqual(validate(m), []);
        const reference = noBalances(await runOnVm(m, sc));
        const r = await runOnGeneratedAlgorand(m, sc);
        assert.deepEqual(r.project.stats.blockedNames, [], m.name);
        assert.deepEqual(compare(reference, r.trace), [], m.name);
        assert.equal(r.trace.length, sc.steps.length);
      }
    } finally {
      await releaseNode();
    }
  });

  it("sur le nœud privé : mise à jour et suppression refusées, appel nu, arguments mal formés, point d'entrée bloqué", T, async () => {
    const { acquireNode, releaseNode, GeneratedApp } = await import("../src/run-algorand-gen.ts");
    const node = await acquireNode();
    try {
      const m = mod({ ...compteur(), entrypoints: [...compteur().entrypoints, { name: "tourner", params: [], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: n(1) }] }] });
      const project = generateAlgorand(m);
      assert.deepEqual(project.stats.blockedNames, ["tourner"]);
      const app = await GeneratedApp.deploy(node, project);
      const eve = await app.account();
      const sel = (name: string) => new Uint8Array(Buffer.from(project.selectors[name]!, "hex"));
      const w = (x: bigint, bytes = 8) => new Uint8Array(Buffer.from(x.toString(16).padStart(bytes * 2, "0"), "hex"));
      const trivial = { approval: new Uint8Array([8, 129, 1]), clear: new Uint8Array([8, 129, 1]) }; // « int 1 »
      const got: Record<string, string> = {};
      const note = async (what: string, r: Promise<{ ok: boolean; error?: string }>) => (got[what] = (await r).error ?? "ok");
      await note("ajouter 5", app.call(eve, "ajouter", [5n]));
      await note("mise à jour", app.invoke(eve, [], 4, trivial));
      await note("mise à jour, nom d'un point d'entrée", app.invoke(eve, [sel("doubler")], 4, trivial));
      await note("suppression", app.invoke(eve, [], 5));
      await note("inscription", app.invoke(eve, [sel("doubler")], 1));
      await note("appel nu", app.invoke(eve, []));
      await note("point d'entrée inconnu", app.invoke(eve, [new TextEncoder().encode("nexiste_pas")]));
      await note("argument manquant", app.invoke(eve, [sel("ajouter")]));
      await note("argument de trop", app.invoke(eve, [sel("ajouter"), w(1n), w(1n)]));
      await note("argument de 4 octets", app.invoke(eve, [sel("ajouter"), w(1n, 4)]));
      await note("uint8 = 300", app.call(eve, "pousser", [300n]));
      await note("bool = 2", app.call(eve, "fermer", [2n]));
      await note("point d'entrée bloqué", app.call(eve, "tourner", []));
      assert.deepEqual(got, {
        "ajouter 5": "ok",
        "mise à jour": "NotNoOp",
        "mise à jour, nom d'un point d'entrée": "NotNoOp",
        suppression: "NotNoOp",
        inscription: "NotNoOp",
        "appel nu": "UnknownEntry",
        "point d'entrée inconnu": "UnknownEntry",
        "argument manquant": "BadArguments",
        "argument de trop": "BadArguments",
        "argument de 4 octets": "BadArguments",
        "uint8 = 300": "BadArguments",
        "bool = 2": "BadArguments",
        "point d'entrée bloqué": "NotPorted",
      });
      // rien de tout cela n'a touché l'état : l'application existe toujours, avec le seul ajout accepté
      assert.equal(await app.read("total"), 5n);
      assert.equal(await app.read("petit"), 0n);
    } finally {
      await releaseNode();
    }
  });
});
