// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Clarity (Stacks).
//   node --test test/gen-clarity.test.ts                      → ce que le générateur écrit et ce qu'il bloque
//   PIVOT_CLARINET=1 node --test test/gen-clarity.test.ts     → en plus : `clarinet check` sur les projets générés,
//     et les scénarios rejoués sur le contrat GÉNÉRÉ dans le simnet de `clarinet console` (src/run-clarity-gen.ts),
//     trace comparée à celle de la machine de référence. PIVOT_STACKS=1 fait la même chose.
// Sans le drapeau, les essais qui lancent clarinet sont sautés (jamais « réussis » sans avoir tourné).
import assert from "node:assert/strict";
import fs from "node:fs";
import { describe, it } from "node:test";
import { generateClarity } from "../src/gen-clarity.ts";
import { PIVOT_VERSION, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { CLARINET, clarinetCheck, runOnGeneratedClarity } from "../src/run-clarity-gen.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { readCairo } from "../../18-cairo-reader/src/read-cairo.ts";
import { readClarity } from "../../15-clarity-reader/src/read-clarity.ts";
import { calc, notebook, vault } from "./corpus.ts";
import { divers, diversScenario } from "./fixture-clarity.ts";
import { escrow } from "./fixture-escrow.ts";
import { compteur, compteurScenario, fiches, soldes, soldesScenario } from "./fixture-petit.ts";

const flag = process.env.PIVOT_CLARINET === "1" || process.env.PIVOT_STACKS === "1";
const tool = flag && fs.existsSync(CLARINET);
const skip = tool ? false : flag ? `clarinet introuvable : ${CLARINET}` : "PIVOT_CLARINET=1 pour lancer clarinet";
const T = { timeout: 900_000, skip };

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const u128: Type = { k: "uint", bits: 128 };
const bool: Type = { k: "bool" };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u128): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const TRUE: Expr = { k: "lit", type: bool, value: "true" };

function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "state" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "stacks", framework: "clarity" }, types: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}
const clarOf = (m: PivotModule) => {
  const p = generateClarity(m);
  return { p, clar: p.files[`contracts/${p.contractName}.clar`]! };
};

const mix = (): PivotModule =>
  mod({
    name: "mix",
    state: [{ name: "total", layout: "value", value: u128 }],
    entrypoints: [
      { name: "add", params: [{ name: "n", type: u128 }], returns: bool, body: [{ k: "assign", target: st("total"), value: bin("+", st("total"), v("n")) }, { k: "return", value: TRUE }] },
      { name: "spin", params: [], body: [{ k: "while", cond: TRUE, body: [] }] },
    ],
  });

const pay = (): PivotModule =>
  mod({
    name: "pay",
    state: [{ name: "n", layout: "value", value: u8 }],
    entrypoints: [
      { name: "bump", params: [{ name: "v", type: u8 }], body: [{ k: "assign", target: st("n"), op: "+", value: v("v") }] },
      { name: "pay", params: [{ name: "to", type: { k: "address" } }, { name: "amount", type: u128 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: v("to") }, amount: v("amount") }] },
      { name: "refund", params: [{ name: "amount", type: u128 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }] },
    ],
  });

const names = (): PivotModule =>
  mod({
    name: "same",
    state: [{ name: "count", layout: "value", value: u128 }],
    entrypoints: [
      { name: "count", view: true, params: [], returns: u128, body: [{ k: "return", value: st("count") }] },
      { name: "reset", params: [{ name: "count", type: u128 }], body: [{ k: "assign", target: st("count"), value: v("count") }] },
      // `pow` et `xor` sont des fonctions natives de Clarity ; `u128_max` se lirait comme un littéral uint
      { name: "pow", view: true, params: [{ name: "xor", type: u128 }], returns: u128, body: [{ k: "return", value: v("xor") }] },
      { name: "u128_max", view: true, params: [{ name: "len", type: u128 }], returns: u128, body: [{ k: "return", value: v("len") }] },
    ],
  });

describe("générateur Clarity : ce qui est écrit", () => {
  it("une boucle est dite et le reste du contrat est écrit", () => {
    const { p, clar } = clarOf(mix());
    assert.deepEqual(p.stats.blockedNames, ["spin"]);
    assert.match(p.stats.reasons.spin![0]!, /boucle/);
    assert.match(clar, /var-set total \(\+ \(var-get total\) n\)\)/); // 128 bits : c'est Clarity qui arrête le débordement
    assert.match(clar, /TODO\(port\): boucle/);
    assert.match(clar, /\(asserts! false \(err u999\)\)/);
  });

  it("un calcul sur un uint étroit est revérifié à l'opération, un argument trop large est refusé", () => {
    const { p, clar } = clarOf(pay());
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(clar, /\(define-public \(bump \(v uint\)\)\n\s+\(begin \(asserts! \(<= v u255\) \(err u997\)\)/);
    assert.match(clar, /\(var-set n \(let \(\(bound_1 \(\+ \(var-get n\) v\)\)\) \(begin \(asserts! \(<= bound_1 u255\) \(err u998\)\) bound_1\)\)\)/);
  });

  it("STX du contrat : destinataire et montant calculés hors de as-contract, montant nul et virement à soi-même sans effet", () => {
    const { clar } = clarOf(pay());
    // dans `as-contract`, l'appelant serait le contrat : `refund` paierait le contrat lui-même
    assert.match(clar, /\(let \(\(amount_1 amount_?\) \(to_1 contract-caller\)\) \(if \(or \(is-eq amount_1 u0\) \(is-eq to_1 \(as-contract tx-sender\)\)\)/);
    assert.match(clar, /\(unwrap! \(as-contract \(stx-transfer\? amount_1 tx-sender to_1\)\) \(err u996\)\)/);
    assert.doesNotMatch(clar, /stx-transfer\? \S+ tx-sender (tx-sender|contract-caller)/);
  });

  it("un transfert depuis l'appelant, un montant joint : bloqués", () => {
    const { p } = clarOf(mod({ name: "nope", state: [], entrypoints: [{ name: "give", params: [{ name: "amount", type: u128 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: v("amount") }] }, { name: "tip", params: [], payable: true, body: [] }] }));
    assert.deepEqual(p.stats.blockedNames, ["give", "tip"]);
    assert.match(p.stats.reasons.give![0]!, /montant joint/);
    assert.match(p.stats.reasons.tip![0]!, /montant natif joint/);
  });

  it("un seul espace de noms : état, paramètre, fonction, fonctions natives, faux littéraux", () => {
    const { p, clar } = clarOf(names());
    assert.deepEqual(p.stats.blockedNames, []);
    assert.match(clar, /\(define-data-var count uint u0\)/);
    assert.match(clar, /\(define-read-only \(count_\)/);
    assert.match(clar, /\(define-public \(reset \(count_2 uint\)\)/);
    assert.match(clar, /var-set count count_2/);
    assert.match(clar, /\(define-read-only \(pow_ \(xor_ uint\)\)/);
    assert.match(clar, /\(define-read-only \(v_u128_max \(len_ uint\)\)/);
    assert.deepEqual(p.functions, { count: "count_", reset: "reset", pow: "pow_", u128_max: "v_u128_max" });
  });

  it("chaque erreur a son numéro, la table est en tête du fichier", () => {
    const m = mod({
      name: "errs",
      state: [],
      errors: [{ name: "Coded", code: 7 }, { name: "A" }, { name: "B" }, { name: "Clash", code: 999 }],
      entrypoints: [{ name: "f", params: [{ name: "x", type: u128 }], body: [{ k: "require", cond: bin(">", v("x"), n(1)), error: "A" }, { k: "require", cond: bin(">", v("x"), n(2)), error: "B" }, { k: "require", cond: bin(">", v("x"), n(3)), error: "Coded" }, { k: "require", cond: bin(">", v("x"), n(4)), error: "Clash" }, { k: "revert", error: "Undeclared" }] }],
    });
    const { p, clar } = clarOf(m);
    assert.deepEqual(p.errors, { u996: "InsufficientBalance", u997: "BadArguments", u998: "ArithmeticOverflow", u999: "NotPorted", u7: "Coded", u1: "A", u2: "B", u3: "Clash", u4: "Undeclared" });
    assert.match(clar, /;; Erreurs : u996 InsufficientBalance, u997 BadArguments, u998 ArithmeticOverflow, u999 NotPorted, u7 Coded, u1 A, u2 B, u3 Clash, u4 Undeclared\./);
    for (const c of ["u1", "u2", "u7", "u3", "u4"]) assert.ok(clar.includes(`(err ${c})`), c);
  });

  it("`return` dans une branche, variable locale réaffectée, appelant", () => {
    const { p, clar } = clarOf(divers());
    assert.deepEqual(p.stats.blockedNames, []);
    // la suite du corps est écrite dans chaque branche : après `(ok u333)` rien ne s'exécute
    assert.match(clar, /\(if \(is-eq n u3\) \(ok u333\) \(let \(\(tmp/);
    // acc = acc * 2 → un nouveau let, revérifié sur 64 bits
    assert.match(clar, /\(let \(\(acc_ \(let \(\(bound_1 \(\* acc u2\)\)\)/);
    assert.match(clar, /contract-caller/);
    assert.doesNotMatch(clarOf(soldes()).clar, /tx-sender/);
  });

  it("ce qui ne tient pas dans Clarity est bloqué avec sa raison, jamais deviné", () => {
    const e = generateClarity(escrow());
    assert.deepEqual([e.stats.entrypoints, e.stats.blocked], [3, 3]);
    assert.match(e.stats.reasons.escrow_create![0]!, /montant natif joint/);
    assert.match(e.stats.reasons.escrow_finish![0]!, /événement|enregistrements|heure/);
    assert.match(e.stats.reasons.escrow_cancel![0]!, /exemple d'élément non traduit/);
    const f = generateClarity(fiches());
    assert.equal(f.stats.blocked, f.stats.entrypoints);
    const u256: Type = { k: "uint", bits: 256 };
    const { p } = clarOf(
      mod({
        name: "wide",
        state: [],
        consts: [{ name: "MAX", type: u256, value: n(10, u256) }],
        entrypoints: [
          { name: "big", view: true, params: [{ name: "a", type: u256 }], returns: u256, body: [{ k: "return", value: v("a") }] },
          { name: "cap", view: true, params: [{ name: "a", type: u64 }], returns: bool, body: [{ k: "return", value: bin("<", v("a"), { k: "const", name: "MAX" }) }] },
          { name: "evm", view: true, params: [{ name: "a", type: { k: "address" } }], returns: bool, body: [{ k: "return", value: bin("==", v("a"), { k: "lit", type: { k: "address" }, value: "0x4618c035dac439dc1aeb3b5598a0f00000000001" }) }] },
          { name: "mixed", view: true, params: [{ name: "a", type: u64 }, { name: "b", type: { k: "int", bits: 64 } }], returns: bool, body: [{ k: "return", value: bin("<", v("a"), v("b")) }] },
          { name: "own_error", params: [{ name: "a", type: u64 }], body: [{ k: "let", name: "x", init: v("a") }, { k: "assign", target: v("x"), op: "+", value: n(1, u64), checked: { error: "Full" } }] },
        ],
      }),
    );
    assert.deepEqual(p.stats.translatedNames, []);
    assert.match(p.stats.reasons.big![0]!, /uint256/);
    assert.match(p.stats.reasons.cap![0]!, /uint256/); // la constante n'est pas écrite, et rien ne la remplace
    assert.match(p.stats.reasons.evm![0]!, /pas un principal Stacks/);
    assert.match(p.stats.reasons.mixed![0]!, /uint et int mêlés/);
    assert.match(p.stats.reasons.own_error![0]!, /sa propre erreur/);
  });
});

function examples(): [string, PivotModule][] {
  const here = (p: string) => new URL(p, import.meta.url).pathname;
  const out: [string, PivotModule][] = [];
  for (const name of ["counter", "vault"]) out.push([`clarity/${name}`, readClarity([{ path: `${name}.clar`, text: fs.readFileSync(here(`../../15-clarity-reader/examples/${name}.clar`), "utf8") }]).module]);
  for (const name of ["counter", "vault", "balances"]) out.push([`cairo/${name}`, readCairo([{ path: `${name}.cairo`, text: fs.readFileSync(here(`../../18-cairo-reader/examples/${name}.cairo`), "utf8") }]).module]);
  return out;
}

describe("générateur Clarity : le vrai outil (PIVOT_CLARINET=1)", () => {
  it("`clarinet check` accepte chaque projet généré, points d'entrée bloqués compris", T, () => {
    const all: [string, PivotModule][] = [["compteur", compteur()], ["soldes", soldes()], ["fiches", fiches()], ["divers", divers()], ["escrow", escrow()], ["calc", calc()], ["vault", vault()], ["notebook", notebook()], ["mix", mix()], ["pay", pay()], ["names", names()], ...examples()];
    let translated = 0;
    for (const [name, m] of all) {
      const p = generateClarity(m);
      translated += p.stats.translatedNames.length;
      const r = clarinetCheck(p.files);
      assert.ok(r.ok, `${name} : ${r.detail}\n---\n${p.files[`contracts/${p.contractName}.clar`]}`);
    }
    assert.ok(translated > 40, `${translated} points d'entrée traduits`);
  });

  const cases: [string, () => PivotModule, Scenario][] = [
    ["petit compteur (bornes à la largeur du type, division par zéro, retour anticipé)", compteur, compteurScenario],
    ["petite table (appelant, dons, débordement)", soldes, soldesScenario],
    ["divers (STX du contrat, variables locales, entiers signés, bits)", divers, diversScenario],
  ];
  for (const [title, build, sc] of cases)
    it(`comportement dans le simnet = machine de référence : ${title}`, T, async () => {
      const m = build();
      assert.deepEqual(validate(m), []);
      const reference = await runOnVm(m, sc);
      const r = runOnGeneratedClarity(m, sc);
      assert.deepEqual(r.project.stats.blockedNames, []);
      assert.deepEqual(compare(reference, r.trace), []);
      assert.equal(r.trace.length, sc.steps.length);
    });

  it("un point d'entrée bloqué échoue dans le simnet avec NotPorted, le reste du contrat marche", T, async () => {
    const m = mix();
    const sc: Scenario = { name: "bloqué", accounts: { alice: 0 }, steps: [{ call: "add", from: "alice", args: { n: 5 } }, { call: "spin", from: "alice" }, { read: "total" }] };
    const r = runOnGeneratedClarity(m, sc);
    assert.deepEqual(r.trace.map((t) => t.error ?? t.returned ?? t.read), [true, "NotPorted", "5"]);
  });
});
