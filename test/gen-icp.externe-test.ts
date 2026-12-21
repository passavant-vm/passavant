// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Internet Computer (Rust ic-cdk). La chaîne d'outils est optionnelle :
//   PIVOT_ICP=1 (ou PIVOT_IC_CDK=1, le drapeau de la matrice) [PIVOT_ICP_GEN_TARGET=/dossier/target] node --test test/gen-icp.test.ts
// Avec le drapeau : les projets générés sont compilés (`cargo check --offline --target
// wasm32-unknown-unknown`, jamais de réseau), puis deux scénarios sont rejoués sur le canister
// GÉNÉRÉ, compilé en wasm et exécuté par PocketIC (src/run-icp-gen.ts) ; la trace doit être celle
// de la machine de référence. Sans drapeau, ces essais sont sautés, ils n'échouent pas.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateIcp } from "../src/gen-icp.ts";
import { PIVOT_VERSION, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { icpCheck, icpTrapName, pocketIcBin, runOnGeneratedIcp } from "../src/run-icp-gen.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { readCairo } from "../../18-cairo-reader/src/read-cairo.ts";
import { calc, vault } from "./corpus.ts";
import { atelier } from "./fixture-atelier.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256 } from "./fixture-int256.ts";
import { compteur, compteurScenario, fiches, soldes, soldesScenario } from "./fixture-petit.ts";
import { wrapping } from "./fixture-wrap.ts";

const tools = process.env.PIVOT_ICP === "1" || process.env.PIVOT_IC_CDK === "1";
const skip = tools ? false : "PIVOT_ICP=1 (ou PIVOT_IC_CDK=1) pour compiler et jouer le canister généré";
const T = { timeout: 3_600_000, skip };
const target = process.env.PIVOT_ICP_GEN_TARGET ?? path.join(os.tmpdir(), "pivot-icp-gen-target");
const here = (p: string) => new URL(p, import.meta.url).pathname;

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const i64: Type = { k: "int", bits: 64 };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });

function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "state" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "pivot" }, types: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}
/** Un module d'un seul point d'entrée, sur un état `total: u64`, `petit: u8`. */
const one = (ep: Partial<Entrypoint> & { body: Stmt[] }): PivotModule =>
  mod({
    name: "essai",
    state: [
      { name: "total", layout: "value", value: u64 },
      { name: "petit", layout: "value", value: u8 },
      { name: "qui", layout: "value", value: { k: "address" } },
    ],
    entrypoints: [{ name: "f", params: [], ...ep }],
  });
const cairo = (name: string): PivotModule => readCairo([{ path: `${name}.cairo`, text: fs.readFileSync(here(`../../18-cairo-reader/examples/${name}.cairo`), "utf8") }]).module;

describe("génération Internet Computer (ic-cdk)", () => {
  it("petit compteur : tout est traduit, chaque calcul dans SON type, chaque erreur par son nom", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateIcp(m);
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked, p.stats.blockedNames], [12, 0, []]);
    const src = p.files["src/lib.rs"]!;
    for (const f of ["Cargo.toml", "src/lib.rs", "PORTING_NOTES.md"]) assert.ok(p.files[f], f);
    assert.match(p.files["Cargo.toml"]!, /ic-cdk = "=0\.20\.3"/);
    assert.match(src, /static TOTAL: std::cell::Cell<u64>/);
    // un uint8 du pivot est un u8 : 200 + 100 déborde, comme dans la machine de référence
    assert.match(src, /static PETIT: std::cell::Cell<u8>/);
    assert.match(src, /fn pousser\(n: u8\) \{\n\s+let next: u8 = \(match \(PETIT\.with\(\|c\| c\.get\(\)\)\)\.checked_add\(n\) \{ Some\(v\) => v, None => ic_cdk::trap\("ArithmeticOverflow"\) \}\);/);
    assert.match(src, /if d == 0 \{ ic_cdk::trap\("DivisionByZero"\) \}/);
    assert.match(src, /if !\(\(n > 0u64\)\) \{ ic_cdk::trap\("Zero"\) \}/);
    assert.match(src, /ic_cdk::trap\("TropGrand"\);/);
    assert.match(src, /const PLAFOND: u64 = 1000u64;/);
    // un `return` au milieu sort de la fonction
    assert.match(src, /fn ajouter_sauf_zero\(n: u64\) \{\n\s+if \(n == 0u64\) \{\n\s+return;\n\s+\}/);
    assert.match(src, /#\[ic_cdk::query\]\nfn lire\(\) -> u64 \{/);
    assert.match(src, /#\[ic_cdk::update\]\nfn ajouter\(n: u64\) \{/);
    assert.doesNotMatch(src, /NotPorted"\)\n/);
    assert.deepEqual(p.methods.lire, { method: "lire", mode: "query" });
    assert.match(p.files["PORTING_NOTES.md"]!, /perdu à une mise à niveau/);
  });

  it("petite table : clé Principal, clé absente = zéro, appelant = msg_caller", () => {
    const p = generateIcp(soldes());
    assert.deepEqual(p.stats.blockedNames, []);
    const src = p.files["src/lib.rs"]!;
    assert.match(src, /static SOLDES: std::cell::RefCell<std::collections::BTreeMap<candid::Principal, u64>>/);
    assert.match(src, /ic_cdk::api::msg_caller\(\)/);
    assert.match(src, /\.get\(&k\)\.copied\(\)\.unwrap_or\(0\)/);
    // affectation composée : valeur, puis cible, calcul dans le type de la cible
    assert.match(src, /let rhs: u64 = n;\n\s+let v: u64 = \(match \(\{ let k: candid::Principal = ic_cdk::api::msg_caller\(\); SOLDES\.with/);
    assert.match(src, /ic_cdk::trap\("Insuffisant"\)/);
  });

  it("le séquestre est entièrement bloqué, avec les raisons, et chaque méthode trappe NotPorted", () => {
    const p = generateIcp(escrow());
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked], [3, 3]);
    assert.deepEqual(p.stats.blockedNames, ["escrow_create", "escrow_finish", "escrow_cancel"]);
    assert.deepEqual(p.stats.translatedNames, []);
    assert.match(p.stats.reasons.escrow_create!.join(" "), /montant natif joint/);
    assert.match(p.stats.reasons.escrow_finish!.join(" "), /bytes32/);
    assert.match(p.stats.reasons.escrow_cancel!.join(" "), /exemple d'élément non traduit/);
    const src = p.files["src/lib.rs"]!;
    assert.equal(src.match(/ic_cdk::trap\("NotPorted"\)/g)?.length, 3);
    assert.match(src, /etat escrow : enregistrement/);
    // les fiches (enregistrements sous l'adresse de l'appelant) : rien n'est écrit non plus
    const f = generateIcp(fiches());
    assert.equal(f.stats.blocked, f.stats.entrypoints);
  });

  it("ne jamais deviner : ce qui ne se traduit pas fidèlement bloque le point d'entrée", () => {
    const refused: [string, Partial<Entrypoint> & { body: Stmt[] }, RegExp][] = [
      // la machine additionne sans largeur ; Rust ne mélange pas u8 et u64 → refus, pas de `as` deviné
      ["largeurs mêlées à l'écriture", { params: [{ name: "a", type: u64 }], body: [{ k: "assign", target: st("petit"), value: bin("+", st("petit"), v("a")) }] }, /uint64 employé comme uint8/],
      ["littéral hors de son type", { body: [{ k: "assign", target: st("petit"), value: n(300) }] }, /littéral 300 hors des bornes de uint8/],
      ["signé avec non signé", { params: [{ name: "a", type: i64 }], body: [{ k: "assign", target: st("total"), value: bin("+", st("total"), v("a")) }] }, /int64 employé comme uint64|uint64 employé comme int64/],
      ["uint256", { params: [{ name: "a", type: { k: "uint", bits: 256 } }], body: [] }, /uint256/],
      ["adresse rangée dans l'état", { body: [{ k: "assign", target: st("qui"), value: { k: "caller" } }] }, /état qui : valeur address/],
      ["transfert", { params: [{ name: "a", type: u64 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("a") }] }, /transfert/],
      ["montant joint", { payable: true, body: [] }, /montant natif joint/],
      ["heure", { body: [{ k: "assign", target: st("total"), value: { k: "now" } }] }, /heure du bloc/],
      ["opérateur de bits", { body: [{ k: "assign", target: st("total"), value: bin("&", st("total"), n(1)) }] }, /opérateur &/],
      ["chemin sans valeur", { returns: u64, body: [{ k: "if", cond: bin(">", st("total"), n(1)), then: [{ k: "return", value: st("total") }] }] }, /sans valeur de retour/],
      ["valeur rendue sans type", { body: [{ k: "return", value: st("total") }] }, /sans type de retour/],
      ["événement", { body: [{ k: "emit", event: "E", args: [] }] }, /événement/],
    ];
    for (const [name, ep, why] of refused) {
      const p = generateIcp(one(ep));
      assert.deepEqual(p.stats.blockedNames, ["f"], name);
      assert.match(p.stats.reasons.f!.join(" "), why, name);
      assert.match(p.files["src/lib.rs"]!, /\/\/ TODO\(port\): [^\n]+\n\s+ic_cdk::trap\("NotPorted"\)/, name);
    }
  });

  it("détails fidèles : littéral typé par l'autre opérande, conversion, portée, vue qui écrit, nom public gardé", () => {
    // un littéral uint256 (type par défaut des lecteurs) à côté d'un uint8 est écrit en u8
    const lit = generateIcp(one({ body: [{ k: "assign", target: st("petit"), value: bin("+", st("petit"), n(1, { k: "uint", bits: 256 })) }] }));
    assert.deepEqual(lit.stats.blockedNames, []);
    assert.match(lit.files["src/lib.rs"]!, /\.checked_add\(1u8\)/);
    // élargissement sans perte, conversion explicite = `as`
    const wide = generateIcp(one({ params: [{ name: "a", type: u64 }], body: [{ k: "assign", target: st("total"), value: bin("+", v("a"), st("petit")) }, { k: "assign", target: st("petit"), value: { k: "cast", to: u8, e: v("a") } }] }));
    assert.deepEqual(wide.stats.blockedNames, []);
    assert.match(wide.files["src/lib.rs"]!, /\(a\)\.checked_add\(\(\(PETIT\.with\(\|c\| c\.get\(\)\)\) as u64\)\)/);
    assert.match(wide.files["src/lib.rs"]!, /= \(\(a\) as u8\);/);
    // un `let` dans un bloc ne dépasse pas ce bloc : après lui, `x` est de nouveau le paramètre
    const scope = generateIcp(one({ params: [{ name: "x", type: u64 }], body: [{ k: "if", cond: bin(">", v("x"), n(0)), then: [{ k: "let", name: "x", init: n(7) }, { k: "assign", target: st("total"), value: v("x") }] }, { k: "assign", target: st("total"), value: bin("+", st("total"), v("x")) }] }));
    assert.match(scope.files["src/lib.rs"]!, /let mut x_: u64 = 7u64;\n\s+let next: u64 = x_;/);
    assert.match(scope.files["src/lib.rs"]!, /\.checked_add\(x\)/);
    // une `view` qui écrit devient un update, et c'est dit
    const view = generateIcp(one({ view: true, returns: u64, body: [{ k: "assign", target: st("total"), value: n(1) }, { k: "return", value: st("total") }] }));
    assert.deepEqual(view.methods.f, { method: "f", mode: "update" });
    assert.match(view.files["src/lib.rs"]!, /lecture seule mais elle ecrit/);
    // un nom réservé en Rust : la fonction est renommée, la méthode publique non
    const m = one({ body: [] });
    m.entrypoints[0]!.name = "move";
    const renamed = generateIcp(m);
    assert.match(renamed.files["src/lib.rs"]!, /#\[ic_cdk::update\(name = "move"\)\]\nfn move_\(\)/);
    // division signée : MIN / -1 déborde, MIN % -1 vaut 0 (comme la machine), diviseur nul d'abord
    const div = generateIcp(one({ view: true, returns: i64, params: [{ name: "a", type: i64 }, { name: "b", type: i64 }], body: [{ k: "return", value: bin("%", bin("/", v("a"), v("b")), v("b")) }] }));
    assert.match(div.files["src/lib.rs"]!, /wrapping_rem/);
    assert.match(div.files["src/lib.rs"]!, /checked_div\(d\) \{ Some\(v\) => v, None => ic_cdk::trap\("ArithmeticOverflow"\) \}/);
    // boucle bornée comme la machine
    const loop = generateIcp(one({ body: [{ k: "while", cond: bin("<", st("total"), n(3)), body: [{ k: "assign", target: st("total"), op: "+", value: n(1) }] }] }));
    assert.match(loop.files["src/lib.rs"]!, /if turns > 100000 \{ ic_cdk::trap\("OutOfGas"\) \}/);
    assert.equal(icpTrapName("Error from Canister lxzze-o7777-77777-aaaaa-cai: Canister called `ic0.trap` with message: 'Zero'.\nConsider gracefully handling failures"), "Zero");
  });

  it("les exemples du lecteur Cairo : compteur, coffre et soldes entièrement traduits", () => {
    for (const name of ["counter", "vault", "balances"]) {
      const p = generateIcp(cairo(name));
      assert.deepEqual(p.stats.blockedNames, [], name);
      const src = p.files["src/lib.rs"]!;
      if (name === "counter") assert.match(src, /Cell<u64>/);
      if (name === "vault") {
        assert.match(src, /while /);
        assert.match(src, /trap\("plafond"\)/);
        assert.match(src, /const MAX: u64 = 10u64;/);
      }
      if (name === "balances") assert.match(src, /BTreeMap<candid::Principal, u64>/);
    }
  });

  it("compilé pour de vrai : cargo check hors ligne (wasm32) de quatorze projets générés", T, () => {
    const cases: [string, PivotModule][] = [
      ["compteur", compteur()],
      ["soldes", soldes()],
      ["fiches", fiches()],
      ["sequestre", escrow()],
      ["calculs", calc()],
      ["jetons", vault()],
      ["atelier", atelier()],
      ["int256", signed256()],
      ["wrap", wrapping()],
      ["cairo-counter", cairo("counter")],
      ["cairo-vault", cairo("vault")],
      ["cairo-balances", cairo("balances")],
    ];
    const extra = one({ view: true, returns: i64, params: [{ name: "a", type: i64 }, { name: "b", type: i64 }], body: [{ k: "return", value: { k: "cond", c: bin("<", v("a"), n(0, i64)), t: { k: "un", op: "-", e: bin("%", bin("/", v("a"), v("b")), v("b")) }, f: { k: "call", fn: "max", args: [v("a"), { k: "cast", to: i64, e: st("petit") }] } } }] });
    extra.entrypoints.push({ name: "move", params: [{ name: "x", type: u64 }], body: [{ k: "while", cond: bin("<", st("total"), v("x")), body: [{ k: "let", name: "x", init: n(2) }, { k: "assign", target: st("total"), op: "*", value: v("x") }] }] });
    cases.push(["détails", extra], ["vide", mod({ name: "vide", state: [], entrypoints: [] })]);
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-icp-gen-check-"));
    try {
      for (const [name, m] of cases) {
        const err = icpCheck(generateIcp(m).files, path.join(work, name), path.join(target, "check"));
        assert.equal(err, undefined, `${name} ne compile pas :\n${err}`);
      }
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  });

  for (const [title, build, sc] of [
    ["petit compteur", compteur, compteurScenario],
    ["petite table", soldes, soldesScenario],
  ] as [string, () => PivotModule, Scenario][]) {
    it(`joué sous PocketIC, ${title} : réussites, noms d'erreur et valeurs renvoyées de la machine de référence (lectures d'état et soldes non prouvés)`, T, async (t) => {
      if (!fs.existsSync(pocketIcBin())) return t.skip(`serveur PocketIC absent : ${pocketIcBin()}`);
      const m = build();
      const reference = await runOnVm(m, sc);
      const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-icp-gen-run-"));
      try {
        const chain = runOnGeneratedIcp(m, sc, { work, target, readsFrom: reference });
        assert.deepEqual(compare(reference, chain), []);
        // le scénario contient bien les cas qui trompent une traduction paresseuse
        const errors = reference.map((s) => s.error).filter(Boolean);
        assert.ok(errors.includes("ArithmeticOverflow"));
        if (title === "petit compteur") assert.ok(errors.includes("DivisionByZero") && errors.includes("Zero") && errors.includes("TropGrand"));
        else assert.ok(errors.includes("Insuffisant") && errors.includes("ASoiMeme"));
      } finally {
        fs.rmSync(work, { recursive: true, force: true });
      }
    });
  }

  it("joué sous PocketIC, séquestre : la méthode bloquée répond NotPorted, comme la machine de référence", T, async (t) => {
    if (!fs.existsSync(pocketIcBin())) return t.skip(`serveur PocketIC absent : ${pocketIcBin()}`);
    const m = escrow();
    const sc: Scenario = { name: "bloqué", accounts: { alice: 0 }, steps: [{ call: "escrow_cancel", from: "alice" }] };
    const reference = await runOnVm(m, sc);
    assert.equal(reference[0]!.error, "NotPorted");
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-icp-gen-run-"));
    try {
      assert.deepEqual(compare(reference, runOnGeneratedIcp(m, sc, { work, target })), []);
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  });
});
