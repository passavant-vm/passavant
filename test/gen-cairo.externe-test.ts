// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur Cairo (src/gen-cairo.ts). Les essais de structure tournent toujours. Avec
//   PIVOT_STARKNET=1 (ou PIVOT_SCARB=1, le nom que lit la matrice) node --test test/gen-cairo.test.ts
// le projet généré est compilé par `scarb build`, puis un scénario est rejoué sur le contrat GÉNÉRÉ
// dans `scarb cairo-test` (src/run-cairo-gen.ts) et sa trace comparée à celle de la machine de
// référence. Les soldes et les événements ne sont pas comparés : ce générateur n'écrit ni
// transfert ni événement (voir l'en-tête du banc).
import assert from "node:assert/strict";
import fs from "node:fs";
import { describe, it } from "node:test";
import { generateCairo } from "../src/gen-cairo.ts";
import { PIVOT_VERSION, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { runOnGeneratedCairo, scarbBin, scarbBuild } from "../src/run-cairo-gen.ts";
import { compare, runOnVm } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { readCairo } from "../../18-cairo-reader/src/read-cairo.ts";
import { calc, notebook, registry, vault } from "./corpus.ts";
import { atelier } from "./fixture-atelier.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256 } from "./fixture-int256.ts";
import { compteur, compteurScenario, fiches, soldes, soldesScenario } from "./fixture-petit.ts";
import { wrapping } from "./fixture-wrap.ts";

const scarb = (process.env.PIVOT_STARKNET === "1" || process.env.PIVOT_SCARB === "1") && (scarbBin() === "scarb" || fs.existsSync(scarbBin()));
const skip = scarb ? false : "PIVOT_STARKNET=1 (ou PIVOT_SCARB=1) et Scarb pour compiler et rejouer";
const T = { timeout: 1_800_000 };

const here = (p: string) => new URL(p, import.meta.url).pathname;
const example = (name: string): PivotModule => readCairo([{ path: `${name}.cairo`, text: fs.readFileSync(here(`../../18-cairo-reader/examples/${name}.cairo`), "utf8") }]).module;
const u = (bits: number): Type => ({ k: "uint", bits });
const v = (name: string): Expr => ({ k: "var", name });
const lit = (value: number | string, type: Type = u(64)): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });

function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "state" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "pivot" }, types: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}
const one = (name: string, body: Stmt[], more: Partial<Entrypoint> = {}): PivotModule =>
  mod({ name: "essai", state: [{ name: "n", layout: "value", value: u(64) }, { name: "petit", layout: "value", value: u(8) }], entrypoints: [{ name, params: [{ name: "a", type: u(64) }, { name: "b", type: u(8) }], body, ...more }] });
const src = (m: PivotModule): string => generateCairo(m).files["src/lib.cairo"]!;

describe("générateur Cairo : ce qui est écrit", () => {
  it("le séquestre est entièrement bloqué, chaque point d'entrée avec sa raison", () => {
    const p = generateCairo(escrow());
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked, p.stats.translatedNames], [3, 3, []]);
    assert.match(p.stats.reasons.escrow_create![0]!, /montant natif joint/);
    assert.match(p.stats.reasons.escrow_finish![0]!, /paramètre escrow_key : type bytes32/);
    assert.match(p.stats.reasons.escrow_cancel![0]!, /exemple d'élément non traduit/);
    assert.equal((p.files["src/lib.cairo"]!.match(/panic_with_felt252\('NotPorted'\)/g) ?? []).length, 3);
    assert.match(p.files["PORTING_NOTES.md"]!, /écrits : 0, bloqués : 3/);
  });

  it("chaque calcul est borné à la largeur du type pivot, sous le nom d'erreur du pivot", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateCairo(m);
    assert.deepEqual(p.stats.blockedNames, []);
    const s = p.files["src/lib.cairo"]!;
    // un uint8 déborde à 255 : son addition est celle de u8, pas celle de u64
    assert.match(s, /self\.petit\.write\(pv_add_u8\(self\.petit\.read\(\), n, 'ArithmeticOverflow'\)\);/);
    assert.match(s, /self\.total\.write\(pv_sub_u64\(self\.total\.read\(\), n, 'ArithmeticOverflow'\)\);/);
    assert.match(s, /fn pv_div_u64\(a: u64, b: u64\) -> u64 \{\n\s+assert\(b != 0, 'DivisionByZero'\);/);
    assert.match(s, /Option::None => core::panic_with_felt252\(err\)/);
    assert.match(s, /assert\(\(n > 0_u64\), 'Zero'\);/);
    assert.match(s, /core::panic_with_felt252\('TropGrand'\);/);
    assert.match(s, /const PLAFOND: u64 = 1000_u64;/);
    assert.match(s, /fn lire\(self: @ContractState\) -> u64/);
    assert.match(s, /fn ajouter\(ref self: ContractState, n: u64\)/);
    assert.deepEqual(p.errors, { ArithmeticOverflow: "ArithmeticOverflow", DivisionByZero: "DivisionByZero", NotPorted: "NotPorted", Zero: "Zero", Ferme: "Ferme", TropGrand: "TropGrand" });
  });

  it("une Map à clé adresse, l'appelant, une affectation composée", () => {
    const p = generateCairo(soldes());
    assert.deepEqual(p.stats.blockedNames, []);
    const s = p.files["src/lib.cairo"]!;
    assert.match(s, /soldes: Map<ContractAddress, u64>,/);
    assert.match(s, /self\.soldes\.write\(get_caller_address\(\), pv_add_u64\(self\.soldes\.read\(get_caller_address\(\)\), n, 'ArithmeticOverflow'\)\);/);
    assert.match(s, /assert\(\(a != get_caller_address\(\)\), 'ASoiMeme'\);/);
  });

  it("les exemples du lecteur Cairo reviennent en Cairo, sans rien de bloqué", () => {
    for (const name of ["counter", "vault", "balances"]) {
      const p = generateCairo(example(name));
      assert.deepEqual(p.stats.blockedNames, [], name);
      const s = p.files["src/lib.cairo"]!;
      if (name === "counter") assert.match(s, /fn value_of\(self: @ContractState\)/);
      if (name === "vault") {
        assert.match(s, /const MAX: u64 = 10_u64;/);
        assert.match(s, /while \(self\.total\.read\(\) < 3_u64\) \{/);
        assert.match(s, /'plafond'\);/);
      }
      if (name === "balances") assert.match(s, /Map<ContractAddress, u64>/);
    }
  });

  it("largeurs mêlées : le plus étroit est élargi, l'opération se fait au type le plus large", () => {
    const s = src(one("f", [{ k: "assign", target: st("n"), value: { k: "bin", op: "+", l: v("a"), r: v("b") } }]));
    assert.match(s, /self\.n\.write\(pv_add_u64\(a, core::traits::Into::<u8, u64>::into\(b\), 'ArithmeticOverflow'\)\);/);
  });

  it("affectation composée : bornée au type de la destination, avec l'erreur nommée par le pivot", () => {
    const s = src(one("f", [{ k: "assign", target: st("n"), op: "-", value: v("b"), checked: { error: "Découvert !" } }]));
    // le nom ne tient pas dans une chaîne courte ASCII : il est codé, et la table le dit
    assert.match(s, /self\.n\.write\(pv_sub_u64\(self\.n\.read\(\), core::traits::Into::<u8, u64>::into\(b\), 'E1'\)\);/);
    assert.match(s, /\/\/ Erreur 'E1' : Decouvert !/);
    const p = generateCairo(one("f", [{ k: "assign", target: st("n"), op: "-", value: v("b"), checked: { error: "Découvert !" } }]));
    assert.equal(p.errors.E1, "Découvert !");
    assert.match(p.files["PORTING_NOTES.md"]!, /`E1` : Découvert !/);
  });

  it("un `let` d'un bloc ne déborde pas du bloc, un paramètre réaffecté est repris dans une variable", () => {
    const s = src(
      one("f", [
        { k: "let", name: "x", init: lit(1) },
        { k: "if", cond: { k: "bin", op: ">", l: v("a"), r: lit(3) }, then: [{ k: "let", name: "x", init: lit(2) }, { k: "assign", target: st("n"), value: v("x") }] },
        { k: "assign", target: v("a"), value: v("x") },
        { k: "assign", target: st("n"), value: v("a") },
      ]),
    );
    assert.match(s, /let mut a = a;/);
    assert.match(s, /let x: u64 = 1_u64;/);
    assert.match(s, /let x_: u64 = 2_u64;\n\s+self\.n\.write\(x_\);/);
    assert.match(s, /\}\n\s+a = x;/);
  });

  it("une vue du pivot qui écrit l'état n'est pas une vue Starknet", () => {
    const s = src(one("f", [{ k: "assign", target: st("n"), value: v("a") }, { k: "return", value: st("n") }], { view: true, returns: u(64) }));
    assert.match(s, /fn f\(ref self: ContractState, a: u64, b: u8\) -> u64 \{/);
  });
});

describe("générateur Cairo : ce qui est refusé plutôt que deviné", () => {
  const refused: { name: string; m: PivotModule; why: RegExp }[] = [
    { name: "littéral hors des bornes du type de l'opération", m: one("f", [{ k: "assign", target: st("petit"), value: { k: "bin", op: "+", l: v("b"), r: lit(300) } }]), why: /littéral 300 hors des bornes de uint8/ },
    { name: "valeur plus large que sa destination", m: one("f", [{ k: "assign", target: st("petit"), value: v("a") }]), why: /valeur uint64 là où il faut uint8/ },
    { name: "entier signé", m: one("f", [{ k: "let", name: "x", type: { k: "int", bits: 64 }, init: lit(1, { k: "int", bits: 64 }) }]), why: /entier signé \(int64\)/ },
    { name: "négation", m: one("f", [{ k: "assign", target: st("n"), value: { k: "un", op: "-", e: v("a") } }]), why: /négation/ },
    { name: "conversion", m: one("f", [{ k: "assign", target: st("petit"), value: { k: "cast", to: u(8), e: v("a") } }]), why: /conversion d'entier/ },
    { name: "puissance", m: one("f", [{ k: "assign", target: st("n"), value: { k: "bin", op: "**", l: v("a"), r: lit(2) } }]), why: /opérateur \*\*/ },
    { name: "largeur que Cairo n'a pas", m: mod({ name: "essai", state: [], entrypoints: [{ name: "f", params: [{ name: "a", type: u(24) }], body: [] }] }), why: /paramètre a : uint24/ },
    { name: "chemin sans valeur de retour", m: one("f", [{ k: "if", cond: { k: "bin", op: ">", l: v("a"), r: lit(3) }, then: [{ k: "return", value: v("a") }] }], { returns: u(64) }), why: /chemin sans valeur de retour/ },
    { name: "événement", m: one("f", [{ k: "emit", event: "E", args: [] }]), why: /événement/ },
    { name: "transfert", m: one("f", [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("a") }]), why: /transfert/ },
    { name: "montant joint", m: one("f", [], { payable: true }), why: /montant natif joint/ },
    { name: "heure", m: one("f", [{ k: "assign", target: st("n"), value: { k: "now" } }]), why: /heure du bloc/ },
    { name: "enregistrement", m: fiches(), why: /enregistrement|field/ },
  ];
  for (const r of refused)
    it(r.name, () => {
      const p = generateCairo(r.m);
      assert.equal(p.stats.translatedNames.length, 0, r.name);
      assert.equal(p.stats.blocked, r.m.entrypoints.length);
      for (const ep of r.m.entrypoints) assert.match(p.stats.reasons[ep.name]![0]!, r.why);
      const s = p.files["src/lib.cairo"]!;
      assert.equal((s.match(/panic_with_felt252\('NotPorted'\)/g) ?? []).length, r.m.entrypoints.length);
      // un point d'entrée abandonné ne laisse ni fonction de calcul ni code d'erreur derrière lui
      assert.doesNotMatch(s, /fn pv_/);
      assert.deepEqual(Object.keys(p.errors), ["ArithmeticOverflow", "DivisionByZero", "NotPorted"]);
    });

  it("un point d'entrée bloqué garde sa signature quand ses types s'écrivent", () => {
    const s = src(one("f", [{ k: "emit", event: "E", args: [] }, { k: "return", value: v("a") }], { returns: u(64) }));
    assert.match(s, /fn f\(ref self: ContractState, a: u64, b: u8\) -> u64 \{\n\s+\/\/ TODO\(port\): evenement : pas encore ecrit en Cairo\n\s+core::panic_with_felt252\('NotPorted'\)/);
  });
});

describe("générateur Cairo : compilé par Scarb, joué contre la machine de référence", () => {
  it("scarb build accepte ce qui est produit, bloqué ou non", { ...T, skip }, () => {
    const mods: [string, PivotModule][] = [
      ["compteur", compteur()], ["soldes", soldes()], ["fiches", fiches()], ["séquestre", escrow()],
      ["calculs", calc()], ["textes", notebook()], ["jetons", vault()], ["formes", registry()],
      ["atelier", atelier()], ["int256", signed256()], ["repli", wrapping()],
      ...["counter", "vault", "balances"].map((n): [string, PivotModule] => [`lecteur Cairo ${n}`, example(n)]),
    ];
    for (const [name, m] of mods) {
      const p = generateCairo(m);
      const r = scarbBuild(p.files);
      assert.ok(r.ok, `${name} :\n${r.log}\n---\n${p.files["src/lib.cairo"]}`);
    }
  });

  it("scarb build refuse bien un Cairo faux (le banc ne dit pas oui à tout)", { ...T, skip }, () => {
    const p = generateCairo(compteur());
    const r = scarbBuild({ ...p.files, "src/lib.cairo": p.files["src/lib.cairo"]!.replace("fn pv_add_u8(a: u8, b: u8", "fn pv_add_u8(a: u8, b: u64") });
    assert.equal(r.ok, false);
  });

  for (const [title, m, sc] of [["petit compteur", compteur(), compteurScenario], ["petite table", soldes(), soldesScenario]] as const)
    it(`${title} : même trace que la machine de référence (réussite, erreur, valeur renvoyée, lecture d'état)`, { ...T, skip }, async () => {
      const p = generateCairo(m);
      assert.deepEqual(p.stats.blockedNames, []);
      const reference = await runOnVm(m, sc);
      const run = runOnGeneratedCairo(m, p, sc);
      assert.equal(run.trace.length, sc.steps.length);
      assert.deepEqual(compare(reference, run.trace), []);
      // le scénario passe bien par les erreurs que ce générateur doit rendre lui-même
      const errors = new Set(run.trace.map((t) => t.error).filter(Boolean));
      assert.ok(errors.has("ArithmeticOverflow"));
      if (m.name === "compteur") for (const e of ["DivisionByZero", "Zero", "Ferme", "TropGrand"]) assert.ok(errors.has(e), e);
    });

  it("le rejeu voit un écart quand le contrat diffère (témoin)", { ...T, skip }, async () => {
    const m = compteur();
    const p = generateCairo(m);
    const wrong = { ...p, files: { ...p.files, "src/lib.cairo": p.files["src/lib.cairo"]!.replace("pv_add_u8(self.petit.read(), n, 'ArithmeticOverflow')", "self.petit.read()") } };
    assert.notEqual(wrong.files["src/lib.cairo"], p.files["src/lib.cairo"]);
    const diffs = compare(await runOnVm(m, compteurScenario), runOnGeneratedCairo(m, wrong, compteurScenario).trace);
    assert.ok(diffs.length > 0);
    assert.ok(diffs.some((d) => d.what === "erreur" && d.reference === "ArithmeticOverflow"));
  });
});
