// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur CameLIGO (src/gen-tezos.ts). Les essais de structure tournent toujours. Avec
//   PIVOT_TEZOS=1 (ou PIVOT_LIGO=1, le nom que lit la matrice) node --test test/gen-tezos.test.ts
// le contrat généré est compilé par `ligo compile contract`, puis des scénarios sont rejoués sur le
// contrat GÉNÉRÉ par `ligo run test` (src/run-tezos-gen.ts) et leurs traces comparées à celles de
// la machine de référence. Les soldes et les événements ne sont pas comparés : ce générateur
// n'écrit ni transfert ni événement (voir l'en-tête du banc).
import assert from "node:assert/strict";
import fs from "node:fs";
import { describe, it } from "node:test";
import { generateTezos } from "../src/gen-tezos.ts";
import { PIVOT_VERSION, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { ligoBin, ligoCompile, runOnGeneratedTezos } from "../src/run-tezos-gen.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { readCairo } from "../../18-cairo-reader/src/read-cairo.ts";
import { calc, notebook, registry, vault } from "./corpus.ts";
import { atelier } from "./fixture-atelier.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256 } from "./fixture-int256.ts";
import { compteur, compteurScenario, fiches, soldes, soldesScenario } from "./fixture-petit.ts";
import { wrapping } from "./fixture-wrap.ts";

const ligo = (process.env.PIVOT_TEZOS === "1" || process.env.PIVOT_LIGO === "1") && fs.existsSync(ligoBin());
const skip = ligo ? false : "PIVOT_TEZOS=1 (ou PIVOT_LIGO=1) et LIGO pour compiler et rejouer";
const T = { timeout: 1_800_000 };

const here = (p: string) => new URL(p, import.meta.url).pathname;
const example = (name: string): PivotModule => readCairo([{ path: `${name}.cairo`, text: fs.readFileSync(here(`../../18-cairo-reader/examples/${name}.cairo`), "utf8") }]).module;
const u = (bits: number): Type => ({ k: "uint", bits });
const i = (bits: number): Type => ({ k: "int", bits });
const bool: Type = { k: "bool" };
const v = (name: string): Expr => ({ k: "var", name });
const lit = (value: number | string, type: Type = u(64)): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const set = (target: Expr, value: Expr): Stmt => ({ k: "assign", target, value });

function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "state" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "pivot" }, types: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}
const one = (name: string, body: Stmt[], more: Partial<Entrypoint> = {}): PivotModule =>
  mod({ name: "essai", state: [{ name: "n", layout: "value", value: u(64) }, { name: "s", layout: "value", value: i(64) }], entrypoints: [{ name, params: [{ name: "a", type: u(64) }, { name: "b", type: u(8) }], body, ...more }] });
const src = (m: PivotModule): string => {
  const p = generateTezos(m);
  return p.files[`${p.moduleName}.mligo`]!;
};

const MIN64 = (-(1n << 63n)).toString();

/** Entiers signés : division tronquée vers zéro, bornes, négation, affectation composée sur 8 bits. */
function signes(): PivotModule {
  return mod({
    name: "signes",
    state: [{ name: "s", layout: "value", value: i(64) }, { name: "p", layout: "value", value: i(8) }],
    entrypoints: [
      { name: "poser", params: [{ name: "x", type: i(64) }], body: [set(st("s"), v("x"))] },
      { name: "ajouter", params: [{ name: "x", type: i(64) }], body: [set(st("s"), bin("+", st("s"), v("x")))] },
      { name: "oppose", params: [], body: [set(st("s"), { k: "un", op: "-", e: st("s") })] },
      { name: "petit", params: [{ name: "x", type: i(8) }], body: [{ k: "assign", target: st("p"), op: "+", value: v("x") }] },
      { name: "diviser", view: true, params: [{ name: "a", type: i(64) }, { name: "b", type: i(64) }], returns: i(64), body: [{ k: "return", value: bin("/", v("a"), v("b")) }] },
      { name: "reste", view: true, params: [{ name: "a", type: i(64) }, { name: "b", type: i(64) }], returns: i(64), body: [{ k: "return", value: bin("%", v("a"), v("b")) }] },
      { name: "lire", view: true, params: [], returns: i(64), body: [{ k: "return", value: st("s") }] },
      { name: "lire_petit", view: true, params: [], returns: i(8), body: [{ k: "return", value: st("p") }] },
    ],
  });
}
const signesScenario: Scenario = {
  name: "entiers signés",
  accounts: { alice: 0 },
  steps: [
    { call: "diviser", from: "alice", args: { a: -7, b: 2 } },
    { call: "reste", from: "alice", args: { a: -7, b: 2 } },
    { call: "diviser", from: "alice", args: { a: 7, b: -2 } },
    { call: "reste", from: "alice", args: { a: 7, b: -2 } },
    { call: "diviser", from: "alice", args: { a: -7, b: -2 } },
    { call: "reste", from: "alice", args: { a: -7, b: -2 } },
    { call: "diviser", from: "alice", args: { a: 1, b: 0 } },
    { call: "reste", from: "alice", args: { a: 1, b: 0 } },
    { call: "diviser", from: "alice", args: { a: MIN64, b: -1 } },
    { call: "poser", from: "alice", args: { x: -5 } },
    { call: "oppose", from: "alice" },
    { call: "lire", from: "alice" },
    { call: "poser", from: "alice", args: { x: MIN64 } },
    { call: "oppose", from: "alice" },
    { call: "ajouter", from: "alice", args: { x: -1 } },
    { call: "ajouter", from: "alice", args: { x: 1 } },
    { call: "lire", from: "alice" },
    { call: "petit", from: "alice", args: { x: 100 } },
    { call: "petit", from: "alice", args: { x: 100 } },
    { call: "petit", from: "alice", args: { x: -128 } },
    { call: "petit", from: "alice", args: { x: -100 } },
    { call: "petit", from: "alice", args: { x: -1 } },
    { call: "lire_petit", from: "alice" },
    { read: "s" },
    { read: "p" },
  ],
};

/** Boucle qui change deux variables, branches qui se rejoignent, retours dans des branches, && et || qui s'arrêtent tôt. */
function boucles(): PivotModule {
  return mod({
    name: "boucles",
    state: [{ name: "total", layout: "value", value: u(64) }],
    errors: [{ name: "Trop" }],
    entrypoints: [
      {
        name: "somme",
        params: [{ name: "n", type: u(64) }],
        body: [
          { k: "require", cond: bin("<=", v("n"), lit(50)), error: "Trop" },
          { k: "let", name: "i", init: lit(0) },
          { k: "let", name: "acc", init: lit(0) },
          {
            k: "while",
            cond: bin("<", v("i"), v("n")),
            body: [set(v("i"), bin("+", v("i"), lit(1))), { k: "if", cond: bin("==", bin("%", v("i"), lit(2)), lit(0)), then: [set(v("acc"), bin("+", v("acc"), v("i")))], else: [{ k: "let", name: "i", init: lit(1) }, { k: "assign", target: v("acc"), op: "+", value: v("i") }] }],
          },
          set(st("total"), bin("+", v("acc"), v("i"))),
        ],
      },
      {
        name: "chercher",
        view: true,
        params: [{ name: "n", type: u(64) }],
        returns: u(64),
        body: [
          { k: "if", cond: bin(">", v("n"), lit(10)), then: [{ k: "return", value: lit(10) }] },
          { k: "let", name: "d", init: bin("*", v("n"), lit(2)) },
          { k: "if", cond: bin("==", v("n"), lit(3)), then: [{ k: "return", value: lit(33) }], else: [{ k: "if", cond: bin("==", v("n"), lit(4)), then: [set(v("d"), lit(44))] }] },
          { k: "return", value: v("d") },
        ],
      },
      { name: "et", view: true, params: [{ name: "a", type: u(64) }, { name: "b", type: u(64) }], returns: bool, body: [{ k: "return", value: bin("&&", bin("!=", v("b"), lit(0)), bin(">", bin("/", v("a"), v("b")), lit(1))) }] },
      { name: "ou", view: true, params: [{ name: "a", type: u(64) }, { name: "b", type: u(64) }], returns: bool, body: [{ k: "return", value: bin("||", bin("==", v("b"), lit(0)), bin(">", bin("/", v("a"), v("b")), lit(1))) }] },
      { name: "lire", view: true, params: [], returns: u(64), body: [{ k: "return", value: st("total") }] },
    ],
  });
}
const bouclesScenario: Scenario = {
  name: "boucles et branches",
  accounts: { alice: 0 },
  steps: [
    { call: "somme", from: "alice", args: { n: 0 } },
    { call: "lire", from: "alice" },
    { call: "somme", from: "alice", args: { n: 7 } },
    { call: "lire", from: "alice" },
    { call: "somme", from: "alice", args: { n: 51 } },
    { read: "total" },
    ...[0, 3, 4, 5, 10, 11].map((n) => ({ call: "chercher", from: "alice", args: { n } })),
    ...[[9, 0], [9, 3], [3, 3]].flatMap(([a, b]) => [{ call: "et", from: "alice", args: { a: a!, b: b! } }, { call: "ou", from: "alice", args: { a: a!, b: b! } }]),
  ],
};

describe("générateur CameLIGO : ce qui est écrit", () => {
  it("le séquestre est entièrement bloqué, chaque point d'entrée avec sa raison", () => {
    const p = generateTezos(escrow());
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked, p.stats.translatedNames], [3, 3, []]);
    assert.match(p.stats.reasons.escrow_create![0]!, /montant natif joint/);
    assert.match(p.stats.reasons.escrow_finish![0]!, /paramètre escrow_key : type bytes32/);
    assert.match(p.stats.reasons.escrow_cancel![0]!, /exemple d'élément non traduit/);
    assert.equal((p.files["native_escrow.mligo"]!.match(/\(failwith "NotPorted" : operation list \* storage\)/g) ?? []).length, 3);
    assert.match(p.files["PORTING_NOTES.md"]!, /écrits : 0, bloqués : 3/);
  });

  it("chaque calcul est borné à la largeur du type pivot, sous le nom d'erreur du pivot", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateTezos(m);
    assert.deepEqual(p.stats.blockedNames, []);
    const s = p.files["compteur.mligo"]!;
    // un nat n'a pas de plafond : la borne est celle du type pivot, 8 bits ici, 64 là
    assert.match(s, /let st = \{ st with petit = \(pv_nat \(int \(st\.petit \+ n\)\) 8n "ArithmeticOverflow"\) \} in/);
    assert.match(s, /let st = \{ st with total = pv_nat \(st\.total - n\) 64n "ArithmeticOverflow" \} in/);
    assert.match(s, /let pv_div_nat \(a : nat\) \(b : nat\) : nat =\n  if b = 0n then \(failwith "DivisionByZero" : nat\) else a \/ b/);
    assert.match(s, /let \(\) = if \(n > 0n\) then \(\) else failwith "Zero" in/);
    assert.match(s, /\(failwith "TropGrand" : storage\)/);
    // un point d'entrée Tezos accepte des tez par défaut : le pivot non
    assert.equal((s.match(/if Tezos\.get_amount \(\) > 0mutez then failwith "NotPayable"/g) ?? []).length, 7);
    // le `return` au milieu : la suite n'existe que dans l'autre branche
    assert.match(s, /let ajouter_sauf_zero \(n : nat\) \(st : storage\) : operation list \* storage =\n.*\nif \(n = 0n\) then \(\n\(\(\[\] : operation list\), st\)\n\) else \(\nlet st = \{ st with total = /);
    assert.match(s, /let initial_storage : storage = \{\n  total = 0n ;\n  petit = 0n ;\n  ferme = false\n\}/);
    assert.deepEqual(p.errors, { ArithmeticOverflow: "ArithmeticOverflow", DivisionByZero: "DivisionByZero", NotPayable: "NotPayable", NotPorted: "NotPorted", Zero: "Zero", Ferme: "Ferme", TropGrand: "TropGrand" });
    assert.deepEqual(p.entries.quotient, { fn: "quotient", view: true, params: [u(64), u(64)], returns: u(64) });
  });

  it("une table : l'affectation composée relit la ligne avant de l'écrire", () => {
    const p = generateTezos(soldes());
    assert.deepEqual(p.stats.blockedNames, []);
    const s = p.files["soldes.mligo"]!;
    assert.match(s, /soldes : \(address, nat\) big_map/);
    assert.match(s, /Big_map\.update \(\(Tezos\.get_sender \(\)\)\) \(Some \(pv_nat \(int \(\(match Big_map\.find_opt \(\(Tezos\.get_sender \(\)\)\) st\.soldes with Some pv_v -> pv_v \| None -> 0n\) \+ n\)\) 64n "ArithmeticOverflow"\)\) st\.soldes/);
  });

  it("une variable du pivot nommée v, st ou comme une constante n'est pas masquée", () => {
    const m = mod({
      name: "ombre",
      consts: [{ name: "PLAFOND", type: u(64), value: lit(9) }],
      state: [{ name: "total", layout: "value", value: u(64) }, { name: "dernier", layout: "value", value: u(64) }],
      entrypoints: [{ name: "noter", params: [{ name: "v", type: u(64) }, { name: "st", type: u(64) }], body: [set(st("total"), bin("+", st("total"), v("v"))), set(st("dernier"), bin("+", v("v"), v("st"))), set(st("total"), { k: "const", name: "PLAFOND" })] }],
    });
    const s = src(m);
    assert.match(s, /let v_PLAFOND : nat = 9n/);
    assert.match(s, /let \(v, st_\) = pv_p in/);
    assert.match(s, /dernier = \(pv_nat \(int \(v \+ st_\)\) 64n "ArithmeticOverflow"\)/);
    assert.doesNotMatch(s, /let v = /);
  });

  it("un grand nombre est écrit en tranches : le compilateur LIGO plante sur une constante de plus de 62 bits", () => {
    const s = src(one("f", [set(st("n"), lit(((1n << 64n) - 1n).toString()))]));
    assert.match(s, /n = \(1152921504606846975n \+ \(15n lsl 60n\)\)/);
    assert.match(src(one("f", [set(st("s"), lit(MIN64, i(64)))])), /s = \(0 - int \(\(8n lsl 60n\)\)\)/);
  });

  it("une erreur dont le nom ne s'écrit pas tel quel est codée, et la table le dit", () => {
    const p = generateTezos(one("f", [{ k: "require", cond: bin(">", v("a"), lit(1)), error: 'Pas "assez"' }]));
    assert.match(p.files["essai.mligo"]!, /failwith "E1" in/);
    assert.equal(p.errors.E1, 'Pas "assez"');
    assert.match(p.files["PORTING_NOTES.md"]!, /`E1` : Pas "assez"/);
  });

  it("les exemples du lecteur Cairo reviennent en CameLIGO, sans rien de bloqué", () => {
    for (const name of ["counter", "vault", "balances"]) {
      const p = generateTezos(example(name));
      assert.deepEqual(p.stats.blockedNames, [], name);
      const s = p.files[`${p.moduleName}.mligo`]!;
      if (name === "counter") assert.match(s, /\[@view\]\nlet value_of/);
      if (name === "vault") {
        assert.match(s, /let rec loop_1 \(pv_acc : storage\) : storage =/);
        assert.match(s, /failwith "plafond"/);
        assert.match(s, /let v_MAX : nat = 10n|let max : nat = 10n/);
      }
      if (name === "balances") assert.match(s, /big_map/);
    }
  });
});

describe("générateur CameLIGO : ce qui est refusé plutôt que deviné", () => {
  const refused: { name: string; m: PivotModule; why: RegExp }[] = [
    { name: "entiers signés et non signés mêlés", m: one("f", [set(st("s"), v("a"))]), why: /valeur uint64 là où il faut int64/ },
    { name: "littéral négatif pour un entier non signé", m: one("f", [set(st("n"), lit(-1, i(64)))]), why: /littéral -1 négatif/ },
    { name: "conversion", m: one("f", [set(st("n"), { k: "cast", to: u(64), e: v("b") })]), why: /conversion d'entier/ },
    { name: "puissance", m: one("f", [set(st("n"), bin("**", v("a"), lit(2)))]), why: /opérateur \*\*/ },
    { name: "opération sur les bits", m: one("f", [set(st("n"), bin("&", v("a"), lit(2)))]), why: /opérateur &/ },
    { name: "largeur refusée", m: mod({ name: "essai", state: [], entrypoints: [{ name: "f", params: [{ name: "a", type: u(12) }], body: [] }] }), why: /paramètre a : uint12/ },
    { name: "fonction qui écrit et renvoie une valeur", m: one("f", [set(st("n"), v("a")), { k: "return", value: st("n") }], { returns: u(64) }), why: /Tezos ne renvoie que par une vue/ },
    { name: "vue qui écrit", m: one("f", [set(st("n"), v("a")), { k: "return", value: st("n") }], { view: true, returns: u(64) }), why: /une vue Tezos ne modifie pas le stockage/ },
    { name: "vue dont un chemin ne renvoie rien", m: one("f", [{ k: "if", cond: bin(">", v("a"), lit(3)), then: [{ k: "return", value: v("a") }] }], { view: true, returns: u(64) }), why: /chemin sans valeur de retour/ },
    { name: "retour au milieu d'une boucle", m: one("f", [{ k: "while", cond: bin(">", v("a"), lit(3)), body: [{ k: "return" }] }]), why: /retour au milieu d'une boucle/ },
    { name: "événement", m: one("f", [{ k: "emit", event: "E", args: [] }]), why: /événement/ },
    { name: "transfert", m: one("f", [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("a") }]), why: /transfert/ },
    { name: "montant joint", m: one("f", [], { payable: true }), why: /montant natif joint/ },
    { name: "heure", m: one("f", [set(st("n"), { k: "now" })]), why: /heure du bloc/ },
    { name: "nom trop long pour un point d'entrée Tezos", m: one("un_nom_de_point_d_entree_vraiment_trop_long", []), why: /31 caractères/ },
    { name: "enregistrement", m: fiches(), why: /enregistrement|field/ },
  ];
  for (const r of refused)
    it(r.name, () => {
      const p = generateTezos(r.m);
      assert.equal(p.stats.translatedNames.length, 0, r.name);
      assert.equal(p.stats.blocked, r.m.entrypoints.length);
      for (const ep of r.m.entrypoints) assert.match(p.stats.reasons[ep.name]![0]!, r.why);
      const s = p.files[`${p.moduleName}.mligo`]!;
      assert.equal((s.match(/\(failwith "NotPorted" : /g) ?? []).length, r.m.entrypoints.length);
      // un point d'entrée abandonné ne laisse ni fonction de calcul ni code d'erreur derrière lui
      assert.doesNotMatch(s, /let pv_(nat|int|div|mod)/);
      assert.deepEqual(Object.keys(p.errors), ["ArithmeticOverflow", "DivisionByZero", "NotPayable", "NotPorted"]);
    });

  it("aucun module ne fait planter le générateur, même avec des types qu'il n'écrit pas", () => {
    for (const m of [calc(), notebook(), vault(), registry(), atelier(), signed256(), wrapping()]) {
      const p = generateTezos(m);
      assert.equal(p.stats.translatedNames.length + p.stats.blocked, m.entrypoints.length, m.name);
      for (const n of p.stats.blockedNames) assert.ok(p.stats.reasons[n]?.[0], `${m.name}.${n}`);
    }
  });
});

describe("générateur CameLIGO : compilé par LIGO, joué contre la machine de référence", () => {
  it("ligo compile contract accepte ce qui est produit, bloqué ou non", { ...T, skip }, () => {
    const mods: [string, PivotModule][] = [
      ["compteur", compteur()], ["soldes", soldes()], ["fiches", fiches()], ["signes", signes()], ["boucles", boucles()], ["séquestre", escrow()],
      ["calculs", calc()], ["textes", notebook()], ["jetons", vault()], ["formes", registry()],
      ["atelier", atelier()], ["int256", signed256()], ["repli", wrapping()],
      ...["counter", "vault", "balances"].map((n): [string, PivotModule] => [`lecteur Cairo ${n}`, example(n)]),
    ];
    for (const [name, m] of mods) {
      const p = generateTezos(m);
      const r = ligoCompile(p.files);
      assert.ok(r.ok, `${name} :\n${r.log}\n---\n${p.files[`${p.moduleName}.mligo`]}`);
    }
  });

  it("ligo refuse bien un CameLIGO faux (le banc ne dit pas oui à tout)", { ...T, skip }, () => {
    const p = generateTezos(compteur());
    const r = ligoCompile({ ...p.files, "compteur.mligo": p.files["compteur.mligo"]!.replace("let lire (() : unit) (st : storage) : nat =", "let lire (() : unit) (st : storage) : int =") });
    assert.match(r.log, /lire/);
    assert.equal(r.ok, false);
  });

  const cases: [string, PivotModule, Scenario, string[]][] = [
    ["petit compteur", compteur(), compteurScenario, ["ArithmeticOverflow", "DivisionByZero", "Zero", "Ferme", "TropGrand"]],
    ["petite table", soldes(), soldesScenario, ["ArithmeticOverflow", "ASoiMeme", "Insuffisant"]],
    ["entiers signés", signes(), signesScenario, ["ArithmeticOverflow", "DivisionByZero"]],
    ["boucles et branches", boucles(), bouclesScenario, ["Trop"]],
  ];
  for (const [title, m, sc, errors] of cases)
    it(`${title} : même trace que la machine de référence (réussite, erreur, valeur renvoyée, lecture d'état)`, { ...T, skip }, async () => {
      assert.deepEqual(validate(m), []);
      const p = generateTezos(m);
      assert.deepEqual(p.stats.blockedNames, []);
      const reference = await runOnVm(m, sc);
      const run = runOnGeneratedTezos(m, p, sc);
      assert.equal(run.trace.length, sc.steps.length);
      assert.deepEqual(compare(reference, run.trace), []);
      const seen = new Set(run.trace.map((t) => t.error).filter(Boolean));
      for (const e of errors) assert.ok(seen.has(e), e);
      // seules les vues qui lisent l'appelant passent par l'interpréteur LIGO plutôt que par le Michelson compilé
      assert.deepEqual(run.interpreted, m.name === "soldes" ? [3, 4] : []);
    });

  it("un montant joint est refusé (NotPayable), au-delà du solde c'est InsufficientBalance", { ...T, skip }, async () => {
    const m = compteur();
    const sc: Scenario = { name: "montant joint", accounts: { alice: 5 }, steps: [{ call: "ajouter", from: "alice", args: { n: 1 }, value: 3 }, { call: "ajouter", from: "alice", args: { n: 1 }, value: 9 }, { call: "ajouter", from: "alice", args: { n: 1 } }, { call: "lire", from: "alice" }] };
    const reference = await runOnVm(m, sc);
    assert.deepEqual(reference.map((t) => t.error ?? t.returned ?? "ok"), ["NotPayable", "InsufficientBalance", "ok", "1"]);
    assert.deepEqual(compare(reference, runOnGeneratedTezos(m, generateTezos(m), sc).trace), []);
  });

  it("un point d'entrée bloqué échoue avec NotPorted sur la chaîne", { ...T, skip }, () => {
    const m = fiches();
    const p = generateTezos(m);
    assert.equal(p.stats.blocked, m.entrypoints.length);
    const run = runOnGeneratedTezos(m, p, { name: "bloqué", accounts: { alice: 0 }, steps: [{ call: "ouvrir", from: "alice", args: { points: 1 } }, { call: "points_de", from: "alice", args: { qui: "@alice" } }] });
    assert.deepEqual(run.trace.map((t) => t.error), ["NotPorted", "NotPorted"]);
  });

  it("le rejeu voit un écart quand le contrat diffère (témoin)", { ...T, skip }, async () => {
    const m = compteur();
    const p = generateTezos(m);
    const wrong = { ...p, files: { ...p.files, "compteur.mligo": p.files["compteur.mligo"]!.replace("petit = (pv_nat (int (st.petit + n)) 8n", "petit = (pv_nat (int (st.petit + n)) 64n") } };
    assert.notEqual(wrong.files["compteur.mligo"], p.files["compteur.mligo"]);
    const diffs = compare(await runOnVm(m, compteurScenario), runOnGeneratedTezos(m, wrong, compteurScenario).trace);
    assert.ok(diffs.some((d) => d.what === "erreur" && d.reference === "ArithmeticOverflow"));
  });
});
