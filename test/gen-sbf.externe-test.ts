// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Solana natif (Rust, programme SBF sans Anchor). La chaîne d'outils est optionnelle :
//   PIVOT_SOLANA=1 (ou PIVOT_SBF_GEN=1, le drapeau de la matrice) [PIVOT_SBF_ARCH=v3] [PIVOT_SBF_GEN_TARGET=/dossier/target] node --test test/gen-sbf.test.ts
// Avec le drapeau : les projets générés sont compilés (`cargo check --offline`, jamais de réseau),
// le petit compteur est compilé en SBF (`cargo-build-sbf --offline`) et son scénario est rejoué sur
// le programme GÉNÉRÉ, dans LiteSVM (src/run-sbf-gen.ts) ; la trace doit être celle de la machine
// de référence, et trois essais d'intrusion sur le compte d'état doivent échouer. Sans drapeau, ces
// essais sont sautés, ils n'échouent pas.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateSbf, SBF_INIT } from "../src/gen-sbf.ts";
import { PIVOT_VERSION, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { runOnGeneratedSbf, sbfCheck, sbfToolchain, type SbfProbes } from "../src/run-sbf-gen.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { readCairo } from "../../18-cairo-reader/src/read-cairo.ts";
import { calc, vault } from "./corpus.ts";
import { atelier } from "./fixture-atelier.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256 } from "./fixture-int256.ts";
import { compteur, compteurScenario, fiches, soldes } from "./fixture-petit.ts";
import { wrapping } from "./fixture-wrap.ts";

const tools = process.env.PIVOT_SOLANA === "1" || process.env.PIVOT_SBF_GEN === "1";
const skip = tools ? false : "PIVOT_SOLANA=1 (ou PIVOT_SBF_GEN=1) pour compiler et jouer le programme généré";
const T = { timeout: 3_600_000, skip };
const target = process.env.PIVOT_SBF_GEN_TARGET ?? path.join(os.tmpdir(), "pivot-sbf-gen-target");
const here = (p: string) => new URL(p, import.meta.url).pathname;

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });

function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "state" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "pivot" }, types: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}
const one = (ep: Partial<Entrypoint> & { body: Stmt[] }): PivotModule =>
  mod({
    name: "essai",
    state: [
      { name: "total", layout: "value", value: u64 },
      { name: "petit", layout: "value", value: u8 },
      { name: "soldes", layout: "map", key: { k: "address" }, value: u64 },
    ],
    entrypoints: [{ name: "f", params: [], ...ep }],
  });
const cairo = (name: string): PivotModule => readCairo([{ path: `${name}.cairo`, text: fs.readFileSync(here(`../../18-cairo-reader/examples/${name}.cairo`), "utf8") }]).module;

describe("génération Solana natif (SBF)", () => {
  it("petit compteur : tout est traduit, chaque calcul dans SON type, chaque erreur a son code", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateSbf(m);
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked, p.stats.blockedNames], [12, 0, []]);
    const src = p.files["src/lib.rs"]!;
    for (const f of ["Cargo.toml", "src/lib.rs", "PORTING_NOTES.md"]) assert.ok(p.files[f], f);
    assert.match(p.files["Cargo.toml"]!, /solana-program = "=2\.3\.0"/);
    assert.match(p.files["Cargo.toml"]!, /overflow-checks = true/);
    assert.match(src, /solana_program::entrypoint!\(process_instruction\);/);
    // table des erreurs : fixes d'abord, puis celles du module dans leur ordre ; elle est écrite dans le fichier
    assert.deepEqual(p.errorCodes, { 1: "ArithmeticOverflow", 2: "DivisionByZero", 3: "NotPorted", 4: "OutOfGas", 100: "Zero", 101: "Ferme", 102: "TropGrand" });
    assert.match(src, /\/\/ {3}100 = Zero\n\/\/ {3}101 = Ferme\n\/\/ {3}102 = TropGrand/);
    assert.match(p.files["PORTING_NOTES.md"]!, /\| 102 \| `TropGrand` \|/);
    // un uint8 du pivot est un u8 : paramètre hors bornes refusé, 200 + 100 déborde
    assert.match(src, /let mut n: u8 = u8::try_from\(param_word\(args, 0\)\?\)\.map_err\(\|_\| ProgramError::InvalidInstructionData\)\?;/);
    assert.match(src, /let next: u8 = \(match \(u8::try_from\(read_word\(state, 16\)\?\)[^\n]+\.checked_add\(n\) \{ Some\(v\) => v, None => return Err\(ProgramError::Custom\(1\)\) \}\);/);
    assert.match(src, /if d == 0 \{ return Err\(ProgramError::Custom\(2\)\) \}/);
    assert.match(src, /if !\(\(n > 0u64\)\) \{ return Err\(ProgramError::Custom\(100\)\) \}/);
    assert.match(src, /if args\.len\(\) != 16 \{/);
    assert.match(src, /set_return_data\(&u64::from\(/);
    // disposition du compte d'état et convention d'appel, publiées
    assert.deepEqual(p.layout, { bytes: 32, fields: { total: { offset: 8, type: u64 }, petit: { offset: 16, type: u8 }, ferme: { offset: 24, type: { k: "bool" } } } });
    assert.deepEqual(p.entries.ajouter, { index: 0, state: true, writes: true });
    assert.deepEqual(p.entries.lire, { index: 7, state: true, writes: false });
    assert.deepEqual(p.entries.quotient, { index: 9, state: false, writes: false });
  });

  it("le compte d'état est vérifié : propriétaire, taille, adresse dérivée ; l'instruction 255 le crée", () => {
    const src = generateSbf(compteur()).files["src/lib.rs"]!;
    assert.match(src, /if state\.owner != program_id \{\n\s+return Err\(ProgramError::IllegalOwner\);/);
    assert.match(src, /if raw\.len\(\) != STATE_BYTES \{\n\s+return Err\(ProgramError::InvalidAccountData\);/);
    assert.match(src, /Pubkey::create_program_address\(&\[STATE_SEED, &\[bump\]\], program_id\)/);
    assert.match(src, /if expected != \*state\.key \{\n\s+return Err\(ProgramError::InvalidSeeds\);/);
    // chaque point d'entrée qui touche l'état passe par cette vérification, et seulement par elle
    assert.match(src, /0 => ep_ajouter\(state_account\(program_id, accounts\)\?, args\),/);
    assert.match(src, /9 => ep_quotient\(args\),/);
    assert.match(src, new RegExp(`${SBF_INIT} => init\\(program_id, accounts, args\\),`));
    assert.match(src, /return Err\(ProgramError::AccountAlreadyInitialized\);/);
    assert.doesNotMatch(src, /&accounts\[0\];\n\s+match/);
    // sans état traduit : ni compte d'état ni init
    const none = generateSbf(mod({ name: "calcul", state: [], entrypoints: [{ name: "double", view: true, returns: u64, params: [{ name: "a", type: u64 }], body: [{ k: "return", value: bin("*", v("a"), n(2)) }] }] }));
    assert.deepEqual(none.stats.blockedNames, []);
    assert.doesNotMatch(none.files["src/lib.rs"]!, /fn init|fn state_account/);
    assert.equal(none.layout.bytes, 0);
  });

  it("le séquestre, la table et les fiches sont entièrement bloqués, avec les raisons et le code NotPorted", () => {
    const p = generateSbf(escrow());
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked], [3, 3]);
    assert.deepEqual(p.stats.blockedNames, ["escrow_create", "escrow_finish", "escrow_cancel"]);
    assert.match(p.stats.reasons.escrow_create!.join(" "), /montant natif joint/);
    assert.match(p.stats.reasons.escrow_finish!.join(" "), /bytes32/);
    assert.match(p.stats.reasons.escrow_cancel!.join(" "), /exemple d'élément non traduit/);
    const src = p.files["src/lib.rs"]!;
    assert.equal(src.match(/Err\(ProgramError::Custom\(3\)\)/g)?.length, 3);
    assert.match(src, /NON TRADUIT/);
    assert.match(src, /etat escrow : enregistrement/);
    for (const m of [soldes(), fiches()]) {
      const g = generateSbf(m);
      assert.equal(g.stats.blocked, g.stats.entrypoints, m.name);
    }
    const t = generateSbf(cairo("balances"));
    assert.ok(t.stats.blockedNames.includes("add") && t.stats.blockedNames.includes("balance_of"));
    assert.match(t.stats.reasons.add!.join(" "), /table|adresse/);
  });

  it("ne jamais deviner : ce qui ne se traduit pas fidèlement bloque le point d'entrée", () => {
    const refused: [string, Partial<Entrypoint> & { body: Stmt[] }, RegExp][] = [
      ["largeurs mêlées à l'écriture", { params: [{ name: "a", type: u64 }], body: [{ k: "assign", target: st("petit"), value: bin("+", st("petit"), v("a")) }] }, /uint64 employé comme uint8/],
      ["littéral hors de son type", { body: [{ k: "assign", target: st("petit"), value: n(300) }] }, /littéral 300 hors des bornes de uint8/],
      ["entier signé", { params: [{ name: "a", type: { k: "int", bits: 64 } }], body: [] }, /int64/],
      ["uint128", { params: [{ name: "a", type: { k: "uint", bits: 128 } }], body: [] }, /uint128/],
      // l'appelant n'est pas écrit : un contrôle d'accès n'est jamais « traduit » en rien
      ["appelant", { body: [{ k: "require", cond: bin("==", { k: "caller" }, { k: "caller" }), error: "Non" }] }, /appelant|adresse/],
      ["table", { body: [{ k: "assign", target: { k: "mapGet", state: "soldes", key: { k: "caller" } }, value: n(1) }] }, /table/],
      ["transfert", { params: [{ name: "a", type: u64 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("a") }] }, /transfert/],
      ["montant joint", { payable: true, body: [] }, /montant natif joint/],
      ["heure", { body: [{ k: "assign", target: st("total"), value: { k: "now" } }] }, /heure du bloc/],
      ["chemin sans valeur", { returns: u64, body: [{ k: "if", cond: bin(">", st("total"), n(1)), then: [{ k: "return", value: st("total") }] }] }, /sans valeur de retour/],
      ["événement", { body: [{ k: "emit", event: "E", args: [] }] }, /événement/],
    ];
    for (const [name, ep, why] of refused) {
      const p = generateSbf(one(ep));
      assert.deepEqual(p.stats.blockedNames, ["f"], name);
      assert.match(p.stats.reasons.f!.join(" "), why, name);
      assert.match(p.files["src/lib.rs"]!, /\/\/ TODO\(port\): [^\n]+\n\s+Err\(ProgramError::Custom\(3\)\)/, name);
      // une erreur citée par un corps abandonné ne reste pas dans la table
      assert.deepEqual(Object.values(p.errorCodes), ["ArithmeticOverflow", "DivisionByZero", "NotPorted", "OutOfGas"], name);
    }
  });

  it("les exemples du lecteur Cairo : compteur et coffre entièrement traduits", () => {
    for (const name of ["counter", "vault"]) {
      const p = generateSbf(cairo(name));
      assert.deepEqual(p.stats.blockedNames, [], name);
      const src = p.files["src/lib.rs"]!;
      if (name === "counter") assert.match(src, /read_word\(state, 8\)\?/);
      if (name === "vault") {
        assert.match(src, /while /);
        assert.match(src, /if turns > 100000 \{ return Err\(ProgramError::Custom\(4\)\) \}/);
        assert.match(src, /const MAX: u64 = 10u64;/);
      }
    }
  });

  it("compilé pour de vrai : cargo check hors ligne de treize projets générés", T, () => {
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
      ["vide", mod({ name: "vide", state: [], entrypoints: [] })],
    ];
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sbf-gen-check-"));
    try {
      for (const [name, m] of cases) {
        const err = sbfCheck(generateSbf(m).files, path.join(work, name), path.join(target, "check"));
        assert.equal(err, undefined, `${name} ne compile pas :\n${err}`);
      }
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  });

  it("compilé en SBF et joué dans LiteSVM, petit compteur : réussites, noms d'erreur, valeurs renvoyées et lectures d'état de la machine de référence (soldes non prouvés) ; faux comptes d'état refusés", T, async (t) => {
    if (!sbfToolchain()) return t.skip("cargo-build-sbf absent de ~/.local/share/solana");
    const m = compteur();
    const reference = await runOnVm(m, compteurScenario);
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sbf-gen-run-"));
    try {
      const probes: SbfProbes = {};
      const chain = runOnGeneratedSbf(m, compteurScenario, { work, target, probes });
      assert.deepEqual(compare(reference, chain), []);
      const errors = reference.map((s) => s.error).filter(Boolean);
      for (const e of ["ArithmeticOverflow", "DivisionByZero", "Zero", "TropGrand", "Ferme"]) assert.ok(errors.includes(e), e);
      assert.ok(reference.some((s) => s.read !== undefined));
      // un compte d'état qui n'est pas celui du programme, ou pas à l'adresse dérivée, est refusé ; pas de seconde création
      assert.match(probes.foreignOwner ?? "", /IllegalOwner/);
      assert.match(probes.notDerived ?? "", /InvalidSeeds/);
      assert.match(probes.secondInit ?? "", /AccountAlreadyInitialized/);
      assert.equal(probes.unchanged, true);
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  });

  it("compilé en SBF et joué dans LiteSVM, séquestre : le point d'entrée bloqué répond NotPorted, comme la machine de référence", T, async (t) => {
    if (!sbfToolchain()) return t.skip("cargo-build-sbf absent de ~/.local/share/solana");
    const m = escrow();
    const sc: Scenario = { name: "bloqué", accounts: { alice: 0 }, steps: [{ call: "escrow_cancel", from: "alice" }] };
    const reference = await runOnVm(m, sc);
    assert.equal(reference[0]!.error, "NotPorted");
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sbf-gen-run-"));
    try {
      assert.deepEqual(compare(reference, runOnGeneratedSbf(m, sc, { work, target })), []);
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  });
});
