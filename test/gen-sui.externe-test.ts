// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Sui (Move 2024). La structure du code produit est vérifiée à chaque fois ; l'outil
// réel n'est lancé que sur demande :
//   PIVOT_SUI=1 node --test test/gen-sui.test.ts
// Avec PIVOT_SUI=1, le Move produit est compilé par `sui move build` sur un ensemble de modules, puis des
// scénarios sont REJOUÉS sur ce Move par `sui move test` et comparés à la machine de référence
// (src/aptos-sui-replay.ts : réussite, nom de l'erreur, valeur renvoyée, lectures d'état ; ni soldes ni
// événements, que le générateur n'écrit pas). Hors ligne : sans l'outil ou son cadre en cache
// (PIVOT_SUI_BIN, PIVOT_SUI_HOME), ces essais sont sautés, jamais remplacés par un téléchargement.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateSui } from "../src/gen-sui.ts";
import { replayOnGeneratedSui, suiMove, suiTool, writeMoveProject, type MoveReplay } from "../src/aptos-sui-replay.ts";
import type { PivotModule } from "../src/ir.ts";
import { validate } from "../src/validate.ts";
import { readMove } from "../../16-aptos-reader/src/read-move.ts";
import { readSui } from "../../17-sui-reader/src/read-sui.ts";
import { REFUSED, suiCounterScenario, suiVaultScenario } from "./aptos-sui-cases.ts";
import { calc, notebook, vault } from "./corpus.ts";
import { ordered } from "./fixture-calls.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256 } from "./fixture-int256.ts";
import { compteur, compteurScenario, fiches, fichesScenario, soldes, soldesScenario } from "./fixture-petit.ts";
import { wrapping } from "./fixture-wrap.ts";

const tool = suiTool();
const skip = process.env.PIVOT_SUI !== "1" ? "PIVOT_SUI=1 pour lancer `sui`" : !tool.ready ? tool.why! : false;
const T = { timeout: 1_800_000, skip };

const example = (reader: string, name: string): string => fs.readFileSync(new URL(`../../${reader}/examples/${name}.move`, import.meta.url), "utf8");
const aptosExample = (name: string): PivotModule => readMove([{ path: `${name}.move`, text: example("16-aptos-reader", name) }]).module;
const suiExample = (name: string): PivotModule => readSui([{ path: `${name}.move`, text: example("17-sui-reader", name) }]).module;
const source = (m: PivotModule): string => {
  const p = generateSui(m);
  return p.files[`sources/${p.moduleName}.move`]!;
};
const identical = (r: MoveReplay, steps: number): void => {
  assert.deepEqual(r.unplayed, [], "étapes non jouées");
  assert.deepEqual(r.differences, [], r.output.slice(-3000));
  assert.equal(r.trace.length, steps);
};

describe("générateur Sui : ce qui est écrit", () => {
  it("le séquestre natif est entièrement bloqué, avec une raison par point d'entrée", () => {
    const p = generateSui(escrow());
    assert.deepEqual(p.stats.blockedNames, ["escrow_create", "escrow_finish", "escrow_cancel"]);
    assert.deepEqual(p.stats.translatedNames, []);
    assert.match(p.stats.reasons.escrow_create![0]!, /montant natif joint/);
    assert.match(p.stats.reasons.escrow_finish![0]!, /type bytes32 : pas encore écrit en Move/);
    assert.match(p.stats.reasons.escrow_cancel![0]!, /exemple d'élément non traduit/);
    const src = p.files["sources/native_escrow.move"]!;
    assert.equal(src.match(/abort E_NOT_PORTED/g)?.length, 3);
    // aucun point d'entrée traduit ne se sert de l'état : pas d'objet partagé inutile
    assert.doesNotMatch(src, /struct Registry/);
  });

  it("enregistrements : une table dans l'objet partagé ; créé deux fois, lu absent, supprimé absent", () => {
    const m = fiches();
    assert.deepEqual(validate(m), []);
    const p = generateSui(m);
    assert.deepEqual(p.stats.blockedNames, []);
    const src = p.files["sources/fiches.move"]!;
    assert.match(src, /public struct Fiche has store, drop \{\n\s+points: u64,\n\s+niveau: u8,\n\s+actif: bool,/);
    assert.match(src, /public struct Registry has key \{\n\s+id: UID,\n\s+fiche: Table<address, Fiche>,/);
    assert.match(src, /fun init\(ctx: &mut TxContext\) \{\n\s+transfer::share_object\(Registry \{ id: object::new\(ctx\), fiche: table::new\(ctx\) \}\);/);
    // créé deux fois : l'erreur du `create` (l'ancien modèle « un objet par appel » le laissait passer)
    assert.match(src, /assert!\(!table::contains\(&reg\.fiche, tx_context::sender\(ctx\)\), E_DEJA_OUVERTE\);\n\s+table::add\(&mut reg\.fiche, tx_context::sender\(ctx\), Fiche \{ points: points, niveau: 0u8, actif: true \}\);/);
    assert.match(src, /fun pv_rec_fiche\(reg: &Registry, k: address\): &Fiche \{\n\s+assert!\(table::contains\(&reg\.fiche, k\), E_RECORD_MISSING\);/);
    assert.match(src, /if \(table::contains\(&reg\.fiche, tx_context::sender\(ctx\)\)\) \{\n\s+table::remove\(&mut reg\.fiche, tx_context::sender\(ctx\)\);/);
    // l'enregistrement d'un tiers se lit, son existence se teste
    assert.match(src, /public fun points_de\(reg: &Registry, qui: address\): u64 \{/);
    assert.match(src, /public fun ouverte\(reg: &Registry, qui: address\): bool \{\n\s+return table::contains\(&reg\.fiche, qui\)/);
    // plus d'objet possédé qu'on peut céder
    assert.doesNotMatch(src, /public_transfer|has key, store/);
    assert.deepEqual(p.abi.gagner, { fn: "gagner", blocked: false, signer: false, reg: "mut", ctx: true });
    assert.deepEqual(p.abi.points_de, { fn: "points_de", blocked: false, signer: false, reg: "ref", ctx: false });
  });

  it("un code d'abandon par nom d'erreur, table rendue à l'appelant", () => {
    const p = generateSui(fiches());
    assert.deepEqual(p.errorCodes, { DejaOuverte: 31, Inactive: 32, NotPorted: 999, RecordMissing: 903, ArithmeticOverflow: 901 });
    const src = p.files["sources/fiches.move"]!;
    for (const [name, code] of [["E_DEJA_OUVERTE", 31], ["E_INACTIVE", 32], ["E_RECORD_MISSING", 903], ["E_ARITHMETIC_OVERFLOW", 901], ["E_NOT_PORTED", 999]]) assert.match(src, new RegExp(`const ${name}: u64 = ${code};`));
  });

  it("un calcul déborde à la largeur du type pivot ; une affectation composée lit la cible", () => {
    const src = source(fiches());
    assert.match(src, /fun pv_add_u8\(a: u8, b: u8, code: u64\): u8 \{\n\s+assert!\(a <= 255u8 - b, code\);/);
    // `points += n` : l'ancien générateur écrivait `points = n`
    assert.match(src, /let t__1: u64 = n;\n\s+let t__2: u64 = pv_add_u64\(pv_rec_fiche\(reg, tx_context::sender\(ctx\)\)\.points, t__1, E_ARITHMETIC_OVERFLOW\);\n\s+pv_rec_fiche_mut\(reg, tx_context::sender\(ctx\)\)\.points = t__2;/);
    const c = source(compteur());
    assert.match(c, /let t__2: u64 = pv_sub_u64\(reg\.total, t__1, E_ARITHMETIC_OVERFLOW\);\n\s+reg\.total = t__2;/);
    assert.match(c, /fun pv_div_u64\(a: u64, b: u64, _code: u64\): u64 \{\n\s+assert!\(b != 0u64, E_DIVISION_BY_ZERO\);/);
    assert.match(c, /reg\.total = pv_mul_u64\(reg\.total, 2u64, E_ARITHMETIC_OVERFLOW\);/);
  });

  it("variables et tables dans Registry ; `return` au milieu du corps ; variable réaffectée = `let mut`", () => {
    const c = source(compteur());
    assert.match(c, /public struct Registry has key \{\n\s+id: UID,\n\s+total: u64,\n\s+petit: u8,\n\s+ferme: bool,\n\}/);
    assert.match(c, /public fun ajouter_sauf_zero\(reg: &mut Registry, n: u64\) \{\n\s+if \(\(n == 0u64\)\) \{\n\s+return\n\s+\};/);
    assert.match(c, /public fun lire\(reg: &Registry\): u64 \{\n\s+return reg\.total\n/);
    const s = source(soldes());
    assert.match(s, /use sui::table::\{Self, Table\};/);
    assert.match(s, /soldes: Table<address, u64>,/);
    assert.match(s, /fun pv_map_get_soldes\(reg: &Registry, k: address\): u64 \{\n\s+if \(table::contains\(&reg\.soldes, k\)\) \*table::borrow\(&reg\.soldes, k\) else 0u64/);
    const u64 = { k: "uint", bits: 64 } as const;
    const loop = source({ ...compteur(), entrypoints: [{ name: "somme", params: [{ name: "n", type: u64 }], returns: u64, view: true, body: [{ k: "let", name: "s", type: u64, init: { k: "lit", type: u64, value: "0" } }, { k: "while", cond: { k: "bin", op: ">", l: { k: "var", name: "n" }, r: { k: "lit", type: u64, value: "0" } }, body: [{ k: "assign", target: { k: "var", name: "s" }, op: "+", value: { k: "var", name: "n" } }, { k: "assign", target: { k: "var", name: "n" }, op: "-", value: { k: "lit", type: u64, value: "1" } }] }, { k: "return", value: { k: "var", name: "s" } }] }] });
    assert.match(loop, /public fun somme\(mut n: u64\): u64 \{\n\s+let mut s: u64 = 0u64;\n\s+while \(\(n > 0u64\)\) \{/);
  });

  it("ne jamais deviner : ce qui ne s'écrit pas bloque le point d'entrée, avec la raison", () => {
    for (const x of REFUSED.filter((r) => r.only !== "aptos")) {
      const p = generateSui(x.m);
      assert.deepEqual(p.stats.blockedNames, ["f"], x.title);
      assert.match(p.stats.reasons.f![0]!, x.why, x.title);
      assert.match(p.files[`sources/${p.moduleName}.move`]!, /\/\/ TODO\(port\): .+\npublic fun f\(\) \{\n\s+abort E_NOT_PORTED\n/, x.title);
    }
  });

  it("les exemples des lecteurs Move : entièrement traduits", () => {
    for (const m of [aptosExample("counter"), aptosExample("vault"), suiExample("counter"), suiExample("vault")]) assert.deepEqual(generateSui(m).stats.blockedNames, [], m.name);
    assert.match(source(suiExample("vault")), /assert!\(\(next <= MAX\), E_ERR_1\);/);
  });
});

describe("générateur Sui : le Move produit est compilé par `sui move build`", () => {
  const cases: [string, () => PivotModule][] = [
    ["fiches", fiches], ["compteur", compteur], ["soldes", soldes], ["séquestre", escrow],
    ["lecteur Aptos counter", () => aptosExample("counter")], ["lecteur Aptos vault", () => aptosExample("vault")],
    ["lecteur Sui counter", () => suiExample("counter")], ["lecteur Sui vault", () => suiExample("vault")],
    ["corpus calculs", calc], ["corpus textes", notebook], ["corpus jetons", vault], ["appels ordonnés", ordered], ["int256", signed256], ["repli", wrapping],
    ...REFUSED.filter((r) => r.only !== "aptos").map((r): [string, () => PivotModule] => [`refusé : ${r.title}`, () => r.m]),
  ];
  it(`${cases.length} modules : tout ce qui est produit compile, bloqué ou non`, T, () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sui-gen-"));
    try {
      let done = 0;
      cases.forEach(([title, build], i) => {
        const p = generateSui(build(), { test: true });
        const dir = path.join(root, String(i));
        writeMoveProject(dir, p.files);
        const r = suiMove("build", dir);
        assert.ok(r.ok, `${title}\n${r.output.slice(-3000)}\n---\n${p.files[`sources/${p.moduleName}.move`]}`);
        done++;
      });
      assert.equal(done, cases.length);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("générateur Sui : le Move produit rejoué contre la machine de référence (`sui move test`)", () => {
  it("fiches : 20 étapes identiques (créée deux fois, lue absente, uint8 qui déborde, supprimée absente)", T, async () => identical(await replayOnGeneratedSui(fiches(), fichesScenario), 20));
  it("compteur : 35 étapes identiques (bornes de uint64 et uint8, division par zéro, retour anticipé)", T, async () => identical(await replayOnGeneratedSui(compteur(), compteurScenario), 35));
  it("soldes : 14 étapes identiques (table, appelant, affectation composée)", T, async () => identical(await replayOnGeneratedSui(soldes(), soldesScenario), 14));
  it("exemples du lecteur Sui (counter, vault) : identiques, y compris `create` deux fois", T, async () => {
    identical(await replayOnGeneratedSui(suiExample("counter"), suiCounterScenario), 11);
    identical(await replayOnGeneratedSui(suiExample("vault"), suiVaultScenario), 8);
  });
  it("le rejeu voit un écart : un uint8 traduit comme un uint64 est dénoncé à l'étape qui déborde", T, async () => {
    const wide = fiches();
    wide.types[0]!.fields![1]!.type = { k: "uint", bits: 64 };
    wide.entrypoints.find((e) => e.name === "monter")!.params[0]!.type = { k: "uint", bits: 64 };
    wide.entrypoints.find((e) => e.name === "niveau_de")!.returns = { k: "uint", bits: 64 };
    const r = await replayOnGeneratedSui(wide, fichesScenario, { reference: fiches() });
    assert.ok(r.differences.some((d) => d.index === 10 && d.what === "erreur" && d.reference === "ArithmeticOverflow"), JSON.stringify(r.differences));
  });
  it("séquestre natif : rien à rejouer, les trois points d'entrée sont bloqués (comportement non joué)", () => {
    assert.equal(generateSui(escrow()).stats.blocked, 3);
  });
});
