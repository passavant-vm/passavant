// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Aptos (Move). La structure du code produit est vérifiée à chaque fois ; l'outil
// réel n'est lancé que sur demande :
//   PIVOT_APTOS=1 node --test test/gen-aptos.test.ts
// Avec PIVOT_APTOS=1, le Move produit est compilé par `aptos move compile` sur un ensemble de modules,
// puis des scénarios sont REJOUÉS sur ce Move par `aptos move test` et comparés à la machine de
// référence (src/aptos-sui-replay.ts : réussite, nom de l'erreur, valeur renvoyée, lectures d'état ;
// ni soldes ni événements, que le générateur n'écrit pas). Hors ligne : sans l'outil ou son cadre en
// cache (PIVOT_APTOS_BIN, PIVOT_APTOS_HOME), ces essais sont sautés, jamais remplacés par un téléchargement.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateAptos } from "../src/gen-aptos.ts";
import { aptosMove, aptosTool, replayOnGeneratedAptos, writeMoveProject, type MoveReplay } from "../src/aptos-sui-replay.ts";
import type { PivotModule } from "../src/ir.ts";
import { validate } from "../src/validate.ts";
import { readMove } from "../../16-aptos-reader/src/read-move.ts";
import { readSui } from "../../17-sui-reader/src/read-sui.ts";
import { aptosCounterScenario, aptosVaultScenario, REFUSED } from "./aptos-sui-cases.ts";
import { calc, notebook, vault } from "./corpus.ts";
import { ordered } from "./fixture-calls.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256 } from "./fixture-int256.ts";
import { compteur, compteurScenario, fiches, fichesScenario, soldes, soldesScenario } from "./fixture-petit.ts";
import { wrapping } from "./fixture-wrap.ts";

const tool = aptosTool();
const skip = process.env.PIVOT_APTOS !== "1" ? "PIVOT_APTOS=1 pour lancer `aptos`" : !tool.ready ? tool.why! : false;
const T = { timeout: 1_800_000, skip };

const example = (reader: string, name: string): string => fs.readFileSync(new URL(`../../${reader}/examples/${name}.move`, import.meta.url), "utf8");
const aptosExample = (name: string): PivotModule => readMove([{ path: `${name}.move`, text: example("16-aptos-reader", name) }]).module;
const suiExample = (name: string): PivotModule => readSui([{ path: `${name}.move`, text: example("17-sui-reader", name) }]).module;
const source = (m: PivotModule): string => {
  const p = generateAptos(m);
  return p.files[`sources/${p.moduleName}.move`]!;
};
const identical = (r: MoveReplay, steps: number): void => {
  assert.deepEqual(r.unplayed, [], "étapes non jouées");
  assert.deepEqual(r.differences, [], r.output.slice(-3000));
  assert.equal(r.trace.length, steps);
};

describe("générateur Aptos : ce qui est écrit", () => {
  it("le séquestre natif est entièrement bloqué, avec une raison par point d'entrée", () => {
    const p = generateAptos(escrow());
    assert.deepEqual(p.stats.blockedNames, ["escrow_create", "escrow_finish", "escrow_cancel"]);
    assert.deepEqual(p.stats.translatedNames, []);
    assert.match(p.stats.reasons.escrow_create![0]!, /montant natif joint/);
    assert.match(p.stats.reasons.escrow_finish![0]!, /type bytes32 : pas encore écrit en Move/);
    assert.match(p.stats.reasons.escrow_cancel![0]!, /exemple d'élément non traduit/);
    const src = p.files["sources/native_escrow.move"]!;
    assert.equal(src.match(/abort E_NOT_PORTED/g)?.length, 3);
    assert.match(src, /\/\/ TODO\(port\): montant natif joint/);
  });

  it("enregistrements : une ressource sous l'adresse ; créé deux fois, lu absent, supprimé absent", () => {
    const m = fiches();
    assert.deepEqual(validate(m), []);
    const p = generateAptos(m);
    assert.deepEqual(p.stats.blockedNames, []);
    const src = p.files["sources/fiches.move"]!;
    assert.match(src, /struct Fiche has key \{\n\s+points: u64,\n\s+niveau: u8,\n\s+actif: bool,/);
    // créé deux fois : l'erreur du `create`, pas l'abandon natif de `move_to`
    assert.match(src, /assert!\(!exists<Fiche>\(signer::address_of\(account\)\), E_DEJA_OUVERTE\);\n\s+move_to\(account, Fiche \{ points: points, niveau: 0u8, actif: true \}\);/);
    // lu ou modifié absent : RecordMissing
    assert.match(src, /fun pv_get_fiche_points\(k: address\): u64 \{\n\s+assert!\(exists<Fiche>\(k\), E_RECORD_MISSING\);/);
    assert.match(src, /fun pv_set_fiche_points\(k: address, v: u64\) \{\n\s+assert!\(exists<Fiche>\(k\), E_RECORD_MISSING\);/);
    // supprimé absent : rien
    assert.match(src, /if \(exists<Fiche>\(signer::address_of\(account\)\)\) \{\n\s+let Fiche \{ points: _, niveau: _, actif: _ \} = move_from<Fiche>\(signer::address_of\(account\)\);/);
    // une lecture sans signataire est une vue ; pas de `acquires` (Move 2 les déduit, un de trop est une erreur)
    assert.match(src, /#\[view\]\n\s+public fun points_de\(qui: address\): u64 \{/);
    assert.doesNotMatch(src, /acquires/);
    assert.deepEqual(p.abi.gagner, { fn: "gagner", blocked: false, signer: true, reg: "none", ctx: false });
  });

  it("un code d'abandon par nom d'erreur, table rendue à l'appelant", () => {
    const p = generateAptos(fiches());
    assert.deepEqual(p.errorCodes, { DejaOuverte: 31, Inactive: 32, NotPorted: 999, RecordMissing: 903, ArithmeticOverflow: 901 });
    const src = p.files["sources/fiches.move"]!;
    for (const [name, code] of [["E_DEJA_OUVERTE", 31], ["E_INACTIVE", 32], ["E_RECORD_MISSING", 903], ["E_ARITHMETIC_OVERFLOW", 901], ["E_NOT_PORTED", 999]]) assert.match(src, new RegExp(`const ${name}: u64 = ${code};`));
    // deux erreurs sans code, une troisième qui réclame un code réservé : trois codes distincts
    const q = generateAptos({ ...fiches(), errors: [{ name: "A" }, { name: "B" }, { name: "C", code: 901 }, { name: "D", code: 1 }] });
    assert.deepEqual([q.errorCodes.A, q.errorCodes.B, q.errorCodes.C, q.errorCodes.D], [2, 3, 4, 1]);
  });

  it("un calcul déborde à la largeur du type pivot, pas à celle d'un type commode", () => {
    const src = source(fiches());
    // niveau est un uint8 : 200 + 56 doit échouer
    assert.match(src, /fun pv_add_u8\(a: u8, b: u8, code: u64\): u8 \{\n\s+assert!\(a <= 255u8 - b, code\);/);
    assert.match(src, /pv_add_u8\(pv_get_fiche_niveau\(signer::address_of\(account\)\), n, E_ARITHMETIC_OVERFLOW\)/);
    const c = source(compteur());
    assert.match(c, /fun pv_div_u64\(a: u64, b: u64, _code: u64\): u64 \{\n\s+assert!\(b != 0u64, E_DIVISION_BY_ZERO\);/);
    assert.match(c, /fun pv_mul_u64\(a: u64, b: u64, code: u64\): u64 \{\n\s+assert!\(b == 0u64 \|\| a <= 18446744073709551615u64 \/ b, code\);/);
    // un littéral prend le type de l'autre opérande : `total * 2` s'écrit en u64 même si le littéral est annoncé plus large
    assert.match(c, /pv_mul_u64\(borrow_global<State>\(@compteur\)\.total, 2u64, E_ARITHMETIC_OVERFLOW\)/);
  });

  it("une affectation composée lit la cible : `x -= n` n'est pas `x = n`", () => {
    const c = source(compteur());
    assert.match(c, /let t__1: u64 = n;\n\s+let t__2: u64 = pv_sub_u64\(borrow_global<State>\(@compteur\)\.total, t__1, E_ARITHMETIC_OVERFLOW\);\n\s+borrow_global_mut<State>\(@compteur\)\.total = t__2;/);
    const s = source(soldes());
    assert.match(s, /let t__2: u64 = pv_add_u64\(pv_map_get_soldes\(signer::address_of\(account\)\), t__1, E_ARITHMETIC_OVERFLOW\);\n\s+pv_map_set_soldes\(signer::address_of\(account\), t__2\);/);
  });

  it("variables et tables : la ressource State, publiée par init_module ; `return` au milieu du corps", () => {
    const c = source(compteur());
    assert.match(c, /struct State has key \{\n\s+total: u64,\n\s+petit: u8,\n\s+ferme: bool,\n\s+\}/);
    assert.match(c, /fun init_module\(account: &signer\) \{\n\s+move_to\(account, State \{ total: 0u64, petit: 0u8, ferme: false \}\);/);
    assert.match(c, /public entry fun ajouter_sauf_zero\(n: u64\) \{\n\s+if \(\(n == 0u64\)\) \{\n\s+return\n\s+\};/);
    assert.match(c, /const PLAFOND: u64 = 1000u64;/);
    const s = source(soldes());
    assert.match(s, /use aptos_std::table::\{Self, Table\};/);
    assert.match(s, /soldes: Table<address, u64>,/);
    assert.match(s, /if \(table::contains\(&s\.soldes, k\)\) \*table::borrow\(&s\.soldes, k\) else 0u64/);
  });

  it("ne jamais deviner : ce qui ne s'écrit pas bloque le point d'entrée, avec la raison", () => {
    for (const x of REFUSED.filter((r) => r.only !== "sui")) {
      const p = generateAptos(x.m);
      assert.deepEqual(p.stats.blockedNames, ["f"], x.title);
      assert.match(p.stats.reasons.f![0]!, x.why, x.title);
      assert.match(p.files[`sources/${p.moduleName}.move`]!, /\/\/ TODO\(port\): .+\n\s+public fun f\(\) \{\n\s+abort E_NOT_PORTED\n/, x.title);
    }
  });

  it("les exemples des lecteurs Move : entièrement traduits", () => {
    for (const m of [aptosExample("counter"), aptosExample("vault"), suiExample("counter"), suiExample("vault")]) assert.deepEqual(generateAptos(m).stats.blockedNames, [], m.name);
    assert.match(source(aptosExample("vault")), /assert!\(\(next <= MAX\), E_ERR_1\);/);
  });
});

describe("générateur Aptos : le Move produit est compilé par `aptos move compile`", () => {
  const cases: [string, () => PivotModule][] = [
    ["fiches", fiches], ["compteur", compteur], ["soldes", soldes], ["séquestre", escrow],
    ["lecteur Aptos counter", () => aptosExample("counter")], ["lecteur Aptos vault", () => aptosExample("vault")],
    ["lecteur Sui counter", () => suiExample("counter")], ["lecteur Sui vault", () => suiExample("vault")],
    ["corpus calculs", calc], ["corpus textes", notebook], ["corpus jetons", vault], ["appels ordonnés", ordered], ["int256", signed256], ["repli", wrapping],
    ...REFUSED.filter((r) => r.only !== "sui").map((r): [string, () => PivotModule] => [`refusé : ${r.title}`, () => r.m]),
  ];
  it(`${cases.length} modules : tout ce qui est produit compile, bloqué ou non`, T, () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-aptos-gen-"));
    try {
      const report: string[] = [];
      cases.forEach(([title, build], i) => {
        const p = generateAptos(build(), { test: true });
        const dir = path.join(root, String(i));
        writeMoveProject(dir, p.files);
        const r = aptosMove("compile", dir, p.moduleName);
        assert.ok(r.ok, `${title}\n${r.output.slice(-3000)}\n---\n${p.files[`sources/${p.moduleName}.move`]}`);
        report.push(`${title} ${p.stats.translatedNames.length}/${p.stats.entrypoints}`);
      });
      assert.equal(report.length, cases.length);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("générateur Aptos : le Move produit rejoué contre la machine de référence (`aptos move test`)", () => {
  it("fiches : 20 étapes identiques (créée deux fois, lue absente, uint8 qui déborde, supprimée absente)", T, async () => identical(await replayOnGeneratedAptos(fiches(), fichesScenario), 20));
  it("compteur : 35 étapes identiques (bornes de uint64 et uint8, division par zéro, retour anticipé)", T, async () => identical(await replayOnGeneratedAptos(compteur(), compteurScenario), 35));
  it("soldes : 14 étapes identiques (table, appelant, affectation composée)", T, async () => identical(await replayOnGeneratedAptos(soldes(), soldesScenario), 14));
  it("exemples du lecteur Aptos (counter, vault) : identiques", T, async () => {
    identical(await replayOnGeneratedAptos(aptosExample("counter"), aptosCounterScenario), 7);
    identical(await replayOnGeneratedAptos(aptosExample("vault"), aptosVaultScenario), 6);
  });
  it("le rejeu voit un écart : un uint8 traduit comme un uint64 est dénoncé à l'étape qui déborde", T, async () => {
    const wide = fiches();
    wide.types[0]!.fields![1]!.type = { k: "uint", bits: 64 };
    wide.entrypoints.find((e) => e.name === "monter")!.params[0]!.type = { k: "uint", bits: 64 };
    wide.entrypoints.find((e) => e.name === "niveau_de")!.returns = { k: "uint", bits: 64 };
    const r = await replayOnGeneratedAptos(wide, fichesScenario, { reference: fiches() });
    assert.ok(r.differences.some((d) => d.index === 10 && d.what === "erreur" && d.reference === "ArithmeticOverflow"), JSON.stringify(r.differences));
  });
  it("séquestre natif : rien à rejouer, les trois points d'entrée sont bloqués (comportement non joué)", () => {
    assert.equal(generateAptos(escrow()).stats.blocked, 3);
  });
});
