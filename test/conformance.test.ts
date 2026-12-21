// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Conformité : le corpus (test/corpus.ts) joué sur les interpréteurs et comparé à la machine de
// référence, et la couverture des constructions du format (src/ir.ts).
// - L'interpréteur EVM en mémoire est toujours joué, sur tout le corpus.
// - Les autres chaînes de la famille EVM : PIVOT_EVM_FAMILY=1.
// - Casper, Solana, Cardano et les interpréteurs en cours d'écriture : sous leur variable
//   (PIVOT_CARGO, PIVOT_SOLANA, PIVOT_AIKEN, PIVOT_COSMWASM, PIVOT_NEAR, PIVOT_SOROBAN, PIVOT_TON).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { compileProgram } from "../src/bytecode.ts";
import { coverage, HOSTS, irUniverse, runConformance, type CaseResult } from "../src/conformance.ts";
import { CORPUS, KNOWN_GAPS, UNCOVERED, uncoveredNotes } from "./corpus.ts";

/** Ce qui n'est pas « identique », en clair, pour le message d'échec. */
const failures = (results: CaseResult[]) => results.filter((r) => r.status !== "identical" && !r.declared).map((r) => ({ cas: r.case, sur: r.host, statut: r.status, ...(r.reason ? { raison: r.reason } : {}), ...(r.differences ? { ecarts: r.differences.slice(0, 5) } : {}) }));

describe("conformité des interpréteurs", () => {
  it("le corpus a des noms uniques, et chaque cas appelle au moins un point d'entrée", () => {
    const names = [...CORPUS, ...KNOWN_GAPS].map((c) => c.name);
    assert.equal(new Set(names).size, names.length);
    for (const c of [...CORPUS, ...KNOWN_GAPS]) assert.ok(c.build().sc.steps.some((s) => "call" in s), c.name);
    assert.ok(CORPUS.every((c) => !c.gap) && KNOWN_GAPS.every((c) => c.gap));
  });

  it("le registre connaît l'interpréteur EVM (toujours actif), la famille EVM, Casper, Solana, Cardano et les interpréteurs à venir", () => {
    const ids = HOSTS.map((h) => h.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const id of ["evm", "avalanche", "polygon", "casper", "solana", "cardano", "cosmwasm", "near", "soroban", "ton"]) assert.ok(ids.includes(id), id);
    assert.equal(HOSTS.find((h) => h.id === "evm")!.enabled(), true);
    // un interpréteur non activé dit pourquoi
    for (const h of HOSTS) assert.ok(h.enabled() === true || String(h.enabled()).length > 0, h.id);
  });

  it("un interpréteur non activé est rapporté « non joué », jamais conforme", async () => {
    const off = HOSTS.find((h) => h.enabled() !== true);
    if (!off) return;
    const r = await runConformance({ hosts: [off.id], cases: [CORPUS[0].name], corpus: CORPUS });
    assert.deepEqual(r.results.map((x) => [x.status, x.reason]), [["skipped", off.enabled()]]);
  });

  it("couverture : toute construction du format est exercée par un cas, ou figure dans la liste fermée des exceptions", () => {
    const universe = irUniverse();
    // l'univers est bien lu dans src/ir.ts (quelques repères de chaque catégorie)
    for (const f of ["stmt:while", "stmt:note", "assign:/=", "expr:xcall", "expr:keyAddr", "bin:**", "bin:>>", "un:~", "call:ots_verify", "balance:fungible", "transfer:native", "from:contract", "to:address", "layout:records", "typedef:enum", "type:fbytes", "type:opaque"]) assert.ok(universe.includes(f), f);
    const cov = coverage(CORPUS, universe);
    // une construction nouvelle sans cas de conformité échoue ici ; une exception devenue couverte aussi
    assert.deepEqual([...cov.uncovered].sort(), Object.keys(UNCOVERED).sort());
    // les refus comparés : un point d'entrée bloqué répond `NotPorted` partout
    assert.deepEqual(Object.keys(cov.refused).sort(), ["expr:opaque", "stmt:opaque"]);
  });

  it("exceptions : quand la raison est un refus du compilateur, il refuse vraiment (message cité dans le rapport)", () => {
    for (const [feature, u] of Object.entries(UNCOVERED)) {
      if (!u.probe) continue;
      const p = compileProgram(u.probe());
      assert.deepEqual(p.stats.blockedNames, ["f"], feature);
    }
    const notes = uncoveredNotes();
    assert.match(notes["type:opaque"].compiler ?? "", /pas un mot de 256 bits/);
    assert.match(notes["stmt:opaque"].compiler ?? "", /non traduit/);
    assert.match(notes["expr:opaque"].compiler ?? "", /non traduit/);
  });

  it("interpréteur EVM en mémoire : même trace que la machine de référence sur tout le corpus", { timeout: 1_800_000 }, async () => {
    const r = await runConformance({ hosts: ["evm"], corpus: CORPUS });
    assert.equal(r.results.length, CORPUS.length);
    assert.deepEqual(failures(r.results), []);
    // aucune limite déclarée ne concerne cet interpréteur : tout est identique
    assert.ok(r.results.every((x) => x.status === "identical"));
  });

  it("écarts connus : toujours là sur l'interpréteur EVM (sinon le cas doit rejoindre le corpus)", { timeout: 600_000 }, async () => {
    const r = await runConformance({ hosts: ["evm"], corpus: KNOWN_GAPS });
    assert.deepEqual(r.results.map((x) => [x.case, x.status]), KNOWN_GAPS.map((c) => [c.name, "different"]));
  });

  it("famille EVM : même trace sur chaque chaîne", { timeout: 3_600_000, skip: process.env.PIVOT_EVM_FAMILY !== "1" && "PIVOT_EVM_FAMILY=1 pour l'activer" }, async () => {
    const r = await runConformance({ hosts: HOSTS.filter((h) => h.family === "evm" && h.id !== "evm").map((h) => h.id), corpus: CORPUS });
    assert.deepEqual(failures(r.results), []);
  });

  // Les interpréteurs qui compilent du Rust ou de l'Aiken. Un cas peut y être « bloqué » pour une
  // raison déclarée (pas de commission ni de programmes liés sur Cardano) : la liste est fermée.
  const EXPECTED_BLOCKED: Record<string, string[]> = { cardano: ["commission", "appel-entre-programmes", "recursion"], ton: ["jetons", "solde-jeton-tiers", "solde-jeton-adresse-nulle", "prelevement-tiers-signataire"] };

  // Ce que l'interpréteur ou le compilateur doit avoir répondu pour ce blocage. Sans cela, une panne
  // quelconque sur un cas à limite déclarée (runConformance la range sous « bloqué ») passerait pour le blocage attendu.
  const BLOCKED_REASON: Record<string, Record<string, RegExp>> = {
    cardano: { commission: /pas de commission par appel \(option `fee`\)/, "appel-entre-programmes": /`pull` : appel à un autre programme : interface IOracle non liée/, recursion: /`again` : appel à un autre programme : interface ISelf non liée/ },
    ton: { jetons: /les jetons ne sont pas pris en charge/, "solde-jeton-tiers": /les jetons ne sont pas pris en charge/, "solde-jeton-adresse-nulle": /les jetons ne sont pas pris en charge/, "prelevement-tiers-signataire": /les jetons ne sont pas pris en charge/ },
  };

  it("chaque blocage attendu est une limite déclarée du cas, avec la raison attendue", () => {
    for (const [host, names] of Object.entries(EXPECTED_BLOCKED)) {
      for (const name of names) {
        const c = CORPUS.find((x) => x.name === name);
        assert.ok(c?.hostLimits?.[host], `${name} sur ${host} : blocage sans limite déclarée`);
        assert.ok(BLOCKED_REASON[host]?.[name], `${name} sur ${host} : blocage attendu sans raison attendue`);
      }
    }
  });

  it("un blocage déclaré garde sa déclaration, et une panne sur un cas sans limite déclarée reste une erreur", async () => {
    const boom = (name: string, hostLimits?: Record<string, string>) => ({ name, title: name, ...(hostLimits ? { hostLimits } : {}), build: () => { throw new Error("panne d'essai"); } });
    const r = await runConformance({ hosts: ["evm"], corpus: [boom("avec", { evm: "limite d'essai" }), boom("sans")] as never });
    assert.deepEqual(r.results.map((x) => [x.case, x.status, x.declared, x.reason]), [["avec", "blocked", "limite d'essai", "panne d'essai"], ["sans", "error", undefined, "panne d'essai"]]);
  });
  for (const h of HOSTS.filter((x) => x.family !== "evm")) {
    const on = h.enabled();
    it(`${h.label} : même trace que la machine de référence sur tout le corpus`, { timeout: 14_400_000, skip: on !== true && on }, async () => {
      const r = await runConformance({ hosts: [h.id], corpus: CORPUS });
      const blocked = EXPECTED_BLOCKED[h.id] ?? [];
      assert.deepEqual(failures(r.results.filter((x) => !(x.status === "blocked" && blocked.includes(x.case)))), []);
      assert.deepEqual(r.results.filter((x) => x.status === "blocked").map((x) => x.case).sort(), [...blocked].sort());
      for (const x of r.results.filter((y) => y.status === "blocked")) {
        assert.match(x.reason ?? "", BLOCKED_REASON[h.id][x.case], `${x.case} sur ${h.id} : bloqué pour une autre raison que la limite déclarée`);
        assert.equal(x.declared, CORPUS.find((c) => c.name === x.case)?.hostLimits?.[h.id]);
      }
      // une limite déclarée qui ne se vérifie plus doit être retirée du cas
      assert.deepEqual(r.results.filter((x) => x.status === "different" && x.declared).map((x) => x.case).sort(), CORPUS.filter((c) => c.hostLimits?.[h.id] && !blocked.includes(c.name)).map((c) => c.name).sort());
    });
  }
});
