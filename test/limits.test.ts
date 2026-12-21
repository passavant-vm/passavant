// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Limites déclarées par chaîne : un programme est contrôlé avant d'être déposé (src/limits.ts).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ancre } from "../examples/ancre/ancre.ts";
import { breche } from "../examples/breche/breche.ts";
import { generateXrpl } from "../src/gen-xrpl.ts";
import { CHAIN_LIMITS, checkEverywhere, checkLimits, headroom, limitsOf } from "../src/limits.ts";
import { CARDANO_TX_LIMITS } from "../src/run-cardano.ts";
import { EVM_CHAINS } from "../src/run-evm.ts";

describe("limites déclarées par chaîne", () => {
  it("chaque chaîne servie par un interpréteur a sa déclaration, chaque chiffre son origine", () => {
    for (const id of Object.keys(EVM_CHAINS)) assert.equal(limitsOf(id).host, "evm", id);
    for (const id of ["solana", "cardano", "casper", "polkadot", "xahau", "cosmwasm", "soroban", "near", "ton", "icp", "starknet", "aptos", "sui", "algorand", "tezos"]) assert.equal(limitsOf(id).id, id);
    for (const c of CHAIN_LIMITS) {
      for (const k of ["addressBytes", "maxCallBytes", "stagingChunk", "maxParams", "maxParamBytes", "maxStoredValueBytes", "compute"] as const) assert.equal(c[k] !== undefined, c.origin[k] !== undefined, `${c.id}.${k} : origine`);
      assert.ok(c.notes.length > 0, `${c.id} : ce qui n'est pas déclaré doit être dit`);
    }
    assert.throws(() => limitsOf("bitcoin"), /aucune limite déclarée/);
    // les chiffres repris d'ailleurs dans le dépôt sont bien les mêmes
    assert.deepEqual(limitsOf("cardano").compute, CARDANO_TX_LIMITS);
  });

  it("l'ancre simple : la désignation d'adresse passe partout sauf sur un Hook, et par morceaux sur Solana", () => {
    const m = ancre({ chain: "solana" });
    const sol = checkLimits(m, "solana");
    assert.deepEqual(sol.refused, []);
    const bind = sol.entries.find((e) => e.name === "bind")!;
    assert.deepEqual([bind.fixedBytes, bind.lists, bind.uses], [1 + 32 * 7 + 4 * 2, 2, ["loop", "ots_verify"]]);
    // une signature à usage unique (67 mots) et son chemin ne tiennent pas dans un appel direct
    assert.ok(bind.directListItems! < 67, String(bind.directListItems));
    assert.match(sol.findings.find((f) => f.entry === "bind")!.message, /dépôts par morceaux/);
    assert.equal(sol.findings.find((f) => f.entry === "bind")!.level, "morceaux");
    // le dépôt, lui, passe tel quel
    assert.deepEqual(sol.findings.filter((f) => f.entry === "deposit"), []);

    // sur EVM : aucune remarque (pas de plafond d'arguments déclaré)
    assert.deepEqual(checkLimits(m, "ethereum").findings, []);

    // sur un Hook : refusé, pour la raison déclarée — et le générateur de Hooks bloque bien ces mêmes points d'entrée
    const hook = checkLimits(m, "xahau");
    assert.ok(hook.refused.includes("bind"));
    assert.match(hook.findings.find((f) => f.entry === "bind" && f.level === "refusé")!.message, /plafond d'instructions d'un Hook/);
    const blocked = generateXrpl(m).stats.blockedNames;
    for (const name of hook.refused) assert.ok(blocked.includes(name), `${name} refusé ici mais accepté par le générateur`);
  });

  it("le même contrôle sur toutes les chaînes d'un coup", () => {
    const all = checkEverywhere(breche());
    assert.deepEqual(Object.keys(all).sort(), CHAIN_LIMITS.map((c) => c.id).sort());
    assert.deepEqual(all.solana, []);
    assert.deepEqual(all.ethereum, []);
  });

  it("marge de calcul : part du budget consommée par l'appel le plus cher, rien si la chaîne n'en déclare pas", () => {
    assert.deepEqual(headroom("solana", [140_000, 700_000n, 70_000]), { worst: 0.5, unit: "unités de calcul", step: 1, shares: [0.1, 0.5, 0.05] });
    const h = headroom("cardano", [{ mem: 7_000_000, cpu: 1_000_000_000 }, { mem: 1_400_000, cpu: 9_000_000_000 }])!;
    assert.deepEqual([h.worst, h.unit, h.step, h.shares], [0.9, "cpu", 1, [0.5, 0.9]]);
    assert.equal(headroom("ethereum", [21_000]), undefined);
    assert.equal(headroom("solana", []), undefined);
  });
});
