// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur CosmWasm (cosmwasm-host/, chaînes Cosmos) : le programme pivot exécuté par le
// contrat CosmWasm, dans la machine de test cw-multi-test (aucun nœud, aucun réseau).
import type { PivotModule } from "./ir.ts";
import { runPlan, type PlanBackend, type PlanRun } from "./run-plan.ts";
import type { Neighbour, Scenario } from "./scenario.ts";

/** Sur CosmWasm une erreur est le texte `pivot:` suivi du sélecteur entier ; le banc d'essai en rend le nombre. */
export const cosmwasmErrorCode = (selector: string) => Number.parseInt(selector, 16);

const COSMWASM: PlanBackend = { name: "CosmWasm", dir: new URL("../cosmwasm-host/", import.meta.url).pathname, codeOf: cosmwasmErrorCode };

export function runOnCosmwasmHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour } = {}): Promise<PlanRun> {
  return runPlan(COSMWASM, m, sc, opts);
}
