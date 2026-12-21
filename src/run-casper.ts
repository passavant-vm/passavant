// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Casper (casper-host/, Odra) : le programme pivot exécuté dans la VM de test Odra.
import type { PivotModule } from "./ir.ts";
import { runPlan, type PlanBackend, type PlanRun } from "./run-plan.ts";
import type { Neighbour, Scenario } from "./scenario.ts";

/** Code d'erreur Casper (16 bits) d'un sélecteur de 4 octets : 2 premiers octets, modulo 60000. */
export const casperErrorCode = (selector: string) => Number.parseInt(selector.slice(0, 4), 16) % 60000;

const CASPER: PlanBackend = { name: "Casper", dir: new URL("../casper-host/", import.meta.url).pathname, codeOf: casperErrorCode };

export function runOnCasperHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour } = {}): Promise<PlanRun> {
  return runPlan(CASPER, m, sc, opts);
}
