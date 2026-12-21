// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Solana (solana-host/) : le programme pivot exécuté par un programme Solana
// réel (compilé en SBF par cargo-build-sbf), dans une machine Solana locale (LiteSVM).
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { PivotModule } from "./ir.ts";
import { runPlan, type PlanBackend, type PlanRun } from "./run-plan.ts";
import type { Neighbour, Scenario } from "./scenario.ts";

const DIR = new URL("../solana-host/", import.meta.url).pathname;
let built: string | undefined;

/** Compile l'interpréteur en programme Solana (une fois par exécution) et renvoie le chemin du binaire. */
export function buildSolanaHost(): string {
  if (built) return built;
  const bin = path.join(os.homedir(), ".local/share/solana/install/active_release/bin");
  const env = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH ?? ""}` };
  const target = process.env.PIVOT_SBF_TARGET_DIR ?? path.join(DIR, "program", process.env.PIVOT_SBF_ARCH ? `target-${process.env.PIVOT_SBF_ARCH}` : "target");
  // PIVOT_SBF_ARCH : version du jeu d'instructions visé (v0 par défaut ; un réseau peut n'accepter au dépôt que les plus récentes)
  const r = spawnSync("cargo-build-sbf", process.env.PIVOT_SBF_ARCH ? ["--arch", process.env.PIVOT_SBF_ARCH] : [], { cwd: path.join(DIR, "program"), env: { ...env, CARGO_TARGET_DIR: target }, encoding: "utf8", maxBuffer: 1 << 26 });
  const so = path.join(target, "deploy", "pivot_host_solana.so");
  if (r.status !== 0 || !fs.existsSync(so)) throw new Error(`cargo-build-sbf a échoué :\n${((r.stdout ?? "") + (r.stderr ?? "")).slice(-3000)}`);
  return (built = so);
}

/** Sur Solana le code d'erreur est le sélecteur entier (`ProgramError::Custom`). */
const solanaErrorCode = (selector: string) => Number.parseInt(selector, 16);

export function runOnSolanaHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour } = {}): Promise<PlanRun> {
  const backend: PlanBackend = { name: "Solana", dir: path.join(DIR, "harness"), codeOf: solanaErrorCode, env: { PIVOT_SOLANA_SO: buildSolanaHost() } };
  return runPlan(backend, m, sc, opts);
}
