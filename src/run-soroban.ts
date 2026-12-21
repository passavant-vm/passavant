// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Stellar / Soroban (soroban-host/, soroban-sdk) : le programme pivot exécuté
// dans la machine de test du SDK Soroban (`Env`), sans nœud ni réseau.
//
// Par défaut le contrat est exécuté en natif (rapide, mais le code du contrat lui-même n'est
// pas mesuré). Avec PIVOT_SOROBAN_WASM=1 il est d'abord compilé en Wasm (cible wasm32v1-none)
// et c'est ce binaire que la machine Soroban exécute et mesure, sous les limites du réseau principal.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { PivotModule } from "./ir.ts";
import { runPlan, type PlanBackend, type PlanRun } from "./run-plan.ts";
import type { Neighbour, Scenario } from "./scenario.ts";

const DIR = new URL("../soroban-host/", import.meta.url).pathname;
let built: string | undefined;

/**
 * Compile l'interpréteur en contrat Soroban (une fois par exécution) et renvoie le chemin du Wasm.
 * Soroban veut la cible wasm32v1-none. Si la chaîne d'outils par défaut ne l'a pas, on passe par
 * PIVOT_SOROBAN_TOOLCHAIN (une chaîne nightly avec `rust-src`, qui recompile `core` et `alloc`).
 *
 * ATTENTION : le SDK refuse de compiler un contrat hors de `stellar contract build` (stellar-cli),
 * qui élague ensuite la description d'interface du Wasm. On lui annonce ici la version attendue
 * (STELLAR_CLI_VERSION) pour compiler sans cet outil : le binaire obtenu s'exécute et se mesure
 * dans la machine de test, mais ce n'est PAS l'artefact à déposer sur un réseau.
 */
export function buildSorobanHost(): string {
  if (built) return built;
  const toolchain = process.env.PIVOT_SOROBAN_TOOLCHAIN;
  const args = [...(toolchain ? [`+${toolchain}`] : []), "build", "--release", "--lib", "--target", "wasm32v1-none", ...(toolchain ? ["-Zbuild-std=core,alloc"] : [])];
  const r = spawnSync("cargo", args, { cwd: DIR, env: { ...process.env, STELLAR_CLI_VERSION: process.env.STELLAR_CLI_VERSION ?? "30.0.0" }, encoding: "utf8", maxBuffer: 1 << 26 });
  const wasm = path.join(DIR, "target", "wasm32v1-none", "release", "pivot_host_soroban.wasm");
  if (r.status !== 0 || !fs.existsSync(wasm)) throw new Error(`la compilation en Wasm de l'interpréteur Soroban a échoué :\n${((r.stdout ?? "") + (r.stderr ?? "")).slice(-3000)}`);
  return (built = wasm);
}

/** Sur Soroban le code d'erreur est le sélecteur entier (`Error(Contract, #code)`, 32 bits). */
export const sorobanErrorCode = (selector: string) => Number.parseInt(selector, 16);

export function runOnSorobanHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour } = {}): Promise<PlanRun> {
  const backend: PlanBackend = { name: "Soroban", dir: DIR, codeOf: sorobanErrorCode, ...(process.env.PIVOT_SOROBAN_WASM === "1" ? { env: { PIVOT_SOROBAN_WASM_FILE: buildSorobanHost() } } : {}) };
  return runPlan(backend, m, sc, opts);
}
