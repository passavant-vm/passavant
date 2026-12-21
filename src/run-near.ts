// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur NEAR (near-host/, near-sdk). Deux façons de l'exécuter, sans nœud :
// - par défaut, en natif dans l'environnement de test de near-sdk (les fonctions de l'hôte sont
//   celles de nearcore, le code du contrat est du Rust natif) ;
// - avec PIVOT_NEAR_WASM=1, c'est le contrat compilé en wasm qui est exécuté, par la machine de
//   nearcore (`near-vm-runner`) : mêmes entrées et sorties sérialisées que sur la chaîne, et le gaz
//   de chaque instruction est compté.
// Dans les deux cas le banc near-host/tests/scenario.rs tient le rôle de la chaîne pour les soldes,
// les reçus et les rappels (voir son en-tête).
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { PivotModule } from "./ir.ts";
import { runPlan, type PlanBackend, type PlanRun } from "./run-plan.ts";
import type { Neighbour, Scenario } from "./scenario.ts";

/**
 * Code d'erreur NEAR d'un sélecteur de 4 octets : le sélecteur entier. Le contrat s'arrête avec le
 * message `pivot:xxxxxxxx` et le banc d'essai en tire ce nombre (il n'y a pas de code d'erreur
 * numérique sur NEAR, seulement un message).
 */
export const nearErrorCode = (selector: string) => Number.parseInt(selector.slice(0, 8), 16);

const DIR = new URL("../near-host/", import.meta.url).pathname;
/** Le contrat compilé : `--cfg near` choisit les fonctions de l'hôte NEAR (c'est ce que fait cargo-near). */
export const NEAR_WASM = path.join(DIR, "target/wasm32-unknown-unknown/release/pivot_host_near.wasm");

let built = false;
/** Compile le contrat en wasm32 (une fois par processus ; cargo ne refait rien si rien n'a changé). */
export function buildNearWasm(): string {
  if (!built) {
    const r = spawnSync("cargo", ["build", "--lib", "--target", "wasm32-unknown-unknown", "--release"], { cwd: DIR, env: { ...process.env, RUSTFLAGS: "--cfg near" }, encoding: "utf8", maxBuffer: 1 << 26 });
    if (r.status !== 0 || !fs.existsSync(NEAR_WASM)) throw new Error(`le contrat NEAR ne compile pas en wasm32 :\n${(r.stdout + r.stderr).slice(-3000)}`);
    built = true;
  }
  return NEAR_WASM;
}

/** Mesures propres à NEAR d'un scénario (écrites par le banc d'essai). */
export interface NearStats {
  engine: "native" | "wasm";
  /** nom du scénario → compte NEAR utilisé */
  accounts: Record<string, string>;
  /** plus grand coût en gaz observé, par méthode du contrat */
  gasMax: Record<string, number>;
  /** plus grande taille des arguments d'un `invoke`, en octets */
  argBytesMax: number;
  /** octets de stockage ajoutés par le scénario (chacun immobilise du NEAR) */
  storageBytes: number;
  /** yoctoNEAR que l'hôte a joints à ses `ft_transfer` */
  yoctoSpent: string;
}

/**
 * `cost` : gaz NEAR de chaque appel réussi, promesses comprises. En natif seules les fonctions de
 * l'hôte sont comptées ; avec PIVOT_NEAR_WASM=1 le compte est complet (chargement du contrat et
 * instructions wasm). `stats` : fichier où garder les mesures du banc.
 */
export function runOnNearHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour; stats?: string } = {}): Promise<PlanRun> {
  const env: Record<string, string> = { PIVOT_NEAR_WASM: process.env.PIVOT_NEAR_WASM === "1" ? buildNearWasm() : "", PIVOT_NEAR_STATS: opts.stats ?? "" };
  const backend: PlanBackend = { name: "NEAR", dir: DIR, codeOf: nearErrorCode, env };
  return runPlan(backend, m, sc, { ...(opts.fee !== undefined ? { fee: opts.fee } : {}), ...(opts.neighbour ? { neighbour: opts.neighbour } : {}) });
}
