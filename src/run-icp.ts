// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Internet Computer (icp-host/, ic-cdk). Le canister est compilé en wasm
// (wasm32-unknown-unknown) et c'est ce binaire qui est exécuté, par PocketIC : le serveur de test de
// DFINITY, qui contient la couche d'exécution du protocole (messages, appels asynchrones entre
// canisters, annulation de l'état sur `trap`, instructions comptées, cycles), sans consensus ni réseau.
// Le banc icp-host/tests/scenario.rs tient le rôle des comptes (autorisation, dépôt, retrait) et
// installe un grand livre ICRC d'essai pour la monnaie native et pour chaque jeton (voir son en-tête).
//
// Le binaire de PocketIC est celui de POCKET_IC_BIN, à défaut ~/.cache/pivot-tools/pocketic/pocket-ic.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { PivotModule } from "./ir.ts";
import { runPlan, type PlanBackend, type PlanRun } from "./run-plan.ts";
import type { Neighbour, Scenario } from "./scenario.ts";

/**
 * Code d'erreur d'un sélecteur de 4 octets : le sélecteur entier. Le canister s'arrête (`trap`) avec
 * le texte `pivot:xxxxxxxx`, que l'appelant reçoit dans le rejet ; le banc d'essai en tire ce nombre
 * (un rejet n'a pas de code numérique propre au canister, seulement un texte).
 */
export const icpErrorCode = (selector: string) => Number.parseInt(selector.slice(0, 8), 16);

const DIR = new URL("../icp-host/", import.meta.url).pathname;
const RELEASE = path.join(DIR, "target/wasm32-unknown-unknown/release");
/** Le canister compilé, tel qu'on l'installerait. */
export const ICP_WASM = path.join(RELEASE, "pivot_host_icp.wasm");
/** Le grand livre ICRC d'essai (icp-host/test-ledger). */
export const ICP_LEDGER_WASM = path.join(RELEASE, "pivot_test_ledger.wasm");

/** Binaire du serveur PocketIC (version 16.x, celle du client `pocket-ic` du banc). */
export function pocketIcBin(): string {
  return process.env.POCKET_IC_BIN || path.join(os.homedir(), ".cache/pivot-tools/pocketic/pocket-ic");
}

let built = false;
/** Compile le canister et le grand livre d'essai en wasm32 (une fois par processus ; cargo ne refait rien si rien n'a changé). */
export function buildIcpWasm(): string {
  if (!built) {
    const r = spawnSync("cargo", ["build", "--lib", "--target", "wasm32-unknown-unknown", "--release", "-p", "pivot_host_icp", "-p", "pivot_test_ledger"], { cwd: DIR, encoding: "utf8", maxBuffer: 1 << 26 });
    if (r.status !== 0 || !fs.existsSync(ICP_WASM) || !fs.existsSync(ICP_LEDGER_WASM)) throw new Error(`le canister Internet Computer ne compile pas en wasm32 :\n${(r.stdout + r.stderr).slice(-3000)}`);
    built = true;
  }
  return ICP_WASM;
}

/** Mesures propres à Internet Computer d'un scénario (écrites par le banc d'essai). */
export interface IcpStats {
  /** nom du scénario → principal utilisé */
  accounts: Record<string, string>;
  /** plus grand nombre d'instructions wasm d'un `invoke` réussi (compteur du protocole, tous messages de l'appel) */
  instructionsMax: number;
  /** plus grand nombre de cycles brûlés par le canister pour un `invoke` réussi (appels aux grands livres compris) */
  cyclesMax: string;
  /** plus grande taille des arguments d'un `invoke`, en octets (Candid) */
  argBytesMax: number;
  /** taille du wasm installé */
  wasmBytes: number;
  /** mémoire stable du canister à la fin du scénario, et ce que le scénario y a ajouté */
  stableBytes: number;
  stableBytesAdded: number;
}

/**
 * `cost` : instructions wasm de chaque appel réussi (compteur du protocole, lu par le canister à la
 * fin de l'appel). `stats` : fichier où garder les mesures du banc.
 */
export function runOnIcpHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour; stats?: string } = {}): Promise<PlanRun> {
  buildIcpWasm();
  const bin = pocketIcBin();
  if (!fs.existsSync(bin)) throw new Error(`serveur PocketIC introuvable : ${bin} (POCKET_IC_BIN)`);
  const env: Record<string, string> = { POCKET_IC_BIN: bin, PIVOT_ICP_WASM: ICP_WASM, PIVOT_ICP_LEDGER_WASM: ICP_LEDGER_WASM, PIVOT_ICP_STATS: opts.stats ?? "" };
  const backend: PlanBackend = { name: "ICP", dir: DIR, codeOf: icpErrorCode, env };
  return runPlan(backend, m, sc, { ...(opts.fee !== undefined ? { fee: opts.fee } : {}), ...(opts.neighbour ? { neighbour: opts.neighbour } : {}) });
}
