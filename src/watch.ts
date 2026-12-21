#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Le veilleur comme processus : `node src/watch.ts config.json [--once]`
//
// Il relit les lots qu'un membre du comité publie (GET /publication), les compare à ce que
// l'ancre-tribunal d'un nœud EVM ou Solana (`kind`) a inscrit, et soumet lui-même les transactions qui prouvent une
// fraude (ou exigent une publication). Une ligne JSON par constat. La clé de son compte sur la
// chaîne n'est jamais dans le fichier : `keyEnv` nomme la variable d'environnement qui la contient.
import fs from "node:fs";
import { courtAnchor, COURT_DEFAULTS, type CourtOptions } from "./court.ts";
import { Keypair } from "@solana/web3.js";
import { CasperAnchor } from "./casper-anchor.ts";
import { EvmAnchor, viewOf } from "./evm-anchor.ts";
import { SolanaAnchor } from "./solana-anchor.ts";
import type { PivotModule } from "./ir.ts";
import type { Deposit, EscrowRule, Genesis } from "./offchain.ts";
import { patrol, Watcher, type Publication } from "./watcher.ts";

export interface WatchConfig {
  kind?: "evm" | "solana" | "casper";
  /** Casper : nom de la chaîne, flux d'événements du nœud, binaire du pilote (`keyEnv` nomme alors le fichier de la clé) */
  casper?: { chainName: string; events: string; driver: string };
  rpc: string;
  host: string;
  id: string | number;
  chain: string;
  keyEnv: string;
  /** adresse d'un membre du comité qui publie les lots */
  member: string;
  programs: { name: string; file: string; escrow?: EscrowRule[] }[];
  /** séquestre par chaîne : toutes les chaînes de l'origine, dans l'ordre (ce veilleur surveille `chain`) */
  chains?: string[];
  coins?: boolean;
  court?: Omit<CourtOptions, "programs" | "chain">;
  /** secondes entre deux rondes */
  every?: number;
}

export async function watch(cfg: WatchConfig, once: boolean, say: (line: unknown) => void): Promise<void> {
  const key = process.env[cfg.keyEnv];
  if (!key) throw new Error(`la variable ${cfg.keyEnv} (clé du compte sur la chaîne) est vide`);
  const genesis: Genesis = { programs: cfg.programs.map((p) => ({ name: p.name, module: JSON.parse(fs.readFileSync(p.file, "utf8")) as PivotModule, ...(p.escrow ? { escrow: p.escrow } : {}) })), chains: cfg.chains ?? [cfg.chain], ...(cfg.coins ? { coins: true } : {}) };
  const court = courtAnchor({ ...cfg.court, programs: genesis.programs, chain: cfg.chain, ...(cfg.coins ? { coins: true } : {}) });
  const anchor = cfg.kind === "casper" ? new CasperAnchor({ node: cfg.rpc, ...cfg.casper!, secretKeyPath: key }, { host: cfg.host, id: Number(cfg.id) }, court) : cfg.kind === "solana" ? new SolanaAnchor({ ...cfg, id: Number(cfg.id) }, court, Keypair.fromSeed(Buffer.from(key.replace(/^0x/, ""), "hex"))) : new EvmAnchor({ ...cfg, id: String(cfg.id) }, court, key);
  let deposits: Deposit[] = [];
  const w = new Watcher(genesis, { chain: cfg.chain, view: (chain, seq) => viewOf(deposits)(chain, seq), bond: cfg.court?.bond ?? COURT_DEFAULTS.bond });
  const fetchPub = async (epoch: number): Promise<Publication | undefined> => {
    try {
      const r = await fetch(`${cfg.member}/publication?n=${epoch}&chain=${cfg.chain}`, { signal: AbortSignal.timeout(20_000) });
      return r.ok ? ((await r.json()) as Publication) : undefined;
    } catch {
      return undefined; // membre injoignable : comme un lot non publié
    }
  };
  const waiting: Parameters<typeof patrol>[3] = [];
  for (;;) {
    deposits = await anchor.deposits(cfg.chain);
    for (const r of await patrol(w, anchor, fetchPub, waiting)) say({ ...r, calls: r.calls.map((c) => ({ call: c.call, ok: c.result.ok, ...(c.result.error ? { error: c.result.error } : {}) })) });
    if (once) break;
    await new Promise((ok) => setTimeout(ok, (cfg.every ?? 30) * 1000));
  }
  if (anchor instanceof EvmAnchor || anchor instanceof CasperAnchor) anchor.close();
  else process.exit(0); // le client Solana garde une connexion ouverte
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const cfg = JSON.parse(fs.readFileSync(process.argv[2], "utf8")) as WatchConfig;
  void watch(cfg, process.argv.includes("--once"), (line) => console.log(JSON.stringify(line)));
}
