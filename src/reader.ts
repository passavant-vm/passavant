#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Un lecteur comme processus : `node src/reader.ts config.json`
//
// Lecture entre chaînes (voir `reads` dans src/court.ts) : un lecteur lit l'ancre de chaque chaîne
// et rapporte aux autres ancres ce qu'il y voit — les époques scellées, un arrêt. Un rapport ne
// vaut que cosigné par assez de lecteurs ; chacun ne cosigne que ce qu'il a lu lui-même.
//   POST /round    une ronde : lit chaque ancre, rapporte aux autres ce qui manque (cosigné par ses pairs)
//   POST /cosign   un autre lecteur demande : cosignerais-tu ce rapport ? Oui seulement si ce lecteur lit la même chose.
//   GET  /status   nom, chaînes lues
// La clé du compte du lecteur sur chaque chaîne n'est jamais dans le fichier : `keyEnv` nomme la
// variable d'environnement qui la contient.
import fs from "node:fs";
import http from "node:http";
import { Keypair } from "@solana/web3.js";
import { courtAnchor, type CourtOptions } from "./court.ts";
import { EvmAnchor } from "./evm-anchor.ts";
import type { PivotModule } from "./ir.ts";
import { chainWord, type EscrowRule, type Genesis } from "./offchain.ts";
import { SolanaAnchor } from "./solana-anchor.ts";
import type { Arg } from "./scenario.ts";
import { relay, type Sent } from "./watcher.ts";

export interface ReaderConfig {
  name: string;
  port: number;
  host?: string;
  /** tous les lecteurs, celui-ci compris, dans l'ordre où les ancres les connaissent */
  readers: { name: string; url: string }[];
  threshold: number;
  chains: string[];
  programs: { name: string; file: string; escrow?: EscrowRule[] }[];
  /** une ancre-tribunal par chaîne */
  anchors: { kind?: "evm" | "solana"; rpc: string; host: string; id: string | number; chain: string; keyEnv: string; court?: Omit<CourtOptions, "programs" | "chain"> }[];
  /** secondes entre deux rondes (sans : seulement sur demande, POST /round) */
  every?: number;
}
type Report = { from: string; to: string; call: string; epoch: number; ok: boolean; error?: string };

export function startReader(cfg: ReaderConfig): Promise<http.Server> {
  const me = cfg.readers.findIndex((r) => r.name === cfg.name);
  if (me < 0) throw new Error(`${cfg.name} ne figure pas dans la liste des lecteurs`);
  const genesis: Genesis = { programs: cfg.programs.map((p) => ({ name: p.name, module: JSON.parse(fs.readFileSync(p.file, "utf8")) as PivotModule, ...(p.escrow ? { escrow: p.escrow } : {}) })), chains: cfg.chains, coins: true };
  const anchors = new Map(
    cfg.anchors.map((a) => {
      const key = process.env[a.keyEnv];
      if (!key) throw new Error(`${cfg.name} : la variable ${a.keyEnv} (clé du compte sur la chaîne) est vide`);
      const court = courtAnchor({ ...a.court, programs: genesis.programs, chain: a.chain, coins: true });
      return [a.chain, a.kind === "solana" ? new SolanaAnchor({ ...a, id: Number(a.id) }, court, Keypair.fromSeed(Buffer.from(key.replace(/^0x/, ""), "hex"))) : new EvmAnchor({ ...a, id: String(a.id) }, court, key)] as const;
    }),
  );
  /** Ce lecteur lit-il lui-même, sur la chaîne `from`, ce que dit le rapport ? */
  async function sees(from: string, call: string, args: Record<string, Arg>): Promise<string | undefined> {
    const a = anchors.get(from);
    if (!a || args.chain !== chainWord(from)) return "chaîne inconnue";
    if (call === "read_sealed") {
      const e = Number(args.e);
      if (Number(await a.read("sealed")) < e) return `l'époque ${e} n'est pas scellée sur ${from}`;
      return String(await a.read("cp_final", e)) === args.root ? undefined : `autre racine pour l'époque ${e} sur ${from}`;
    }
    if (call === "read_halted") {
      if (!(await a.read("halted"))) return `${from} n'est pas arrêtée`;
      return Number(await a.read("head")) === Number(args.upto) ? undefined : `${from} s'est arrêtée à une autre époque`;
    }
    return "rapport inconnu";
  }
  const post = async (url: string, body: unknown): Promise<unknown> => (await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(20_000) })).json();

  /** Une ronde : pour chaque couple de chaînes, rapporter à l'une ce qui est lu sur l'autre. */
  async function round(): Promise<Report[]> {
    const out: Report[] = [];
    for (const [from, source] of anchors)
      for (const [to, target] of anchors) {
        if (from === to) continue;
        const send = async (call: string, base: Record<string, Arg>): Promise<Sent> => {
          // ce lecteur appelle ; d'autres cosignent, jusqu'au seuil, chacun après avoir lu lui-même
          const records: string[] = [];
          const chosen: number[] = [me];
          let request: string | undefined;
          let args: Record<string, Arg> = base;
          const others = cfg.readers.map((_, i) => i).filter((i) => i !== me);
          // les cosignataires doivent être connus avant de signer : on demande d'abord qui lit la même chose
          const willing: number[] = [];
          for (const i of others) {
            if (willing.length >= cfg.threshold - 1) break;
            const r = (await post(`${cfg.readers[i].url}/cosign`, { from, to, call, args: base }).catch(() => ({}))) as { agree?: boolean };
            if (r.agree) willing.push(i);
          }
          if (willing.length < cfg.threshold - 1) return { ok: false, error: "pas assez de lecteurs d'accord" };
          chosen.push(...willing);
          args = { ...base, signer_ix: [...chosen].sort((x, y) => x - y) };
          const cosigners: string[] = [];
          for (const i of willing) cosigners.push(String(await target.read("reader", i)));
          request = await target.cosignRequest(call, args, cosigners);
          for (const i of willing) {
            const r = (await post(`${cfg.readers[i].url}/cosign`, { from, to, call, args, request }).catch((e: unknown) => ({ reason: String(e) }))) as { record?: string; reason?: string };
            if (!r.record) return { ok: false, error: `cosignature refusée par ${cfg.readers[i].name} : ${r.reason ?? "?"}` };
            records.push(r.record);
          }
          return target.sendCosigned(call, args, request, records);
        };
        for (const r of await relay(from, source, target, send)) out.push({ from, to, call: r.call, epoch: r.epoch, ok: r.result.ok, ...(r.result.error ? { error: r.result.error } : {}) });
      }
    return out;
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://local");
    const reply = (code: number, body: unknown): void => {
      res.writeHead(code, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(body));
    };
    let text = "";
    req.on("data", (c) => (text.length < 1 << 20 ? (text += c) : req.destroy()));
    req.on("end", () => {
      void (async () => {
        try {
          if (req.method === "GET" && url.pathname === "/status") return reply(200, { name: cfg.name, chains: [...anchors.keys()] });
          if (req.method === "POST" && url.pathname === "/round") return reply(200, { reports: await round() });
          if (req.method === "POST" && url.pathname === "/cosign") {
            const { from, to, call, args, request } = JSON.parse(text) as { from: string; to: string; call: string; args: Record<string, Arg>; request?: string };
            const target = anchors.get(to);
            if (!target || from === to) return reply(200, { reason: "chaîne inconnue" });
            // jamais sur parole : ce lecteur relit la chaîne source avant de répondre
            const reason = await sees(from, call, args);
            if (reason) return reply(200, { agree: false, reason });
            return reply(200, request === undefined ? { agree: true } : { agree: true, record: await target.cosignAnswer(call, args, request) });
          }
          reply(404, { error: "inconnu" });
        } catch (e) {
          reply(400, { error: e instanceof Error ? e.message : String(e) });
        }
      })();
    });
  });
  if (cfg.every) setInterval(() => void round().then((r) => r.length && console.log(JSON.stringify(r))).catch((e: unknown) => console.error(String(e))), cfg.every * 1000).unref();
  return new Promise((ok) => server.listen(cfg.port, cfg.host ?? "127.0.0.1", () => ok(server)));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const cfg = JSON.parse(fs.readFileSync(process.argv[2], "utf8")) as ReaderConfig;
  void startReader(cfg).then(() => console.log(`lecteur ${cfg.name} : http://${cfg.host ?? "127.0.0.1"}:${cfg.port}`));
}
