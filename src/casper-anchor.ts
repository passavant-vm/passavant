// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre-tribunal sur un vrai nœud Casper, par son interface réseau.
//
// Pendant de src/evm-anchor.ts et src/solana-anchor.ts. Le dialogue avec le nœud passe par un
// petit pilote Rust (casper-host/bin/livenet.rs, environnement « livenet » d'Odra) lancé comme
// processus : une ligne JSON par opération. Ce qui est propre à Casper :
//   - pas de simulation : un appel refusé est une transaction payée, dont on lit le code d'erreur ;
//   - l'heure que voient les programmes est celle du bloc ; ici on prend l'horloge locale, moins une marge ;
//   - une adresse est le condensé du compte (32 octets).
// La clé du compte est un fichier dont le chemin vient de la configuration ; elle n'est jamais lue ici.
//
// Essayé contre un réseau local (cctl). Rien n'a été déployé ailleurs.
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomBytes } from "node:crypto";
import path from "node:path";
import readline from "node:readline";
import { compileProgram, listBlob, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import type { Deposit } from "./offchain.ts";
import { casperErrorCode } from "./run-casper.ts";
import type { AnchorPort, Sent } from "./watcher.ts";

const DIR = new URL("../casper-host/", import.meta.url).pathname;
export interface CasperNode {
  /** adresse RPC du nœud, par exemple http://127.0.0.1:11101 */
  node: string;
  /** nom de la chaîne (chainspec), par exemple cspr-dev-cctl */
  chainName: string;
  /** flux d'événements du nœud */
  events: string;
  /** fichier de la clé secrète du compte (PEM) */
  secretKeyPath: string;
  /** binaire du pilote (cargo build --features livenet --bin pivot_host_casper_livenet) */
  driver: string;
}
export interface CasperAnchorAddress {
  /** adresse du contrat interpréteur */
  host: string;
  /** numéro du programme (l'ancre) dans l'interpréteur */
  id: number;
}

function encodeWord(t: Type, v: unknown): string {
  if (t.k === "bool") return `0x${(v ? 1n : 0n).toString(16).padStart(64, "0")}`;
  if (t.k === "address" || t.k === "bytes32") return String(v).toLowerCase();
  if (t.k === "uint") return `0x${BigInt(v as string | number | bigint).toString(16).padStart(64, "0")}`;
  throw new Error(`type ${t.k} : non pris en charge par ce client`);
}
const decodeWord = (t: Type, w: string): unknown => (t.k === "bool" ? BigInt(w) !== 0n : t.k === "uint" ? BigInt(w) : w);

/** Le pilote : un processus, une question à la fois. */
class Driver {
  private proc: ChildProcessWithoutNullStreams;
  private waiting: ((line: string) => void)[] = [];
  private errors = "";
  constructor(cfg: CasperNode) {
    this.proc = spawn(cfg.driver, [], { cwd: DIR, env: { ...process.env, ODRA_CASPER_LIVENET_NODE_ADDRESS: cfg.node, ODRA_CASPER_LIVENET_CHAIN_NAME: cfg.chainName, ODRA_CASPER_LIVENET_EVENTS_URL: cfg.events, ODRA_CASPER_LIVENET_SECRET_KEY_PATH: path.resolve(cfg.secretKeyPath) } });
    readline.createInterface({ input: this.proc.stdout }).on("line", (line) => {
      // le pilote ne répond que par des objets JSON ; le reste est le journal d'Odra
      if (line.startsWith("{")) this.waiting.shift()?.(line);
    });
    this.proc.stderr.on("data", (d: Buffer) => (this.errors = (this.errors + d.toString()).slice(-2000)));
    this.proc.on("exit", () => {
      for (const w of this.waiting.splice(0)) w(JSON.stringify({ error: `le pilote Casper s'est arrêté : ${this.errors.slice(-600)}` }));
    });
  }
  ask(op: Record<string, unknown>): Promise<Record<string, unknown>> {
    return new Promise((ok, ko) => {
      this.waiting.push((line) => {
        const r = JSON.parse(line) as Record<string, unknown>;
        if (typeof r.error === "string") ko(new Error(r.error));
        else ok(r);
      });
      this.proc.stdin.write(`${JSON.stringify(op)}\n`);
    });
  }
  close(): void {
    this.proc.kill();
  }
}

/** Dépose l'interpréteur puis l'ancre sur le nœud. */
export async function deployCasperAnchor(cfg: CasperNode, module: PivotModule): Promise<CasperAnchorAddress> {
  const d = new Driver(cfg);
  try {
    const host = String((await d.ask({ op: "deploy", gas: "800000000000" })).address);
    const id = Number((await d.ask({ op: "add_program", code: compileProgram(module).code, gas: "800000000000" })).id);
    return { host, id };
  } finally {
    d.close();
  }
}

export class CasperAnchor implements AnchorPort {
  readonly where: CasperAnchorAddress;
  private program: Program;
  private module: PivotModule;
  private driver: Driver;
  private ready: Promise<unknown>;
  private names = new Map<number, string>();
  /** paiement proposé pour un appel, en motes */
  gas = "500000000000";

  constructor(cfg: CasperNode, where: CasperAnchorAddress, module: PivotModule) {
    this.where = where;
    this.module = module;
    this.program = compileProgram(module);
    for (const [selector, name] of Object.entries(this.program.errors)) this.names.set(casperErrorCode(selector), name);
    this.driver = new Driver(cfg);
    this.ready = this.driver.ask({ op: "load", address: where.host });
  }
  close(): void {
    this.driver.close();
  }
  /** L'adresse de ce compte, telle que l'ancre la voit. */
  async me(): Promise<string> {
    await this.ready;
    return String((await this.driver.ask({ op: "me" })).word);
  }
  /** Une heure que le prochain bloc aura sûrement dépassée. */
  async now(): Promise<number> {
    return Math.floor(Date.now() / 1000) - 30;
  }
  async read(state: string, key?: unknown): Promise<unknown> {
    await this.ready;
    const st = this.module.state.find((x) => x.name === state);
    const lay = this.program.state[state];
    if (!st || !lay) throw new Error(`état ${state} inconnu`);
    const k = st.key ? encodeWord(st.key, key) : `0x${"00".repeat(32)}`;
    return decodeWord(st.value, String((await this.driver.ask({ op: "peek", id: this.where.id, state: lay.index, keyed: st.layout !== "value", key: k })).word));
  }
  /** Arguments d'un appel, tels que le pilote les attend : les mots, puis les listes. */
  private encode(call: string, args: Record<string, unknown>) {
    const entry = this.program.entries.find((e) => e.name === call);
    const ep = this.module.entrypoints.find((e) => e.name === call);
    if (!entry || !ep || entry.blocked) throw new Error(`point d'entrée ${call} inconnu`);
    const words: string[] = [];
    const lists: { index: number; words: string[] }[] = [];
    for (const [index, p] of ep.params.entries()) {
      const v = args[p.name];
      if (v === undefined) throw new Error(`${call} : argument ${p.name} manquant`);
      if (p.type.k === "array") {
        const of = p.type.of;
        lists.push({ index, words: (v as unknown[]).map((x) => encodeWord(of, x)) });
        words.push(`0x${"00".repeat(32)}`);
      } else words.push(encodeWord(p.type, v));
    }
    return { entry, ep, words, blob: `0x${listBlob(lists)}` };
  }
  /** `cosignatures` : enregistrements rendus par `cosignAnswer`, ajoutés après les listes. */
  async send(call: string, args: Record<string, unknown>, value: number | bigint = 0, cosignatures: string[] = []): Promise<Sent> {
    await this.ready;
    const { entry, ep, words, blob } = this.encode(call, args);
    const r = await this.driver.ask({ op: "invoke", id: this.where.id, entry: entry.index, args: words, blob: blob + cosignatures.map((c) => c.replace(/^0x/, "")).join(""), value: BigInt(value).toString(), gas: this.gas });
    if (r.ok !== true) {
      // sur un vrai nœud, le code de l'erreur n'arrive que dans le texte (« User error: 5980 »)
      const code = Number(r.code) || Number(/User error: (\d+)/.exec(String(r.detail ?? ""))?.[1] ?? 0);
      return { ok: false, error: this.names.get(code) ?? `Refus(${code} ${String(r.detail ?? "").slice(0, 160)})` };
    }
    return { ok: true, ...(ep.returns ? { returned: decodeWord(ep.returns, String(r.ret)) } : {}) };
  }
  // ── cosignature entre processus (mêmes trois opérations que les clients EVM et Solana)

  /** Ce que l'appelant envoie aux cosignataires : son adresse (elle entre dans ce qu'ils signent). */
  cosignRequest(_call: string, _args: Record<string, unknown>, _cosigners: string[]): Promise<string> {
    return this.me();
  }
  /** Le cosignataire recalcule lui-même ce qu'il signe à partir des arguments. */
  async cosignAnswer(call: string, args: Record<string, unknown>, request: string): Promise<string> {
    await this.ready;
    const { entry, words, blob } = this.encode(call, args);
    const nonce = `0x${randomBytes(32).toString("hex")}`;
    return String((await this.driver.ask({ op: "cosign", id: this.where.id, entry: entry.index, args: words, blob, caller: request, value: "0", nonce })).record);
  }
  sendCosigned(call: string, args: Record<string, unknown>, _request: string, answers: string[]): Promise<Sent> {
    return this.send(call, args, 0, answers);
  }

  async deposits(chain: string): Promise<Deposit[]> {
    const n = Number(await this.read("deposits"));
    const out: Deposit[] = [];
    for (let seq = 1; seq <= n; seq++) out.push({ chain, seq, account: String(await this.read("dep_account", seq)), amount: String(await this.read("dep_amount", seq)) });
    return out;
  }
}
