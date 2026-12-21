// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Rejoue un scénario sur le programme TEAL GÉNÉRÉ (src/gen-algorand.ts), déposé sur le réseau
// Algorand PRIVÉ et local de algorand-host/node.ts (un nœud `algod` en mode développeur, lancé
// pour l'essai puis arrêté ; aucun réseau public). La trace a la forme de celle de la machine de
// référence (src/scenario.ts).
//
// Ce qui est joué : chaque appel (une transaction NoOp signée par le compte nommé, selon la
// convention d'appel écrite en tête du fichier généré), sa réussite, son erreur ramenée au nom
// pivot (`pushint N; err` relu dans le message d'algod, table `AlgorandProject.errors`), la valeur
// renvoyée (dernier journal) et les lectures d'état (clés globales de l'application).
// Ce qui ne l'est pas : les soldes. Chaque transaction paie des frais, et aucun point d'entrée que
// le générateur écrit ne déplace de fonds : la trace rend `balances` vide et l'appelant compare le reste.
// Un montant joint n'est pas rejoué (le générateur bloque ces points d'entrée).
//
// Clés : les comptes du scénario sont créés en mémoire, alimentés par le compte de travail du nœud
// privé, et ne sont écrits nulle part.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateAlgorand, type AlgorandProject } from "./gen-algorand.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, type Arg, type J, type Scenario, type StepTrace } from "./scenario.ts";
import { acquireNode, AlgoNode, releaseNode } from "../algorand-host/node.ts";

// algosdk est installé chez l'interpréteur (algorand-host/node_modules) : on le prend là, sans le copier
type Sdk = typeof import("../algorand-host/node_modules/algosdk/dist/types/index.js");
// (la copie ESM, celle que charge algorand-host/node.ts : la copie CommonJS a ses propres classes d'adresse)
const algosdk = ((await import(new URL("../algorand-host/node_modules/algosdk/dist/esm/index.js", import.meta.url).href)) as { default: Sdk }).default;
type Account = ReturnType<Sdk["generateAccount"]>;

export { acquireNode, releaseNode };

const u64 = (v: bigint): Uint8Array => new Uint8Array(Buffer.from(v.toString(16).padStart(16, "0"), "hex"));

export interface AppOutcome {
  ok: boolean;
  /** nom pivot de l'erreur, ou le message d'algod s'il ne porte pas de numéro */
  error?: string;
  logs: Uint8Array[];
}

/** Nom de l'erreur d'un appel refusé, lu dans le message d'algod. */
export function algorandGenError(project: AlgorandProject, message: string): string {
  const m = /pushint (\d+); err/.exec(message);
  if (m) return project.errors[Number(m[1])] ?? `erreur ${m[1]}`;
  if (/budget exceeded/.test(message)) return "OutOfGas";
  return `algod : ${message.replace(/\s+/g, " ").slice(0, 300)}`;
}

/** Une application générée, déposée sur le nœud privé. */
export class GeneratedApp {
  readonly node: AlgoNode;
  readonly project: AlgorandProject;
  appId = 0;
  private notes = 0;

  private constructor(node: AlgoNode, project: AlgorandProject) {
    this.node = node;
    this.project = project;
  }

  /** Assemble le programme généré (`goal clerk compile`) et crée l'application depuis le compte de travail. */
  static async deploy(node: AlgoNode, project: AlgorandProject): Promise<GeneratedApp> {
    const app = new GeneratedApp(node, project);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-teal-gen-"));
    try {
      const programs = Object.entries(project.files).filter(([f]) => f.endsWith(".teal"));
      const [approval, clear] = programs.map(([f, text]) => {
        const file = path.join(dir, f);
        fs.writeFileSync(file, text);
        return AlgoNode.assemble(file);
      });
      if (!approval || !clear) throw new Error("le projet généré n'a pas ses deux programmes");
      const txn = algosdk.makeApplicationCreateTxnFromObject({
        sender: node.bank.addr,
        approvalProgram: approval,
        clearProgram: clear,
        numGlobalInts: project.schema.globalInts,
        numGlobalByteSlices: project.schema.globalBytes,
        numLocalInts: 0,
        numLocalByteSlices: 0,
        onComplete: algosdk.OnApplicationComplete.NoOpOC,
        suggestedParams: await node.params(),
      });
      const [r] = await node.submit([txn.signTxn(node.bank.sk)]);
      app.appId = Number(r!.applicationIndex);
      if (!app.appId) throw new Error("application non créée");
      return app;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  /** Un compte jetable, alimenté par le compte de travail (de quoi payer les frais de ses appels). */
  async account(): Promise<Account> {
    const a = algosdk.generateAccount();
    const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: this.node.bank.addr, receiver: a.addr, amount: 10_000_000, note: this.note(), suggestedParams: await this.node.params() });
    await this.node.submit([txn.signTxn(this.node.bank.sk)]);
    return a;
  }

  private note(): Uint8Array {
    return new TextEncoder().encode(`g${process.pid}-${this.notes++}`);
  }

  /** Un appel brut : arguments tels quels, et le type d'appel voulu (NoOp par défaut). */
  async invoke(from: Account, appArgs: Uint8Array[], onComplete: number = algosdk.OnApplicationComplete.NoOpOC, programs?: { approval: Uint8Array; clear: Uint8Array }): Promise<AppOutcome> {
    const txn = algosdk.makeApplicationCallTxnFromObject({ sender: from.addr, appIndex: this.appId, appArgs, onComplete, note: this.note(), suggestedParams: await this.node.params(), ...(programs ? { approvalProgram: programs.approval, clearProgram: programs.clear } : {}) });
    try {
      const [r] = await this.node.submit([txn.signTxn(from.sk)]);
      return { ok: true, logs: r!.logs ?? [] };
    } catch (e) {
      return { ok: false, error: algorandGenError(this.project, e instanceof Error ? e.message : String(e)), logs: [] };
    }
  }

  /** Appelle un point d'entrée selon la convention du générateur : nom, puis un mot de 8 octets par argument. */
  async call(from: Account, entry: string, args: bigint[]): Promise<AppOutcome> {
    const sel = this.project.selectors[entry];
    if (sel === undefined) throw new Error(`point d'entrée ${entry} inconnu du programme généré`);
    return this.invoke(from, [new Uint8Array(Buffer.from(sel, "hex")), ...args.map(u64)]);
  }

  /** Valeur d'une variable d'état (clé globale) ; une clé jamais écrite vaut 0. */
  async read(state: string): Promise<bigint> {
    const key = this.project.stateKeys[state];
    if (key === undefined) throw new Error(`état ${state} : pas écrit par le générateur TEAL`);
    const info = await this.node.algod.getApplicationByID(this.appId).do();
    for (const kv of info.params?.globalState ?? []) if (Buffer.from(kv.key).toString("hex") === key) return BigInt(kv.value.uint);
    return 0n;
  }
}

function word(v: Arg | undefined, t: Type): bigint {
  if (t.k === "bool") return v === true || v === "true" ? 1n : 0n;
  if (t.k === "uint" && (typeof v === "number" || typeof v === "string")) return BigInt(v);
  throw new Error(`valeur ${JSON.stringify(v)} de type ${t.k} : le rejeu TEAL ne sait pas l'écrire`);
}

const norm = (v: bigint, t: Type | undefined): J => (t?.k === "bool" ? v !== 0n : v.toString());

export interface AlgorandGenRun {
  project: AlgorandProject;
  trace: StepTrace[];
  appId: number;
}

/**
 * Joue un scénario sur le programme généré. Démarre le nœud privé s'il ne l'est pas et le rend à la
 * fin (le dernier à le rendre l'arrête) : un essai qui enchaîne plusieurs cas le garde ouvert avec
 * `acquireNode()` / `releaseNode()`.
 */
export async function runOnGeneratedAlgorand(m: PivotModule, sc: Scenario): Promise<AlgorandGenRun> {
  const project = generateAlgorand(m);
  const node = await acquireNode();
  try {
    const app = await GeneratedApp.deploy(node, project);
    const accounts = new Map<string, Account>();
    for (const name of Object.keys(sc.accounts)) accounts.set(name, await app.account());
    const trace: StepTrace[] = [];
    for (const s of sc.steps) {
      const t: StepTrace = { step: describeStep(s), balances: {} };
      if ("read" in s) {
        const st = m.state.find((x) => x.name === s.read);
        if (!st) throw new Error(`état ${s.read} inconnu`);
        t.read = norm(await app.read(s.read), st.value);
      } else {
        const ep = m.entrypoints.find((e) => e.name === s.call);
        if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
        if (s.value !== undefined && BigInt(s.value) !== 0n) throw new Error(`${s.call} : un montant joint ne se rejoue pas sur le programme TEAL généré`);
        const from = accounts.get(s.from);
        if (!from) throw new Error(`compte ${s.from} inconnu du scénario`);
        // un point d'entrée bloqué échoue avant de lire ses arguments : on ne les écrit que s'ils s'écrivent
        const blocked = project.stats.blockedNames.includes(ep.name);
        let args: bigint[] = [];
        try {
          args = ep.params.map((p) => word((s.args ?? {})[p.name], p.type));
        } catch (e) {
          if (!blocked) throw e;
        }
        const r = await app.call(from, ep.name, args);
        t.ok = r.ok;
        if (!r.ok) t.error = r.error!;
        else {
          const last = r.logs[r.logs.length - 1];
          if (ep.returns && last) t.returned = norm(BigInt(`0x${Buffer.from(last).toString("hex") || "0"}`), ep.returns);
          t.events = [];
        }
      }
      trace.push(t);
    }
    return { project, trace, appId: app.appId };
  } finally {
    await releaseNode();
  }
}
