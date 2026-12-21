// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Algorand (algorand-host/, TEAL) : le MÊME programme pivot que celui donné aux autres
// interpréteurs, exécuté par une application AVM sur un réseau Algorand PRIVÉ et local (un nœud
// `algod` en mode développeur, lancé pour l'essai puis arrêté ; aucun réseau public). Ce fichier
// traduit un scénario en groupes de transactions, puis remet ce qu'il observe sous la forme commune
// pour le comparer à la machine de référence.
//
// Ce qui diffère sur Algorand, et comment c'est joué ici :
// - un appel est un groupe atomique signé par l'appelant : paiement (commission + montant joint),
//   appel de l'application, et au besoin suite des arguments, cosignatures, dépôt et retrait de
//   jetons. Un échec est le refus du groupe par algod ; son message porte le sélecteur de l'erreur ;
// - la valeur renvoyée et les événements sont lus dans les journaux de la transaction, l'état dans
//   les boîtes de l'application ;
// - frais : les transactions des comptes du scénario ont des frais nuls, un compte de travail porte
//   ceux du groupe (mise en commun) et le dépôt de stockage. Les soldes se comparent donc à l'unité
//   près ; un compte a pour solde son solde minimal + le solde du scénario, et c'est algod qui refuse
//   un montant joint qu'il ne peut pas payer ;
// - le solde du « contrat » est ce que l'hôte doit au programme (ses comptes) ; à chaque étape on
//   vérifie que le compte de l'application couvre son solde minimal, tout ce qu'il doit, et qu'il
//   détient exactement les jetons qu'il doit ;
// - plusieurs signataires : chaque cosignataire signe un appel « c » du même groupe ;
// - jetons (ASA) : un programme ne peut rien prélever dans un compte Algorand. Avant l'appel,
//   l'appelant dépose ses jetons chez l'hôte (dans le groupe même) ; après, il reprend le reste.
//   Tous les comptes du scénario sont inscrits aux jetons du scénario (sinon ils ne peuvent rien recevoir) ;
// - l'heure : celle du dernier bloc, que le banc avance à la demande (elle ne recule pas).
import { compileProgram, decodeWord, encodeWord, errorSelector, isLongText, isTextHandle, listBlob, listOf, textBlob, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";
import { AlgoHost, hashWords256, hostErrorSelectors, PROTOCOL, type AlgoCall, type AlgoOutcome } from "../algorand-host/harness.ts";
import { acquireNode, releaseNode } from "../algorand-host/node.ts";
import { id as keccakText } from "ethers";

export { acquireNode, releaseNode };

export interface AlgorandRun {
  trace: StepTrace[];
  program: Program;
  /** commissions perçues par l'hôte à la fin du scénario (microalgos) */
  feesAccrued: bigint;
  /** budget AVM consommé par chaque appel du scénario (tout le groupe) */
  cost: number[];
  /** détail de chaque appel : budget, forme du groupe, journaux */
  calls: AlgoOutcome[];
  /** dépôt du programme : budget, transactions du groupe, octets, dépôt de stockage */
  deploy: { budget: number; txns: number; bytes: number; deposit: bigint };
  /** numéro du programme principal chez l'hôte */
  id: number;
  /** paramètres du protocole essayé */
  limits: typeof PROTOCOL;
}

/**
 * Joue un scénario sur l'interpréteur Algorand. Démarre le nœud privé s'il ne l'est pas et le rend à
 * la fin (le dernier à le rendre l'arrête) : un essai qui enchaîne plusieurs cas peut le garder
 * ouvert avec `acquireNode()` / `releaseNode()`.
 */
export async function runOnAlgorandHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour } = {}): Promise<AlgorandRun> {
  const node = await acquireNode();
  try {
    return await play(await AlgoHost.create(node, { ...(opts.fee !== undefined ? { fee: opts.fee } : {}) }), m, sc, opts);
  } finally {
    await releaseNode();
  }
}

/** Erreurs de l'hôte : sélecteur → nom. Vérifie que la source du contrat porte bien les sélecteurs de src/bytecode.ts. */
export function algorandHostErrors(): Map<string, string> {
  const errors = new Map<string, string>();
  for (const [name, sel] of hostErrorSelectors()) {
    if (sel !== errorSelector(name)) throw new Error(`algorand-host/pivot_host.teal : le sélecteur de ${name} devrait être ${errorSelector(name)}`);
    errors.set(sel, name);
  }
  return errors;
}

/**
 * Nom de l'erreur d'un appel refusé. Une erreur pivot est lue dans le message d'algod (sélecteur) ;
 * le reste est un refus propre à Algorand :
 * - `InsufficientBalance` : algod a refusé le paiement de l'appelant (montant joint au-delà de ce qu'il peut dépenser) ;
 * - `OutOfGas` : budget d'opcodes du groupe épuisé ;
 * - `OutOfReferences` : plus de boîtes (ou de volume de boîtes) que le groupe ne peut en déclarer ;
 * - `OutOfLogs` : plus de 32 journaux ou de 1 024 octets de journaux dans l'appel ;
 * - `Revert(…)` : tout autre refus de l'AVM (pile, types, code d'octets invalide…).
 */
export function algorandError(x: AlgoOutcome, errors: Map<string, string>): string {
  const message = x.message ?? "";
  if (x.selector) return errors.get(x.selector) ?? `Revert(0x${x.selector})`;
  if (x.unpaid && /overspend|below min/.test(message)) return "InsufficientBalance";
  if (/dynamic cost budget exceeded/.test(message)) return "OutOfGas";
  if (/invalid Box reference|unavailable|box (read|write) budget/.test(message)) return "OutOfReferences";
  if (/too many log calls|program logs too large/.test(message)) return "OutOfLogs";
  return `Revert(${message.replace(/^.*?transaction [A-Z2-7]{52}: /, "").replace(/\. Details:.*$/, "").slice(0, 160)})`;
}

async function play(host: AlgoHost, m: PivotModule, sc: Scenario, opts: { neighbour?: Neighbour }): Promise<AlgorandRun> {
  const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
  const addresses = new Map<string, string>([["@0", hex64(0n)]]);
  const names = new Map<string, string>([[hex64(0n), "@0"]]);
  const register = (name: string, word: bigint) => {
    addresses.set(name, hex64(word));
    names.set(hex64(word), name);
  };

  const prepare = (mod: PivotModule, links: Record<string, string[]> = {}) => {
    const program = compileProgram(mod, { links });
    const word = (v: unknown, t: Type): string => {
      // adresse : déjà un mot (compte nommé, jeton), ou constante de 20 octets du programme
      if (t.k === "address") return `0x${String(v).slice(2).toLowerCase().padStart(64, "0")}`;
      if (t.k === "named") {
        const d = mod.types.find((x) => x.name === t.name);
        if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
      }
      return encodeWord(mod, t, v);
    };
    const chain: Chain = {
      label: (a) => names.get(a.toLowerCase()),
      address: (n) => {
        const a = addresses.get(n);
        if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
        return a;
      },
      // même calcul que l'instruction KEY du contrat : SHA-256 des mots mis bout à bout
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        const parts = def.parts.map((p) => (p.k === "lit" ? keccakText(p.value) : word(args[def.params.findIndex((x) => x.name === p.name)], def.params[def.params.findIndex((x) => x.name === p.name)].type)));
        return hex64(hashWords256(parts.map((p) => BigInt(p))));
      },
    };
    return { mod, word, tr: new Translator(mod, chain), program };
  };

  const peer = opts.neighbour ? prepare(opts.neighbour.m) : undefined;
  const p = prepare(m, linksOf(opts.neighbour));

  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  for (const a of accounts) register(a, await host.account(a, BigInt(sc.accounts[a.slice(1)])));
  const tokens = new Map<string, number>();
  for (const [tok, holders] of Object.entries(sc.tokens ?? {})) {
    const asset = await host.token(tok, Object.entries(holders).map(([a, amount]) => [`@${a}`, BigInt(amount)]));
    tokens.set(`$${tok}`, asset);
    register(`$${tok}`, BigInt(asset));
  }
  const bytes = (program: Program) => new Uint8Array(Buffer.from(program.code.slice(2), "hex"));
  let peerId = 0;
  if (peer) {
    const d = await host.deploy(bytes(peer.program));
    peerId = d.id;
    if (opts.neighbour!.name) register(`@${opts.neighbour!.name}`, d.address);
  }
  const main = await host.deploy(bytes(p.program));
  register("@contract", main.address);

  // sélecteurs → noms d'erreurs ; ceux de l'hôte sont relus dans la source du contrat
  const errors = algorandHostErrors();
  for (const [sel, name] of Object.entries({ ...(peer?.program.errors ?? {}), ...p.program.errors })) errors.set(sel, name);

  const callOf = async (q: ReturnType<typeof prepare>, id: number, s: Extract<Step, { call: string }>): Promise<AlgoCall> => {
    const entry = q.program.entries.find((e) => e.name === s.call);
    const ep = q.mod.entrypoints.find((e) => e.name === s.call);
    if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    const args: bigint[] = [];
    const lists: { index: number; words: string[] }[] = [];
    const texts: { index: number; text: string }[] = [];
    if (!entry.blocked)
      for (const [i, prm] of ep.params.entries()) {
        const v = await q.tr.resolve((s.args ?? {})[prm.name], prm.type);
        const of = listOf(q.mod, prm.type);
        if (of) {
          // une liste : ses éléments suivent les arguments, l'interpréteur met sa désignation à la place
          lists.push({ index: i, words: (v as unknown[]).map((x) => q.word(x, of)) });
          args.push(0n);
        } else if (isLongText(prm.type, v)) {
          // un texte long accompagne les arguments ; l'interpréteur met son mot à la place
          texts.push({ index: i, text: String(v) });
          args.push(0n);
        } else args.push(BigInt(q.word(v, prm.type)));
      }
    const cosigners = [...new Set((s.signers ?? []).filter((x) => x !== s.from))].map((x) => `@${x}`);
    return { from: `@${s.from}`, program: id, entry: entry.index, attached: BigInt(s.value ?? 0), args, blob: new Uint8Array(Buffer.from(textBlob(texts) + listBlob(lists), "hex")), cosigners };
  };

  // le voisin d'abord, sans trace
  for (const s of opts.neighbour?.steps ?? []) {
    if (!("call" in s)) continue;
    if (s.at !== undefined) await host.setTime(s.at);
    await host.call(await callOf(peer!, peerId, s));
  }

  const texts = new Map<string, string>();
  const unword = async (w: bigint, t: Type): Promise<unknown> => {
    const h = hex64(w);
    // adresse sans nom tenant sur 20 octets (constante du programme) : même écriture que la machine de référence
    if (t.k === "address") return names.has(h) || w >> 160n !== 0n ? h : `0x${w.toString(16).padStart(40, "0")}`;
    if (t.k === "string" && isTextHandle(h) && !texts.has(h)) {
      const b = await host.text(w);
      if (b) texts.set(h, b.toString("utf8"));
    }
    return decodeWord(m, t, h, texts);
  };
  const rebuild = (words: { path: string; value: unknown }[]): unknown => {
    if (words.length === 1 && words[0].path === "") return words[0].value;
    const o: Record<string, unknown> = {};
    for (const w of words) {
      const parts = w.path.split(".");
      let cur = o;
      for (const part of parts.slice(0, -1)) cur = (cur[part] ??= {}) as Record<string, unknown>;
      cur[parts[parts.length - 1]] = w.value;
    }
    return o;
  };

  const trace: StepTrace[] = [];
  const calls: AlgoOutcome[] = [];
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const lay = p.program.state[s.read];
      if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key = s.key !== undefined && kt ? BigInt(p.word(await p.tr.resolve(s.key, kt), kt)) : 0n;
      const keyed = st.layout !== "value";
      if (st.layout === "records" && (await host.peek(main.id, lay.index, keyed, key, 0)) === 0n) t.read = null;
      else {
        const words: { path: string; value: unknown }[] = [];
        for (const w of lay.words) words.push({ path: w.path, value: await unword(await host.peek(main.id, lay.index, keyed, key, w.offset), w.type) });
        t.read = p.tr.norm(rebuild(words), st.value);
      }
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      if (s.at !== undefined) await host.setTime(s.at);
      const x = await host.call(await callOf(p, main.id, s));
      calls.push(x);
      t.ok = x.ok;
      if (!x.ok) t.error = algorandError(x, errors);
      else {
        if (ep.returns) t.returned = p.tr.norm(await unword(x.result, ep.returns), ep.returns);
        t.events = [];
        // comme la machine de référence : seulement les événements du programme appelé, pas ceux d'un programme qu'il appelle
        for (const e of x.events.filter((y) => y.program === main.id)) {
          const ev = p.program.events[hex64(e.topic)];
          if (!ev) t.events.push({ name: `?${hex64(e.topic)}`, args: [] });
          else {
            const args: J[] = [];
            for (const [n, ty] of ev.types.entries()) args.push(p.tr.norm(await unword(e.words[n], ty), ty));
            t.events.push({ name: ev.name, args });
          }
        }
      }
    }
    // solvabilité : le compte de l'application couvre son solde minimal et ce qu'il doit ; il détient exactement les jetons dus
    const held = await host.hostAccount();
    const owed = await host.owed();
    const mine = await host.nativeBalance(main.id);
    const theirs = peerId ? await host.nativeBalance(peerId) : 0n;
    if (owed !== mine + theirs + (await host.feesAccrued())) throw new Error(`interpréteur Algorand : après « ${t.step} » l'hôte dit devoir ${owed} mais ses comptes font ${mine} + ${theirs} + commissions`);
    if (held.amount - held.min < owed) throw new Error(`interpréteur Algorand : après « ${t.step} » l'hôte détient ${held.amount} (solde minimal ${held.min}) mais doit ${owed}`);
    const native: Record<string, string> = {};
    const balances: StepTrace["balances"] = { native };
    const seen = new Map<string, Awaited<ReturnType<AlgoHost["balanceOf"]>>>();
    for (const a of accounts) {
      const b = await host.balanceOf(a);
      seen.set(a, b);
      native[a] = b.native.toString();
    }
    native["@contract"] = mine.toString();
    for (const [tok, asset] of tokens) {
      const mineTok = await host.tokenBalance(main.id, asset);
      const due = mineTok + (peerId ? await host.tokenBalance(peerId, asset) : 0n);
      if ((held.assets.get(asset) ?? 0n) !== due) throw new Error(`interpréteur Algorand : après « ${t.step} » l'hôte détient ${held.assets.get(asset) ?? 0n} ${tok} mais en doit ${due}`);
      balances[tok] = { ...Object.fromEntries(accounts.map((a) => [a, (seen.get(a)!.assets.get(asset) ?? 0n).toString()])), "@contract": mineTok.toString() };
    }
    t.balances = balances;
    trace.push(t);
  }
  return { trace, program: p.program, feesAccrued: await host.feesAccrued(), cost: calls.map((c) => c.budget), calls, deploy: { budget: main.budget, txns: main.txns, bytes: bytes(p.program).length, deposit: main.deposit }, id: main.id, limits: PROTOCOL };
}
