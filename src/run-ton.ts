// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur TON (ton-host/, FunC) : le MÊME programme pivot que celui donné aux autres
// interpréteurs, exécuté par un contrat TVM dans l'émulateur local `@ton/sandbox` (aucun nœud,
// aucun réseau). Ce fichier traduit un scénario en messages, puis remet ce qu'il observe sous la
// forme commune pour le comparer à la machine de référence.
//
// Ce qui diffère sur TON, et comment c'est joué ici :
// - un appel est un message interne du portefeuille de l'appelant ; un échec est le code de sortie
//   de la transaction de l'hôte (le message revient à l'appelant) ;
// - la valeur renvoyée est lue dans le message de réponse, les événements dans les messages
//   sortants externes, l'état par une méthode de lecture (`peek_word`) ;
// - les soldes des comptes sont ceux de l'émulateur. Pour qu'ils se comparent à l'unité près, les
//   prix du gaz et de l'acheminement sont mis à zéro par défaut (`fees: "zero"`) : le gaz reste
//   compté et plafonné. Avec `fees: "real"` seul le solde du contrat reste comparable ;
// - le solde du « contrat » est ce que l'hôte doit au programme (ses comptes) ; à chaque étape on
//   vérifie que le solde réel de l'hôte couvre tout ce qu'il doit ;
// - plusieurs signataires : chaque cosignataire envoie d'abord un message d'accord ;
// - jetons : non pris en charge (les jettons de TON sont asynchrones) — refusés ici, avant tout envoi.
import { compileProgram, decodeWord, deriveKey, encodeWord, errorSelector, isLongText, isTextHandle, listOf, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";
import { hostErrorCodes, TonHost, type TonCall, type TonOutcome } from "../ton-host/harness.ts";

/** Code de sortie TVM (16 bits) d'un sélecteur de 4 octets : 256 + sélecteur mod 65000. */
export const tonErrorCode = (selector: string) => 256 + (Number.parseInt(selector, 16) % 65000);

/** Opcodes que l'interpréteur TON ne porte pas (jetons). */
export const TON_UNSUPPORTED: Record<number, string> = { 0x61: "TOKEN (transfert de jetons)", 0x66: "TOKBAL (solde en jetons)", 0x67: "TOKBALOF (solde en jetons d'un tiers)", 0x68: "TOKDEC (décimales d'un jeton)" };

/** Octets qui suivent chaque opcode (0x71 : 2 octets de longueur, puis le texte). */
const IMMEDIATE: Record<number, number> = { 0x01: 32, 0x02: 1, 0x10: 1, 0x11: 1, 0x12: 0, 0x13: 0, 0x14: 0, 0x15: 0, 0x16: 0, 0x17: 0, 0x18: 4, 0x19: 1, 0x1a: 0, 0x20: 1, 0x21: 1, 0x22: 1, 0x23: 0, 0x24: 0, 0x25: 0, 0x26: 4, 0x27: 1, 0x30: 6, 0x31: 2, 0x32: 0, 0x33: 2, 0x34: 1, 0x35: 1, 0x36: 2, 0x37: 0, 0x40: 2, 0x41: 2, 0x42: 2, 0x43: 4, 0x44: 33, 0x45: 0, 0x46: 0, 0x50: 1, 0x60: 0, 0x61: 0, 0x65: 0, 0x66: 0, 0x67: 0, 0x68: 0, 0x70: 2, 0x71: 2, 0x72: 0, 0x73: 0, 0x74: 0, 0x75: 0, 0x76: 0 };

/** Ce que le programme utilise et que l'interpréteur TON ne sait pas faire (liste vide : tout est porté). */
export function tonUnsupported(p: Program): string[] {
  const code = Buffer.from(p.code.slice(2), "hex");
  const header = 4 + 6 * code[3];
  // début du code de chaque point d'entrée non bloqué, pour nommer celui qui contient l'opcode
  const starts = p.entries.filter((e) => !e.blocked).map((e) => ({ name: e.name, at: code.readUInt16BE(4 + 6 * e.index) })).sort((a, b) => a.at - b.at);
  const out = new Set<string>();
  for (let pc = header; pc < code.length; ) {
    const op = code[pc];
    if (!(op in IMMEDIATE)) throw new Error(`opcode 0x${op.toString(16)} inconnu à l'octet ${pc}`);
    if (op in TON_UNSUPPORTED) out.add(`${TON_UNSUPPORTED[op]} dans ${starts.filter((s) => s.at <= pc).pop()?.name ?? "un sous-programme"}`);
    pc += 1 + IMMEDIATE[op] + (op === 0x71 ? code.readUInt16BE(pc + 1) : 0);
  }
  return [...out];
}

export interface TonRun {
  trace: StepTrace[];
  program: Program;
  /** commissions perçues par l'hôte à la fin du scénario (nanotons) */
  feesAccrued: bigint;
  /** gaz TVM de chaque appel du scénario (transaction de l'hôte) */
  cost: number[];
  /** détail de chaque appel : gaz, code de sortie, messages sortants, taille du message d'appel */
  calls: TonOutcome[];
  /** gaz du dépôt du programme, et nombre de cellules du message de dépôt */
  deploy: { gasUsed: bigint; cells: number; bytes: number };
  /** limites lues dans la configuration de l'émulateur */
  limits: TonHost["limits"];
}

export async function runOnTonHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour; fees?: "zero" | "real"; gasMoney?: bigint; gasLimit?: bigint } = {}): Promise<TonRun> {
  if (Object.keys(sc.tokens ?? {}).length) throw new Error("interpréteur TON : les jetons ne sont pas pris en charge (scénario avec `tokens`)");
  const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
  const addresses = new Map<string, string>([["@0", hex64(0n)]]);
  const names = new Map<string, string>([[hex64(0n), "@0"]]);
  const register = (name: string, word: bigint) => {
    addresses.set(name, hex64(word));
    names.set(hex64(word), name);
  };

  const prepare = (mod: PivotModule, links: Record<string, string[]> = {}) => {
    const program = compileProgram(mod, { links });
    const missing = tonUnsupported(program);
    if (missing.length) throw new Error(`interpréteur TON : le programme ${mod.name} utilise ce qui n'est pas porté : ${missing.join(" ; ")}`);
    const word = (v: unknown, t: Type): string => {
      // adresse : déjà un mot (compte nommé), ou constante de 20 octets du programme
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
      // même calcul que l'opcode KEY du contrat : keccak-256 des mots mis bout à bout
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        return deriveKey(mod, k, args.map((v, i) => word(v, def.params[i].type)));
      },
    };
    return { mod, word, tr: new Translator(mod, chain), program };
  };

  // tout est vérifié avant le premier message : rien n'est déposé pour un programme refusé
  const peer = opts.neighbour ? prepare(opts.neighbour.m) : undefined;
  const p = prepare(m, linksOf(opts.neighbour));

  const host = await TonHost.create({ fee: opts.fee, fees: opts.fees, gasMoney: opts.gasMoney, gasLimit: opts.gasLimit });
  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  for (const a of accounts) register(a, await host.account(a, BigInt(sc.accounts[a.slice(1)])));
  const bytes = (program: Program) => Buffer.from(program.code.slice(2), "hex");
  let peerId = 0;
  if (peer) {
    const d = await host.deploy(bytes(peer.program));
    peerId = d.id;
    if (opts.neighbour!.name) register(`@${opts.neighbour!.name}`, d.address);
  }
  const main = await host.deploy(bytes(p.program));
  register("@contract", main.address);

  // codes de sortie → noms d'erreurs ; ceux de l'hôte sont relus dans la source du contrat
  const codes = new Map<number, string>([[13, "OutOfGas"], [-14, "OutOfGas"]]);
  const addCode = (code: number, name: string) => {
    if (codes.has(code) && codes.get(code) !== name) throw new Error(`les erreurs ${codes.get(code)} et ${name} ont le même code de sortie TON (${code})`);
    codes.set(code, name);
  };
  for (const [name, code] of hostErrorCodes()) {
    if (code !== tonErrorCode(errorSelector(name))) throw new Error(`ton-host/pivot_host.fc : le code de ${name} devrait être ${tonErrorCode(errorSelector(name))}`);
    addCode(code, name);
  }
  for (const [sel, name] of Object.entries({ ...(peer?.program.errors ?? {}), ...p.program.errors })) addCode(tonErrorCode(sel), name);

  const callOf = async (q: ReturnType<typeof prepare>, id: number, s: Extract<Step, { call: string }>): Promise<TonCall> => {
    const entry = q.program.entries.find((e) => e.name === s.call);
    const ep = q.mod.entrypoints.find((e) => e.name === s.call);
    if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    const args: bigint[] = [];
    const lists: bigint[] = [];
    const texts: { index: number; bytes: Uint8Array }[] = [];
    if (!entry.blocked)
      for (const [i, prm] of ep.params.entries()) {
        const v = await q.tr.resolve((s.args ?? {})[prm.name], prm.type);
        const of = listOf(q.mod, prm.type);
        if (of) {
          // une liste : ses éléments suivent, l'argument dit où (début << 16 | longueur)
          const items = (v as unknown[]).map((x) => BigInt(q.word(x, of)));
          args.push((BigInt(lists.length) << 16n) | BigInt(items.length));
          lists.push(...items);
        } else if (isLongText(prm.type, v)) {
          // un texte long accompagne les arguments ; l'interpréteur met son mot à la place
          texts.push({ index: i, bytes: Buffer.from(String(v), "utf8") });
          args.push(0n);
        } else args.push(BigInt(q.word(v, prm.type)));
      }
    const cosigners = [...new Set((s.signers ?? []).filter((x) => x !== s.from))].map((x) => `@${x}`);
    return { from: `@${s.from}`, program: id, entry: entry.index, attached: BigInt(s.value ?? 0), args, lists, texts, cosigners };
  };

  // le voisin d'abord, sans trace
  for (const s of opts.neighbour?.steps ?? []) {
    if (!("call" in s)) continue;
    if (s.at !== undefined) host.blockchain.now = s.at;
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
  const calls: TonOutcome[] = [];
  let time = 1;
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
      if (s.at !== undefined) time = s.at;
      host.blockchain.now = time;
      const x = await host.call(await callOf(p, main.id, s));
      calls.push(x);
      t.ok = x.ok;
      if (!x.sent) {
        // le portefeuille n'a pas pu émettre : le montant joint dépasse le solde de l'appelant
        t.error = "InsufficientBalance";
      } else if (!x.ok) {
        t.error = x.exitCode > 1 || x.exitCode < 0 ? (codes.get(x.exitCode) ?? `Revert(sortie ${x.exitCode})`) : `Revert(actions ${x.actionCode})`;
      } else {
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
    // solvabilité : le solde réel de l'hôte couvre ce qu'il doit aux programmes et les commissions perçues
    const owed = (await host.nativeBalance(main.id)) + (peerId ? await host.nativeBalance(peerId) : 0n) + (await host.feesAccrued());
    // (prix nuls : à l'unité près ; prix réels : son fonds de roulement paie le loyer de stockage et l'envoi des événements)
    const held = await host.hostBalance();
    if (host.real ? held + host.gasMoney < owed : held !== owed) throw new Error(`interpréteur TON : après « ${t.step} » l'hôte détient ${held} mais doit ${owed}`);
    const native: Record<string, string> = {};
    for (const a of accounts) native[a] = (await host.balanceOf(a)).toString();
    native["@contract"] = (await host.nativeBalance(main.id)).toString();
    t.balances = { native };
    trace.push(t);
  }
  return { trace, program: p.program, feesAccrued: await host.feesAccrued(), cost: calls.map((c) => Number(c.gasUsed)), calls, deploy: { gasUsed: main.gasUsed, cells: main.cells, bytes: bytes(p.program).length }, limits: host.limits };
}
