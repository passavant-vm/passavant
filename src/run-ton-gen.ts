// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Rejoue un scénario sur le contrat FunC GÉNÉRÉ par src/gen-ton.ts, dans l'émulateur local
// `@ton/sandbox` (aucun nœud, aucun réseau), et remet ce qu'il observe sous la forme commune pour
// le comparer à la machine de référence. C'est la preuve du générateur : pas « ça compile », mais
// « le contrat produit se comporte comme le module pivot ».
//
// Même banc d'essai que l'interpréteur TON (ton-host/harness.ts, src/run-ton.ts) : mêmes comptes,
// mêmes prix du gaz mis à zéro (le gaz reste compté et plafonné), mêmes conventions :
// - un appel est un message interne du portefeuille de l'appelant ; un échec est le code de sortie ;
// - la valeur renvoyée est lue dans le message `result`, les événements dans les messages sortants
//   externes, l'état par les méthodes de lecture `get_<état>` ;
// - le solde du « contrat » est son solde réel, fonds de roulement du dépôt déduits ; à chaque
//   étape on vérifie qu'il est égal à ce que le contrat dit devoir (`get_funds`).
//
// - textes, octets et listes : rangés comme le manifeste le dit (`enc: bytes | list`) ; un texte est
//   envoyé en cellules de 127 octets (la forme canonique du contrat) ;
// - cosignataires (`signers` d'une étape) : chacun envoie d'abord son message d'accord (`op::approve`,
//   empreinte du corps du message de l'appel et adresse de l'appelant), puis l'appelant appelle.
//
// Les paquets TON sont ceux de ton-host/node_modules, chargés seulement ici, à l'appel.
import { createRequire } from "node:module";
import { generateTon, TON_OP_APPROVE, tonKey, type TonField, type TonLayout, type TonOptions, type TonOutput } from "./gen-ton.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, Translator, type Chain, type Scenario, type StepTrace } from "./scenario.ts";

type Core = typeof import("../ton-host/node_modules/@ton/core/dist/index.js");
type FuncJs = typeof import("../ton-host/node_modules/@ton-community/func-js/dist/index.js");
type Cell = InstanceType<Core["Cell"]>;
type Builder = InstanceType<Core["Builder"]>;
type Slice = InstanceType<Core["Slice"]>;

const tonRequire = createRequire(new URL("../ton-host/package.json", import.meta.url));
const core = (): Core => tonRequire("@ton/core") as Core;

/** Compile une source FunC autonome (sans stdlib) avec le compilateur en WebAssembly ; rend le code en base64. */
export async function compileFunC(source: string, file = "contract.fc"): Promise<string> {
  const { compileFunc } = tonRequire("@ton-community/func-js") as FuncJs;
  const r = await compileFunc({ targets: [file], sources: { [file]: source } });
  if (r.status === "error") throw new Error(`compilation FunC en échec :\n${r.message}`);
  return r.codeBoc;
}

/** Valeur d'un champ : entier ; octets (`bytes`) ; éléments (`list`) ; cellule déjà faite ou rien (`dict`). */
export type TonValue = bigint | Uint8Array | bigint[] | Cell | null;

/** Octets en « serpent » : `chunk` octets par cellule (127 : la forme canonique), la suite dans la première référence ; vide = pas de cellule. */
export function snakeCell(bytes: Uint8Array, chunk = 127): Cell | null {
  const { beginCell } = core();
  let next: Cell | null = null;
  for (let end = bytes.length, start = Math.floor((bytes.length - 1) / chunk) * chunk; end > 0; end = start, start -= chunk) {
    const b = beginCell().storeBuffer(Buffer.from(bytes.subarray(start, end)));
    if (next) b.storeRef(next);
    next = b.endCell();
  }
  return next;
}
export function snakeBytes(c: Cell | null): Buffer {
  const parts: Buffer[] = [];
  for (let s = c?.beginParse(); s; s = s.remainingRefs ? s.loadRef().beginParse() : undefined) parts.push(s.loadBuffer(s.remainingBits / 8));
  return Buffer.concat(parts);
}
const itemBits = (f: TonField) => (f.item!.enc === "bool" ? 1 : f.item!.bits);
/** Liste rangée : éléments à la suite (`per` par cellule, par défaut autant qu'il en tient), la suite dans la première référence. */
export function listCell(f: TonField, items: bigint[], per = Math.floor(1023 / itemBits(f))): Cell | null {
  const { beginCell } = core();
  let next: Cell | null = null;
  for (let end = items.length, start = Math.floor((items.length - 1) / per) * per; end > 0; end = start, start -= per) {
    const b = beginCell();
    for (const v of items.slice(start, end)) f.item!.enc === "uint" ? b.storeUint(v, f.item!.bits) : b.storeInt(f.item!.enc === "bool" ? (v !== 0n ? -1n : 0n) : v, itemBits(f));
    if (next) b.storeRef(next);
    next = b.endCell();
  }
  return next;
}
export function listItems(f: TonField, c: Cell | null): bigint[] {
  const out: bigint[] = [];
  for (let s = c?.beginParse(); s; s = s.remainingRefs ? s.loadRef().beginParse() : undefined) while (s.remainingBits >= itemBits(f)) out.push(f.item!.enc === "uint" ? s.loadUintBig(f.item!.bits) : f.item!.enc === "bool" ? (s.loadBit() ? 1n : 0n) : s.loadIntBig(f.item!.bits));
  return out;
}

function store(b: Builder, f: TonField, v: TonValue): void {
  if (f.enc === "bytes") b.storeMaybeRef(v instanceof Uint8Array ? snakeCell(v) : null);
  else if (f.enc === "list") b.storeMaybeRef(Array.isArray(v) ? listCell(f, v) : null);
  else if (f.enc === "dict") b.storeMaybeRef(v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array) ? v : null);
  else if (typeof v !== "bigint") throw new Error(`champ ${f.name} : entier attendu`);
  else if (f.enc === "uint") b.storeUint(v, f.bits);
  else if (f.enc === "int") b.storeInt(v, f.bits);
  else if (f.enc === "bool") b.storeBit(v !== 0n);
  else b.storeCoins(v);
}

/** Range des valeurs selon une disposition (les cellules suivantes en dernière référence), à la suite de `head`. */
export function encodeLayout(lay: TonLayout, values: TonValue[], head?: Builder): Cell {
  const { beginCell } = core();
  let next: Cell | undefined;
  let end = lay.fields.length;
  for (let c = lay.cells.length - 1; c >= 0; c--) {
    const start = end - lay.cells[c];
    const b = c === 0 && head ? head : beginCell();
    for (let i = start; i < end; i++) store(b, lay.fields[i], values[i]);
    if (next) b.storeRef(next);
    next = b.endCell();
    end = start;
  }
  return next ?? (head ?? beginCell()).endCell();
}

/** Lit des valeurs selon une disposition. */
export function decodeLayout(lay: TonLayout, s: Slice): TonValue[] {
  const out: TonValue[] = [];
  let i = 0;
  lay.cells.forEach((n, c) => {
    if (c > 0) s = s.loadRef().beginParse();
    for (let k = 0; k < n; k++, i++) {
      const f = lay.fields[i];
      if (f.enc === "bytes") out.push(snakeBytes(s.loadMaybeRef()));
      else if (f.enc === "list") out.push(listItems(f, s.loadMaybeRef()));
      else if (f.enc === "dict") out.push(s.loadMaybeRef());
      else out.push(f.enc === "uint" ? s.loadUintBig(f.bits) : f.enc === "int" ? s.loadIntBig(f.bits) : f.enc === "bool" ? (s.loadBit() ? 1n : 0n) : s.loadCoins());
    }
  });
  return out;
}

export interface TonGenCall {
  step: string;
  /** faux : le portefeuille de l'appelant n'a pas pu émettre le message (fonds insuffisants) */
  sent: boolean;
  ok: boolean;
  exitCode: number;
  actionCode?: number;
  gasUsed: number;
  outMessages: number;
}

export interface TonGenRun {
  trace: StepTrace[];
  generated: TonOutput;
  /** gaz TVM de chaque appel du scénario */
  cost: number[];
  calls: TonGenCall[];
  /** taille du code déposé */
  code: { cells: number; bits: number };
  /** appelle une méthode de lecture à résultat entier du contrat déposé, par son nom (arguments entiers) */
  get: (name: string, ...args: bigint[]) => Promise<bigint>;
}

/** Ce qu'un test change à l'envoi d'un appel pour vérifier que le contrat ne s'y trompe pas. */
export interface TonGenTweaks {
  /** étape → les cosignataires n'envoient PAS leur accord avant cet appel (un accord déjà consommé ne doit pas resservir) */
  noApproval?: (step: number) => boolean;
  /** octets par cellule d'un texte envoyé (défaut 127, la forme canonique) : le contrat doit le remettre en forme */
  textChunk?: number;
  /** éléments par cellule d'une liste envoyée (défaut : autant qu'il en tient) */
  listChunk?: number;
}

export async function runOnTonGenerated(m: PivotModule, sc: Scenario, opts: TonOptions & { generated?: TonOutput; tweaks?: TonGenTweaks } = {}): Promise<TonGenRun> {
  if (Object.keys(sc.tokens ?? {}).length) throw new Error("contrat TON généré : les jetons ne sont pas pris en charge (scénario avec `tokens`)");
  const gen = opts.generated ?? generateTon(m, { minGas: 10_000_000n, ...opts });
  const man = gen.manifest;
  const minGas = BigInt(man.minGas);
  const { Cell, beginCell, contractAddress, Dictionary } = core();
  const tweaks = opts.tweaks ?? {};
  const { TonHost, countCells } = await import("../ton-host/harness.ts");
  const code = Cell.fromBase64(await compileFunC(gen.contract, `${man.name}.fc`));

  // le banc d'essai de l'interpréteur : chaîne locale aux prix nuls, comptes du scénario
  const host = await TonHost.create();
  const chainSim = host.blockchain;
  const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
  const addresses = new Map<string, string>([["@0", hex64(0n)]]);
  const names = new Map<string, string>([[hex64(0n), "@0"]]);
  const register = (name: string, word: bigint) => {
    addresses.set(name, hex64(word));
    names.set(hex64(word), name);
  };
  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  for (const a of accounts) register(a, await host.account(a, BigInt(sc.accounts[a.slice(1)])));

  // dépôt : un simple versement (corps vide) avec le code et la cellule de données à zéro
  const data = encodeLayout(man.storage, man.storage.fields.map((f) => (f.enc === "bytes" || f.enc === "list" || f.enc === "dict" ? null : 0n)));
  const address = contractAddress(0, { code, data });
  const deployer = await chainSim.treasury("pivot-gen-deployer");
  await deployer.send({ to: address, value: host.gasMoney, init: { code, data }, bounce: false });
  if ((await chainSim.getContract(address)).accountState?.type !== "active") throw new Error("le contrat généré n'a pas été déposé");
  register("@contract", BigInt(`0x${address.hash.toString("hex")}`));

  const enumIndex = (t: Type, v: unknown): bigint | undefined => {
    const d = t.k === "named" ? m.types.find((x) => x.name === t.name) : undefined;
    return d?.kind === "enum" && typeof v === "string" ? BigInt((d.variants ?? []).indexOf(v)) : undefined;
  };
  /** Valeur de scénario résolue → entier rangé dans le message. */
  const toWord = (v: unknown, t: Type): bigint => {
    if (t.k === "bool") return v === true || v === "true" ? 1n : 0n;
    const e = enumIndex(t, v);
    if (e !== undefined) return e;
    return BigInt(v as string | number | bigint);
  };
  /** Entier lu du contrat → valeur à normaliser. */
  const fromWord = (v: bigint, t: Type | undefined): unknown => {
    if (!t) return v;
    if (t.k === "bool") return v !== 0n;
    if (t.k === "address") {
      // une adresse écrite dans le programme (20 octets) : la référence la montre telle qu'elle est écrite
      const h = hex64(BigInt.asUintN(256, v));
      return names.has(h) || v < 0n || v >> 160n !== 0n ? h : `0x${v.toString(16).padStart(40, "0")}`;
    }
    if (t.k === "bytes32") return hex64(BigInt.asUintN(256, v));
    if (t.k === "fbytes") return `0x${v.toString(16).padStart(t.len * 2, "0")}`;
    return v;
  };
  /** Valeur de scénario résolue → valeur d'un champ du manifeste. */
  const toValue = (v: unknown, f: TonField): TonValue => {
    const t = f.type!;
    if (f.enc === "bytes") return t.k === "string" ? Buffer.from(String(v ?? ""), "utf8") : /^0x([0-9a-fA-F]{2})*$/.test(String(v ?? "0x")) ? Buffer.from(String(v ?? "0x").slice(2), "hex") : Buffer.from(String(v), "utf8");
    if (f.enc === "list") return ((v as unknown[] | undefined) ?? []).map((x) => toWord(x, (t as Extract<Type, { k: "array" }>).of));
    return toWord(v, t);
  };
  /** Valeur lue du contrat → valeur à normaliser. */
  const fromValue = (v: TonValue, f: TonField): unknown => {
    const t = f.type;
    if (f.enc === "bytes") return t?.k === "string" ? Buffer.from(v as Uint8Array).toString("utf8") : `0x${Buffer.from(v as Uint8Array).toString("hex")}`;
    if (f.enc === "list") return (v as bigint[]).map((x) => fromWord(x, (t as Extract<Type, { k: "array" }>).of));
    return fromWord(v as bigint, t);
  };
  /** Valeur (un champ, ou les champs d'un struct) → forme commune. */
  const shaped = (fields: TonField[], vals: unknown[], t: Type): unknown => (fields.length === 1 && fields[0].name === "value" && !(t.k === "named" && m.types.some((x) => x.name === t.name && x.kind === "struct")) ? vals[0] : Object.fromEntries(fields.map((f, i) => [f.name, vals[i]])));
  const chain: Chain = {
    label: (a) => names.get(a.toLowerCase()),
    address: (n) => {
      const a = addresses.get(n);
      if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
      return a;
    },
    key: (k, args) => {
      const def = m.keyFns.find((x) => x.name === k)!;
      return tonKey(m, k, args.map((v, i) => toWord(v, def.params[i].type)));
    },
  };
  const tr = new Translator(m, chain);
  const getter = async (name: string, ...args: bigint[]) => (await chainSim.runGetMethod(address, name, args.map((value) => ({ type: "int" as const, value })))).stackReader;

  const trace: StepTrace[] = [];
  const calls: TonGenCall[] = [];
  let time = 1;
  let query = 0n;
  for (const [stepIndex, s] of sc.steps.entries()) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = man.states.find((x) => x.name === s.read);
      const def = m.state.find((x) => x.name === s.read);
      if (!st || !def) throw new Error(`état ${s.read} : inconnu, ou non représenté dans le contrat généré`);
      const kt = keyType(m, s.read);
      const r = s.key !== undefined && kt ? await getter(st.getter, BigInt.asUintN(256, toWord(await tr.resolve(s.key, kt), kt))) : await getter(st.getter);
      if (st.layout === "records" && r.readBigNumber() === 0n) t.read = null;
      else {
        const vals = st.fields.map((f) => {
          if (f.enc === "bytes") return fromValue(snakeBytes(r.readCellOpt()), f);
          if (f.enc !== "list") return fromWord(r.readBigNumber(), f.type);
          const items: bigint[] = [];
          for (const tu = r.readTuple(); tu.remaining > 0; ) items.push(tu.readBigNumber());
          return fromValue(items, f);
        });
        t.read = tr.norm(st.struct ? Object.fromEntries(st.fields.map((f, i) => [f.name, vals[i]])) : vals[0], def.value);
      }
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call);
      const lay = man.entrypoints.find((e) => e.name === s.call);
      if (!ep || !lay) throw new Error(`point d'entrée ${s.call} inconnu`);
      if (s.at !== undefined) time = s.at;
      chainSim.now = time;
      const attached = BigInt(s.value ?? 0);
      const call: TonGenCall = { step: t.step, sent: false, ok: false, exitCode: -1, gasUsed: 0, outMessages: 0 };
      calls.push(call);
      const from = `@${s.from}`;
      // un point d'entrée bloqué n'a pas de paramètres dans le message : le contrat refuse avant de les lire
      const values: TonValue[] = [];
      const cosigners = lay.cosigners ? (s.signers ?? []).filter((x) => x !== s.from).map((x) => `@${x}`) : [];
      for (const f of lay.params.fields) {
        if (f.name === "$cosigners") {
          // ensemble des cosignataires : dictionnaire à clés de 256 bits, valeurs vides
          const set = Dictionary.empty(Dictionary.Keys.BigUint(256), { serialize: () => undefined, parse: () => true });
          for (const who of cosigners) set.set(BigInt(chain.address(who)), true);
          values.push(cosigners.length ? beginCell().storeDictDirect(set).endCell() : null);
          continue;
        }
        const v = toValue(await tr.resolve((s.args ?? {})[f.name], f.type), f);
        // un test peut envoyer un texte ou une liste découpés autrement que la forme canonique
        if (f.enc === "bytes" && tweaks.textChunk) values.push(snakeCell(v as Uint8Array, tweaks.textChunk));
        else if (f.enc === "list" && tweaks.listChunk) values.push(listCell(f, v as bigint[], tweaks.listChunk));
        else values.push(v);
      }
      // une cellule déjà faite (ensemble des cosignataires, texte ou liste découpés par le test) est rangée telle quelle
      const body = encodeLayout({ ...lay.params, fields: lay.params.fields.map((f, i) => (values[i] !== null && typeof values[i] === "object" && !Array.isArray(values[i]) && !(values[i] instanceof Uint8Array) ? { ...f, enc: "dict" as const } : f)) }, values, beginCell().storeUint(lay.opcode, 32).storeUint(++query, 64).storeCoins(attached));
      // accords des cosignataires : pour CET appel (empreinte du corps) fait par CET appelant
      if (cosigners.length && !tweaks.noApproval?.(stepIndex)) {
        for (const who of cosigners) {
          const w = await chainSim.treasury(`pivot:${who}`, { resetBalanceIfZero: false });
          const approve = beginCell().storeUint(TON_OP_APPROVE, 32).storeUint(++query, 64).storeCoins(0n).storeUint(BigInt(`0x${body.hash().toString("hex")}`), 256).storeUint(BigInt(chain.address(from)), 256).endCell();
          const ra = await w.send({ to: address, value: minGas, body: approve, bounce: true });
          const ta = ra.transactions.find((x) => x.inMessage?.info.type === "internal" && x.inMessage.info.dest.equals(address));
          if (ta?.description.type !== "generic" || ta.description.computePhase.type !== "vm" || !ta.description.computePhase.success) throw new Error(`« ${t.step} » : l'accord de ${who} a été refusé`);
        }
      }
      // Le compte n'a pas la somme à joindre : son portefeuille ne pourrait pas émettre le message (ici il
      // le pourrait, grâce à son fonds de roulement : le banc d'essai ne l'émet donc pas).
      if (attached > (await host.balanceOf(from))) {
        t.ok = false;
        t.error = "InsufficientBalance";
      } else {
        const wallet = await chainSim.treasury(`pivot:${from}`, { resetBalanceIfZero: false });
        const r = await wallet.send({ to: address, value: attached + minGas, body, bounce: true });
        const tx = r.transactions.find((x) => x.inMessage?.info.type === "internal" && x.inMessage.info.dest.equals(address));
        const d = tx?.description;
        if (!tx || d?.type !== "generic" || d.computePhase.type !== "vm") throw new Error(`« ${t.step} » : pas de transaction du contrat`);
        call.sent = true;
        call.exitCode = d.computePhase.exitCode;
        call.gasUsed = Number(d.computePhase.gasUsed);
        call.actionCode = d.actionPhase?.resultCode;
        call.ok = d.computePhase.success && (d.actionPhase?.success ?? false);
        call.outMessages = tx.outMessagesCount;
        t.ok = call.ok;
        if (!call.ok) t.error = call.exitCode > 1 || call.exitCode < 0 ? (man.errors[String(call.exitCode)] ?? `Revert(sortie ${call.exitCode})`) : `Revert(actions ${call.actionCode})`;
        else {
          t.events = [];
          for (const msg of tx.outMessages.values()) {
            const b = msg.body.beginParse();
            if (msg.info.type === "external-out") {
              const tag = b.loadUint(32);
              const ev = man.events.find((e) => e.tag === tag);
              if (!ev) t.events.push({ name: `?0x${tag.toString(16)}`, args: [] });
              else t.events.push({ name: ev.name, args: decodeLayout(ev.layout, b).map((v, i) => tr.norm(fromValue(v, ev.layout.fields[i]), ev.layout.fields[i].type)) });
            } else if (msg.info.type === "internal" && b.remainingBits >= 32 && b.loadUint(32) === man.replies.result) {
              b.loadUintBig(64);
              if (ep.returns && lay.returnsLayout) {
                // valeur non scalaire : dans une cellule en référence, selon la disposition du manifeste
                const fs = lay.returnsLayout.fields;
                t.returned = tr.norm(shaped(fs, decodeLayout(lay.returnsLayout, b.loadRef().beginParse()).map((v, i) => fromValue(v, fs[i])), ep.returns), ep.returns);
              } else if (ep.returns) t.returned = tr.norm(fromWord(b.loadIntBig(257), ep.returns), ep.returns);
            }
          }
        }
      }
    }
    // le contrat détient exactement ce qu'il dit devoir (prix nuls : à l'unité près)
    const held = (await chainSim.getContract(address)).balance - host.gasMoney;
    const owed = (await getter("get_funds")).readBigNumber();
    if (held !== owed) throw new Error(`contrat TON généré : après « ${t.step} » il détient ${held} mais doit ${owed}`);
    const native: Record<string, string> = {};
    for (const a of accounts) native[a] = (await host.balanceOf(a)).toString();
    native["@contract"] = held.toString();
    t.balances = { native };
    trace.push(t);
  }
  const size = countCells(code);
  return { trace, generated: gen, cost: calls.filter((c) => c.sent).map((c) => c.gasUsed), calls, code: size, get: async (name, ...args) => (await getter(name, ...args)).readBigNumber() };
}

