// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Scénario : une suite d'appels décrite une seule fois, jouée sur la machine de
// référence (src/vm.ts) puis sur une chaîne réelle, et dont on compare les traces.
//
// Valeurs dans un scénario :
//   "@alice"  compte nommé            "@contract"  le contrat      "@0"  adresse nulle
//   "$TOK"    jeton nommé             { key: ["escrow", "@alice", 7] }  clé dérivée
//   nombres : number ou chaîne décimale ; le reste tel quel.
// Les traces n'utilisent que ces mêmes noms : les adresses et les clés réelles, qui
// diffèrent d'une chaîne à l'autre, n'y apparaissent jamais.
import type { PivotModule, Type } from "./ir.ts";
import { NATIVE, PivotVM, type Value } from "./vm.ts";

export type Arg = number | string | boolean | { key: [string, ...Arg[]] } | Arg[] | { [field: string]: Arg };

export type Step =
  | { call: string; from: string; args?: Record<string, Arg>; value?: number | string; signers?: string[]; at?: number }
  | { read: string; key?: Arg };

export interface Scenario {
  name: string;
  /** comptes nommés, avec leur solde natif de départ */
  accounts: Record<string, number | string>;
  /** jetons nommés → soldes de départ par compte */
  tokens?: Record<string, Record<string, number | string>>;
  steps: Step[];
}

/** Valeur normalisée (JSON) : identique sur toutes les chaînes si le comportement est le même. */
export type J = string | boolean | null | J[] | { [k: string]: J };

export interface StepTrace {
  step: string;
  ok?: boolean;
  error?: string;
  returned?: J;
  events?: { name: string; args: J[] }[];
  read?: J;
  /** soldes après l'étape : actif → compte → montant */
  balances: Record<string, Record<string, string>>;
}

/** Ce qu'une chaîne doit savoir faire pour traduire les valeurs d'un scénario. */
export interface Chain {
  /** adresse réelle → nom, pour les comptes, les jetons et le contrat */
  label(address: string): string | undefined;
  /** nom → adresse réelle */
  address(name: string): string;
  key(fn: string, args: unknown[]): Promise<string> | string;
}

export function describeStep(s: Step): string {
  if ("read" in s) return `read ${s.read}${s.key !== undefined ? `[${JSON.stringify(s.key)}]` : ""}`;
  return `${s.from} → ${s.call}(${JSON.stringify(s.args ?? {})})${s.value ? ` +${s.value}` : ""}${s.at !== undefined ? ` @${s.at}` : ""}`;
}

/** Traduit les valeurs d'un scénario vers une chaîne, et les valeurs de la chaîne vers la forme normalisée. */
export class Translator {
  private keys = new Map<string, string>();
  private m: PivotModule;
  private chain: Chain;
  constructor(m: PivotModule, chain: Chain) {
    this.m = m;
    this.chain = chain;
  }

  /** Valeur de scénario → valeur brute pour la chaîne (adresses et clés réelles). */
  async resolve(a: Arg, t: Type | undefined): Promise<unknown> {
    if (a !== null && typeof a === "object" && !Array.isArray(a) && "key" in a && Array.isArray(a.key)) {
      const [fn, ...rest] = a.key as [string, ...Arg[]];
      const k = this.m.keyFns.find((x) => x.name === fn);
      if (!k) throw new Error(`fonction de clé ${fn} inconnue`);
      const args = await Promise.all(rest.map((r, i) => this.resolve(r, k.params[i]?.type)));
      const v = String(await this.chain.key(fn, args)).toLowerCase();
      this.keys.set(v, `#${fn}(${rest.map((r) => JSON.stringify(r)).join(",")})`);
      return v;
    }
    if (typeof a === "string" && (a.startsWith("@") || a.startsWith("$"))) return this.chain.address(a);
    // une liste omise est vide
    if (a === undefined && t?.k === "array") return [];
        if (Array.isArray(a)) return Promise.all(a.map((x) => this.resolve(x, t?.k === "array" ? t.of : undefined)));
    if (a !== null && typeof a === "object") {
      const d = t?.k === "named" ? this.m.types.find((x) => x.name === t.name) : undefined;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(a)) out[k] = await this.resolve(v as Arg, d?.fields?.find((f) => f.name === k)?.type);
      return out;
    }
    // octets de longueur variable : écriture canonique (« 0x », chiffres minuscules), celle de la machine de
    // référence — un pilote passe la valeur telle quelle à l'interpréteur, qui la porte comme un texte
    if (t?.k === "bytes" && typeof a === "string") return /^0x([0-9a-fA-F]{2})*$/.test(a) ? a.toLowerCase() : `0x${Buffer.from(a, "utf8").toString("hex")}`;
    if ((t?.k === "uint" || t?.k === "int") && (typeof a === "number" || typeof a === "string")) return BigInt(a);
    return a;
  }

  /** Valeur de la chaîne → forme normalisée, guidée par le type pivot. */
  norm(v: unknown, t: Type | undefined): J {
    if (v === undefined || v === null) return null;
    if (typeof v === "bigint") {
      if (t?.k === "named") {
        const d = this.m.types.find((x) => x.name === t.name);
        if (d?.kind === "enum") return d.variants?.[Number(v)] ?? String(v);
      }
      return v.toString();
    }
    if (typeof v === "number") return String(v);
    if (typeof v === "boolean") return v;
    if (typeof v === "string") {
      if (t?.k === "address") return this.chain.label(v) ?? v.toLowerCase();
      if (t?.k === "bytes32" || t?.k === "fbytes" || t?.k === "bytes") return this.keys.get(v.toLowerCase()) ?? v.toLowerCase();
      if (t?.k === "string" || t?.k === "named") return v;
      return this.chain.label(v) ?? this.keys.get(v.toLowerCase()) ?? v;
    }
    if (Array.isArray(v) && t?.k === "named") {
      // struct renvoyée par position (EVM)
      const d = this.m.types.find((x) => x.name === t.name);
      return Object.fromEntries((d?.fields ?? []).map((f, i) => [f.name, this.norm(v[i], f.type)]));
    }
    if (Array.isArray(v)) return v.map((x) => this.norm(x, t?.k === "array" ? t.of : undefined));
    if (typeof v === "object") {
      const d = t?.k === "named" ? this.m.types.find((x) => x.name === t.name) : undefined;
      const o = v as Record<string, unknown>;
      if (d?.fields) return Object.fromEntries(d.fields.map((f) => [f.name, this.norm(o[f.name], f.type)]));
      return Object.fromEntries(Object.entries(o).map(([k, x]) => [k, this.norm(x, undefined)]));
    }
    return String(v);
  }
}

/** Type de la clé d'un état (map : son type ; records : bytes32). */
export function keyType(m: PivotModule, state: string): Type | undefined {
  const s = m.state.find((x) => x.name === state);
  return s?.layout === "map" ? s.key : s?.layout === "records" ? { k: "bytes32" } : undefined;
}

// ───────────────────────────── exécution sur la machine de référence

/**
 * Un autre programme du même monde, joué d'abord et sans trace. Avec `name`, le scénario principal
 * le désigne par `@name` ; `ifaces` : les interfaces par lesquelles le programme principal l'appelle.
 */
export interface Neighbour {
  m: PivotModule;
  steps: Step[];
  name?: string;
  ifaces?: string[];
}

/** Liens de compilation du programme principal vers son voisin (voir compileProgram). */
export function linksOf(n?: Neighbour): Record<string, string[]> {
  return Object.fromEntries((n?.ifaces ?? []).map((i) => [i, n!.m.entrypoints.map((e) => e.name)]));
}

export async function runOnVm(m: PivotModule, sc: Scenario, opts: { neighbour?: Neighbour } = {}): Promise<StepTrace[]> {
  const vm = new PivotVM(m, { self: "@contract" });
  vm.time = 1n; // même heure de départ que les chaînes réelles (un bloc ne peut pas être daté de 0)
  const chain: Chain = {
    label: (a) => (a === "0x0" ? "@0" : a.startsWith("@") || a.startsWith("$") ? a : undefined),
    address: (n) => (n === "@0" ? "0x0" : n),
    key: (fn, args) => vm.key(fn, args as Value[]),
  };
  const tr = new Translator(m, chain);
  const accounts = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  for (const [a, amount] of Object.entries(sc.accounts)) vm.fund(`@${a}`, BigInt(amount));
  for (const [tok, holders] of Object.entries(sc.tokens ?? {})) for (const [a, amount] of Object.entries(holders)) vm.fund(`@${a}`, BigInt(amount), `$${tok}`);
  if (opts.neighbour) {
    const n = opts.neighbour;
    const peer = new PivotVM(n.m, { self: `@${n.name ?? "neighbour"}` });
    vm.link(peer);
    const ptr = new Translator(n.m, { ...chain, key: (fn, args) => peer.key(fn, args as Value[]) });
    for (const s of n.steps) {
      if (!("call" in s)) continue;
      const ep = n.m.entrypoints.find((e) => e.name === s.call);
      if (!ep) throw new Error(`point d'entrée ${s.call} inconnu chez le voisin`);
      peer.time = s.at !== undefined ? BigInt(s.at) : vm.time;
      const args: Record<string, Value> = {};
      for (const p of ep.params) args[p.name] = (await ptr.resolve((s.args ?? {})[p.name], p.type)) as Value;
      peer.call(s.call, args, { caller: `@${s.from}`, value: BigInt(s.value ?? 0), signers: (s.signers ?? []).map((x) => `@${x}`) });
    }
  }
  const assets = [NATIVE, ...Object.keys(sc.tokens ?? {}).map((t) => `$${t}`)];
  const balances = () => Object.fromEntries(assets.map((asset) => [asset, Object.fromEntries(accounts.map((a) => [a, vm.balanceOf(a, asset).toString()]))]));
  const out: StepTrace[] = [];
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      if (!st) throw new Error(`état ${s.read} inconnu`);
      const key = s.key !== undefined ? ((await tr.resolve(s.key, keyType(m, s.read))) as Value) : undefined;
      t.read = tr.norm(vm.get(s.read, key), st.value);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call);
      if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
      if (s.at !== undefined) vm.time = BigInt(s.at);
      const args: Record<string, Value> = {};
      for (const p of ep.params) args[p.name] = (await tr.resolve((s.args ?? {})[p.name], p.type)) as Value;
      const r = vm.call(s.call, args, { caller: `@${s.from}`, value: BigInt(s.value ?? 0), signers: (s.signers ?? []).map((x) => `@${x}`) });
      t.ok = r.ok;
      if (!r.ok) t.error = r.error;
      else {
        if (r.returned !== undefined) t.returned = tr.norm(r.returned, ep.returns);
        t.events = r.events.map((e) => {
          const def = m.events.find((x) => x.name === e.name);
          return { name: e.name, args: Object.values(e.args).map((v, i) => tr.norm(v, def?.fields[i]?.type)) };
        });
      }
    }
    t.balances = balances();
    out.push(t);
  }
  return out;
}

export interface Difference {
  index: number;
  step: string;
  what: string;
  reference: J | undefined;
  chain: J | undefined;
}

/** Compare la trace d'une chaîne à celle de la machine de référence. */
export function compare(reference: StepTrace[], chain: StepTrace[], opts: { skipAccountNative?: boolean } = {}): Difference[] {
  // sur un vrai nœud chaque transaction coûte du gaz : seul le solde natif du contrat reste comparable
  const bal = (b: StepTrace["balances"] | undefined) => (b && opts.skipAccountNative && b.native ? { ...b, native: { "@contract": b.native["@contract"] } } : b);
  const diffs: Difference[] = [];
  const j = (x: unknown) => JSON.stringify(x);
  reference.forEach((r, i) => {
    const c = chain[i];
    const d = (what: string, a: unknown, b: unknown) => {
      if (j(a) !== j(b)) diffs.push({ index: i, step: r.step, what, reference: a as J, chain: b as J });
    };
    d("réussite", r.ok, c?.ok);
    d("erreur", r.error, c?.error);
    d("valeur renvoyée", r.returned, c?.returned);
    d("événements", r.events, c?.events);
    d("lecture", r.read, c?.read);
    d("soldes", bal(r.balances), bal(c?.balances));
  });
  return diffs;
}
