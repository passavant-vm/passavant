// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Machine de référence du format pivot : exécute un module pivot en mémoire.
//
// C'est la DÉFINITION du comportement d'un contrat pivot. Un générateur est correct
// si le code qu'il produit, exécuté sur sa chaîne, donne le même résultat que cette
// machine sur le même scénario (voir src/scenario.ts).
//
// Règles (là où les chaînes divergent, la machine tranche) :
// - un appel est atomique : s'il échoue, rien n'est modifié ;
// - entiers : +, -, *, ** hors des bornes du type → `ArithmeticOverflow` ;
//   division par zéro → `DivisionByZero` ; division signée tronquée vers zéro ;
// - conversion d'entier (`cast`) : repli en complément à deux (comme `as` en Rust
//   et les conversions explicites de Solidity) ;
// - élément de `map` jamais écrit → valeur nulle ; enregistrement (`records`) absent,
//   lu ou modifié → `RecordMissing` ; créé deux fois → l'erreur du `create` ;
// - monnaie native : le montant joint passe de l'appelant au contrat avant le corps ;
//   un point d'entrée non payable refuse tout montant joint (`NotPayable`) ; un
//   transfert natif « appelant → contrat » exige montant joint == montant
//   (`IncorrectNativeAmount`) ;
// - jetons : débiter un tiers exige son accord (il est l'appelant ou figure dans
//   `signers`), sinon `MissingAuthorization` ; solde insuffisant → `InsufficientBalance` ;
// - un point d'entrée qui contient un élément `opaque` échoue avec `NotPorted`.
import { createHash } from "node:crypto";
import { hashWords, otsVerify } from "./wots.ts";
import { countOpaque, type Asset, type Entrypoint, type Expr, type Party, type PivotModule, type Stmt, type Type } from "./ir.ts";

/** Valeur : entier (bigint), booléen, texte/adresse/octets ("0x…")/variant d'enum (string), tableau, struct. */
export type Value = bigint | boolean | string | Value[] | { [field: string]: Value };

export interface CallOptions {
  caller: string;
  /** montant natif joint */
  value?: bigint;
  /** autres comptes qui autorisent l'appel (multi-signature) */
  signers?: string[];
}

export interface Transfer {
  /** "native" ou l'identifiant du jeton */
  asset: string;
  from: string;
  to: string;
  amount: bigint;
}

export type CallResult =
  | { ok: true; returned?: Value; events: { name: string; args: Record<string, Value> }[]; transfers: Transfer[] }
  | { ok: false; error: string };

export class Revert extends Error {
  error: string;
  constructor(error: string) {
    super(error);
    this.error = error;
  }
}

/** Longueur maximale d'un texte, en octets UTF-8 (la même sur tous les interpréteurs). */
export const MAX_TEXT_LENGTH = 1024;

/** Profondeur maximale des appels entre programmes (la même sur tous les interpréteurs). */
export const MAX_CALL_DEPTH = 8;

/** Nombre maximal de tours d'une boucle dans la machine de référence. */
export const MAX_LOOP_TURNS = 100_000;

class Return {
  value?: Value;
  constructor(value?: Value) {
    this.value = value;
  }
}

const ZERO_ADDRESS = "0x0";
export const NATIVE = "native";

const isInt = (t: Type | undefined): t is Extract<Type, { k: "uint" | "int" }> => t?.k === "uint" || t?.k === "int";
const CMP = ["==", "!=", "<", "<=", ">", ">="];

function bounds(t: Extract<Type, { k: "uint" | "int" }>): [bigint, bigint] {
  if (t.k === "uint") return [0n, (1n << BigInt(t.bits)) - 1n];
  return [-(1n << BigInt(t.bits - 1)), (1n << BigInt(t.bits - 1)) - 1n];
}

function wrap(v: bigint, t: Extract<Type, { k: "uint" | "int" }>): bigint {
  const mod = 1n << BigInt(t.bits);
  let r = ((v % mod) + mod) % mod;
  if (t.k === "int" && r >= mod >> 1n) r -= mod;
  return r;
}

/** Forme canonique d'une valeur (clé de table, comparaison, affichage). */
export function show(v: Value): string {
  if (typeof v === "bigint") return `${v}n`;
  if (typeof v === "boolean") return String(v);
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(show).join(",")}]`;
  return `{${Object.keys(v)
    .sort()
    .map((k) => `${k}:${show(v[k])}`)
    .join(",")}}`;
}
const same = (a: Value, b: Value) => show(a) === show(b);

function clone<T extends Value>(v: T): T {
  if (Array.isArray(v)) return v.map(clone) as T;
  if (typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, clone(x)])) as T;
  return v;
}

function normBytes(v: string): string {
  return /^0x([0-9a-fA-F]{2})*$/.test(v) ? v.toLowerCase() : `0x${Buffer.from(v, "utf8").toString("hex")}`;
}
function normAddress(v: string): string {
  return /^(0x)?0*$/.test(v) ? ZERO_ADDRESS : v;
}

interface Frame {
  ep: Entrypoint;
  opts: CallOptions;
  scopes: Map<string, { v: Value; t?: Type }>[];
  events: { name: string; args: Record<string, Value> }[];
  transfers: Transfer[];
  /** appelé par un autre programme (et non par un compte) */
  nested?: boolean;
}

export class PivotVM {
  readonly m: PivotModule;
  /** adresse du contrat */
  self: string;
  /** heure courante, en secondes */
  time = 0n;
  /** décimales de la monnaie native et des jetons (information de la chaîne, réglable) */
  decimals = new Map<string, bigint>([[NATIVE, 18n]]);
  private values = new Map<string, Value>();
  private tables = new Map<string, Map<string, { key: Value; value: Value }>>();
  /** actif → compte → solde (partagé avec les programmes liés) */
  private balances = new Map<string, Map<string, bigint>>();
  /** tous les programmes du même monde, celui-ci compris (appels entre programmes) */
  private world: PivotVM[] = [this];
  /** profondeur courante des appels entre programmes, commune au monde */
  private ctx = { depth: 0 };

  /** Met `other` dans le même monde : mêmes soldes, et chacun peut appeler l'autre par son adresse. */
  link(other: PivotVM): void {
    for (const p of other.world) {
      p.balances = this.balances;
      p.world = this.world;
      p.ctx = this.ctx;
      this.world.push(p);
    }
  }

  /** Appelé à chaque lecture ou écriture d'une variable d'état ou d'un élément de table (pour savoir ce qu'un appel touche). */
  onAccess?: (state: string, key: Value | undefined, write: boolean) => void;

  constructor(m: PivotModule, opts: { self?: string } = {}) {
    this.m = m;
    this.self = opts.self ?? "contract";
    for (const s of m.state) {
      if (s.layout === "value") this.values.set(s.name, this.zero(s.value));
      else this.tables.set(s.name, new Map());
    }
  }

  // ── monde extérieur (réglé par le scénario)

  balanceOf(account: string, asset: string = NATIVE): bigint {
    return this.balances.get(asset)?.get(normAddress(account)) ?? 0n;
  }
  /** Crédite un compte (création de monnaie pour le scénario). */
  fund(account: string, amount: bigint, asset: string = NATIVE): void {
    this.move(asset, undefined, normAddress(account), amount);
  }

  /** Retire de la monnaie du monde (un retrait vers une chaîne). Échoue si le solde ne suffit pas. */
  burn(account: string, amount: bigint, asset: string = NATIVE): boolean {
    const b = this.balances.get(asset);
    const have = b?.get(normAddress(account)) ?? 0n;
    if (amount < 0n || have < amount) return false;
    b!.set(normAddress(account), have - amount);
    return true;
  }
  /** Tous les soldes non nuls, triés (pour une empreinte d'état). */
  allBalances(): [string, string, string][] {
    const out: [string, string, string][] = [];
    for (const [asset, b] of this.balances) for (const [account, amount] of b) if (amount !== 0n) out.push([asset, account, amount.toString()]);
    return out.sort((a, b) => (a[0] + a[1] < b[0] + b[1] ? -1 : 1));
  }

  /** Hashes d'ancrage consignés dans ce monde (ex. forfaits de sauvegarde du jeu Wind of Power). */
  readonly anchors: string[] = [];
  /** Consigne un hash SHA-256 (64 hex) comme ancre vérifiable du monde. */
  anchor(hash: string): void {
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error("ancre attendue : hash SHA-256 en 64 caractères hexadécimaux");
    this.anchors.push(hash);
  }

  // ── lecture de l'état (pour les vérifications)

  get(state: string, key?: Value): Value | undefined {
    const s = this.m.state.find((x) => x.name === state);
    if (!s) throw new Error(`état ${state} inconnu`);
    if (s.layout === "value") return clone(this.values.get(state)!);
    if (key === undefined) throw new Error(`état ${state} : clé attendue`);
    const hit = this.tables.get(state)!.get(show(key));
    if (hit) return clone(hit.value);
    return s.layout === "map" ? this.zero(s.value) : undefined;
  }
  /** Tout l'état, sous forme comparable (tables triées par clé). */
  snapshot(): Record<string, Value | [Value, Value][]> {
    const out: Record<string, Value | [Value, Value][]> = {};
    for (const s of this.m.state) {
      if (s.layout === "value") out[s.name] = clone(this.values.get(s.name)!);
      else out[s.name] = [...this.tables.get(s.name)!.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, e]) => [clone(e.key), clone(e.value)]);
    }
    return out;
  }
  /** Clé dérivée (identique à `{ k: "key" }` dans un corps). */
  key(fn: string, args: Value[]): string {
    const k = this.m.keyFns.find((x) => x.name === fn);
    if (!k) throw new Error(`fonction de clé ${fn} inconnue`);
    const h = createHash("sha256");
    for (const p of k.parts) {
      const part = p.k === "lit" ? `lit:${p.value}` : `arg:${show(args[k.params.findIndex((x) => x.name === p.name)])}`;
      h.update(`${part.length}:${part}`);
    }
    return `0x${h.digest("hex")}`;
  }
  keyAddress(key: Value): string {
    return `0x${createHash("sha256").update(`addr:${show(key)}`).digest("hex").slice(0, 40)}`;
  }

  // ── appel

  call(name: string, args: Record<string, Value> = {}, opts: CallOptions): CallResult {
    const ep = this.m.entrypoints.find((e) => e.name === name);
    if (!ep) throw new Error(`point d'entrée ${name} inconnu`);
    for (const p of ep.params) if (!(p.name in args)) throw new Error(`${name} : argument ${p.name} manquant`);
    const saved = { states: this.world.map((p) => ({ values: new Map([...p.values].map(([k, v]) => [k, clone(v)])), tables: new Map([...p.tables].map(([k, t]) => [k, new Map([...t].map(([kk, e]) => [kk, { key: clone(e.key), value: clone(e.value) }]))])) })), balances: new Map([...this.balances].map(([k, b]) => [k, new Map(b)])) };
    const o: CallOptions = { ...opts, caller: normAddress(opts.caller) };
    const f: Frame = { ep, opts: o, scopes: [new Map(ep.params.map((p) => [p.name, { v: this.coerce(args[p.name], p.type), t: p.type }]))], events: [], transfers: [] };
    try {
      if (countOpaque(ep) > 0) throw new Revert("NotPorted");
      const value = o.value ?? 0n;
      if (value < 0n) throw new Error("montant joint négatif");
      if (value > 0n) {
        // d'abord les fonds (sans eux l'appel ne part même pas), ensuite le droit de joindre un montant
        if (this.balanceOf(o.caller) < value) throw new Revert("InsufficientBalance");
        if (!this.payable(ep)) throw new Revert("NotPayable");
        this.move(NATIVE, o.caller, this.self, value);
      }
      let returned: Value | undefined;
      try {
        this.block(f, ep.body);
      } catch (e) {
        if (!(e instanceof Return)) throw e;
        returned = e.value;
      }
      return { ok: true, ...(returned !== undefined ? { returned } : {}), events: f.events, transfers: f.transfers };
    } catch (e) {
      this.world.forEach((p, i) => {
        p.values = saved.states[i].values;
        p.tables = saved.states[i].tables;
        p.balances = saved.balances;
        p.ctx.depth = 0;
      });
      if (e instanceof Revert) return { ok: false, error: e.error };
      throw e;
    }
  }

  private payable(ep: Entrypoint): boolean {
    if (ep.payable) return true;
    let p = false;
    const visit = (b: Stmt[]) => {
      for (const s of b) {
        if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address" && s.from.expr.k === "caller") p = true;
        if (s.k === "if") {
          visit(s.then);
          visit(s.else ?? []);
        }
      }
    };
    visit(ep.body);
    return p || JSON.stringify(ep.body).includes('{"k":"value"}');
  }

  // ── instructions

  private block(f: Frame, body: Stmt[]): void {
    f.scopes.push(new Map());
    try {
      for (const s of body) this.stmt(f, s);
    } finally {
      f.scopes.pop();
    }
  }

  private stmt(f: Frame, s: Stmt): void {
    switch (s.k) {
      case "note":
        return;
      case "opaque":
        throw new Revert("NotPorted");
      case "let": {
        const t = s.type ?? this.typeOf(f, s.init);
        f.scopes[f.scopes.length - 1].set(s.name, { v: this.eval(f, s.init), t });
        return;
      }
      case "require":
        if (this.eval(f, s.cond) !== true) throw new Revert(s.error);
        return;
      case "revert":
        throw new Revert(s.error);
      case "emit": {
        const ev = this.m.events.find((e) => e.name === s.event);
        f.events.push({ name: s.event, args: Object.fromEntries(s.args.map((a, i) => [ev?.fields[i]?.name ?? `arg${i}`, this.eval(f, a)])) });
        return;
      }
      case "create": {
        const st = this.stateOf(s.state);
        const key = this.eval(f, s.key);
        const table = this.tables.get(s.state)!;
        if (table.has(show(key))) throw new Revert(s.error ?? "AlreadyExists");
        const rec = this.zero(st.value) as Record<string, Value>;
        for (const i of s.init ?? []) rec[i.name] = this.eval(f, i.value);
        table.set(show(key), { key, value: rec });
        return;
      }
      case "delete":
        this.tables.get(s.state)!.delete(show(this.eval(f, s.key)));
        return;
      case "assign": {
        let v = this.eval(f, s.value);
        if (s.op) {
          const t = this.typeOf(f, s.target);
          const cur = this.eval(f, s.target);
          if (typeof cur !== "bigint" || typeof v !== "bigint") throw new Error(`${f.ep.name} : ${s.op}= sur une valeur non entière`);
          if (s.checked?.error && isInt(t)) {
            const r = this.rawArith(s.op, cur, v, t);
            const [lo, hi] = bounds(t);
            if (r < lo || r > hi) throw new Revert(s.checked.error);
          }
          v = this.arith(s.op, cur, v, t);
        }
        this.store(f, s.target, v);
        return;
      }
      case "transfer":
        this.transfer(f, s.asset, s.from, s.to, s.amount);
        return;
      case "if":
        if (this.eval(f, s.cond) === true) this.block(f, s.then);
        else if (s.else) this.block(f, s.else);
        return;
      case "while": {
        // garde-fou propre à la machine de référence : sur une chaîne, c'est le gaz qui borne une boucle
        let turns = 0;
        while (this.eval(f, s.cond) === true) {
          if (++turns > MAX_LOOP_TURNS) throw new Revert("OutOfGas");
          this.block(f, s.body);
        }
        return;
      }
      case "return":
        throw new Return(s.value ? this.eval(f, s.value) : undefined);
      case "icall":
        this.icall(f, s.fn, s.args);
        return;
    }
  }

  /** Appel d'un sous-programme : mêmes appelant, signataires, événements ; variables à lui. */
  private icall(f: Frame, name: string, args: Expr[]): Value | undefined {
    const fn = (this.m.functions ?? []).find((x) => x.name === name);
    if (!fn) throw new Error(`${f.ep.name} : sous-programme ${name} inconnu`);
    if (fn.params.length !== args.length) throw new Error(`${name} : ${args.length} argument(s) au lieu de ${fn.params.length}`);
    const g: Frame = { ...f, ep: { name: fn.name, params: fn.params, body: fn.body }, scopes: [new Map(fn.params.map((p, i) => [p.name, { v: this.eval(f, args[i]), t: p.type }]))] };
    try {
      this.block(g, fn.body);
    } catch (e) {
      if (!(e instanceof Return)) throw e;
      return e.value;
    }
    return undefined;
  }

  private stateOf(name: string) {
    const st = this.m.state.find((x) => x.name === name);
    if (!st) throw new Error(`état ${name} inconnu`);
    return st;
  }

  private lookup(f: Frame, name: string) {
    for (let i = f.scopes.length - 1; i >= 0; i--) {
      const hit = f.scopes[i].get(name);
      if (hit) return hit;
    }
    throw new Error(`${f.ep.name} : variable ${name} inconnue`);
  }

  /** Référence modifiable vers la valeur désignée (les structs et tableaux sont modifiés en place). */
  private store(f: Frame, target: Expr, v: Value): void {
    switch (target.k) {
      case "var":
        this.lookup(f, target.name).v = v;
        return;
      case "stateVal":
        this.onAccess?.(target.state, undefined, true);
        this.values.set(target.state, v);
        return;
      case "mapGet": {
        const key = this.eval(f, target.key);
        this.onAccess?.(target.state, key, true);
        this.tables.get(target.state)!.set(show(key), { key, value: v });
        return;
      }
      case "record": {
        const key = this.eval(f, target.key);
        const table = this.tables.get(target.state)!;
        if (!table.has(show(key))) throw new Revert("RecordMissing");
        table.set(show(key), { key, value: v });
        return;
      }
      case "field": {
        const holder = clone(this.eval(f, target.of));
        if (typeof holder !== "object" || Array.isArray(holder)) throw new Error(`${f.ep.name} : champ ${target.name} d'une valeur non structurée`);
        holder[target.name] = v;
        this.store(f, target.of, holder);
        return;
      }
      case "index": {
        const holder = clone(this.eval(f, target.of));
        const i = this.eval(f, target.index);
        if (!Array.isArray(holder) || typeof i !== "bigint") throw new Error(`${f.ep.name} : indexation invalide`);
        if (i < 0n || i >= BigInt(holder.length)) throw new Revert("IndexOutOfBounds");
        holder[Number(i)] = v;
        this.store(f, target.of, holder);
        return;
      }
      default:
        throw new Error(`${f.ep.name} : affectation à ${target.k}`);
    }
  }

  private party(f: Frame, p: Party): string {
    if (p.k === "contract") return this.self;
    const v = this.eval(f, p.expr);
    if (typeof v !== "string") throw new Error(`${f.ep.name} : adresse attendue`);
    return normAddress(v);
  }

  private assetId(f: Frame, a: Asset): string {
    if (a.kind === "native") return NATIVE;
    const v = this.eval(f, a.token);
    if (typeof v !== "string") throw new Error(`${f.ep.name} : identifiant de jeton attendu`);
    return v;
  }

  private transfer(f: Frame, asset: Asset, from: Party, to: Party, amount: Expr): void {
    const amt = this.eval(f, amount);
    if (typeof amt !== "bigint") throw new Error(`${f.ep.name} : montant non entier`);
    if (amt < 0n) throw new Revert("ArithmeticOverflow");
    const a = this.assetId(f, asset);
    const src = this.party(f, from);
    const dst = this.party(f, to);
    if (a === NATIVE && src === f.opts.caller && src !== this.self) {
      // l'appelant ne paie en natif que par le montant joint, déjà versé au contrat
      if ((f.opts.value ?? 0n) !== amt) throw new Revert("IncorrectNativeAmount");
      if (dst !== this.self) this.move(a, this.self, dst, amt, f);
      else f.transfers.push({ asset: a, from: src, to: dst, amount: amt });
      return;
    }
    // seuls le programme et l'appelant paient. Un cosignataire approuve l'appel (`signed`), il n'ouvre pas
    // sa bourse : aucun interpréteur en chaîne ne peut le débiter, la référence ne le fait donc pas non plus.
    if (src !== this.self && src !== f.opts.caller) throw new Revert("MissingAuthorization");
    // un programme appelant n'a rien autorisé : on ne prélève jamais chez lui
    if (f.nested && src === f.opts.caller && src !== this.self) throw new Revert("MissingAuthorization");
    this.move(a, src, dst, amt, f);
  }

  private move(asset: string, from: string | undefined, to: string, amount: bigint, f?: Frame): void {
    let b = this.balances.get(asset);
    if (!b) this.balances.set(asset, (b = new Map()));
    if (from !== undefined) {
      const have = b.get(from) ?? 0n;
      if (have < amount) throw new Revert("InsufficientBalance");
      b.set(from, have - amount);
    }
    b.set(to, (b.get(to) ?? 0n) + amount);
    if (f && from !== undefined) f.transfers.push({ asset, from, to, amount });
  }

  // ── valeurs

  zero(t: Type): Value {
    switch (t.k) {
      case "uint":
      case "int":
        return 0n;
      case "bool":
        return false;
      case "address":
        return ZERO_ADDRESS;
      case "bytes32":
        return `0x${"00".repeat(32)}`;
      case "fbytes":
        return `0x${"00".repeat(t.len)}`;
      case "bytes":
        return "0x";
      case "string":
        return "";
      case "array":
        return t.len !== undefined ? Array.from({ length: t.len }, () => this.zero(t.of)) : [];
      case "named": {
        const d = this.m.types.find((x) => x.name === t.name);
        if (!d) throw new Error(`type ${t.name} inconnu`);
        if (d.kind === "enum") return d.variants?.[0] ?? "";
        return Object.fromEntries((d.fields ?? []).map((f) => [f.name, this.zero(f.type)]));
      }
      case "opaque":
        throw new Revert("NotPorted");
    }
  }

  /** Met un argument de scénario à la forme interne (nombres → bigint, adresses et octets normalisés). */
  coerce(v: unknown, t: Type): Value {
    switch (t.k) {
      case "uint":
      case "int": {
        const n = typeof v === "bigint" ? v : BigInt(v as string | number);
        const [lo, hi] = bounds(t);
        if (n < lo || n > hi) throw new Error(`valeur ${n} hors des bornes de ${t.k}${t.bits}`);
        return n;
      }
      case "bool":
        return v === true || v === "true";
      case "address":
        return normAddress(String(v));
      case "bytes32":
      case "fbytes":
      case "bytes":
        return normBytes(String(v));
      case "string":
        return String(v);
      case "array":
        return (v as unknown[]).map((x) => this.coerce(x, t.of));
      case "named": {
        const d = this.m.types.find((x) => x.name === t.name);
        if (d?.kind === "struct") return Object.fromEntries((d.fields ?? []).map((f) => [f.name, this.coerce((v as Record<string, unknown>)[f.name], f.type)]));
        return String(v);
      }
      case "opaque":
        throw new Error("argument de type non traduit");
    }
  }

  private lit(e: Extract<Expr, { k: "lit" }>): Value {
    switch (e.type.k) {
      case "uint":
      case "int":
        return BigInt(e.value);
      case "bool":
        return e.value === "true";
      case "address":
        return normAddress(e.value);
      case "bytes32":
      case "fbytes":
      case "bytes":
        return normBytes(e.value);
      default:
        return e.value;
    }
  }

  private rawArith(op: string, l: bigint, r: bigint, t: Type | undefined): bigint {
    switch (op) {
      case "+":
        return l + r;
      case "-":
        return l - r;
      case "*":
        return l * r;
      case "/":
      case "%":
        if (r === 0n) throw new Revert("DivisionByZero");
        return op === "/" ? l / r : l % r; // bigint : tronqué vers zéro, signe du dividende
      case "**":
        if (r < 0n) throw new Revert("ArithmeticOverflow");
        if (isInt(t) && r > BigInt(t.bits) && l !== 0n && l !== 1n && l !== -1n) throw new Revert("ArithmeticOverflow");
        return l ** r;
    }
    throw new Error(`opérateur ${op}`);
  }

  private arith(op: string, l: bigint, r: bigint, t: Type | undefined): bigint {
    const v = this.rawArith(op, l, r, t);
    if (isInt(t)) {
      const [lo, hi] = bounds(t);
      if (v < lo || v > hi) throw new Revert("ArithmeticOverflow");
    }
    return v;
  }

  eval(f: Frame, e: Expr): Value {
    switch (e.k) {
      case "lit":
        return this.lit(e);
      case "var":
        return this.lookup(f, e.name).v;
      case "const": {
        const c = this.m.consts.find((x) => x.name === e.name);
        if (!c) throw new Error(`constante ${e.name} inconnue`);
        return this.eval(f, c.value);
      }
      case "caller":
        return f.opts.caller;
      case "icall": {
        const v = this.icall(f, e.fn, e.args);
        if (v === undefined) throw new Error(`${f.ep.name} : le sous-programme ${e.fn} n'a rien renvoyé`);
        return v;
      }
      case "signed": {
        const who = normAddress(String(this.eval(f, e.who)));
        return who === normAddress(f.opts.caller) || (!f.nested && (f.opts.signers ?? []).map(normAddress).includes(who));
      }
      case "self":
        return this.self;
      case "now":
        return this.time;
      case "value":
        return f.opts.value ?? 0n;
      case "stateVal":
        this.onAccess?.(e.state, undefined, false);
        return this.values.get(e.state)!;
      case "record": {
        const hit = this.tables.get(e.state)!.get(show(this.eval(f, e.key)));
        if (!hit) throw new Revert("RecordMissing");
        return hit.value;
      }
      case "exists":
        return this.tables.get(e.state)!.has(show(this.eval(f, e.key)));
      case "mapGet": {
        const key = this.eval(f, e.key);
        this.onAccess?.(e.state, key, false);
        const hit = this.tables.get(e.state)!.get(show(key));
        return hit ? hit.value : this.zero(this.stateOf(e.state).value);
      }
      case "field": {
        const o = this.eval(f, e.of);
        if (typeof o !== "object" || Array.isArray(o) || !(e.name in o)) throw new Error(`${f.ep.name} : champ ${e.name} introuvable`);
        return o[e.name];
      }
      case "index": {
        const o = this.eval(f, e.of);
        const i = this.eval(f, e.index);
        if (typeof i !== "bigint") throw new Error(`${f.ep.name} : index non entier`);
        if (Array.isArray(o)) {
          if (i < 0n || i >= BigInt(o.length)) throw new Revert("IndexOutOfBounds");
          return o[Number(i)];
        }
        if (typeof o === "string" && o.startsWith("0x")) {
          if (i < 0n || i >= BigInt((o.length - 2) / 2)) throw new Revert("IndexOutOfBounds");
          return BigInt(`0x${o.slice(2 + Number(i) * 2, 4 + Number(i) * 2)}`);
        }
        throw new Error(`${f.ep.name} : indexation d'une valeur non indexable`);
      }
      case "key":
        return this.key(
          e.fn,
          e.args.map((a) => this.eval(f, a)),
        );
      case "keyAddr":
        return this.keyAddress(this.eval(f, e.key));
      case "bin": {
        if (e.op === "&&") return this.eval(f, e.l) === true && this.eval(f, e.r) === true;
        if (e.op === "||") return this.eval(f, e.l) === true || this.eval(f, e.r) === true;
        const l = this.eval(f, e.l);
        const r = this.eval(f, e.r);
        if (e.op === "==") return same(l, r);
        if (e.op === "!=") return !same(l, r);
        if (typeof l !== "bigint" || typeof r !== "bigint") {
          if (typeof l === "boolean" && typeof r === "boolean" && (e.op === "&" || e.op === "|" || e.op === "^")) return e.op === "&" ? l && r : e.op === "|" ? l || r : l !== r;
          throw new Error(`${f.ep.name} : opérateur ${e.op} sur des valeurs non entières`);
        }
        switch (e.op) {
          case "<":
            return l < r;
          case "<=":
            return l <= r;
          case ">":
            return l > r;
          case ">=":
            return l >= r;
        }
        const t = this.typeOf(f, e);
        switch (e.op) {
          case "&":
            return l & r;
          case "|":
            return l | r;
          case "^":
            return l ^ r;
          case "<<":
            return isInt(t) ? wrap(l << r, t) : l << r;
          case ">>":
            return l >> r;
        }
        return this.arith(e.op, l, r, t);
      }
      case "un": {
        const v = this.eval(f, e.e);
        if (e.op === "!") return v !== true;
        if (typeof v !== "bigint") throw new Error(`${f.ep.name} : opérateur ${e.op} sur une valeur non entière`);
        const t = this.typeOf(f, e.e);
        if (e.op === "-") return this.arith("-", 0n, v, t);
        return isInt(t) ? wrap(~v, t) : ~v;
      }
      case "cast": {
        const v = this.eval(f, e.e);
        if (isInt(e.to)) {
          // un bytes32 (une empreinte) se lit comme un entier non signé de 256 bits
          if (typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v) && this.typeOf(f, e.e)?.k === "bytes32") return wrap(BigInt(v), e.to);
          if (typeof v !== "bigint") throw new Error(`${f.ep.name} : conversion d'une valeur non entière vers un entier`);
          return wrap(v, e.to);
        }
        if (e.to.k === "bytes32" && typeof v === "bigint" && v >= 0n) return `0x${v.toString(16).padStart(64, "0")}`;
        return v;
      }
      case "cond":
        return this.eval(f, e.c) === true ? this.eval(f, e.t) : this.eval(f, e.f);
      case "xcall": {
        const target = this.eval(f, e.target);
        const peer = this.world.find((p) => p.self === target);
        if (!peer) throw new Revert("UnknownProgram");
        const ep = peer.m.entrypoints.find((x) => x.name === e.fn);
        if (!ep) throw new Revert("UnknownEntry");
        if (countOpaque(ep) > 0) throw new Revert("NotPorted");
        if (ep.params.length !== e.args.length) throw new Revert("BadArguments");
        if (this.ctx.depth + 1 > MAX_CALL_DEPTH) throw new Revert("CallTooDeep");
        const args = e.args.map((a) => this.eval(f, a));
        peer.time = this.time;
        const g: Frame = { ep, opts: { caller: this.self, value: 0n }, scopes: [new Map(ep.params.map((p, i) => [p.name, { v: peer.coerce(args[i], p.type), t: p.type }]))], events: [], transfers: [], nested: true };
        this.ctx.depth++;
        try {
          peer.block(g, ep.body);
        } catch (x) {
          if (!(x instanceof Return)) throw x;
          return x.value ?? 0n;
        } finally {
          this.ctx.depth--;
        }
        return 0n;
      }
      case "call": {
        if (e.fn === "min" || e.fn === "max") {
          const a = this.eval(f, e.args[0]) as bigint;
          const b = this.eval(f, e.args[1]) as bigint;
          return e.fn === "min" ? (a <= b ? a : b) : a >= b ? a : b;
        }
        if (e.fn === "len") {
          const v = this.eval(f, e.args[0]);
          if (Array.isArray(v)) return BigInt(v.length);
          if (typeof v !== "string") throw new Error(`${f.ep.name} : longueur d'une valeur sans longueur`);
          const t = this.typeOf(f, e.args[0]);
          return BigInt(t?.k === "string" ? Buffer.byteLength(v, "utf8") : (v.length - 2) / 2);
        }
        if (e.fn === "hash") {
          // SHA-256 des arguments, chacun sur un mot de 32 octets
          return hashWords(e.args.map((a) => {
            const v = this.eval(f, a);
            const t = this.typeOf(f, a);
            if (typeof v === "bigint" && v >= 0n) return `0x${v.toString(16)}`;
            if (typeof v === "boolean") return v ? "0x1" : "0x0";
            if (typeof v === "string" && t?.k === "bytes32") return v;
            throw new Error(`${f.ep.name} : hash() attend des entiers non signés, des booléens ou des bytes32`);
          }));
        }
        if (e.fn === "ots_verify") {
          const sig = this.eval(f, e.args[2]);
          return otsVerify(String(this.eval(f, e.args[0])), String(this.eval(f, e.args[1])), Array.isArray(sig) ? sig.map(String) : []);
        }
        if (e.fn === "concat") {
          // textes mis bout à bout ; même plafond que sur les interpréteurs
          const out = e.args.map((a) => String(this.eval(f, a))).join("");
          if (Buffer.byteLength(out, "utf8") > MAX_TEXT_LENGTH) throw new Revert("TextTooLong");
          return out;
        }
        if (e.fn === "text") {
          // entier non signé → son écriture décimale
          const v = this.eval(f, e.args[0]);
          if (typeof v !== "bigint" || v < 0n) throw new Error(`${f.ep.name} : text() attend un entier non signé`);
          return v.toString();
        }
        const asset = this.assetId(f, e.asset ?? { kind: "native" });
        if (e.fn === "balance") {
          const who = e.args[0] ? this.eval(f, e.args[0]) : this.self;
          return this.balanceOf(String(who), asset);
        }
        return this.decimals.get(asset) ?? 0n;
      }
      case "struct": {
        const v = this.zero({ k: "named", name: e.name }) as Record<string, Value>;
        for (const x of e.fields) v[x.name] = this.eval(f, x.value);
        return v;
      }
      case "opaque":
        throw new Revert("NotPorted");
    }
  }

  /** Type statique d'une expression (mêmes règles que les générateurs). */
  typeOf(f: Frame, e: Expr): Type | undefined {
    const m = this.m;
    const wider = (a: Type | undefined, b: Type | undefined) => (isInt(a) && isInt(b) ? (a.bits >= b.bits ? a : b) : (a ?? b));
    switch (e.k) {
      case "lit":
        return e.type;
      case "var":
        return this.lookup(f, e.name).t;
      case "const":
        return m.consts.find((c) => c.name === e.name)?.type;
      case "signed":
        return { k: "bool" };
      case "icall":
        return (this.m.functions ?? []).find((x) => x.name === e.fn)?.returns;
      case "caller":
      case "self":
      case "keyAddr":
        return { k: "address" };
      case "now":
        return { k: "uint", bits: 64 };
      case "value":
        return { k: "uint", bits: 256 };
      case "record":
      case "stateVal":
      case "mapGet":
        return m.state.find((s) => s.name === e.state)?.value;
      case "exists":
        return { k: "bool" };
      case "field": {
        const t = this.typeOf(f, e.of);
        if (t?.k !== "named") return undefined;
        return m.types.find((x) => x.name === t.name)?.fields?.find((x) => x.name === e.name)?.type;
      }
      case "index": {
        const t = this.typeOf(f, e.of);
        if (t?.k === "array") return t.of;
        return t?.k === "bytes" || t?.k === "bytes32" || t?.k === "fbytes" ? { k: "uint", bits: 8 } : undefined;
      }
      case "key":
        return { k: "bytes32" };
      case "bin": {
        if (CMP.includes(e.op) || e.op === "&&" || e.op === "||") return { k: "bool" };
        const l = this.typeOf(f, e.l);
        const r = this.typeOf(f, e.r);
        if (e.op === "<<" || e.op === ">>" || e.op === "**") return l;
        if (e.l.k === "lit" && e.r.k !== "lit") return r ?? l;
        if (e.r.k === "lit" && e.l.k !== "lit") return l ?? r;
        return wider(l, r);
      }
      case "un":
        return this.typeOf(f, e.e);
      case "cast":
        return e.to;
      case "cond":
        return this.typeOf(f, e.t.k === "lit" ? e.f : e.t);
      case "xcall":
        return e.returns;
      case "call": {
        if (e.fn === "len") return { k: "uint", bits: 64 };
        if (e.fn === "balance") return { k: "uint", bits: 256 };
        if (e.fn === "decimals") return { k: "uint", bits: 8 };
        if (e.fn === "concat" || e.fn === "text") return { k: "string" };
        if (e.fn === "hash") return { k: "bytes32" };
        if (e.fn === "ots_verify") return { k: "bool" };
        const a = this.typeOf(f, e.args[0]);
        const b = this.typeOf(f, e.args[1]);
        if (e.args[0].k === "lit") return b ?? a;
        if (e.args[1].k === "lit") return a ?? b;
        return wider(a, b);
      }
      case "struct":
        return { k: "named", name: e.name };
      case "opaque":
        return undefined;
    }
  }
}
