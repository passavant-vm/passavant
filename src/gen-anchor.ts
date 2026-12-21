// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Solana / Anchor (Rust).
//
// Le pivot décrit un contrat « à stockage » (états, enregistrements, transferts) ;
// Anchor veut, pour chaque instruction, la liste des COMPTES touchés. Le générateur
// fait donc une analyse par point d'entrée : chaque (état, clé) distinct devient un
// compte de la struct `#[derive(Accounts)]`.
//
//   records + keyFns  → comptes PDA (`seeds` = parties de la keyFn, `bump`)
//   create / delete   → `init` (ou `init_if_needed`) / `close`
//   map               → un PDA par clé : seeds [b"<état>", clé]
//   state `value`     → un compte de configuration PDA (seeds [b"pivot_config"])
//   natif             → trésorerie PDA (seeds [b"pivot_treasury"]) : entrée par
//                       `system_program::transfer`, sortie par modification des lamports
//   fongible          → SPL `token::transfer` (comptes de jetons de la trésorerie)
//   caller / now      → `Signer` / `Clock::get()?.unix_timestamp`
//   sous-programme    → déplié dans chaque point d'entrée qui l'appelle (`icall`) : sur Solana les
//                       comptes touchés se déclarent par instruction, une fonction partagée ne peut
//                       pas les recevoir. Arguments évalués une fois, dans l'ordre, avant le corps.
//   while             → `while` Rust, avec le plafond de tours de la machine de référence (OutOfGas)
//   signed(x)         → x est-il un compte SIGNATAIRE de l'instruction (compte nommé ou
//                       `remaining_accounts`) ? Les cosignataires se passent donc en comptes restants.
//   opaque            → `// TODO(port)` + `return err!(…::NotPorted)` : jamais deviné
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type FunctionDef, type KeyFn, type PivotModule, type Stmt, type Type, type TypeDef } from "./ir.ts";

export interface AnchorOptions {
  /** nom du programme (snake_case) ; défaut : `m.name` */
  programName?: string;
  /** identifiant du programme (`declare_id!`) ; défaut : celui du pivot s'il vient de Solana, sinon un identifiant factice */
  programId?: string;
  /** version d'anchor-lang / anchor-spl */
  anchorVersion?: string;
  /** borne `#[max_len]` des champs dynamiques (String / Vec) des comptes */
  maxLen?: number;
  generator?: string;
}

export interface AnchorEntrypointReport {
  name: string;
  /** vrai si le point d'entrée est généré sans aucun TODO */
  ported: boolean;
  todos: string[];
}

export interface AnchorOutput {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  /** chemin de `lib.rs` dans `files` */
  libPath: string;
  programName: string;
  entrypoints: AnchorEntrypointReport[];
  /** même forme que les autres générateurs multi-fichiers (gen-odra) */
  stats: { entrypoints: number; blocked: number; blockedNames: string[] };
  warnings: string[];
}

/** Identifiant factice (celui des exemples Anchor) : à remplacer par `anchor keys sync`. */
export const PLACEHOLDER_PROGRAM_ID = "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS";
/** Plafond de tours d'une boucle : celui de la machine de référence (src/vm.ts, MAX_LOOP_TURNS). */
const MAX_LOOP_TURNS = 100_000;
/** Longueur maximale d'un texte produit par `concat` (src/vm.ts, MAX_TEXT_LENGTH). */
const MAX_TEXT_LENGTH = 1024;
const CONFIG_SEED = "pivot_config";
const TREASURY_SEED = "pivot_treasury";

class Untranslatable extends Error {}
/** L'expression ne peut pas être évaluée dans une contrainte de compte (avant le corps). */
class NotStatic extends Error {}

// ───────────────────────────── noms

const RESERVED = new Set(
  "as break const continue crate else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while async await dyn abstract become box do final macro override priv typeof unsized virtual yield try ctx".split(" "),
);

export function snake(s: string): string {
  if (/^[A-Z0-9_]+$/.test(s)) return s.toLowerCase();
  return s
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .toLowerCase();
}
function ident(s: string): string {
  const c = snake(s);
  return RESERVED.has(c) || /^\d/.test(c) ? `${c}_` : c;
}
export function pascal(s: string): string {
  if (/^[A-Z][A-Za-z0-9]*$/.test(s) && /[a-z]/.test(s)) return s;
  return snake(s)
    .split("_")
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("");
}
function constName(s: string): string {
  return /^[A-Z0-9_]+$/.test(s) ? s : snake(s).toUpperCase();
}

/** Noms déjà pris par Anchor / SPL : une struct de comptes ne peut pas les porter. */
const RESERVED_TYPES = "Transfer CloseAccount Mint Token TokenAccount System Clock Pubkey Signer Account Program Context Result Rent Accounts Option Vec String Box Key Owner Space Id Discriminator AccountInfo UncheckedAccount SystemAccount CpiContext Error ErrorCode".split(" ");

// ───────────────────────────── types

type RT = string;
/** Littéral entier : son type se déduit du contexte. */
const INT_LIT = "{int}";

function intType(prefix: "u" | "i", bits: number): RT {
  for (const b of [8, 16, 32, 64, 128]) if (bits <= b) return `${prefix}${b}`;
  return `${prefix}128`; // pas d'entier 256 bits natif (signalé dans les avertissements)
}

function rty(t: Type): RT {
  switch (t.k) {
    case "uint":
      return intType("u", t.bits);
    case "int":
      return intType("i", t.bits);
    case "bool":
      return "bool";
    case "address":
      return "Pubkey";
    case "bytes32":
      return "[u8; 32]";
    case "fbytes":
      return `[u8; ${t.len}]`;
    case "bytes":
      return "Vec<u8>";
    case "string":
      return "String";
    case "array":
      return t.len !== undefined ? `[${rty(t.of)}; ${t.len}]` : `Vec<${rty(t.of)}>`;
    case "named":
      return pascal(t.name);
    case "opaque":
      return "Vec<u8>";
  }
}
const isInt = (t: RT | undefined): boolean => !!t && /^[ui](8|16|32|64|128)$/.test(t);
const bitsOf = (t: RT) => Number(t.slice(1));

/** Nombre d'arguments de `#[max_len(…)]` nécessaires pour ce type (0 = taille fixe). */
function dynDepth(t: Type): number {
  if (t.k === "string" || t.k === "bytes" || t.k === "opaque") return 1;
  if (t.k === "array") return (t.len === undefined ? 1 : 0) + dynDepth(t.of);
  return 0;
}

// ───────────────────────────── analyse du module

function mapExpr(e: Expr, f: (e: Expr) => Expr | undefined): Expr {
  const r = f(e);
  if (r) return r;
  const m = (x: Expr) => mapExpr(x, f);
  switch (e.k) {
    case "record":
    case "exists":
    case "mapGet":
      return { ...e, key: m(e.key) };
    case "field":
      return { ...e, of: m(e.of) };
    case "index":
      return { ...e, of: m(e.of), index: m(e.index) };
    case "key":
      return { ...e, args: e.args.map(m) };
    case "call":
      return { ...e, args: e.args.map(m), ...(e.asset?.kind === "fungible" ? { asset: { kind: "fungible" as const, token: m(e.asset.token) } } : {}) };
    case "keyAddr":
      return { ...e, key: m(e.key) };
    case "signed":
      return { ...e, who: m(e.who) };
    case "icall":
      return { ...e, args: e.args.map(m) };
    case "xcall":
      return { ...e, target: m(e.target), args: e.args.map(m) };
    case "bin":
      return { ...e, l: m(e.l), r: m(e.r) };
    case "un":
    case "cast":
      return { ...e, e: m(e.e) };
    case "cond":
      return { ...e, c: m(e.c), t: m(e.t), f: m(e.f) };
    case "struct":
      return { ...e, fields: e.fields.map((x) => ({ name: x.name, value: m(x.value) })) };
    default:
      return e;
  }
}

interface EpInfo {
  ep: Entrypoint;
  /** variables locales définies une seule fois et jamais réaffectées */
  lets: Map<string, Expr>;
  assigned: Set<string>;
  /** position de chaque instruction (ordre du texte) */
  pos: Map<Stmt, number>;
  depth: Map<Stmt, number>;
  flat: Stmt[];
  /** instructions exécutées à chaque tour d'une boucle (le `while` lui-même compris, pour sa condition) */
  inLoop: Set<Stmt>;
  /** variables qui changent d'un tour de boucle à l'autre (affectées ou déclarées dans une boucle) */
  loopVars: Set<string>;
}

function epInfo(ep: Entrypoint): EpInfo {
  const lets = new Map<string, Expr>();
  const seen = new Map<string, number>();
  const assigned = new Set<string>();
  const pos = new Map<Stmt, number>();
  const depth = new Map<Stmt, number>();
  const flat: Stmt[] = [];
  const inLoop = new Set<Stmt>();
  const loopVars = new Set<string>();
  const loopLets = new Set<string>();
  const walk = (body: Stmt[], d: number, loop: boolean) => {
    for (const s of body) {
      pos.set(s, flat.length);
      depth.set(s, d);
      flat.push(s);
      if (loop || s.k === "while") inLoop.add(s);
      if (s.k === "let") {
        seen.set(s.name, (seen.get(s.name) ?? 0) + 1);
        lets.set(s.name, s.init);
        if (loop) loopLets.add(s.name);
      }
      if (s.k === "assign") {
        // `v = …`, mais aussi `v.champ = …` et `v[i] = …` : la variable locale change (elle est déclarée `mut`, et n'est plus une valeur stable)
        let root = s.target;
        while (root.k === "field" || root.k === "index") root = root.of;
        if (root.k === "var") {
          assigned.add(root.name);
          if (loop) loopVars.add(root.name);
        }
      }
      if (s.k === "if") {
        walk(s.then, d + 1, loop);
        if (s.else) walk(s.else, d + 1, loop);
      }
      if (s.k === "while") walk(s.body, d + 1, true);
    }
  };
  walk(ep.body, 0, false);
  for (const [n, c] of seen) if (c > 1 || assigned.has(n) || ep.params.some((p) => p.name === n)) lets.delete(n);
  // une variable déclarée dans une boucle et définie une seule fois est remplacée par sa définition (norm) ; les autres varient
  for (const n of loopLets) if (!lets.has(n)) loopVars.add(n);
  return { ep, lets, assigned, pos, depth, flat, inLoop, loopVars };
}

/** Remplace les variables locales stables par leur définition (forme canonique d'une clé ou d'une adresse). */
function norm(info: EpInfo, e: Expr, guard = 0): Expr {
  return mapExpr(e, (x) => {
    if (x.k === "var" && info.lets.has(x.name) && guard < 16) return norm(info, info.lets.get(x.name)!, guard + 1);
    return undefined;
  });
}

/** L'expression dépend-elle d'une variable qui change d'un tour de boucle à l'autre ? */
function varies(info: EpInfo, e: Expr): boolean {
  let v = false;
  walkExpr(norm(info, e), (x) => {
    if (x.k === "var" && info.loopVars.has(x.name)) v = true;
  });
  return v;
}

/** État racine d'une cible d'affectation (`état.champ[i]` → état). */
function rootState(e: Expr): string | undefined {
  if (e.k === "record" || e.k === "mapGet" || e.k === "stateVal") return e.state;
  if (e.k === "field") return rootState(e.of);
  if (e.k === "index") return rootState(e.of);
  return undefined;
}

interface ModInfo {
  m: PivotModule;
  infos: Map<Entrypoint, EpInfo>;
  /** états `records` dont l'existence est testée ou créée sous condition → drapeau `is_initialized` */
  flagged: Set<string>;
  /** keyFns utilisées par plusieurs états, ou sans littéral en tête → seeds préfixées par le nom de l'état */
  prefixed: Set<string>;
  /** autorité des comptes de jetons d'un état `token-account` */
  tokenAuth: Map<string, { k: "pda"; fn: string } | { k: "self" } | { k: "caller" }>;
  /** champ d'un enregistrement qui reçoit l'appelant à la création (destinataire du loyer à la fermeture) */
  creatorField: Map<string, string>;
  errName: string;
  errors: Set<string>;
  needs: Set<string>;
  warnings: string[];
  maxLen: number;
  flagName: string;
  /** besoins (programmes, aides) de chaque point d'entrée */
  epNeeds: Map<Entrypoint, Set<string>>;
  /** appels de sous-programmes laissés en place par le dépliage → pourquoi */
  subWhy: WeakMap<object, string>;
}

function typeOfState(m: PivotModule, state: string): TypeDef | undefined {
  const st = m.state.find((s) => s.name === state);
  return st && st.value.k === "named" ? m.types.find((t) => t.name === (st.value as { name: string }).name) : undefined;
}
function isTokenState(m: PivotModule, state: string): boolean {
  return typeOfState(m, state)?.role === "token-account";
}

function analyse(m: PivotModule, maxLen: number, subWhy: WeakMap<object, string> = new WeakMap()): ModInfo {
  const infos = new Map<Entrypoint, EpInfo>();
  const flagged = new Set<string>();
  const fnStates = new Map<string, Set<string>>();
  const tokenAuth: ModInfo["tokenAuth"] = new Map();
  const creator = new Map<string, Set<string>[]>();
  for (const ep of m.entrypoints) {
    const info = epInfo(ep);
    infos.set(ep, info);
    const useKey = (state: string, key: Expr) => {
      const n = norm(info, key);
      if (n.k === "key") {
        if (!fnStates.has(n.fn)) fnStates.set(n.fn, new Set());
        fnStates.get(n.fn)!.add(state);
      }
    };
    for (const s of info.flat) {
      for (const e of stmtExprs(s)) walkExpr(e, (x) => (x.k === "record" || x.k === "exists") && useKey(x.state, x.key));
      if (s.k === "create" || s.k === "delete") useKey(s.state, s.key);
      if (s.k !== "create") continue;
      if ((info.depth.get(s) ?? 0) > 0 && !isTokenState(m, s.state)) flagged.add(s.state);
      const sig = JSON.stringify(norm(info, s.key));
      const fields = new Set<string>();
      for (const f of s.init ?? []) if (norm(info, f.value).k === "caller") fields.add(f.name);
      for (const a of info.flat)
        if (a.k === "assign" && a.target.k === "field" && a.target.of.k === "record" && a.target.of.state === s.state && JSON.stringify(norm(info, a.target.of.key)) === sig && norm(info, a.value).k === "caller") fields.add(a.target.name);
      if (!creator.has(s.state)) creator.set(s.state, []);
      creator.get(s.state)!.push(fields);
      if (isTokenState(m, s.state)) {
        const owner = (s.init ?? []).find((f) => f.name === "owner");
        const o = owner && norm(info, owner.value);
        if (o?.k === "keyAddr" && o.key.k === "key") tokenAuth.set(s.state, { k: "pda", fn: o.key.fn });
        else if (o?.k === "self") tokenAuth.set(s.state, { k: "self" });
        else if (o?.k === "caller") tokenAuth.set(s.state, { k: "caller" });
      }
    }
  }
  const prefixed = new Set<string>();
  for (const k of m.keyFns) if (k.parts[0]?.k !== "lit" || (fnStates.get(k.name)?.size ?? 0) > 1) prefixed.add(k.name);
  const creatorField = new Map<string, string>();
  for (const [state, sets] of creator) {
    const td = typeOfState(m, state);
    const f = td?.fields?.find((x) => x.type.k === "address" && sets.every((s) => s.has(x.name)));
    if (f) creatorField.set(state, f.name);
  }
  const taken = new Set([...m.types.map((t) => pascal(t.name)), ...m.events.map((e) => pascal(e.name))]);
  let errName = `${pascal(m.name)}Error`;
  while (taken.has(errName)) errName += "Code";
  const allFields = new Set(m.types.flatMap((t) => (t.fields ?? []).map((f) => snake(f.name))));
  return { m, infos, flagged, prefixed, tokenAuth, creatorField, errName, errors: new Set(m.errors.map((e) => e.name)), needs: new Set(), warnings: [], maxLen, epNeeds: new Map(), subWhy, flagName: allFields.has("is_initialized") ? "port_is_initialized" : "is_initialized" };
}

// ───────────────────────────── comptes d'une instruction

type SeedPart = { k: "lit"; value: string } | { k: "expr"; e: Expr; type: Type; pname: string; orig?: Expr } | { k: "arg"; name: string; type: Type };

interface Acct {
  name: string;
  kind: "signer" | "record" | "token" | "map" | "config" | "treasury" | "unchecked" | "wallet" | "mint";
  mut?: boolean;
  state?: string;
  /** clé canonique (enregistrements) */
  keySig?: string;
  /** clé telle qu'écrite dans le corps (variables locales non remplacées) */
  keyOrig?: Expr;
  keyFn?: string;
  /** seeds ; `undefined` = compte fourni tel quel par l'appelant (pas un PDA) ; `null` = non dérivable */
  seeds?: SeedPart[] | null;
  why?: string;
  create?: "init" | "init_if_needed";
  /** compte typé (`Account<'info, T>`) ; sinon lu « s'il existe » (UncheckedAccount) */
  typed?: boolean;
  deleted?: boolean;
  closeTo?: string;
  firstUse: number;
  /** arguments d'instruction ajoutés pour les seeds calculées en cours d'exécution, à vérifier dans le corps */
  checks: { arg: string; type: RT; expr: Expr }[];
  hasOne: { field: string; error: string }[];
  constraints: string[];
  tokenInit?: { mint: string; authority: string };
  deps: Set<string>;
  doc?: string;
  /** utilisé hors de toute branche conditionnelle (sinon le compte est optionnel) */
  topUse?: boolean;
  optionalAllowed?: boolean;
  /** niveau de la trésorerie : clé seule < sortie < entrée */
  level?: 0 | 1 | 2;
}

interface Ctx {
  mod: ModInfo;
  m: PivotModule;
  ep: Entrypoint;
  info: EpInfo;
  mode: "body" | "static";
  staticPos: number;
  staticDeps: Set<string>;
  usesArgsInConstraints: boolean;
  scope: Map<string, RT | undefined>;
  accts: Map<string, Acct>;
  byRec: Map<string, Acct>; // "state|sigClé" → compte
  byKey: Map<string, Acct>; // sigClé → compte
  byAddr: Map<string, Acct>; // sig d'adresse → compte destinataire
  signerVar?: string;
  signer?: Acct;
  /** paramètres `address` devenus des comptes */
  accountParams: Map<string, Acct>;
  /** paramètres `bytes32` qui désignent directement un compte d'enregistrement */
  paramKeys: Map<string, Acct>;
  extraArgs: { name: string; type: RT }[];
  argNames: Set<string>;
  firstMut: Map<string, number>;
  attached: boolean;
  failed: Set<string>;
  todos: string[];
  pre: string[];
  checked: Set<string>;
  depth: number;
  leading: boolean;
  /** affectations de solde de jetons absorbées par un transfert SPL */
  consumed: Set<Stmt>;
  pairs: Map<Stmt, Acct>;
  tmp: number;
  loaded: Set<string>;
  /** nombre de boucles autour de l'instruction en cours */
  loop: number;
}

function uniqName(ctx: Ctx, base: string): string {
  let n = ident(base) || "account";
  if (!ctx.accts.has(n) && !ctx.argNames.has(n)) return n;
  n = `${n}_account`;
  let i = 2;
  let c = n;
  while (ctx.accts.has(c) || ctx.argNames.has(c)) c = `${n}_${i++}`;
  return c;
}

function addAcct(ctx: Ctx, a: Omit<Acct, "checks" | "hasOne" | "constraints" | "deps" | "firstUse"> & Partial<Acct>): Acct {
  const acct: Acct = { checks: [], hasOne: [], constraints: [], deps: new Set(), firstUse: Number.MAX_SAFE_INTEGER, ...a };
  ctx.accts.set(acct.name, acct);
  return acct;
}

function needSigner(ctx: Ctx, mut = false): Acct {
  if (!ctx.signer) ctx.signer = addAcct(ctx, { name: uniqName(ctx, ctx.signerVar ?? "signer"), kind: "signer" });
  if (mut) ctx.signer.mut = true;
  return ctx.signer;
}

function needTreasury(ctx: Ctx, level: 0 | 1 | 2): Acct {
  let t = ctx.accts.get("treasury");
  if (!t || t.kind !== "treasury") t = addAcct(ctx, { name: uniqName(ctx, "treasury"), kind: "treasury", level: 0, seeds: [{ k: "lit", value: TREASURY_SEED }] });
  if (level > (t.level ?? 0)) t.level = level;
  if (level > 0) t.mut = true;
  if (level === 2) {
    needSigner(ctx, true);
    ctx.mod.needs.add("system");
  }
  ctx.mod.needs.add("Treasury");
  return t;
}

/** Compte d'un enregistrement (état, clé). */
function recAcct(ctx: Ctx, state: string, key: Expr): Acct {
  const n = norm(ctx.info, key);
  const sig = JSON.stringify(n);
  const id = `${state}|${sig}`;
  const known = ctx.byRec.get(id);
  if (known) return known;
  const token = isTokenState(ctx.m, state);
  const base = key.k === "var" ? key.name.replace(/_(key|id)$/i, "").replace(/(Key|Id)$/, "") || state : state;
  const acct = addAcct(ctx, { name: uniqName(ctx, base), kind: token ? "token" : "record", state, keySig: sig, typed: true });
  acct.keyOrig = key.k === "var" && ctx.info.lets.has(key.name) ? ctx.info.lets.get(key.name) : key;
  if (n.k === "key") acct.keyFn = n.fn;
  else if (n.k === "var" && ctx.ep.params.some((p) => p.name === n.name) && !ctx.info.assigned.has(n.name)) {
    acct.seeds = undefined; // compte fourni par l'appelant : son type et son propriétaire sont vérifiés par Anchor
    ctx.paramKeys.set(n.name, acct);
    ctx.argNames.delete(ident(n.name));
  } else {
    acct.seeds = null;
    acct.why = "clé d'enregistrement qui n'est ni une keyFn ni un paramètre";
  }
  ctx.byRec.set(id, acct);
  if (!ctx.byKey.has(sig)) ctx.byKey.set(sig, acct);
  return acct;
}

function mapAcct(ctx: Ctx, state: string, key: Expr): Acct {
  const sig = JSON.stringify(norm(ctx.info, key));
  const id = `${state}|${sig}`;
  const known = ctx.byRec.get(id);
  if (known) return known;
  const acct = addAcct(ctx, { name: uniqName(ctx, state), kind: "map", state, keySig: sig, keyOrig: key });
  ctx.byRec.set(id, acct);
  return acct;
}

function configAcct(ctx: Ctx): Acct {
  const known = ctx.byRec.get("#config");
  if (known) return known;
  const acct = addAcct(ctx, { name: uniqName(ctx, "config"), kind: "config", seeds: [{ k: "lit", value: CONFIG_SEED }] });
  ctx.byRec.set("#config", acct);
  ctx.mod.needs.add("Config");
  return acct;
}

/** Repère tous les comptes d'état de l'instruction et la façon dont ils sont utilisés. */
function prescan(ctx: Ctx): void {
  const { info, m } = ctx;
  const touch = (a: Acct, s: Stmt, key?: Expr) => {
    a.firstUse = Math.min(a.firstUse, info.pos.get(s)!);
    // un compte Anchor est désigné avant le corps : une clé recalculée à chaque tour de boucle désignerait
    // un compte différent par tour, dont la liste n'est pas connue d'avance
    if (key && info.inLoop.has(s) && varies(info, key)) {
      a.seeds = null;
      a.why = "sa clé change à chaque tour de boucle (sur Solana chaque clé est un compte à citer avant l'exécution)";
    }
  };
  const visit = (e: Expr, s: Stmt) =>
    walkExpr(e, (x) => {
      if (x.k === "record" || x.k === "exists") touch(recAcct(ctx, x.state, x.key), s, x.key);
      else if (x.k === "mapGet") touch(mapAcct(ctx, x.state, x.key), s, x.key);
      else if (x.k === "stateVal") touch(configAcct(ctx), s);
      else if (x.k === "value") ctx.attached = true;
      else if (x.k === "call" && x.fn === "decimals" && x.asset?.kind === "fungible" && x.asset.token.k === "var") accountParam(ctx, x.asset.token.name, "mint");
    });
  let nativeIn = false;
  for (const s of info.flat) {
    for (const e of stmtExprs(s)) visit(e, s);
    const p = info.pos.get(s)!;
    const mutate = (state: string) => {
      if (!ctx.firstMut.has(state)) ctx.firstMut.set(state, p);
    };
    if (s.k === "create") {
      const a = recAcct(ctx, s.state, s.key);
      touch(a, s, s.key);
      a.create = ctx.mod.flagged.has(s.state) || info.depth.get(s)! > 0 ? "init_if_needed" : "init";
      a.mut = true;
      mutate(s.state);
      // le mint d'un compte de jetons créé ici doit être un compte
      if (a.kind === "token") {
        const mint = (s.init ?? []).find((f) => f.name === "mint")?.value;
        if (mint?.k === "var") accountParam(ctx, mint.name, "mint");
      }
    } else if (s.k === "delete") {
      const a = recAcct(ctx, s.state, s.key);
      touch(a, s, s.key);
      a.deleted = true;
      a.mut = true;
      mutate(s.state);
    } else if (s.k === "assign") {
      const st = rootState(s.target);
      if (st) {
        mutate(st);
        const layout = m.state.find((x) => x.name === st)?.layout;
        let t: Expr = s.target;
        while (t.k === "field" || t.k === "index") t = t.of;
        if (t.k === "record") recAcct(ctx, t.state, t.key).mut = true;
        else if (t.k === "mapGet") Object.assign(mapAcct(ctx, t.state, t.key), { mut: true, typed: true, create: "init_if_needed" });
        else if (layout === "value") Object.assign(configAcct(ctx), { mut: true, typed: true, create: "init_if_needed" });
      }
    } else if (s.k === "transfer") {
      for (const party of [s.from, s.to]) if (party.k === "address" && party.expr.k === "var") accountParam(ctx, party.expr.name, "unchecked");
      if (s.asset.kind === "native" && s.to.k === "contract") nativeIn = true;
    }
  }
  if (ctx.ep.payable && !nativeIn) ctx.attached = true;
  if (ctx.attached) {
    let n = "attached_lamports";
    while (ctx.argNames.has(n)) n += "_";
    ctx.argNames.add(n);
    ctx.extraArgs.push({ name: n, type: "u64" });
  }
  // appariement « solde interne de jetons ± montant » + transfert → un seul transfert SPL
  const pair = (body: Stmt[]) => {
    body.forEach((s, i) => {
      if (s.k === "if") {
        pair(s.then);
        if (s.else) pair(s.else);
      }
      if (s.k !== "transfer" || s.asset.kind !== "fungible" || (s.from.k !== "contract" && s.to.k !== "contract")) return;
      const want = s.to.k === "contract" ? "+" : "-";
      for (let j = i - 1; j >= 0; j--) {
        const a = body[j];
        if (a.k !== "assign" || ctx.consumed.has(a) || a.op !== want) continue;
        const t = a.target;
        if (t.k === "field" && t.name === "amount" && t.of.k === "record" && isTokenState(m, t.of.state) && JSON.stringify(a.value) === JSON.stringify(s.amount)) {
          ctx.consumed.add(a);
          ctx.pairs.set(s, recAcct(ctx, t.of.state, t.of.key));
          break;
        }
      }
    });
  };
  pair(ctx.ep.body);
  for (const a of ctx.accts.values()) {
    if (a.kind === "map" || a.kind === "config") a.typed = !!a.typed;
    if (a.create || a.deleted) needSigner(ctx, true);
    if (a.create) ctx.mod.needs.add("system");
    if (a.create === "init_if_needed") ctx.mod.needs.add("init-if-needed");
  }
}

/** Un paramètre `address` dont on a besoin comme COMPTE (destinataire, mint) quitte les arguments. */
function accountParam(ctx: Ctx, name: string, kind: "unchecked" | "mint"): Acct | undefined {
  const known = ctx.accountParams.get(name);
  if (known) {
    if (kind === "mint") known.kind = "mint";
    return known;
  }
  const p = ctx.ep.params.find((x) => x.name === name);
  if (!p || p.type.k !== "address" || ctx.info.assigned.has(name)) return undefined;
  ctx.argNames.delete(ident(name));
  const acct = addAcct(ctx, { name: uniqName(ctx, name), kind, doc: `adresse fournie par l'appelant (paramètre \`${name}\` du pivot)` });
  ctx.accountParams.set(name, acct);
  return acct;
}

/** Parties de seeds d'une clé `keyFn(args)` pour un état donné. */
function seedParts(ctx: Ctx, state: string | undefined, fn: KeyFn, args: Expr[], orig?: Expr[]): SeedPart[] {
  const out: SeedPart[] = [];
  if (state && ctx.mod.prefixed.has(fn.name)) out.push({ k: "lit", value: state });
  for (const p of fn.parts) {
    if (p.k === "lit") out.push({ k: "lit", value: p.value });
    else {
      const i = fn.params.findIndex((x) => x.name === p.name);
      out.push({ k: "expr", e: args[i], type: fn.params[i].type, pname: p.name, orig: orig?.[i] });
    }
  }
  return out;
}

/** Résout les seeds de chaque compte PDA ; ce qui dépend de l'exécution devient un argument vérifié dans le corps. */
function resolveSeeds(ctx: Ctx): void {
  const todo = [...ctx.accts.values()].filter((a) => (a.kind === "record" || a.kind === "token" || a.kind === "map") && a.seeds === undefined && (a.keyFn || a.kind === "map"));
  for (const a of todo) {
    const key = JSON.parse(a.keySig!) as Expr;
    let parts: SeedPart[];
    if (a.kind === "map") {
      const st = ctx.m.state.find((s) => s.name === a.state)!;
      parts = [{ k: "lit", value: a.state! }, { k: "expr", e: key, type: st.key ?? { k: "bytes32" }, pname: "key", orig: a.keyOrig }];
    } else {
      const fn = ctx.m.keyFns.find((k) => k.name === a.keyFn);
      if (!fn || key.k !== "key") {
        a.seeds = null;
        a.why = `fonction de clé « ${a.keyFn} » inconnue`;
        continue;
      }
      parts = seedParts(ctx, a.state, fn, key.args, a.keyOrig?.k === "key" ? a.keyOrig.args : undefined);
    }
    a.seeds = parts.map((p) => {
      if (p.k !== "expr") return p;
      try {
        staticSeed(ctx, a, p);
        return p;
      } catch (e) {
        if (!(e instanceof NotStatic) && !(e instanceof Untranslatable)) throw e;
        // valeur connue seulement pendant l'exécution : l'appelant la fournit, le corps la vérifie
        const fnp = p.pname;
        let name = ident(`${a.name}_${fnp}`);
        while (ctx.argNames.has(name) || ctx.accts.has(name)) name += "_";
        ctx.argNames.add(name);
        const t = seedArgType(p.type);
        ctx.extraArgs.push({ name, type: t });
        a.checks.push({ arg: name, type: t, expr: p.orig ?? p.e });
        ctx.usesArgsInConstraints = true;
        ctx.mod.needs.add("SeedMismatch");
        return { k: "arg", name, type: p.type } as SeedPart;
      }
    });
  }
}

function seedArgType(t: Type): RT {
  return t.k === "bytes32" ? "Pubkey" : rty(t);
}

/** Vérifie qu'une seed s'évalue dans une contrainte de compte (et enregistre les dépendances). */
function staticSeed(ctx: Ctx, a: Acct, p: Extract<SeedPart, { k: "expr" }>): string {
  const saved = { mode: ctx.mode, pos: ctx.staticPos, deps: ctx.staticDeps };
  ctx.mode = "static";
  ctx.staticPos = a.firstUse;
  ctx.staticDeps = new Set();
  try {
    const code = seedBytes(ctx, p, true);
    for (const d of ctx.staticDeps) if (d !== a.name) a.deps.add(d);
    return code;
  } finally {
    ctx.mode = saved.mode;
    ctx.staticPos = saved.pos;
    ctx.staticDeps = saved.deps;
  }
}

/** Code d'une seed : tranche d'octets (`inline`) ou valeur à lier à une variable avant `.as_ref()`. */
function seedBytes(ctx: Ctx, p: SeedPart, inline: boolean): string {
  if (p.k === "lit") return byteLit(p.value);
  const t = p.type;
  let own: string;
  let suffix = ".as_ref()";
  if (p.k === "arg") {
    if (ctx.mode === "static") ctx.usesArgsInConstraints = true;
    own = t.k === "uint" || t.k === "int" ? `${p.name}.to_le_bytes()` : t.k === "bool" ? `[${p.name} as u8]` : p.name;
    if (t.k === "string") suffix = ".as_bytes()";
  } else {
    const e = ctx.mode === "static" ? norm(ctx.info, p.e) : p.e;
    switch (t.k) {
      case "address":
        own = coerce(ctx, e, "Pubkey");
        break;
      case "bytes32": {
        const from = typeOf(ctx, e);
        if (from !== "Pubkey" && from !== "[u8; 32]") throw new Untranslatable("seed bytes32 de type inconnu");
        own = raw(ctx, e);
        break;
      }
      case "uint":
      case "int":
        own = `${wrap(coerce(ctx, e, rty(t)))}.to_le_bytes()`;
        break;
      case "bool":
        own = `[${wrap(expr(ctx, e))} as u8]`;
        break;
      case "string":
        own = inline ? raw(ctx, e) : expr(ctx, e);
        suffix = ".as_bytes()";
        break;
      case "bytes":
      case "fbytes":
        own = inline ? raw(ctx, e) : expr(ctx, e);
        break;
      default:
        throw new Untranslatable(`seed de type ${rty(t)}`);
    }
  }
  return inline ? `${own}${suffix}` : `${own}\u0000${suffix}`;
}

function byteLit(s: string): string {
  return /^[\x20-\x7e]*$/.test(s) ? `b"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : `${JSON.stringify(s)}.as_bytes()`;
}

/** `let seed_n = …;` + liste de tranches, pour signer ou recalculer une adresse dans le corps. */
function seedsInBody(ctx: Ctx, parts: SeedPart[]): { pre: string[]; list: string[] } {
  const pre: string[] = [];
  const list = parts.map((p) => {
    const c = seedBytes(ctx, p, false);
    if (p.k === "lit") return c;
    const [own, suffix] = c.split("\u0000");
    const v = `seed_${ctx.tmp++}`;
    pre.push(`let ${v} = ${own};`);
    return `${v}${suffix}`;
  });
  return { pre, list };
}

// ───────────────────────────── expressions

const A = (ctx: Ctx, a: Acct): string => {
  if (ctx.mode === "static") {
    ctx.staticDeps.add(a.name);
    return a.name;
  }
  return `ctx.accounts.${a.name}`;
};

/** Référence à un compte d'état dans le corps : émet d'abord les vérifications de seeds en attente. */
function useAcct(ctx: Ctx, a: Acct): Acct {
  if (a.seeds === null) throw new Untranslatable(`compte \`${a.name}\` : ${a.why}`);
  if (ctx.mode === "body" && a.checks.length && !ctx.checked.has(a.name)) {
    ctx.checked.add(a.name);
    for (const c of a.checks) ctx.pre.push(`require!(${unparen(coerce(ctx, c.expr, c.type))} == ${c.arg}, ${err(ctx, "SeedMismatch")});`);
  }
  return a;
}

function err(ctx: { mod: ModInfo } | ModInfo, name: string): string {
  const mod = "mod" in ctx ? ctx.mod : ctx;
  if (!mod.errors.has(name)) mod.needs.add(name);
  return `${mod.errName}::${name}`;
}

function isCopy(ctx: Ctx, t: RT | undefined): boolean {
  if (!t) return true;
  if (isInt(t) || t === "bool" || t === "Pubkey" || t === INT_LIT) return true;
  const arr = t.match(/^\[(.+); \d+\]$/);
  if (arr) return isCopy(ctx, arr[1]);
  return ctx.m.types.some((x) => x.kind === "enum" && pascal(x.name) === t);
}

function wrap(s: string): string {
  return /^[A-Za-z0-9_.:]+(\(\))?$/.test(s) || (s.startsWith("(") && unparen(s) !== s) ? s : `(${s})`;
}

/** Retire une paire de parenthèses englobante. */
function unparen(s: string): string {
  if (!s.startsWith("(") || !s.endsWith(")")) return s;
  let d = 0;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "(") d++;
    else if (s[i] === ")") d--;
    if (d === 0 && i < s.length - 1) return s;
  }
  return s.slice(1, -1);
}

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>): string {
  const v = e.value;
  const hexBytes = (h: string) => (h.match(/../g) ?? []).map((b) => `0x${b}`).join(", ");
  switch (e.type.k) {
    case "uint":
    case "int": {
      if (!/^-?\d+$/.test(v)) throw new Untranslatable(`littéral entier « ${v} »`);
      const wide = wideLit(e);
      if (wide === "trop grand") throw new Untranslatable(`littéral entier ${v} : dépasse 128 bits (pas d'entier de ${e.type.bits} bits natif en Rust)`);
      if (wide) {
        // la borne du type d'origine reste la borne du type réduit : même rôle de valeur « maximale »
        ctx.mod?.warnings.push(`Littéral ${v.length > 24 ? `${v.slice(0, 12)}…` : v} (borne de ${e.type.k}${e.type.bits}) écrit ${wide} : le type est réduit à 128 bits.`);
        return wide;
      }
      return v.startsWith("-") ? `(${v})` : v;
    }
    case "bool":
      return v === "true" ? "true" : "false";
    case "string":
      return `${JSON.stringify(v)}.to_string()`;
    case "address":
      if (v === "0" || v === "" || /^0x0*$/.test(v)) return "Pubkey::default()";
      if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(v)) return `pubkey!("${v}")`;
      // 32 octets en hexadécimal : c'est une clé publique, écrite octet par octet
      if (/^0x[0-9a-fA-F]{64}$/.test(v)) return `Pubkey::new_from_array([${hexBytes(v.slice(2))}])`;
      throw new Untranslatable(`adresse littérale « ${v} » : pas une clé publique Solana${/^0x[0-9a-fA-F]+$/.test(v) ? ` (${(v.length - 2) / 2} octets au lieu de 32 : l'adresse d'origine n'est pas dans le pivot)` : ""}`);
    case "bytes32":
    case "fbytes": {
      const len = e.type.k === "bytes32" ? 32 : e.type.len;
      if (v === "0" || v === "" || /^0x0*$/.test(v)) return `[0u8; ${len}]`;
      if (new RegExp(`^0x[0-9a-fA-F]{${len * 2}}$`).test(v)) return `[${hexBytes(v.slice(2))}]`;
      throw new Untranslatable(`littéral d'octets « ${v} »`);
    }
    case "bytes":
      if (v === "" || v === "0x") return "Vec::<u8>::new()";
      if (/^0x([0-9a-fA-F]{2})+$/.test(v)) return `vec![${hexBytes(v.slice(2))}]`;
      throw new Untranslatable(`littéral d'octets « ${v} »`);
    case "named":
      return `${pascal(e.type.name)}::${v}`;
    default:
      throw new Untranslatable(`littéral de type ${rty(e.type)}`);
  }
}

/**
 * Littéral entier qui ne tient pas dans 128 bits. Seule la borne de son type (uint256 max…) a un
 * équivalent : la borne du type réduit. Tout autre littéral trop grand est refusé.
 */
function wideLit(e: Extract<Expr, { k: "lit" }>): string | undefined {
  if ((e.type.k !== "uint" && e.type.k !== "int") || !/^-?\d+$/.test(e.value)) return undefined;
  const v = BigInt(e.value);
  const [lo, hi] = e.type.k === "uint" ? [0n, (1n << 128n) - 1n] : [-(1n << 127n), (1n << 127n) - 1n];
  if (v >= lo && v <= hi) return undefined;
  const bits = BigInt(e.type.bits);
  if (e.type.k === "uint" && v === (1n << bits) - 1n) return "u128::MAX";
  if (e.type.k === "int" && v === (1n << (bits - 1n)) - 1n) return "i128::MAX";
  if (e.type.k === "int" && v === -(1n << (bits - 1n))) return "i128::MIN";
  return "trop grand";
}

function structField(ctx: Ctx, t: RT | undefined, name: string): RT | undefined {
  if (!t) return undefined;
  if (t === "TokenAccount") return name === "amount" ? "u64" : name === "mint" || name === "owner" ? "Pubkey" : undefined;
  const td = ctx.m.types.find((x) => pascal(x.name) === t);
  const f = td?.fields?.find((x) => x.name === name);
  return f ? rty(f.type) : undefined;
}

function stateType(ctx: Ctx, state: string): RT | undefined {
  const st = ctx.m.state.find((s) => s.name === state);
  if (!st) return undefined;
  return st.layout === "records" && isTokenState(ctx.m, state) ? "TokenAccount" : rty(st.value);
}

function unify(a: RT | undefined, b: RT | undefined): RT | undefined {
  if (!a || a === INT_LIT) return b ?? a;
  if (!b || b === INT_LIT) return a;
  if (a === b || !isInt(a) || !isInt(b)) return a;
  if (a[0] === b[0]) return bitsOf(a) >= bitsOf(b) ? a : b;
  const [s, u] = a[0] === "i" ? [a, b] : [b, a];
  return bitsOf(s) > bitsOf(u) ? s : "i128";
}

function typeOf(ctx: Ctx, e: Expr): RT | undefined {
  switch (e.k) {
    case "lit":
      if (e.type.k === "uint" || e.type.k === "int") return wideLit(e) ? rty(e.type) : INT_LIT;
      return rty(e.type);
    case "signed":
      return "bool";
    case "icall":
      return undefined;
    case "xcall":
      return e.returns && rty(e.returns);
    case "var":
      if (e.name === ctx.signerVar || ctx.accountParams.has(e.name) || ctx.paramKeys.has(e.name)) return "Pubkey";
      if (ctx.info.lets.has(e.name) && ctx.byKey.has(JSON.stringify(norm(ctx.info, e)))) return "Pubkey";
      return ctx.scope.get(e.name);
    case "const": {
      const c = ctx.m.consts.find((x) => x.name === e.name);
      return c && rty(c.type);
    }
    case "caller":
    case "self":
    case "key":
    case "keyAddr":
      return "Pubkey";
    case "now":
    case "value":
      return "u64";
    case "record":
    case "stateVal":
    case "mapGet":
      return stateType(ctx, e.state);
    case "exists":
      return "bool";
    case "field":
      return structField(ctx, typeOf(ctx, e.of), e.name);
    case "index": {
      const t = typeOf(ctx, e.of);
      return t?.match(/^Vec<(.+)>$/)?.[1] ?? t?.match(/^\[(.+); \d+\]$/)?.[1];
    }
    case "bin":
      if (["==", "!=", "<", "<=", ">", ">=", "&&", "||"].includes(e.op)) return "bool";
      if (e.op === "<<" || e.op === ">>" || e.op === "**") return typeOf(ctx, e.l);
      return unify(typeOf(ctx, e.l), typeOf(ctx, e.r));
    case "un":
      return typeOf(ctx, e.e);
    case "cast":
      return rty(e.to);
    case "cond":
      return unify(typeOf(ctx, e.t), typeOf(ctx, e.f));
    case "call":
      if (e.fn === "len" || e.fn === "balance") return "u64";
      if (e.fn === "decimals") return "u8";
      if (e.fn === "concat" || e.fn === "text") return "String";
      if (e.fn === "hash") return "[u8; 32]";
      if (e.fn === "ots_verify") return "bool";
      return unify(typeOf(ctx, e.args[0]), typeOf(ctx, e.args[1]));
    case "struct":
      return pascal(e.name);
    case "opaque":
      return undefined;
  }
}

/** Convertit vers le type attendu : élargissement par `as`, rétrécissement vérifié, Pubkey ↔ [u8; 32]. */
function coerce(ctx: Ctx, e: Expr, to: RT | undefined): string {
  if (e.k === "lit" && (e.type.k === "uint" || e.type.k === "int") && !wideLit(e)) return lit(ctx, e);
  const c = expr(ctx, e);
  const from = typeOf(ctx, e);
  if (!to || !from || from === to || from === INT_LIT) return c;
  if (isInt(from) && isInt(to)) {
    const widening = from[0] === to[0] ? bitsOf(to) >= bitsOf(from) : to[0] === "i" && bitsOf(to) > bitsOf(from);
    if (widening) return `(${wrap(c)} as ${to})`;
    if (ctx.mode === "static") throw new NotStatic("conversion vérifiée dans une contrainte");
    return `${to}::try_from(${unparen(c)}).map_err(|_| error!(${err(ctx, "ValueOutOfRange")}))?`;
  }
  if (from === "Pubkey" && to === "[u8; 32]") return `${wrap(c)}.to_bytes()`;
  if (from === "[u8; 32]" && to === "Pubkey") return `Pubkey::new_from_array(${unparen(c)})`;
  // texte → octets : ses octets UTF-8 (l'inverse pourrait échouer : refusé)
  if (from === "String" && to === "Vec<u8>") return `${wrap(c)}.into_bytes()`;
  if (from === "Vec<u8>" && to === "String") throw new Untranslatable("conversion d'octets en texte");
  return c;
}

/** Valeur (clonée si le type n'est pas `Copy`). */
function expr(ctx: Ctx, e: Expr): string {
  const c = raw(ctx, e);
  const place = e.k === "var" || e.k === "field" || e.k === "index" || e.k === "record" || e.k === "stateVal" || e.k === "mapGet";
  if (place && !isCopy(ctx, typeOf(ctx, e))) return e.k === "record" ? `(*${c}).clone()` : `${c}.clone()`;
  return c;
}

function staticReadOk(ctx: Ctx, state: string, a: Acct): void {
  if (ctx.mode !== "static") return;
  if (!a.typed) throw new NotStatic(`\`${a.name}\` n'est pas chargé avant le corps`);
  if (a.create === "init") throw new NotStatic(`\`${a.name}\` est créé par cette instruction`);
  const fm = ctx.firstMut.get(state);
  if (fm !== undefined && fm < ctx.staticPos) throw new NotStatic(`\`${state}\` est modifié avant cette lecture`);
}

/** Expression « en place » (sans clone). */
function raw(ctx: Ctx, e: Expr): string {
  switch (e.k) {
    case "lit":
      return lit(ctx, e);
    case "var": {
      if (ctx.failed.has(e.name)) throw new Untranslatable(`\`${e.name}\` dépend d'une instruction non traduite`);
      if (e.name === ctx.signerVar) return `${A(ctx, needSigner(ctx))}.key()`;
      const ap = ctx.accountParams.get(e.name) ?? ctx.paramKeys.get(e.name);
      if (ap) return `${A(ctx, ap)}.key()`;
      if (ctx.info.lets.has(e.name)) {
        const k = ctx.byKey.get(JSON.stringify(norm(ctx.info, e)));
        if (k) return `${A(ctx, useAcct(ctx, k))}.key()`;
      }
      if (ctx.mode === "static") {
        if (!ctx.ep.params.some((p) => p.name === e.name)) throw new NotStatic(`variable locale \`${e.name}\``);
        ctx.usesArgsInConstraints = true;
      }
      return ident(e.name);
    }
    case "const":
      return constName(e.name);
    case "caller":
      return `${A(ctx, needSigner(ctx))}.key()`;
    case "signed": {
      // « a signé » : l'adresse est celle d'un compte signataire de l'instruction, nommé ou restant
      if (ctx.mode === "static") throw new NotStatic("signature d'un cosignataire");
      ctx.mod.needs.add("has_signed");
      return `has_signed(&ctx.accounts.to_account_infos(), ctx.remaining_accounts, &${wrap(coerce(ctx, e.who, "Pubkey"))})`;
    }
    case "icall":
      throw new Untranslatable(ctx.mod.subWhy.get(e) ?? `sous-programme \`${e.fn}\` : appel non déplié`);
    case "xcall":
      throw new Untranslatable(`appel à un autre contrat (xcall ${e.iface}.${e.fn}) : un appel entre programmes Solana (CPI) exige la liste des comptes du programme appelé, que le pivot ne décrit pas`);
    case "self":
      return `${A(ctx, needTreasury(ctx, 0))}.key()`;
    case "now":
      if (ctx.mode === "static") throw new NotStatic("horloge");
      return "(Clock::get()?.unix_timestamp as u64)";
    case "value": {
      if (ctx.mode === "static") throw new NotStatic("montant joint");
      return ctx.extraArgs.find((a) => a.name.startsWith("attached_lamports"))!.name;
    }
    case "record": {
      const a = useAcct(ctx, recAcct(ctx, e.state, e.key));
      staticReadOk(ctx, e.state, a);
      return A(ctx, a);
    }
    case "exists": {
      const a = useAcct(ctx, recAcct(ctx, e.state, e.key));
      if (ctx.mode === "static") throw new NotStatic("test d'existence");
      if (ctx.mod.flagged.has(e.state)) return `${A(ctx, a)}.${ctx.mod.flagName}`;
      throw new Untranslatable(`test d'existence de \`${a.name}\` hors \`require\` : un compte Anchor absent fait échouer l'instruction avant le corps`);
    }
    case "mapGet": {
      const a = useAcct(ctx, mapAcct(ctx, e.state, e.key));
      staticReadOk(ctx, e.state, a);
      return a.typed ? `${A(ctx, a)}.value` : `${loaded(ctx, a)}.value`;
    }
    case "stateVal": {
      const a = configAcct(ctx);
      staticReadOk(ctx, e.state, a);
      return a.typed ? `${A(ctx, a)}.${ident(e.state)}` : `${loaded(ctx, a)}.${ident(e.state)}`;
    }
    case "field": {
      const bt = typeOf(ctx, e.of);
      if (bt === "TokenAccount" && !["mint", "owner", "amount"].includes(e.name)) throw new Untranslatable(`champ \`${e.name}\` d'un compte de jetons SPL`);
      if (bt && bt !== "TokenAccount" && !ctx.m.types.some((t) => pascal(t.name) === bt)) throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type ${bt}`);
      return `${raw(ctx, e.of)}.${ident(e.name)}`;
    }
    case "index":
      return `${raw(ctx, e.of)}[${coerceIndex(ctx, e.index)}]`;
    case "key": {
      const k = ctx.byKey.get(JSON.stringify(norm(ctx.info, e)));
      if (k) return `${A(ctx, useAcct(ctx, k))}.key()`;
      if (ctx.mode === "static") throw new NotStatic("adresse dérivée sans compte");
      const fn = ctx.m.keyFns.find((x) => x.name === e.fn);
      if (!fn) throw new Untranslatable(`fonction de clé « ${e.fn} » inconnue`);
      if (ctx.mod.prefixed.has(fn.name)) throw new Untranslatable(`adresse dérivée par \`${fn.name}\` sans enregistrement associé (seeds préfixées par l'état)`);
      const parts = seedParts(ctx, undefined, fn, e.args).map((p) => seedBytes(ctx, p, true));
      return `Pubkey::find_program_address(&[${parts.join(", ")}], &crate::ID).0`;
    }
    case "keyAddr": {
      const t = typeOf(ctx, e.key);
      const c = raw(ctx, e.key);
      return t === "[u8; 32]" ? `Pubkey::new_from_array(${c})` : c;
    }
    case "bin": {
      if (e.op === "**") {
        // un littéral nu n'a pas de type : `10.pow(…)` ne compile pas
        const base = e.l.k === "lit" && (e.l.type.k === "uint" || e.l.type.k === "int") ? `${lit(ctx, e.l)}${rty(e.l.type)}` : wrap(expr(ctx, e.l));
        return `${base}.pow(${unparen(coerce(ctx, e.r, "u32"))})`;
      }
      if (e.op === "&&" || e.op === "||") return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
      if (e.op === "<<" || e.op === ">>") return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
      const lt = typeOf(ctx, e.l);
      const rt = typeOf(ctx, e.r);
      const t = unify(lt, rt);
      const side = (x: Expr, xt: RT | undefined) => (isInt(xt) && isInt(t) && xt !== t ? `(${wrap(expr(ctx, x))} as ${t})` : xt && t && xt !== t && xt !== INT_LIT ? coerce(ctx, x, t) : expr(ctx, x));
      return `(${side(e.l, lt)} ${e.op} ${side(e.r, rt)})`;
    }
    case "un":
      return `${e.op === "~" ? "!" : e.op}${wrap(expr(ctx, e.e))}`;
    case "cast": {
      const to = rty(e.to);
      // i64(now) : c'est exactement `unix_timestamp`
      if (e.e.k === "now" && to === "i64" && ctx.mode === "body") return "Clock::get()?.unix_timestamp";
      const from = typeOf(ctx, e.e);
      if (from === to) return expr(ctx, e.e);
      if (isInt(to) && (isInt(from) || from === INT_LIT || from === "bool")) return `(${wrap(expr(ctx, e.e))} as ${to})`;
      if ((from === "Pubkey" && to === "[u8; 32]") || (from === "[u8; 32]" && to === "Pubkey")) return coerce(ctx, e.e, to);
      throw new Untranslatable(`conversion ${from ?? "?"} → ${to}`);
    }
    case "cond":
      return `(if ${unparen(expr(ctx, e.c))} { ${unparen(expr(ctx, e.t))} } else { ${unparen(expr(ctx, e.f))} })`;
    case "call": {
      if (e.fn === "min" || e.fn === "max") {
        const t = unify(typeOf(ctx, e.args[0]), typeOf(ctx, e.args[1]));
        return `std::cmp::${e.fn}(${unparen(coerce(ctx, e.args[0], t))}, ${unparen(coerce(ctx, e.args[1], t))})`;
      }
      if (e.fn === "len") return `(${raw(ctx, e.args[0])}.len() as u64)`;
      if (e.fn === "text") {
        // entier non signé → son écriture décimale
        const t = typeOf(ctx, e.args[0]);
        if (!t || (t !== INT_LIT && !/^u\d+$/.test(t))) throw new Untranslatable("text() d'une valeur qui n'est pas un entier non signé");
        return e.args[0].k === "lit" ? JSON.stringify(e.args[0].value) + ".to_string()" : `${wrap(expr(ctx, e.args[0]))}.to_string()`;
      }
      if (e.fn === "concat") {
        if (ctx.mode === "static") throw new NotStatic("concat");
        for (const a of e.args) if (typeOf(ctx, a) !== "String") throw new Untranslatable("concat d'une valeur qui n'est pas un texte");
        ctx.mod.needs.add("concat_text");
        ctx.mod.needs.add("TextTooLong");
        return `concat_text(&[${e.args.map((a) => `${wrap(expr(ctx, a))}.as_str()`).join(", ")}])?`;
      }
      if (e.fn === "hash") {
        if (!e.args.length || e.args.length > 16) throw new Untranslatable("hash() : de 1 à 16 arguments");
        const words = e.args.map((a) => {
          const t = typeOf(ctx, a);
          if (t === "[u8; 32]") return wrap(expr(ctx, a));
          if (t === "bool") return `be32_uint(if ${unparen(expr(ctx, a))} { 1 } else { 0 })`;
          if (t === INT_LIT || (t !== undefined && /^u\d+$/.test(t))) return `be32_uint(${wrap(expr(ctx, a))} as u128)`;
          throw new Untranslatable("hash() attend des entiers non signés, des booléens ou des bytes32");
        });
        ctx.mod.needs.add("hash_words");
        return `hash_words(&[${words.join(", ")}])`;
      }
      if (e.fn === "ots_verify") throw new Untranslatable("fonction ots_verify : pas encore traduite pour cette cible");
      if (e.fn === "balance") throw new Untranslatable(e.asset?.kind === "fungible" ? "solde d'un compte de jetons : le compte SPL à lire n'est pas désigné par le pivot" : "solde natif du contrat : la trésorerie contient aussi son dépôt de loyer");
      if (e.fn === "decimals" && e.asset?.kind === "fungible" && e.asset.token.k === "var") {
        const mint = ctx.accountParams.get(e.asset.token.name);
        if (mint?.kind === "mint") return `${A(ctx, mint)}.decimals`;
      }
      if (e.fn === "decimals" && (!e.asset || e.asset.kind === "native")) return "9u8"; // 1 SOL = 10^9 lamports
      throw new Untranslatable(`${e.fn} : le mint doit être un paramètre d'adresse pour devenir un compte`);
    }
    case "struct": {
      const td = ctx.m.types.find((t) => t.name === e.name);
      if (!td) throw new Untranslatable(`type « ${e.name} » inconnu`);
      const parts = (td.fields ?? []).map((f) => {
        const v = e.fields.find((x) => x.name === f.name);
        return `${ident(f.name)}: ${v ? unparen(coerce(ctx, v.value, rty(f.type))) : "Default::default()"}`;
      });
      if (ctx.m.state.some((s) => s.layout === "records" && s.value.k === "named" && s.value.name === e.name && ctx.mod.flagged.has(s.name))) parts.push(`${ctx.mod.flagName}: true`);
      return `${pascal(e.name)} { ${parts.join(", ")} }`;
    }
    case "opaque":
      throw new Untranslatable(`[${e.lang}] ${e.text}`);
  }
}

function coerceIndex(ctx: Ctx, e: Expr): string {
  if (e.k === "lit") return lit(ctx, e);
  return `${wrap(expr(ctx, e))} as usize`;
}

/** Copie locale d'un compte lu « s'il existe » (valeur par défaut sinon, comme un mapping EVM). */
function loaded(ctx: Ctx, a: Acct): string {
  if (ctx.mode === "static") throw new NotStatic(`\`${a.name}\` n'est pas chargé avant le corps`);
  ctx.loaded.add(a.name);
  ctx.mod.needs.add("load_or_default");
  return `loaded_${a.name}`;
}

// ───────────────────────────── instructions

function oneLine(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

function stmts(ctx: Ctx, body: Stmt[]): string[] {
  const out: string[] = [];
  for (const s of body) {
    const saved = ctx.pre;
    ctx.pre = [];
    try {
      const lines = stmt(ctx, s);
      out.push(...ctx.pre, ...lines);
    } catch (e) {
      if (!(e instanceof Untranslatable) && !(e instanceof NotStatic)) throw e;
      if (s.k === "let") ctx.failed.add(s.name);
      ctx.todos.push(oneLine(e.message));
      out.push(`// TODO(port): ${oneLine(e.message)}`);
    } finally {
      ctx.pre = saved;
    }
    if (ctx.depth === 0 && s.k !== "require" && s.k !== "let" && s.k !== "note") ctx.leading = false;
  }
  return out;
}

function usedLater(ctx: Ctx, name: string): boolean {
  let n = 0;
  walkStmts(ctx.ep.body, (s) => {
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "var" && x.name === name && n++);
    if ((s.k === "create" || s.k === "delete") && s.key.k === "var" && s.key.name === name) n++;
  });
  return n > 0;
}

function pure(e: Expr): boolean {
  let ok = true;
  walkExpr(e, (x) => {
    if (x.k === "opaque" || x.k === "call") ok = false;
  });
  return ok;
}

function place(ctx: Ctx, e: Expr): string {
  if (e.k === "var") {
    if (e.name === ctx.signerVar || ctx.accountParams.has(e.name) || ctx.paramKeys.has(e.name)) throw new Untranslatable(`affectation à \`${e.name}\`, devenu un compte`);
    return ident(e.name);
  }
  if (e.k === "mapGet" || e.k === "stateVal" || e.k === "field" || e.k === "index") return raw(ctx, e);
  throw new Untranslatable("cible d'affectation non prise en charge");
}

function stmt(ctx: Ctx, s: Stmt): string[] {
  for (const e of stmtExprs(s))
    walkExpr(e, (x) => {
      if (x.k === "opaque") throw new Untranslatable(`[${x.lang}] ${oneLine(x.text)}${x.reason ? ` (${x.reason})` : ""}`);
      if (x.k === "icall") throw new Untranslatable(ctx.mod.subWhy.get(x) ?? `sous-programme \`${x.fn}\` : appel non déplié`);
    });
  const E = (n: string) => err(ctx, n);
  switch (s.k) {
    case "icall":
      throw new Untranslatable(ctx.mod.subWhy.get(s) ?? `sous-programme \`${s.fn}\` : appel non déplié`);
    case "while": {
      const turns = `turns_${ctx.tmp++}`;
      const cond = unparen(expr(ctx, s.cond));
      const snapshot = new Set(ctx.checked);
      ctx.depth++;
      ctx.loop++;
      const body = stmts(ctx, s.body);
      ctx.loop--;
      ctx.depth--;
      ctx.checked = new Set(snapshot);
      // même plafond que la machine de référence : au-delà, l'appel échoue (sur Solana le budget de calcul s'épuise en général avant)
      return [`let mut ${turns}: u32 = 0;`, `while ${cond} {`, `    ${turns} += 1;`, `    require!(${turns} <= ${MAX_LOOP_TURNS}, ${E("OutOfGas")});`, ...body.map((l) => "    " + l), "}"];
    }
    case "note":
      return [`// ${oneLine(s.text)}`];
    case "opaque":
      ctx.todos.push(oneLine(`[${s.lang}] ${s.text}`).slice(0, 160));
      return [`// TODO(port) [${s.lang}]${s.reason ? ` (${oneLine(s.reason)})` : ""} :`, ...s.text.split("\n").map((l) => `//   ${l}`)];
    case "let": {
      if (s.name === ctx.signerVar) {
        needSigner(ctx);
        return [];
      }
      const n = norm(ctx.info, { k: "var", name: s.name });
      const bound = ctx.info.lets.has(s.name) ? ctx.byKey.get(JSON.stringify(n)) : undefined;
      if (bound && n.k === "key") {
        useAcct(ctx, bound); // vérifie ici les seeds fournies en argument
        return [];
      }
      if (!usedLater(ctx, s.name) && pure(s.init)) return [];
      const declared = s.type && rty(s.type);
      const inferred = typeOf(ctx, s.init);
      const t = declared === "[u8; 32]" && inferred === "Pubkey" ? "Pubkey" : (declared ?? (inferred === INT_LIT ? rty((s.init as { type: Type }).type ?? { k: "uint", bits: 64 }) : inferred));
      const v = unparen(coerce(ctx, s.init, t));
      ctx.scope.set(s.name, t);
      return [`let ${ctx.info.assigned.has(s.name) ? "mut " : ""}${ident(s.name)}${t ? `: ${t}` : ""} = ${v};`];
    }
    case "assign": {
      if (ctx.consumed.has(s)) {
        const a = recAcct(ctx, (s.target as { of: { state: string; key: Expr } }).of.state, (s.target as { of: { key: Expr } }).of.key);
        return [`// solde de \`${a.name}\` : tenu par le programme SPL Token (transfert ci-dessous)`];
      }
      if (s.target.k === "field" && s.target.of.k === "record" && isTokenState(ctx.m, s.target.of.state)) throw new Untranslatable(`écriture directe dans le compte de jetons \`${recAcct(ctx, s.target.of.state, s.target.of.key).name}\` (${s.target.name}) : seul le programme SPL Token peut le modifier`);
      if (s.target.k === "record") {
        const a = useAcct(ctx, recAcct(ctx, s.target.state, s.target.key));
        if (a.kind === "token" || s.op) throw new Untranslatable("affectation d'un enregistrement entier non prise en charge");
        return [`${A(ctx, a)}.set_inner(${unparen(coerce(ctx, s.value, stateType(ctx, s.target.state)))});`];
      }
      const tt = typeOf(ctx, s.target);
      const target = place(ctx, s.target);
      const v = unparen(coerce(ctx, s.value, tt));
      if (!s.op) return [`${target} = ${v};`];
      // toujours vérifié : un débordement ne doit jamais passer en silence
      const fn = { "+": "checked_add", "-": "checked_sub", "*": "checked_mul", "/": "checked_div" }[s.op];
      const e = s.checked?.error && ctx.mod.errors.has(s.checked.error) ? s.checked.error : "ArithmeticOverflow";
      return [`${target} = ${target}.${fn}(${v}).ok_or(${E(e)})?;`];
    }
    case "require": {
      const c = s.cond;
      const ex = c.k === "exists" ? c : c.k === "un" && c.op === "!" && c.e.k === "exists" ? c.e : undefined;
      if (ex && !ctx.mod.flagged.has(ex.state)) {
        const a = useAcct(ctx, recAcct(ctx, ex.state, ex.key));
        if (c.k === "exists" && !a.create) return [`// \`${a.name}\` existe : garanti par Account<'info, …> (sinon l'instruction échoue avant le corps ; erreur du pivot : ${s.error})`];
        if (c.k === "un" && a.create === "init") return [`// \`${a.name}\` n'existe pas encore : garanti par \`init\` (erreur du pivot : ${s.error})`];
      }
      // `enregistrement.champ == compte` en tête de corps → contrainte has_one
      if (ctx.leading && ctx.depth === 0 && c.k === "bin" && c.op === "==") {
        for (const [l, r] of [[c.l, c.r], [c.r, c.l]] as const) {
          if (l.k !== "field" || l.of.k !== "record" || isTokenState(ctx.m, l.of.state)) continue;
          const a = recAcct(ctx, l.of.state, l.of.key);
          const rn = norm(ctx.info, r);
          const target = rn.k === "caller" ? needSigner(ctx) : r.k === "var" ? ctx.accountParams.get(r.name) : undefined;
          if (!target || target.name !== ident(l.name) || a.create || a.seeds === null) continue;
          a.hasOne.push({ field: target.name, error: E(s.error) });
          return [`// ${a.name}.${target.name} == ${target.name} : contrainte has_one de \`${a.name}\``];
        }
      }
      return [`require!(${unparen(expr(ctx, c))}, ${E(s.error)});`];
    }
    case "revert":
      return [`return err!(${E(s.error)});`];
    case "emit": {
      const ev = ctx.m.events.find((e) => e.name === s.event);
      if (!ev) throw new Untranslatable(`event « ${s.event} » inconnu`);
      const fields = ev.fields.map((f, i) => {
        const v = unparen(coerce(ctx, s.args[i], rty(f.type)));
        return v === ident(f.name) ? v : `${ident(f.name)}: ${v}`;
      });
      return [`emit!(${pascal(s.event)} { ${fields.join(", ")} });`];
    }
    case "transfer":
      return transfer(ctx, s);
    case "create":
      return create(ctx, s);
    case "delete":
      return del(ctx, s);
    case "if": {
      const cond = unparen(expr(ctx, s.cond));
      const snapshot = new Set(ctx.checked);
      ctx.depth++;
      const then = stmts(ctx, s.then);
      ctx.checked = new Set(snapshot);
      const out = [`if ${cond} {`, ...then.map((l) => "    " + l)];
      if (s.else?.length) {
        const els = stmts(ctx, s.else);
        ctx.checked = new Set(snapshot);
        out.push("} else {", ...els.map((l) => "    " + l));
      }
      ctx.depth--;
      out.push("}");
      return out;
    }
    case "return":
      if (!s.value) return ["return Ok(());"];
      return [`return Ok(${unparen(coerce(ctx, s.value, ctx.ep.returns ? retType(ctx) : undefined))});`];
  }
}

function retType(ctx: Ctx): RT {
  return rty(ctx.ep.returns!);
}

function create(ctx: Ctx, s: Extract<Stmt, { k: "create" }>): string[] {
  const a = useAcct(ctx, recAcct(ctx, s.state, s.key));
  const signer = needSigner(ctx, true);
  if (a.kind === "token") {
    const init = new Map((s.init ?? []).map((f) => [f.name, f.value]));
    const mint = init.get("mint");
    const mintAcct = mint?.k === "var" ? ctx.accountParams.get(mint.name) : undefined;
    if (!mintAcct) throw new Untranslatable(`création du compte de jetons \`${a.name}\` : le mint doit être un paramètre d'adresse`);
    const owner = init.get("owner");
    const o = owner && norm(ctx.info, owner);
    let auth: Acct | undefined;
    if (!o || o.k === "self") auth = needTreasury(ctx, 0);
    else if (o.k === "caller") auth = signer;
    else if (o.k === "keyAddr") auth = ctx.byKey.get(JSON.stringify(o.key));
    if (!auth) throw new Untranslatable(`création du compte de jetons \`${a.name}\` : autorité non reconnue`);
    a.tokenInit = { mint: mintAcct.name, authority: auth.name };
    a.deps.add(mintAcct.name).add(auth.name);
    ctx.mod.needs.add("token");
    ctx.mod.needs.add("Mint");
    return [`// compte de jetons \`${a.name}\` créé par la contrainte \`init\` (mint = ${mintAcct.name}, autorité = ${auth.name})`];
  }
  const td = typeOfState(ctx.m, s.state);
  const lines: string[] = [];
  if (a.create === "init_if_needed") {
    const e = s.error && ctx.mod.errors.has(s.error) ? s.error : "AlreadyExists";
    lines.push(`require!(!${A(ctx, a)}.${ctx.mod.flagName}, ${err(ctx, e)});`, `${A(ctx, a)}.${ctx.mod.flagName} = true;`);
  } else {
    lines.push(`// \`${a.name}\` est créé par la contrainte \`init\` (échoue s'il existe déjà${s.error ? ` ; erreur du pivot : ${s.error}` : ""})`);
    if (ctx.mod.flagged.has(s.state)) lines.push(`${A(ctx, a)}.${ctx.mod.flagName} = true;`);
  }
  for (const f of s.init ?? []) {
    const ft = td?.fields?.find((x) => x.name === f.name)?.type;
    lines.push(`${A(ctx, a)}.${ident(f.name)} = ${unparen(coerce(ctx, f.value, ft && rty(ft)))};`);
  }
  return lines;
}

function del(ctx: Ctx, s: Extract<Stmt, { k: "delete" }>): string[] {
  const a = useAcct(ctx, recAcct(ctx, s.state, s.key));
  if (a.create) throw new Untranslatable(`\`${a.name}\` est créé et supprimé par la même instruction`);
  const signer = needSigner(ctx, true);
  if (a.kind === "token") {
    const auth = tokenAuthority(ctx, a);
    ctx.mod.needs.add("token");
    ctx.mod.needs.add("CloseAccount");
    const cpi = `CloseAccount { account: ${A(ctx, a)}.to_account_info(), destination: ${A(ctx, signer)}.to_account_info(), authority: ${auth.account}.to_account_info() }`;
    return block([...auth.pre, `token::close_account(${cpiCtx(ctx, cpi, auth.signed)})?;`]);
  }
  // le loyer revient à celui qui l'a payé : le champ qui reçoit l'appelant à la création
  const f = ctx.mod.creatorField.get(s.state);
  if (f && signer.name === ident(f) && a.hasOne.some((h) => h.field === signer.name)) a.closeTo = signer.name;
  else if (f) {
    const sig = JSON.stringify({ k: "field", of: { k: "record", state: s.state, key: JSON.parse(a.keySig!) }, name: f });
    let r = ctx.byAddr.get(sig);
    if (!r) {
      r = addAcct(ctx, { name: uniqName(ctx, f), kind: "unchecked", mut: true, doc: `destinataire du loyer de \`${a.name}\` : adresse imposée par la contrainte \`address\`` });
      r.constraints.push(`address = ${a.name}.${ident(f)} @ ${err(ctx, "InvalidRecipient")}`);
      r.deps.add(a.name);
      ctx.byAddr.set(sig, r);
      (r as Acct & { declarative?: boolean }).declarative = true;
    }
    r.mut = true;
    a.closeTo = r.name;
  } else {
    a.closeTo = signer.name;
    ctx.mod.warnings.push(`${ctx.ep.name} : le loyer de \`${a.name}\` est rendu à l'appelant (aucun champ de l'enregistrement ne désigne celui qui a payé la création).`);
  }
  return [`// \`${a.name}\` est fermé en fin d'instruction (contrainte \`close = ${a.closeTo}\`)`];
}

function block(lines: string[]): string[] {
  return ["{", ...lines.map((l) => "    " + l), "}"];
}

function cpiCtx(ctx: Ctx, accounts: string, signed: boolean, program = "token_program"): string {
  return signed ? `CpiContext::new_with_signer(ctx.accounts.${program}.key(), ${accounts}, signer_seeds)` : `CpiContext::new(ctx.accounts.${program}.key(), ${accounts})`;
}

/** Compte destinataire d'une adresse (créé au besoin), avec la vérification à émettre avant usage. */
function recipient(ctx: Ctx, e: Expr, baseName?: string): { acct: Acct; check: string[]; key: string } {
  const n = norm(ctx.info, e);
  if (n.k === "caller") {
    const s = needSigner(ctx, true);
    return { acct: s, check: [], key: `${A(ctx, s)}.key()` };
  }
  if (e.k === "var" && ctx.accountParams.has(e.name)) {
    const a = ctx.accountParams.get(e.name)!;
    a.mut = true;
    return { acct: a, check: [], key: `${A(ctx, a)}.key()` };
  }
  const key = coerce(ctx, e, "Pubkey");
  const sig = JSON.stringify(n);
  let a = ctx.byAddr.get(sig);
  if (!a) {
    const base = baseName ?? (e.k === "var" ? e.name : e.k === "field" ? e.name : "recipient");
    a = addAcct(ctx, { name: uniqName(ctx, base), kind: "unchecked", mut: true, doc: "adresse vérifiée dans le corps (require_keys_eq!)" });
    ctx.byAddr.set(sig, a);
  }
  a.mut = true;
  if ((a as Acct & { declarative?: boolean }).declarative) return { acct: a, check: [], key };
  return { acct: a, check: [`require_keys_eq!(${A(ctx, a)}.key(), ${key}, ${err(ctx, "InvalidRecipient")});`], key };
}

/** Compte de jetons SPL d'un tiers ou de la trésorerie ; optionnel s'il ne sert que dans une branche. */
function wallet(ctx: Ctx, base: string, sig: string): string {
  let a = ctx.byAddr.get(sig);
  if (!a) {
    a = addAcct(ctx, { name: uniqName(ctx, base), kind: "wallet", mut: true, optionalAllowed: true });
    ctx.byAddr.set(sig, a);
  }
  if (ctx.depth === 0) a.topUse = true;
  ctx.mod.needs.add("token");
  return `\u0001${a.name}\u0001`;
}

/** Autorité PDA d'un compte de jetons du programme : compte + seeds de signature. */
function tokenAuthority(ctx: Ctx, a: Acct): { pre: string[]; account: string; signed: boolean } {
  const auth = ctx.mod.tokenAuth.get(a.state!);
  if (auth?.k === "caller") return { pre: [], account: A(ctx, needSigner(ctx)), signed: false };
  let pda: Acct | undefined;
  if (auth?.k === "self") pda = needTreasury(ctx, 0);
  else if (auth?.k === "pda") pda = [...ctx.accts.values()].find((x) => x.kind === "record" && x.keyFn === auth.fn && Array.isArray(x.seeds));
  if (!pda) throw new Untranslatable(`autorité du compte de jetons \`${a.name}\` introuvable dans cette instruction (aucune création de \`${a.state}\` ne la désigne, ou son compte PDA n'est pas utilisé ici)`);
  return { ...pdaSigner(ctx, pda), account: A(ctx, pda) };
}

function pdaSigner(ctx: Ctx, pda: Acct): { pre: string[]; signed: true } {
  const { pre, list } = seedsInBody(ctx, pda.seeds as SeedPart[]);
  pre.push(`let signer_seeds: &[&[&[u8]]] = &[&[${[...list, `&[ctx.bumps.${pda.name}]`].join(", ")}]];`);
  return { pre, signed: true };
}

function transfer(ctx: Ctx, s: Extract<Stmt, { k: "transfer" }>): string[] {
  const amount = unparen(coerce(ctx, s.amount, "u64"));
  const fromCaller = s.from.k === "address" && norm(ctx.info, s.from.expr).k === "caller";
  const E = (n: string) => err(ctx, n);
  if (s.asset.kind === "native") {
    const sysTransfer = (from: string, to: string) => {
      ctx.mod.needs.add("system");
      ctx.mod.needs.add("system_cpi");
      return `system_program::transfer(CpiContext::new(ctx.accounts.system_program.key(), system_program::Transfer { from: ${from}.to_account_info(), to: ${to}.to_account_info() }), lamports)?;`;
    };
    if (s.to.k === "contract") {
      if (!fromCaller) throw new Untranslatable("transfert natif depuis un tiers vers le contrat (impossible sans sa signature)");
      const t = needTreasury(ctx, 2);
      return block([`let lamports: u64 = ${amount};`, sysTransfer(A(ctx, needSigner(ctx, true)), A(ctx, t))]);
    }
    if (ctx.loop > 0 && varies(ctx.info, s.to.expr)) {
      // destinataire recalculé à chaque tour : pas de compte nommé possible, il est cherché parmi les comptes restants
      if (s.from.k !== "contract" && !fromCaller) throw new Untranslatable("transfert natif entre deux tiers");
      ctx.mod.needs.add("remaining_account");
      ctx.mod.needs.add("MissingAccount");
      const head = [`let lamports: u64 = ${amount};`, `let to_key: Pubkey = ${unparen(coerce(ctx, s.to.expr, "Pubkey"))};`, `let to_info = remaining_account(ctx.remaining_accounts, &to_key)?;`];
      if (s.from.k === "contract") {
        const t = needTreasury(ctx, 1);
        return block([...head, `${A(ctx, t)}.sub_lamports(lamports)?;`, `let credited = to_info.lamports().checked_add(lamports).ok_or(${E("ArithmeticOverflow")})?;`, `**to_info.try_borrow_mut_lamports()? = credited;`]);
      }
      ctx.mod.needs.add("system");
      ctx.mod.needs.add("system_cpi");
      return block([...head, `system_program::transfer(CpiContext::new(ctx.accounts.system_program.key(), system_program::Transfer { from: ${A(ctx, needSigner(ctx, true))}.to_account_info(), to: to_info.clone() }), lamports)?;`]);
    }
    const r = recipient(ctx, s.to.expr);
    if (s.from.k === "contract") {
      const t = needTreasury(ctx, 1);
      // la trésorerie appartient au programme : il débite ses lamports directement
      return block([...r.check, `let lamports: u64 = ${amount};`, `${A(ctx, t)}.sub_lamports(lamports)?;`, `${A(ctx, r.acct)}.add_lamports(lamports)?;`]);
    }
    if (fromCaller) return block([...r.check, `let lamports: u64 = ${amount};`, sysTransfer(A(ctx, needSigner(ctx, true)), A(ctx, r.acct))]);
    throw new Untranslatable("transfert natif entre deux tiers");
  }
  if (ctx.loop > 0 && [s.asset.token, ...[s.from, s.to].flatMap((p) => (p.k === "address" ? [p.expr] : []))].some((x) => varies(ctx.info, x)))
    throw new Untranslatable("transfert de jetons dans une boucle, entre des comptes qui changent à chaque tour (les comptes de jetons SPL se citent avant l'exécution)");
  ctx.mod.needs.add("token");
  ctx.mod.needs.add("Transfer");
  const cpi = (from: string, to: string, auth: string, signed: boolean) => `token::transfer(${cpiCtx(ctx, `Transfer { from: ${from}.to_account_info(), to: ${to}.to_account_info(), authority: ${auth}.to_account_info() }`, signed)}, amount)?;`;
  const paired = ctx.pairs.get(s);
  const signer = () => needSigner(ctx);
  if (paired) {
    // le côté « contrat » est un compte de jetons du programme (enregistrement `token-account`)
    const rec = A(ctx, useAcct(ctx, paired));
    if (s.to.k === "contract") {
      if (!fromCaller) throw new Untranslatable("transfert de jetons depuis un tiers vers le programme (impossible sans sa signature)");
      const from = wallet(ctx, `${signer().name}_token`, `wallet|caller|${paired.name}`);
      return block([`let amount: u64 = ${amount};`, `let from = ${from};`, cpi("from", rec, A(ctx, signer()), false)]);
    }
    const to = s.to as { k: "address"; expr: Expr };
    const toKey = norm(ctx.info, to.expr).k === "caller" ? `${A(ctx, signer())}.key()` : coerce(ctx, to.expr, "Pubkey");
    const base = norm(ctx.info, to.expr).k === "caller" ? signer().name : to.expr.k === "var" || to.expr.k === "field" ? to.expr.name : "recipient";
    const dest = wallet(ctx, `${base.replace(/_+$/, "")}_token`, `wallet|${JSON.stringify(norm(ctx.info, to.expr))}|${paired.name}`);
    const auth = tokenAuthority(ctx, paired);
    return block([`let amount: u64 = ${amount};`, `let to = ${dest};`, `require_keys_eq!(to.owner, ${toKey}, ${E("InvalidTokenAccount")});`, ...auth.pre, cpi(rec, "to", auth.account, auth.signed)]);
  }
  // modèle « caisse commune » : les jetons du contrat sont sur des comptes SPL dont l'autorité est la trésorerie
  const token = unparen(coerce(ctx, s.asset.token, "Pubkey"));
  const tokSig = JSON.stringify(norm(ctx.info, s.asset.token));
  const party = (p: { k: "address"; expr: Expr }) => {
    const n = norm(ctx.info, p.expr);
    const key = n.k === "caller" ? `${A(ctx, signer())}.key()` : coerce(ctx, p.expr, "Pubkey");
    const base = n.k === "caller" ? signer().name : p.expr.k === "var" || p.expr.k === "field" ? p.expr.name : "recipient";
    return { key, acct: wallet(ctx, `${base.replace(/_+$/, "")}_token`, `wallet|${JSON.stringify(n)}|${tokSig}`) };
  };
  const pool = () => wallet(ctx, "treasury_token", `pool|${tokSig}`);
  const head = [`let amount: u64 = ${amount};`];
  if (s.to.k === "contract") {
    if (!fromCaller) throw new Untranslatable("transfert de jetons depuis un tiers vers le contrat (impossible sans sa signature)");
    const t = needTreasury(ctx, 0);
    const from = party(s.from as { k: "address"; expr: Expr });
    return block([...head, `let from = ${from.acct};`, `let to = ${pool()};`, `require_keys_eq!(from.mint, ${token}, ${E("InvalidTokenAccount")});`, `require_keys_eq!(to.owner, ${A(ctx, t)}.key(), ${E("InvalidTokenAccount")});`, cpi("from", "to", A(ctx, signer()), false)]);
  }
  const to = party(s.to);
  if (s.from.k === "contract") {
    const t = needTreasury(ctx, 0);
    return block([...head, `let from = ${pool()};`, `let to = ${to.acct};`, `require_keys_eq!(from.mint, ${token}, ${E("InvalidTokenAccount")});`, `require_keys_eq!(to.owner, ${to.key}, ${E("InvalidTokenAccount")});`, ...pdaSigner(ctx, t).pre, cpi("from", "to", A(ctx, t), true)]);
  }
  if (!fromCaller) throw new Untranslatable("transfert de jetons entre deux tiers");
  const from = party(s.from as { k: "address"; expr: Expr });
  return block([...head, `let from = ${from.acct};`, `let to = ${to.acct};`, `require_keys_eq!(from.mint, ${token}, ${E("InvalidTokenAccount")});`, `require_keys_eq!(to.owner, ${to.key}, ${E("InvalidTokenAccount")});`, cpi("from", "to", A(ctx, signer()), false)]);
}

// ───────────────────────────── struct Accounts

function entryType(mod: ModInfo, state: string): string {
  return `${pascal(state)}Entry`;
}

function accountsStruct(ctx: Ctx, name: string, args: { name: string; type: RT }[]): string[] {
  const { mod } = ctx;
  // ordre : dépendances d'abord (une seed peut lire un compte déclaré plus haut)
  const order: Acct[] = [];
  const seen = new Set<string>();
  const visit = (a: Acct) => {
    if (seen.has(a.name)) return;
    seen.add(a.name);
    for (const d of a.deps) {
      const x = ctx.accts.get(d);
      if (x) visit(x);
    }
    order.push(a);
  };
  const rank = (a: Acct) => ({ config: 0, map: 1, record: 2, token: 3, treasury: 4, mint: 5, wallet: 6, unchecked: 7, signer: 8 })[a.kind];
  [...ctx.accts.values()].sort((x, y) => rank(x) - rank(y)).forEach(visit);
  const payer = ctx.signer?.name;
  const lines: string[] = [];
  for (const a of order) {
    const attrs: string[] = [];
    const seeds = Array.isArray(a.seeds) ? `seeds = [${a.seeds.map((p) => (p.k === "lit" ? byteLit(p.value) : p.k === "arg" ? seedBytes({ ...ctx, mode: "static" } as Ctx, p, true) : staticSeed(ctx, a, p))).join(", ")}], bump` : undefined;
    let ty: string;
    const doc: string[] = [];
    switch (a.kind) {
      case "signer":
        if (a.mut) attrs.push("mut");
        ty = "Signer<'info>";
        break;
      case "record": {
        const tn = pascal(typeOfState(ctx.m, a.state!)!.name);
        if (a.create) attrs.push(a.create, `payer = ${payer}`, `space = 8 + ${tn}::INIT_SPACE`);
        else if (a.mut) attrs.push("mut");
        if (a.closeTo) attrs.push(`close = ${a.closeTo}`);
        if (seeds) attrs.push(seeds);
        for (const h of a.hasOne) attrs.push(`has_one = ${h.field} @ ${h.error}`);
        ty = `Account<'info, ${tn}>`;
        break;
      }
      case "token":
        if (a.create && a.tokenInit) attrs.push(a.create, `payer = ${payer}`, `token::mint = ${a.tokenInit.mint}`, `token::authority = ${a.tokenInit.authority}`);
        else attrs.push("mut");
        if (seeds) attrs.push(seeds);
        mod.needs.add("token");
        ty = "Account<'info, TokenAccount>";
        break;
      case "map":
      case "config": {
        const tn = a.kind === "map" ? entryType(mod, a.state!) : "Config";
        if (a.typed) {
          attrs.push("init_if_needed", `payer = ${payer}`, `space = 8 + ${tn}::INIT_SPACE`);
          mod.needs.add("init-if-needed");
          ty = `Account<'info, ${tn}>`;
        } else {
          doc.push(`/// CHECK: PDA vérifié par ses seeds ; lu « s'il existe » (valeur par défaut sinon)`);
          ty = "UncheckedAccount<'info>";
        }
        if (seeds) attrs.push(seeds);
        break;
      }
      case "treasury":
        if (a.level === 2) {
          attrs.push("init_if_needed", `payer = ${payer}`, "space = 8");
          mod.needs.add("init-if-needed"); // sans cette option de anchor-lang, `init_if_needed` ne compile pas
        }
        else if (a.level === 1) attrs.push("mut");
        attrs.push(`seeds = [${byteLit(TREASURY_SEED)}], bump`);
        if (a.level === 0) {
          doc.push("/// CHECK: PDA de trésorerie, utilisé seulement comme adresse / autorité (seeds vérifiées)");
          ty = "UncheckedAccount<'info>";
        } else ty = "Account<'info, Treasury>";
        break;
      case "mint":
        mod.needs.add("token");
        mod.needs.add("Mint");
        ty = "Account<'info, Mint>";
        break;
      case "wallet":
        attrs.push("mut");
        ty = a.topUse ? "Account<'info, TokenAccount>" : "Option<Account<'info, TokenAccount>>";
        break;
      default:
        if (a.mut) attrs.push("mut");
        doc.push(`/// CHECK: ${a.doc ?? "adresse vérifiée dans le corps"}`);
        ty = "UncheckedAccount<'info>";
    }
    attrs.push(...a.constraints);
    lines.push(...doc);
    if (attrs.length) lines.push(`#[account(${attrs.join(", ")})]`);
    lines.push(`pub ${a.name}: ${ty},`);
  }
  if (mod.epNeeds.get(ctx.ep)?.has("system")) lines.push("pub system_program: Program<'info, System>,");
  if (mod.epNeeds.get(ctx.ep)?.has("token")) lines.push("pub token_program: Program<'info, Token>,");
  const out = ["#[derive(Accounts)]"];
  if (ctx.usesArgsInConstraints && args.length) out.push(`#[instruction(${args.map((a) => `${a.name}: ${a.type}`).join(", ")})]`);
  if (!lines.length) return [...out, `pub struct ${name} {}`];
  return [...out, `pub struct ${name}<'info> {`, ...lines.map((l) => "    " + l), "}"];
}

// ───────────────────────────── point d'entrée

function entrypoint(mod: ModInfo, ep: Entrypoint, structName: string): { fn: string[]; accounts: string[]; report: AnchorEntrypointReport } {
  const info = mod.infos.get(ep)!;
  const globalNeeds = mod.needs;
  const local = new Set<string>();
  mod.needs = local;
  const ctx: Ctx = {
    mod,
    m: mod.m,
    ep,
    info,
    mode: "body",
    staticPos: 0,
    staticDeps: new Set(),
    usesArgsInConstraints: false,
    scope: new Map(ep.params.map((p) => [p.name, rty(p.type)])),
    accts: new Map(),
    byRec: new Map(),
    byKey: new Map(),
    byAddr: new Map(),
    accountParams: new Map(),
    paramKeys: new Map(),
    extraArgs: [],
    argNames: new Set(ep.params.map((p) => ident(p.name))),
    firstMut: new Map(),
    attached: false,
    failed: new Set(),
    todos: [],
    pre: [],
    checked: new Set(),
    depth: 0,
    leading: true,
    consumed: new Set(),
    pairs: new Map(),
    tmp: 0,
    loaded: new Set(),
    loop: 0,
  };
  // l'appelant : `let x = caller` en tête de corps donne son nom au compte Signer
  const first = ep.body.find((s) => s.k === "let" && s.init.k === "caller" && info.lets.has(s.name));
  if (first && first.k === "let") ctx.signerVar = first.name;
  let body: string[];
  let accounts: string[];
  let args: { name: string; type: RT }[] = [];
  try {
    prescan(ctx);
    resolveSeeds(ctx);
    body = stmts(ctx, ep.body);
    const head: string[] = [];
    if (ctx.attached) {
      const n = ctx.extraArgs.find((a) => a.name.startsWith("attached_lamports"))!.name;
      const t = needTreasury(ctx, 2);
      local.add("system");
      local.add("system_cpi");
      head.push(`// montant natif joint à l'appel (\`value\` du pivot) : versé à la trésorerie`, `if ${n} > 0 {`, `    system_program::transfer(CpiContext::new(ctx.accounts.system_program.key(), system_program::Transfer { from: ctx.accounts.${needSigner(ctx, true).name}.to_account_info(), to: ctx.accounts.${t.name}.to_account_info() }), ${n})?;`, "}");
    }
    for (const n of ctx.loaded) {
      const a = ctx.accts.get(n)!;
      head.push(`let loaded_${n} = load_or_default::<${a.kind === "map" ? entryType(mod, a.state!) : "Config"}>(&ctx.accounts.${n})?;`);
    }
    body = [...head, ...body];
    // comptes de jetons optionnels : `required(&…)?` ; sinon accès direct
    body = body.map((l) =>
      l.replace(/\u0001([a-z0-9_]+)\u0001/g, (_, n: string) => {
        if (ctx.accts.get(n)!.topUse) return `&ctx.accounts.${n}`;
        local.add("required");
        local.add("MissingAccount");
        return `required(&ctx.accounts.${n})?`;
      }),
    );
    for (const a of ctx.accts.values()) if (a.seeds === null) ctx.accts.delete(a.name);
    args = [...ep.params.filter((p) => !ctx.accountParams.has(p.name) && !ctx.paramKeys.has(p.name)).map((p) => ({ name: ident(p.name), type: rty(p.type) })), ...ctx.extraArgs];
    mod.epNeeds.set(ep, local);
    accounts = accountsStruct(ctx, structName, args);
  } finally {
    mod.needs = globalNeeds;
    for (const n of local) globalNeeds.add(n);
  }
  const blocked = countOpaque(ep) > 0 || ctx.todos.length > 0;
  const lastIsReturn = ep.body[ep.body.length - 1]?.k === "return" || ep.body[ep.body.length - 1]?.k === "revert";
  if (ep.returns && !lastIsReturn && !blocked) {
    ctx.todos.push("le corps ne se termine pas par un `return` alors qu'une valeur est attendue");
    body.push("// TODO(port): valeur de retour manquante");
  }
  const todo = blocked || ctx.todos.length > 0;
  const lines: string[] = [];
  if (ep.doc) lines.push(...ep.doc.split("\n").map((l) => `/// ${l}`));
  lines.push(`/// Porté depuis \`${oneLine(ep.origin ?? ep.name)}\`.`);
  for (const n of ep.notes ?? []) lines.push(`/// ${oneLine(n)}`);
  for (const a of ctx.accts.values()) for (const c of a.checks) lines.push(`/// \`${c.arg}\` : seed de \`${a.name}\` calculée pendant l'exécution ; l'appelant la fournit, le corps la vérifie.`);
  const usesCtx = body.some((l) => /\bctx\./.test(l.replace(/\/\/.*$/, "")));
  const ret = ep.returns ? rty(ep.returns) : "()";
  lines.push(`pub fn ${ident(ep.name)}(${[`${usesCtx ? "ctx" : "_ctx"}: Context<${structName}>`, ...args.map((a) => `${a.name}: ${a.type}`)].join(", ")}) -> Result<${ret}> {`);
  if (todo) {
    globalNeeds.add("NotPorted");
    globalNeeds.add("blocked");
    lines.push(`    // des éléments n'ont pas été traduits (TODO ci-dessous) : l'instruction échoue toujours`, `    return err!(${mod.errName}::NotPorted);`);
  }
  // un argument que le corps modifie : repris dans une variable `mut` du même nom
  for (const a of ep.params) if (info.assigned.has(a.name) && args.some((x) => x.name === ident(a.name))) lines.push(`    let mut ${ident(a.name)} = ${ident(a.name)};`);
  lines.push(...body.map((l) => (l ? "    " + l : l)));
  if (!lastIsReturn || todo) {
    if (!ep.returns) lines.push("    Ok(())");
  }
  lines.push("}");
  return { fn: lines, accounts, report: { name: ep.name, ported: !todo, todos: [...new Set([...ctx.todos, ...(countOpaque(ep) > 0 && !ctx.todos.length ? ["élément opaque"] : [])])] } };
}

// ───────────────────────────── préparation du module (pivot → pivot)

/** Copie un arbre du pivot en transformant chaque nœud objet (des feuilles vers la racine). */
function deepMap<T>(x: T, f: (o: Record<string, unknown>) => Record<string, unknown>): T {
  if (Array.isArray(x)) return x.map((y) => deepMap(y, f)) as T;
  if (x === null || typeof x !== "object") return x;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(x)) out[k] = deepMap(v, f);
  return f(out) as T;
}

/**
 * Un type du pivot qui porte le nom d'un type d'Anchor ou du code produit (`Account`, `Mint`,
 * `Config`…) le masquerait et le programme ne compilerait plus : il est renommé `…Record`.
 */
function renameReservedTypes(m: PivotModule): PivotModule {
  const taken = new Set([...m.types.map((t) => pascal(t.name)), ...m.events.map((e) => pascal(e.name))]);
  const renamed = new Map<string, string>();
  for (const t of m.types) {
    if (t.role === "token-account" || ![...RESERVED_TYPES, "Config", "Treasury"].includes(pascal(t.name))) continue;
    let n = `${pascal(t.name)}Record`;
    while (taken.has(n)) n += "X";
    taken.add(n);
    renamed.set(t.name, n);
  }
  if (!renamed.size) return m;
  const out = deepMap(m, (o) => ((o.k === "named" || o.k === "struct") && typeof o.name === "string" && renamed.has(o.name) ? { ...o, name: renamed.get(o.name)! } : o));
  return {
    ...out,
    types: out.types.map((t) => (renamed.has(t.name) ? { ...t, name: renamed.get(t.name)! } : t)),
    warnings: [...out.warnings, ...[...renamed].map(([a, b]) => `Type \`${a}\` renommé \`${b}\` : son nom est déjà celui d'un type d'Anchor.`)],
  };
}

function containsReturn(body: Stmt[]): boolean {
  return body.some((s) => s.k === "return" || (s.k === "if" && (containsReturn(s.then) || containsReturn(s.else ?? []))) || (s.k === "while" && containsReturn(s.body)));
}
/** Toute exécution du bloc finit-elle par un `return` ou un `revert` ? */
function terminates(body: Stmt[]): boolean {
  return body.some((s) => s.k === "return" || s.k === "revert" || (s.k === "if" && !!s.else && terminates(s.then) && terminates(s.else)));
}

/** Valeur nulle d'un type, écrite dans le pivot (celle de la machine de référence). */
function zeroExpr(m: PivotModule, t: Type): Expr | undefined {
  switch (t.k) {
    case "uint":
    case "int":
      return { k: "lit", type: t, value: "0" };
    case "bool":
      return { k: "lit", type: t, value: "false" };
    case "address":
      return { k: "lit", type: t, value: "0x0" };
    case "bytes32":
      return { k: "lit", type: t, value: `0x${"00".repeat(32)}` };
    case "fbytes":
      return { k: "lit", type: t, value: `0x${"00".repeat(t.len)}` };
    case "bytes":
      return { k: "lit", type: t, value: "0x" };
    case "string":
      return { k: "lit", type: t, value: "" };
    case "named": {
      const d = m.types.find((x) => x.name === t.name);
      if (d?.kind === "enum" && d.variants?.length) return { k: "lit", type: t, value: d.variants[0] };
      if (d?.kind === "struct") return { k: "struct", name: t.name, fields: [] };
      return undefined;
    }
    default:
      return undefined;
  }
}

/**
 * Déplie les sous-programmes (`icall`) dans le corps des points d'entrée. Le résultat est un module
 * pivot ordinaire, de même comportement (vérifié sur la machine de référence par les tests) :
 *   - les arguments sont évalués une fois, dans l'ordre, et liés à des variables neuves ;
 *   - les variables du sous-programme sont renommées (elles ne voient ni ne masquent celles de l'appelant) ;
 *   - `return v` devient une affectation à une variable résultat ; une sortie anticipée
 *     (`if c { …; return }` suivi d'une suite) devient un `if / else` qui contient la suite ;
 *   - un appel qui rend une valeur est déplié juste avant l'instruction qui l'utilise.
 * Ce qui changerait le comportement n'est pas déplié : l'appel reste en place et `why` dit pourquoi
 * (le point d'entrée sera bloqué). Cas refusés : appel dans une partie d'expression évaluée sous
 * condition (`&&`, `||`, `?:`), dans la condition d'une boucle, appel d'un sous-programme qui modifie
 * l'état au milieu d'une expression, `return` dans une boucle.
 */
export function inlineSubprograms(m: PivotModule): { m: PivotModule; why: WeakMap<object, string> } {
  const why = new WeakMap<object, string>();
  const fns = new Map((m.functions ?? []).map((f) => [f.name, f]));
  const calls = (body: Stmt[]): string[] => {
    const out: string[] = [];
    walkStmts(body, (s) => {
      if (s.k === "icall") out.push(s.fn);
      for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "icall" && out.push(x.fn));
    });
    return out;
  };
  if (!m.entrypoints.some((ep) => calls(ep.body).length)) return { m, why };

  const pureMemo = new Map<string, boolean>();
  /** Ni écriture d'état, ni transfert, ni événement : l'instant exact de l'appel ne change rien à ce que lisent les autres. */
  const isPure = (name: string): boolean => {
    if (pureMemo.has(name)) return pureMemo.get(name)!;
    pureMemo.set(name, false); // garde contre une récursion (interdite par le format)
    const fn = fns.get(name);
    let pure = !!fn;
    if (fn) {
      walkStmts(fn.body, (s) => {
        if (s.k === "create" || s.k === "delete" || s.k === "transfer" || s.k === "emit") pure = false;
        if (s.k === "assign" && rootState(s.target)) pure = false;
      });
      if (calls(fn.body).some((c) => !isPure(c))) pure = false;
    }
    pureMemo.set(name, pure);
    return pure;
  };

  let fresh = 0;
  let taken = new Set<string>();
  type Expansion = { stmts: Stmt[]; value?: Expr };

  const expand = (fn: FunctionDef, args: Expr[], depth: number, wantValue: boolean): Expansion | string => {
    const who = `sous-programme \`${fn.name}\``;
    if (args.length !== fn.params.length) return `${who} : ${args.length} argument(s) au lieu de ${fn.params.length}`;
    if (depth > 16) return `${who} : appels imbriqués trop profonds`;
    let returns = 0;
    let loopReturn = false;
    const declared: string[] = [];
    walkStmts(fn.body, (s) => {
      if (s.k === "return") returns++;
      if (s.k === "while" && containsReturn(s.body)) loopReturn = true;
      if (s.k === "let") declared.push(s.name);
    });
    if (loopReturn) return `${who} : \`return\` dans une boucle (un code déplié n'a pas de sortie anticipée de boucle)`;
    const last = fn.body[fn.body.length - 1];
    const tailOnly = returns === 0 || (returns === 1 && last?.k === "return");
    // sortie anticipée : la suite du corps est recopiée dans les branches ; une variable déclarée deux fois y changerait de sens
    if (!tailOnly && (new Set(declared).size !== declared.length || declared.some((n) => fn.params.some((p) => p.name === n)))) return `${who} : sorties anticipées et variables locales de même nom`;
    if (wantValue && !fn.returns) return `${who} : ne renvoie rien`;
    if (wantValue && !terminates(fn.body)) return `${who} : ne renvoie pas une valeur sur tous les chemins`;

    const id = fresh++;
    const name = (n: string) => {
      let c = `${fn.name}_${id}_${n}`;
      while (taken.has(c)) c += "_";
      taken.add(c);
      return c;
    };
    const names = new Map<string, string>();
    for (const p of fn.params) names.set(p.name, name(p.name));
    for (const n of declared) if (!names.has(n)) names.set(n, name(n));
    const rename = <T,>(x: T): T => deepMap(x, (o) => ((o.k === "var" || o.k === "let") && typeof o.name === "string" && names.has(o.name) ? { ...o, name: names.get(o.name)! } : o));
    // arguments : évalués dans l'ordre, dans la portée de l'appelant (les noms neufs ne peuvent rien y masquer)
    const head: Stmt[] = fn.params.map((p, i) => ({ k: "let", name: names.get(p.name)!, type: p.type, init: args[i] }));
    let body = rename(fn.body);
    let value: Expr | undefined;
    if (tailOnly) {
      const tail = body[body.length - 1];
      if (returns === 1 && tail.k === "return") {
        body = body.slice(0, -1);
        if (tail.value && fn.returns) {
          const result = name("result");
          body.push({ k: "let", name: result, type: fn.returns, init: tail.value });
          value = { k: "var", name: result };
        }
      }
    } else {
      let result: string | undefined;
      if (fn.returns) {
        const zero = zeroExpr(m, fn.returns);
        if (!zero) return `${who} : sorties anticipées avec un type de retour sans valeur initiale`;
        result = name("result");
        head.push({ k: "let", name: result, type: fn.returns, init: zero });
        value = { k: "var", name: result };
      }
      const elim = (b: Stmt[]): Stmt[] => {
        const out: Stmt[] = [];
        for (let i = 0; i < b.length; i++) {
          const s = b[i];
          if (s.k === "return") {
            if (s.value && result) out.push({ k: "assign", target: { k: "var", name: result }, value: s.value });
            return out; // ce qui suit un `return` n'est jamais exécuté
          }
          if (s.k === "if" && containsReturn([s])) {
            const rest = b.slice(i + 1);
            const thenB = terminates(s.then) ? s.then : [...s.then, ...structuredClone(rest)];
            const elseB = s.else && terminates(s.else) ? s.else : [...(s.else ?? []), ...structuredClone(rest)];
            out.push({ ...s, then: elim(thenB), else: elim(elseB) });
            return out;
          }
          out.push(s);
        }
        return out;
      };
      body = elim(body);
    }
    return { stmts: [...head, ...block(body, depth + 1)], ...(value ? { value } : {}) };
  };

  /** Sort d'une instruction les appels qui rendent une valeur : dépliés dans `before`, remplacés par leur résultat. */
  const hoist = (s: Stmt, before: Stmt[], depth: number): Stmt => {
    const rw = (root: Expr, whole: boolean): Expr => {
      const go = (e: Expr, lazy: boolean): Expr =>
        mapExpr(e, (x) => {
          if (x.k === "bin" && (x.op === "&&" || x.op === "||")) return { ...x, l: go(x.l, lazy), r: go(x.r, true) };
          if (x.k === "cond") return { ...x, c: go(x.c, lazy), t: go(x.t, true), f: go(x.f, true) };
          if (x.k !== "icall") return undefined;
          const node: Expr = { ...x, args: x.args.map((a) => go(a, lazy)) };
          const fn = fns.get(x.fn);
          let r: Expansion | string;
          if (!fn) r = `sous-programme \`${x.fn}\` inconnu`;
          else if (lazy) r = `appel du sous-programme \`${x.fn}\` dans une partie d'expression évaluée sous condition (&&, ||, ?:)`;
          else if (!(whole && x === root) && !isPure(x.fn)) r = `appel du sous-programme \`${x.fn}\`, qui modifie l'état, au milieu d'une expression (l'ordre d'évaluation changerait)`;
          else r = expand(fn, node.args, depth, true);
          if (typeof r === "string" || !r.value) {
            why.set(node, typeof r === "string" ? r : `sous-programme \`${x.fn}\` : ne renvoie rien`);
            return node;
          }
          before.push({ k: "note", text: `sous-programme ${x.fn} (déplié)` }, ...r.stmts);
          return r.value;
        });
      return go(root, false);
    };
    const party = <P extends { k: string; expr?: Expr }>(p: P): P => (p.k === "address" && p.expr ? { ...p, expr: rw(p.expr, false) } : p);
    switch (s.k) {
      case "let":
        return { ...s, init: rw(s.init, true) };
      case "assign": {
        // la machine de référence évalue la valeur avant la cible
        const value = rw(s.value, true);
        return { ...s, value, target: rw(s.target, false) };
      }
      case "require":
        return { ...s, cond: rw(s.cond, true) };
      case "if":
        return { ...s, cond: rw(s.cond, true) };
      case "return":
        return s.value ? { ...s, value: rw(s.value, true) } : s;
      case "emit":
      case "icall":
        return { ...s, args: s.args.map((a) => rw(a, false)) };
      case "transfer": {
        const amount = rw(s.amount, false);
        const asset = s.asset.kind === "fungible" ? { kind: "fungible" as const, token: rw(s.asset.token, false) } : s.asset;
        return { ...s, amount, asset, from: party(s.from), to: party(s.to) };
      }
      case "create": {
        const key = rw(s.key, false);
        return { ...s, key, ...(s.init ? { init: s.init.map((f) => ({ name: f.name, value: rw(f.value, false) })) } : {}) };
      }
      case "delete":
        return { ...s, key: rw(s.key, false) };
      default:
        return s;
    }
  };

  const block = (body: Stmt[], depth: number): Stmt[] => {
    const out: Stmt[] = [];
    for (const s0 of body) {
      const before: Stmt[] = [];
      let s = s0;
      if (s.k === "while") walkExpr(s.cond, (x) => x.k === "icall" && why.set(x, `appel du sous-programme \`${x.fn}\` dans la condition d'une boucle`));
      else s = hoist(s, before, depth);
      out.push(...before);
      if (s.k === "icall") {
        const fn = fns.get(s.fn);
        const x = fn ? expand(fn, s.args, depth, false) : `sous-programme \`${s.fn}\` inconnu`;
        if (typeof x === "string") {
          why.set(s, x);
          out.push(s);
        } else out.push({ k: "note", text: `sous-programme ${s.fn} (déplié)` }, ...x.stmts);
        continue;
      }
      if (s.k === "if") s = { ...s, then: block(s.then, depth), ...(s.else ? { else: block(s.else, depth) } : {}) };
      if (s.k === "while") s = { ...s, body: block(s.body, depth) };
      out.push(s);
    }
    return out;
  };

  const entrypoints = m.entrypoints.map((ep) => {
    if (!calls(ep.body).length) return ep;
    taken = new Set(ep.params.map((p) => p.name));
    walkStmts(ep.body, (s) => s.k === "let" && taken.add(s.name));
    return { ...ep, body: block(ep.body, 0) };
  });
  return { m: { ...m, entrypoints }, why };
}

// ───────────────────────────── module

const PORT_ERRORS: Record<string, string> = {
  NotPorted: "Point d'entrée non porté : des éléments restent à traduire (TODO)",
  SeedMismatch: "Une seed fournie en argument ne correspond pas à la valeur calculée",
  MissingAccount: "Un compte optionnel nécessaire à cette branche est absent",
  ValueOutOfRange: "Valeur hors de l'intervalle du type cible",
  ArithmeticOverflow: "Débordement arithmétique",
  InvalidRecipient: "Le compte destinataire ne correspond pas à l'adresse attendue",
  InvalidTokenAccount: "Compte de jetons inattendu (mint ou propriétaire)",
  AlreadyExists: "L'enregistrement existe déjà",
  OutOfGas: "Boucle trop longue (plafond de tours de la machine de référence)",
  TextTooLong: "Texte trop long",
};

export function generateAnchor(m: PivotModule, opts: AnchorOptions = {}): AnchorOutput {
  m = renameReservedTypes(m);
  const inlined = inlineSubprograms(m);
  m = inlined.m;
  const programName = snake(opts.programName ?? m.name);
  const version = opts.anchorVersion ?? "1.2.2";
  const mod = analyse(m, opts.maxLen ?? 128, inlined.why);
  const warnings = mod.warnings;
  const programId = opts.programId ?? (m.source.chain === "solana" && m.source.programId ? m.source.programId : PLACEHOLDER_PROGRAM_ID);
  if (programId === PLACEHOLDER_PROGRAM_ID) warnings.push("Identifiant de programme factice : exécuter `anchor keys sync` avant tout déploiement.");

  // noms des structs de comptes : un par point d'entrée, sans collision avec les types
  const taken = new Set([...m.types.map((t) => pascal(t.name)), ...m.events.map((e) => pascal(e.name)), mod.errName, "Config", "Treasury", ...RESERVED_TYPES, ...m.state.filter((s) => s.layout === "map").map((s) => entryType(mod, s.name))]);
  const fns: string[][] = [];
  const structs: string[][] = [];
  const reports: AnchorEntrypointReport[] = [];
  for (const ep of m.entrypoints) {
    let sn = pascal(ep.name);
    while (taken.has(sn)) sn += "Accounts";
    taken.add(sn);
    const r = entrypoint(mod, ep, sn);
    fns.push(r.fn);
    structs.push(r.accounts);
    reports.push(r.report);
  }
  const needs = mod.needs;
  const recordTypes = new Map<string, string>(); // type → état
  for (const s of m.state) if (s.layout === "records" && s.value.k === "named") recordTypes.set(s.value.name, s.name);
  let wide = false;
  const walkT = (t: Type) => {
    if ((t.k === "uint" || t.k === "int") && t.bits > 128) wide = true;
    if (t.k === "array") walkT(t.of);
  };
  m.types.forEach((t) => t.role !== "token-account" && t.fields?.forEach((f) => walkT(f.type)));
  m.state.forEach((s) => s.layout !== "records" && walkT(s.value));
  m.events.forEach((e) => e.fields.forEach((f) => walkT(f.type)));
  m.entrypoints.forEach((e) => e.params.forEach((p) => walkT(p.type)));
  if (wide) warnings.push("Les entiers de plus de 128 bits (uint256…) deviennent u128 : pas d'entier 256 bits natif en Rust. Les montants transférés sont convertis en u64 avec vérification (ValueOutOfRange).");
  let dyn = false;

  const o: string[] = [];
  o.push(`// Porté depuis ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""} \`${m.name}\`${m.source.programId ? ` (${m.source.programId})` : ""} via le format pivot.`);
  o.push(`// ${opts.generator ?? "Généré par pivot-ir (gen-anchor)"}. Lire le rapport de portage avant tout déploiement.`);
  if (m.source.license) o.push(`// Licence d'origine : ${m.source.license}`);
  if (needs.has("blocked")) o.push("#![allow(unreachable_code, unused_variables)]");
  o.push("", "use anchor_lang::prelude::*;");
  if (needs.has("system_cpi")) o.push("use anchor_lang::system_program;");
  const TOKEN_IMPORT = "\u0002token-import\u0002";
  if (needs.has("token")) o.push(TOKEN_IMPORT);
  o.push("", `declare_id!("${programId}");`, "");
  if (m.consts.length) {
    const cctx = { mod, m, ep: { name: "_", params: [], body: [] }, info: epInfo({ name: "_", params: [], body: [] }), mode: "static", staticDeps: new Set(), scope: new Map(), accts: new Map(), byKey: new Map(), accountParams: new Map(), paramKeys: new Map(), failed: new Set() } as unknown as Ctx;
    for (const c of m.consts) {
      try {
        o.push(`pub const ${constName(c.name)}: ${rty(c.type)} = ${unparen(c.value.k === "lit" ? lit(cctx, c.value) : raw(cctx, c.value))};`);
      } catch {
        o.push(`// TODO(port): constante ${c.name} non traduite`);
      }
    }
    o.push("");
  }
  o.push("#[program]", `pub mod ${ident(programName)} {`, "    use super::*;", "");
  o.push(fns.map((f) => f.map((l) => (l ? "    " + l : l)).join("\n")).join("\n\n"));
  o.push("}", "");
  for (const s of structs) o.push(...s, "");

  // ── comptes et types
  const fieldLines = (fields: { name: string; type: Type; doc?: string }[]) =>
    fields.flatMap((f) => {
      const d = dynDepth(f.type);
      if (d) dyn = true;
      return [...(f.doc ? [`/// ${oneLine(f.doc)}`] : []), ...(f.type.k === "opaque" ? [`// TODO(port): type d'origine non traduit (${oneLine(f.type.text)}) → octets bruts`] : []), ...(d ? [`#[max_len(${Array(d).fill(mod.maxLen).join(", ")})]`] : []), `pub ${ident(f.name)}: ${rty(f.type)},`];
    });
  for (const t of m.types) {
    if (t.role === "token-account") {
      o.push(`// \`${t.name}\` (rôle token-account) : remplacé par les comptes SPL \`TokenAccount\` (mint, owner, amount).`, "");
      continue;
    }
    if (t.doc) o.push(...t.doc.split("\n").map((l) => `/// ${l}`));
    if (t.kind === "enum") {
      o.push("#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Default, InitSpace)]", `pub enum ${pascal(t.name)} {`);
      (t.variants ?? []).forEach((v, i) => o.push(...(i === 0 ? ["    #[default]"] : []), `    ${v},`));
      o.push("}", "");
      continue;
    }
    const state = recordTypes.get(t.name);
    o.push(...(state ? ["#[account]", "#[derive(InitSpace, Default)]"] : ["#[derive(AnchorSerialize, AnchorDeserialize, Clone, Default, InitSpace)]"]));
    o.push(`pub struct ${pascal(t.name)} {`, ...fieldLines(t.fields ?? []).map((l) => "    " + l));
    if (state && mod.flagged.has(state)) o.push(`    /// l'enregistrement existe (créé, non supprimé) : le compte peut être alloué avant d'être « créé »`, `    pub ${mod.flagName}: bool,`);
    o.push("}", "");
  }
  for (const s of m.state.filter((x) => x.layout === "map")) {
    o.push(`/// Entrée de la table \`${s.name}\` : un compte PDA par clé, seeds [b"${s.name}", clé].${s.doc ? ` ${oneLine(s.doc)}` : ""}`, "#[account]", "#[derive(InitSpace, Default)]", `pub struct ${entryType(mod, s.name)} {`, ...fieldLines([{ name: "value", type: s.value }]).map((l) => "    " + l), "}", "");
  }
  const values = m.state.filter((x) => x.layout === "value");
  if (values.length) {
    o.push(`/// Variables d'état du contrat : un seul compte PDA, seeds [b"${CONFIG_SEED}"].`, "#[account]", "#[derive(InitSpace, Default)]", "pub struct Config {", ...fieldLines(values.map((v) => ({ name: v.name, type: v.value, doc: v.doc }))).map((l) => "    " + l), "}", "");
  }
  if (needs.has("Treasury")) o.push(`/// Trésorerie : PDA du programme qui détient la monnaie native du contrat (seeds [b"${TREASURY_SEED}"])`, "/// et sert d'autorité aux comptes de jetons de la caisse commune.", "#[account]", "pub struct Treasury {}", "");
  if (dyn) warnings.push(`Champs dynamiques (String / Vec) : les comptes sont dimensionnés avec \`#[max_len(${mod.maxLen})]\` (option maxLen). Une valeur plus longue fait échouer l'instruction.`);

  for (const e of m.events) {
    o.push("#[event]", `pub struct ${pascal(e.name)} {`, ...e.fields.map((f) => `    pub ${ident(f.name)}: ${rty(f.type)},`), "}", "");
  }
  const errLines: string[] = [];
  for (const e of m.errors) {
    // `#[msg]` est une chaîne de format : une accolade du message d'origine (« {max} ») y désignerait une variable
    if (e.message) errLines.push(`    #[msg(${JSON.stringify(e.message.replace(/[{}]/g, (c) => c + c))})]`);
    errLines.push(`    ${e.name},${e.code !== undefined ? ` // code d'origine ${e.code}` : ""}`);
  }
  for (const [n, msg] of Object.entries(PORT_ERRORS)) if (needs.has(n) && !mod.errors.has(n)) errLines.push(`    #[msg(${JSON.stringify(msg)})]`, `    ${n},`);
  if (errLines.length) o.push("#[error_code]", `pub enum ${mod.errName} {`, ...errLines, "}", "");
  if (needs.has("load_or_default"))
    o.push(
      "/// Lit un compte PDA qui peut ne pas encore exister : valeur par défaut dans ce cas (comme un mapping EVM).",
      "fn load_or_default<T: AccountDeserialize + Owner + Default>(account: &UncheckedAccount) -> Result<T> {",
      "    let info = account.to_account_info();",
      "    if info.owner != &T::owner() || info.data_is_empty() {",
      "        return Ok(T::default());",
      "    }",
      "    let data = info.try_borrow_data()?;",
      "    T::try_deserialize(&mut &data[..])",
      "}",
      "",
    );
  if (needs.has("has_signed"))
    o.push(
      "/// `who` a-t-il signé la transaction ? Vrai pour tout compte signataire de l'instruction : un compte nommé",
      "/// (dont l'appelant) ou un compte restant (`remaining_accounts`), où se passent les cosignataires.",
      "/// Dans un appel entre programmes, la signature d'un compte de la transaction se transmet (règle de Solana).",
      "fn has_signed(named: &[AccountInfo], remaining: &[AccountInfo], who: &Pubkey) -> bool {",
      "    named.iter().any(|a| a.is_signer && a.key == who) || remaining.iter().any(|a| a.is_signer && a.key == who)",
      "}",
      "",
    );
  if (needs.has("remaining_account"))
    o.push(
      "/// Compte désigné pendant l'exécution (destinataire calculé dans une boucle) : il doit figurer parmi les",
      "/// comptes restants (`remaining_accounts`) de l'instruction, en écriture.",
      "fn remaining_account<'a, 'info>(remaining: &'a [AccountInfo<'info>], key: &Pubkey) -> Result<&'a AccountInfo<'info>> {",
      `    remaining.iter().find(|a| a.key == key).ok_or_else(|| error!(${mod.errName}::MissingAccount))`,
      "}",
      "",
    );
  if (needs.has("concat_text"))
    o.push(
      "/// Textes mis bout à bout ; même plafond de longueur que la machine de référence.",
      "fn concat_text(parts: &[&str]) -> Result<String> {",
      "    let out = parts.concat();",
      `    require!(out.len() <= ${MAX_TEXT_LENGTH}, ${mod.errName}::TextTooLong);`,
      "    Ok(out)",
      "}",
      "",
    );
  if (needs.has("hash_words"))
    o.push(
      "/// Entier non signé sur un mot de 32 octets, poids fort d'abord.",
      "fn be32_uint(n: u128) -> [u8; 32] {",
      "    let mut o = [0u8; 32];",
      "    o[16..].copy_from_slice(&n.to_be_bytes());",
      "    o",
      "}",
      "/// SHA-256 de mots de 32 octets mis bout à bout (même calcul que `hash` du pivot).",
      "fn hash_words(words: &[[u8; 32]]) -> [u8; 32] {",
      "    let parts: Vec<&[u8]> = words.iter().map(|w| w.as_slice()).collect();",
      // anchor-lang 1.x ne réexporte plus `solana_program::hash` : la caisse du SHA-256 (appel système `sol_sha256` sur la chaîne) est une dépendance directe
      "    solana_sha256_hasher::hashv(&parts).to_bytes()",
      "}",
      "",
    );
  if (needs.has("required")) o.push("/// Compte optionnel exigé par la branche exécutée.", `fn required<T>(account: &Option<T>) -> Result<&T> {`, `    account.as_ref().ok_or_else(|| error!(${mod.errName}::MissingAccount))`, "}", "");

  const features = needs.has("init-if-needed") ? `{ version = "${version}", features = ["init-if-needed"] }` : `"${version}"`;
  const spl = needs.has("token");
  const license = m.source.license?.split(" ")[0];
  const cargo = [
    "[package]",
    `name = "${programName.replace(/_/g, "-")}"`,
    'version = "0.1.0"',
    `description = "Porté depuis ${m.source.chain} via le format pivot"`,
    'edition = "2021"',
    ...(license && /^[A-Za-z0-9.\-+]+$/.test(license) && !/inconnue/i.test(m.source.license ?? "") ? [`license = "${license}"`] : []),
    "",
    "[lib]",
    'crate-type = ["cdylib", "lib"]',
    `name = "${programName}"`,
    "",
    "[features]",
    "default = []",
    'cpi = ["no-entrypoint"]',
    "no-entrypoint = []",
    "no-idl = []",
    "no-log-ix-name = []",
    `idl-build = ["anchor-lang/idl-build"${spl ? ', "anchor-spl/idl-build"' : ""}]`,
    "",
    "[dependencies]",
    `anchor-lang = ${features}`,
    ...(spl ? [`anchor-spl = "${version}"`] : []),
    ...(needs.has("hash_words") ? ['solana-sha256-hasher = "3"'] : []),
    "",
  ].join("\n");
  const workspace = ["[workspace]", 'members = ["programs/*"]', 'resolver = "2"', "", "[profile.release]", "overflow-checks = true", 'lto = "fat"', "codegen-units = 1", ""].join("\n");
  const anchorToml = ["[toolchain]", "", "[features]", "resolution = true", "skip-lint = false", "", "[programs.localnet]", `${programName} = "${programId}"`, "", "[provider]", 'cluster = "localnet"', 'wallet = "~/.config/solana/id.json"', ""].join("\n");
  // n'importer d'anchor_spl que ce que le code utilise
  let libSrc = o.join("\n");
  const code = libSrc.replace(/\/\/.*$/gm, "");
  const used = [/\btoken::(transfer|close_account)\(/.test(code) ? "self" : "", ...["CloseAccount", "Mint", "Token", "TokenAccount", "Transfer"].filter((x) => new RegExp(`\\b${x}\\b[ >{]`).test(code))].filter(Boolean);
  libSrc = libSrc.replace(`${TOKEN_IMPORT}\n`, used.length ? `use anchor_spl::token::{${used.join(", ")}};\n` : "");
  const libPath = `programs/${programName}/src/lib.rs`;
  return {
    files: { [libPath]: libSrc, [`programs/${programName}/Cargo.toml`]: cargo, "Cargo.toml": workspace, "Anchor.toml": anchorToml },
    libPath,
    programName,
    entrypoints: reports,
    stats: { entrypoints: reports.length, blocked: reports.filter((r) => !r.ported).length, blockedNames: reports.filter((r) => !r.ported).map((r) => r.name) },
    warnings: [...new Set(warnings)],
  };
}

/** Part des points d'entrée générés sans TODO. */
export function anchorCoverage(out: AnchorOutput): { ported: number; total: number } {
  return { ported: out.entrypoints.filter((e) => e.ported).length, total: out.entrypoints.length };
}
