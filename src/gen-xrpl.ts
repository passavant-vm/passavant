// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → XRPL : un Hook C (compilé en WASM) pour Xahau.
//
// Pourquoi un Hook Xahau : c'est la seule exécution programmable de la famille XRPL
// qui soit en production (état persistant, lecture de la transaction, émission de
// paiements). Sur le XRPL principal, les Smart Escrows (XLS-100) sont encore à l'état
// de brouillon, et les primitives natives (Escrow, Check…) n'expriment que des motifs
// figés. Voir la section « Cible XRPL » du README.
//
// Modèle d'exécution généré :
// - le contrat est un COMPTE qui porte le Hook ; un appel est une transaction `Invoke`
//   (ou `Payment` pour joindre des fonds) envoyée à ce compte ;
// - le point d'entrée est choisi par le HookParameter `EP` (1 octet, index) ; chaque
//   paramètre est un HookParameter dont la clé est son nom ;
// - `caller` = sfAccount de la transaction ; `now` = heure de clôture du ledger parent ;
// - l'état (records, maps, valeurs) vit dans l'état du Hook (clé 32 octets, valeur ≤ 256) ;
// - un struct est une suite d'octets à décalages fixes : variable locale = tampon (toujours une COPIE,
//   jamais une référence vers l'état) ; valeur d'un état `value` ou `map` = ses champs bout à bout dans
//   une entrée (absente = tout à zéro) ; enregistrement = marqueur d'existence puis les mêmes champs ;
// - une entrée d'état lue sert aux instructions suivantes tant que rien ne la périme (voir `Cached`) ;
// - tous les points d'entrée sont dépliés dans la seule fonction `hook`, que le nœud plafonne à
//   65 535 instructions au pire et 65 535 octets : au-delà (estimation, voir HOOK_BUDGET), les plus
//   lourds sont bloqués plutôt que de produire un Hook que le nœud refuserait en entier ;
// - `require`/`revert` → `rollback` (la transaction est rejetée) ; fin normale → `accept`.
//
// Principe « ne jamais deviner » : tout élément opaque ou sans équivalent sûr rend le
// point d'entrée bloquant (`rollback("NotPorted")` en première instruction).
import { hashesC, SHA_COST } from "./hook-hashes.ts";
import { inlineFunctions } from "./inline.ts";
import { stmtExprs, walkExpr, walkStmts, type Asset, type Entrypoint, type Expr, type Party, type PivotModule, type StateVar, type Stmt, type Type } from "./ir.ts";

export interface XrplOptions {
  /** nom de base des fichiers (défaut : nom du module) */
  name?: string;
  /** titre de provenance affiché en en-tête */
  generator?: string;
  /**
   * Jetons fongibles : `"iou"` (défaut) = IOU à trustline, émetteur = adresse du jeton,
   * devise et décimales fixées à l'installation (HookParameters `CUR` et `DEC`) ;
   * `"todo"` = tout transfert fongible devient un TODO bloquant.
   */
  fungible?: "iou" | "todo";
  /** nombre maximal de tours d'une boucle dont la borne ne se lit pas dans sa condition (défaut 32) */
  loopBound?: number;
}

export interface XrplEntrypointReport {
  name: string;
  /** valeur du HookParameter `EP` */
  index: number;
  /** traduit entièrement (aucun TODO) */
  ported: boolean;
  todos: string[];
  /** coût ESTIMÉ dans le Hook compilé : instructions au pire (boucles à leur maximum) et octets */
  estimate: { instructions: number; bytes: number };
}

export interface XrplOutput {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  entrypoints: XrplEntrypointReport[];
  /** points d'entrée générés / bloqués par `NotPorted` (même forme que gen-odra) */
  stats: { entrypoints: number; blocked: number; blockedNames: string[] };
  /** écarts de modèle à lire avant tout déploiement */
  warnings: string[];
}

/** Décalage entre l'époque Ripple (2000-01-01) et l'époque Unix, en secondes. */
const RIPPLE_EPOCH = 946684800;
/** Taille maximale d'une valeur d'état de Hook (HookStateScale = 1). */
const MAX_STATE = 256;
/** Nombre maximal de HookParameters par transaction (dont `EP`). */
const MAX_PARAMS = 16;
/** Taille maximale de la valeur d'un HookParameter : une liste y tient en entier. */
const MAX_PARAM_BYTES = 256;
/** Nombre maximal de cosignatures jointes à un appel (HookParameters S0, S1…). */
const MAX_COSIGNERS = Number(process.env.PIVOT_HOOK_COSIGNERS ?? 8);
/** Étiquette en tête de ce que signe un cosignataire (16 octets). */
export const COSIGN_TAG = "pivot-cosign-v1\0";
/** Valeur de EP qui enregistre la clé publique de l'appelant comme clé de cosignature. */
export const COSIGN_REGISTER_EP = 255;
/** Dépôt joint à cet enregistrement, en drops : il couvre la réserve que l'entrée d'état coûte au compte du Hook. */
export const COSIGN_DEPOSIT = 1_000_000;
/** Indice d'état réservé aux clés de cosignature (les états du module prennent 0, 1, 2…). */
const COSIGN_KEY_INDEX = 254;
/** Part du plafond d'instructions d'un Hook (65 535) qu'un point d'entrée peut passer en SHA-256. */
const MAX_HASH_COST = 40_000;
/**
 * Ce que le nœud refuse à l'installation, sans le dire dans sa réponse (temMALFORMED) : un Hook de
 * plus de 65 535 instructions au pire, boucles comptées à leur maximum et TOUS les points d'entrée
 * additionnés (ils sont dépliés dans la seule fonction `hook`), ou un binaire de plus de 65 535 octets.
 * Le générateur ne compile pas : il ESTIME les deux d'après le C qu'il écrit, avec des coefficients
 * mesurés sur un nœud Xahau (compteur du `guard_checker` et taille du binaire de 42 modules, zig cc -O2)
 * et pris au-dessus du pire cas observé — de 0,19 à 0,42 instruction et de 0,5 à 1,1 octet par
 * caractère de C, hors outils en ligne comptés à part. Seule l'installation sur un nœud tranche.
 */
const HOOK_BUDGET = { instructions: 60_000, bytes: 60_000 };
const COST = { perChar: 0.45, bytesPerChar: 1.25, hook: { instructions: 300, bytes: 1200 }, iouIn: { instructions: 250, bytes: 800 }, payNative: { instructions: 400, bytes: 1100 }, payIou: { instructions: 500, bytes: 1500 } };

class Untranslatable extends Error {}

const C_KEYWORDS_PREFIX = "v_";

function cid(s: string): string {
  return s.replace(/[^A-Za-z0-9_]/g, "_");
}
function local(s: string): string {
  return C_KEYWORDS_PREFIX + cid(s);
}
function oneLine(s: string): string {
  return s.replace(/\s+/g, " ").replace(/\*\//g, "* /").replace(/\/\*/g, "/ *").trim();
}
function cstr(s: string): string {
  return JSON.stringify(s).replace(/[^\x20-\x7e]/g, "?");
}

// ───────────────────────────── types

type Kind = "u" | "i" | "bool" | "addr" | "h256";

function tname(t: Type): string {
  switch (t.k) {
    case "uint":
    case "int":
      return `${t.k}${t.bits}`;
    case "fbytes":
      return `bytes${t.len}`;
    case "array":
      return `${tname(t.of)}[]`;
    case "named":
      return t.name;
    case "opaque":
      return `opaque(${oneLine(t.text)})`;
    default:
      return t.k;
  }
}

interface Layout {
  kind: Kind;
  /** octets sérialisés (état, clés, paramètres) */
  bytes: number;
  /** largeur logique en bits (entiers) */
  bits: number;
}

function layoutOf(m: PivotModule, t: Type | undefined): Layout {
  if (!t) throw new Untranslatable("type inconnu");
  switch (t.k) {
    case "uint": {
      if (t.bits <= 64) return { kind: "u", bytes: t.bits <= 8 ? 1 : t.bits <= 16 ? 2 : t.bits <= 32 ? 4 : 8, bits: t.bits };
      if (t.bits === 128 || t.bits === 256) return { kind: "u", bytes: t.bits / 8, bits: t.bits };
      throw new Untranslatable(`type ${tname(t)} sans représentation dans un Hook`);
    }
    case "int":
      if (t.bits <= 64) return { kind: "i", bytes: t.bits <= 8 ? 1 : t.bits <= 16 ? 2 : t.bits <= 32 ? 4 : 8, bits: t.bits };
      throw new Untranslatable(`type ${tname(t)} : les entiers signés de plus de 64 bits ne sont pas pris en charge`);
    case "bool":
      return { kind: "bool", bytes: 1, bits: 1 };
    case "address":
      return { kind: "addr", bytes: 20, bits: 160 };
    case "bytes32":
      return { kind: "h256", bytes: 32, bits: 256 };
    case "named": {
      const td = m.types.find((x) => x.name === t.name);
      if (td?.kind === "enum") return { kind: "u", bytes: 1, bits: 8 };
      throw new Untranslatable(`struct ${t.name} utilisé là où une valeur simple est attendue (paramètre, clé, champ d'un autre struct, event, comparaison)`);
    }
    default:
      throw new Untranslatable(`type ${tname(t)} sans représentation de taille fixe dans un Hook`);
  }
}

interface RecField {
  name: string;
  off: number;
  lay: Layout;
  type: Type;
}
/** Disposition d'un struct utilisé comme valeur (variable locale, valeur d'un état `value` ou `map`). */
interface StructInfo {
  name: string;
  /** octets des champs mis bout à bout, sans marqueur */
  size: number;
  fields: RecField[];
}

/**
 * Disposition du struct `t` ; `undefined` si `t` n'est pas un struct déclaré. Lève si un champ
 * n'a pas de représentation de taille fixe (les champs sont des valeurs simples : pas de struct imbriqué).
 */
function structInfo(m: PivotModule, t: Type | undefined): StructInfo | undefined {
  if (t?.k !== "named") return undefined;
  const td = m.types.find((x) => x.name === t.name);
  if (td?.kind !== "struct") return undefined;
  const info: StructInfo = { name: td.name, size: 0, fields: [] };
  for (const f of td.fields ?? []) {
    let lay: Layout;
    try {
      lay = layoutOf(m, f.type);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      throw new Untranslatable(`struct ${td.name}, champ ${f.name} : ${e.message}`);
    }
    info.fields.push({ name: f.name, off: info.size, lay, type: f.type });
    info.size += lay.bytes;
  }
  if (!info.size) throw new Untranslatable(`struct ${td.name} sans champ`);
  return info;
}

interface StateInfo {
  st: StateVar;
  index: number;
  /** raison pour laquelle l'état n'est pas représentable (sinon undefined) */
  bad?: string;
  size: number;
  fields: RecField[]; // records
  val?: Layout; // value / map d'une valeur simple
  /** value / map dont la valeur est un struct : l'entrée d'état porte ses champs bout à bout (absente = tout à zéro) */
  struct?: StructInfo;
  key?: Layout; // map
}

function stateInfo(m: PivotModule): Map<string, StateInfo> {
  const out = new Map<string, StateInfo>();
  m.state.forEach((st, index) => {
    const info: StateInfo = { st, index, size: 0, fields: [] };
    try {
      if (index > 255) throw new Untranslatable("plus de 256 variables d'état");
      if (st.layout === "records") {
        const td = st.value.k === "named" ? m.types.find((t) => t.name === (st.value as { name: string }).name) : undefined;
        if (!td || td.kind !== "struct") throw new Untranslatable("valeur de records qui n'est pas un struct");
        let off = 1; // octet 0 : marqueur 0x01 (un enregistrement n'est jamais vide)
        for (const f of td.fields ?? []) {
          const lay = layoutOf(m, f.type);
          info.fields.push({ name: f.name, off, lay, type: f.type });
          off += lay.bytes;
        }
        info.size = off;
      } else {
        info.struct = structInfo(m, st.value);
        if (info.struct) {
          info.fields = info.struct.fields;
          info.size = info.struct.size;
        } else {
          info.val = layoutOf(m, st.value);
          info.size = info.val.bytes;
        }
        if (st.layout === "map") info.key = layoutOf(m, st.key);
      }
      if (info.size > MAX_STATE) throw new Untranslatable(`${info.size} octets : dépasse la valeur d'état maximale d'un Hook (${MAX_STATE} octets)`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      info.bad = e.message;
    }
    out.set(st.name, info);
  });
  return out;
}

// ───────────────────────────── contexte

interface Val {
  /** expression C : entier 64 bits, booléen (int) ou pointeur `const uint8_t*` */
  c: string;
  t?: Type;
}

interface Ctx {
  m: PivotModule;
  opts: XrplOptions;
  ep: Entrypoint;
  states: Map<string, StateInfo>;
  errs: Errors;
  badConsts: Map<string, string>;
  scope: Map<string, Type | undefined>;
  failed: Set<string>;
  /** instructions à exécuter avant l'instruction en cours (temporaires) */
  pre: string[];
  tmp: number;
  todos: string[];
  uses: Set<"iou" | "emit" | "event" | "cosign" | "sha">;
  emits: number;
  /** compteurs communs à tout le module (numéros de garde des boucles) */
  gen: { guard: number; bounds: number[] };
  /** produit des bornes des boucles englobantes */
  mul: number;
  /** instructions de SHA-256 au pire dans ce point d'entrée */
  cost: number;
  /** ce point d'entrée lit des cosignatures */
  cosigned: boolean;
  /** octets bruts de chaque paramètre, dans l'ordre : ce que couvre une cosignature */
  raw: { ptr: string; len: string }[];
  /** clés de stockage déjà calculées et entrées d'état déjà lues, réutilisables tant que rien ne les périme */
  keys: Map<string, Cached>;
  loads: Map<string, Cached>;
  /** taille du C écrit pour ce point d'entrée, en caractères : telle quelle, et boucles comptées à leur maximum */
  chars: number;
  weight: number;
  /** outils en ligne appelés (paiements émis, jeton reçu) : leur coût ne se lit pas dans la longueur de l'appel */
  tools: { instructions: number; bytes: number };
}

function useTool(ctx: Ctx, tool: { instructions: number; bytes: number }): void {
  ctx.tools.instructions += tool.instructions * ctx.mul;
  ctx.tools.bytes += tool.bytes;
}

/** Compte des lignes de C dans la taille du point d'entrée ; `mul` : nombre de passages au pire. */
function weigh(ctx: Ctx, lines: string[], mul = ctx.mul): void {
  let n = 0;
  for (const l of lines) n += l.replace(/\/\*.*?\*\//g, "").trim().length;
  ctx.chars += n;
  ctx.weight += n * mul;
}

/**
 * Une clé de stockage calculée ou une entrée d'état lue, gardée pour les instructions suivantes
 * (relire une entrée coûte un hachage et un appel : sans cela un programme à structs dépasse vite
 * le plafond d'instructions d'un Hook). Périmée dès qu'une variable ou un état dont sa clé dépend
 * change, dès qu'on écrit ailleurs dans le même état, et à chaque sortie de bloc.
 */
interface Cached {
  buf: string;
  /** tampon de la clé de stockage (entrées lues) */
  k?: string;
  state: string;
  vars: Set<string>;
  states: Set<string>;
}

function cached(buf: string, state: string, key: Expr | undefined, k?: string): Cached {
  const c: Cached = { buf, k, state, vars: new Set(), states: new Set() };
  if (key)
    walkExpr(key, (x) => {
      if (x.k === "var") c.vars.add(x.name);
      else if (x.k === "record" || x.k === "exists" || x.k === "mapGet" || x.k === "stateVal") c.states.add(x.state);
    });
  return c;
}

/** Une variable locale change : ce qui en dépend est périmé. */
function touchVar(ctx: Ctx, name: string): void {
  for (const map of [ctx.keys, ctx.loads]) for (const [id, c] of map) if (c.vars.has(name)) map.delete(id);
}

/** L'état `state` vient d'être écrit ; `keep` : le tampon par lequel on a écrit, qui reste exact. */
function touchState(ctx: Ctx, state: string, keep?: string): void {
  for (const [id, c] of ctx.loads) if ((c.state === state && c.buf !== keep) || c.states.has(state)) ctx.loads.delete(id);
  for (const [id, c] of ctx.keys) if (c.states.has(state)) ctx.keys.delete(id);
}

/** Disposition des éléments d'une liste reçue en paramètre, et sa capacité. */
function listOf(m: PivotModule, t: Type | undefined): { lay: Layout; cap: number; of: Type } | undefined {
  if (t?.k !== "array") return undefined;
  const lay = layoutOf(m, t.of);
  return { lay, cap: Math.floor(MAX_PARAM_BYTES / lay.bytes), of: t.of };
}

class Errors {
  list: { name: string; code: number; message?: string }[] = [];
  constructor(m: PivotModule) {
    m.errors.forEach((e, i) => this.list.push({ name: e.name, code: e.code ?? i + 1, message: e.message }));
  }
  /** Erreur propre au générateur (codes négatifs), déclarée à la demande. */
  internal(name: string, message: string): string {
    if (!this.list.some((e) => e.name === name)) this.list.push({ name, code: -(this.list.filter((e) => e.code < 0).length + 1), message });
    return `E_${cid(name)}`;
  }
  user(name: string): string {
    if (!this.list.some((e) => e.name === name)) throw new Untranslatable(`erreur inconnue « ${name} »`);
    return `E_${cid(name)}`;
  }
}

const INTERNAL: Record<string, string> = {
  NotPorted: "point d'entrée non porté (TODO)",
  ArithmeticOverflow: "dépassement arithmétique (les entiers sont calculés sur 64 bits)",
  DivisionByZero: "division par zéro",
  BadParameter: "HookParameter absent ou de mauvaise taille",
  NoEntrypoint: "HookParameter EP absent",
  UnknownEntrypoint: "valeur de EP inconnue",
  UnsupportedTransaction: "seules les transactions Invoke et Payment sont acceptées",
  PartialPayment: "paiement partiel refusé (tfPartialPayment)",
  NotPayable: "ce point d'entrée n'accepte pas ce paiement",
  IncorrectNativeAmount: "montant natif joint différent du montant attendu",
  IncorrectTokenAmount: "jeton joint différent du jeton ou du montant attendu",
  UnclaimedTokens: "jetons joints sans transfert correspondant",
  TransferFromThirdParty: "un Hook ne peut pas prélever un compte qui n'a pas signé la transaction",
  RecordMissing: "enregistrement absent",
  StateWriteFailed: "écriture de l'état refusée (réserve du compte, taille…)",
  AlreadyExists: "l'enregistrement existe déjà",
  ConfigMissing: "HookParameters d'installation CUR / DEC absents ou invalides",
  DestinationMissing: "compte destinataire inexistant ou sans trustline",
  AmountTooLarge: "montant non représentable exactement",
  EmitFailed: "émission du paiement refusée",
  IndexOutOfRange: "indice hors de la liste",
  BadCosignature: "cosignature jointe invalide (S0, S1… : compte sur 20 octets puis signature), ou clé du cosignataire non enregistrée",
  BadKeyRegistration: "enregistrement d'une clé de cosignataire : paiement natif du dépôt attendu, transaction signée par une seule clé",
};

function ierr(ctx: Ctx, name: keyof typeof INTERNAL): string {
  return ctx.errs.internal(name, INTERNAL[name]);
}

function tmp(ctx: Ctx, base: string): string {
  return `_${base}${ctx.tmp++}`;
}

// ───────────────────────────── inférence de types

function typeOf(ctx: Ctx, e: Expr): Type | undefined {
  const m = ctx.m;
  switch (e.k) {
    case "lit":
      return e.type;
    case "var":
      return ctx.scope.get(e.name);
    case "const":
      return m.consts.find((c) => c.name === e.name)?.type;
    case "caller":
    case "self":
    case "keyAddr":
      return { k: "address" };
    case "now":
      return { k: "uint", bits: 64 };
    case "value":
      return { k: "uint", bits: 64 };
    case "record":
    case "stateVal":
    case "mapGet":
      return m.state.find((s) => s.name === e.state)?.value;
    case "exists":
      return { k: "bool" };
    case "field": {
      const t = typeOf(ctx, e.of);
      if (t?.k !== "named") return undefined;
      return m.types.find((x) => x.name === t.name)?.fields?.find((f) => f.name === e.name)?.type;
    }
    case "key":
      return { k: "bytes32" };
    case "bin": {
      if (["==", "!=", "<", "<=", ">", ">=", "&&", "||"].includes(e.op)) return { k: "bool" };
      const l = typeOf(ctx, e.l);
      const r = typeOf(ctx, e.r);
      if (e.l.k === "lit") return r ?? l;
      if (e.r.k === "lit") return l ?? r;
      if (l && r && l.k === r.k && (l.k === "uint" || l.k === "int")) return l.bits >= (r as { bits: number }).bits ? l : r;
      return l ?? r;
    }
    case "un":
      return typeOf(ctx, e.e);
    case "cast":
      return e.to;
    case "cond":
      return typeOf(ctx, e.t.k === "lit" ? e.f : e.t);
    case "call":
      if (e.fn === "min" || e.fn === "max") return typeOf(ctx, e.args[0].k === "lit" ? e.args[1] : e.args[0]);
      if (e.fn === "len") return { k: "uint", bits: 64 };
      if (e.fn === "hash") return { k: "bytes32" };
      return undefined;
    case "signed":
      return { k: "bool" };
    case "index": {
      const t = typeOf(ctx, e.of);
      return t?.k === "array" ? t.of : undefined;
    }
    case "struct":
      return { k: "named", name: e.name };
    default:
      return undefined;
  }
}

// ───────────────────────────── sérialisation

/** Écrit la valeur `c` (de disposition `lay`) à l'adresse `dst`. */
function wr(lay: Layout, dst: string, c: string): string {
  switch (lay.kind) {
    case "addr":
      return `CP20(${dst}, ${c});`;
    case "h256":
      return `CP32(${dst}, ${c});`;
    case "bool":
      return `WR8(${dst}, (${c}) ? 1 : 0);`;
    default:
      if (lay.bytes === 16) return `ZERO8(${dst}); WR64((${dst}) + 8, ${c});`;
      if (lay.bytes === 32) return `ZERO8(${dst}); ZERO8((${dst}) + 8); ZERO8((${dst}) + 16); WR64((${dst}) + 24, ${c});`;
      return `WR${lay.bytes * 8}(${dst}, (uint64_t)(${c}));`;
  }
}

/** Lit une valeur de disposition `lay` à l'adresse `src` (écrite par `wr`). */
function rd(lay: Layout, src: string): string {
  switch (lay.kind) {
    case "addr":
    case "h256":
      return `(${src})`;
    case "bool":
      return `(RD8(${src}) != 0)`;
    case "i":
      return lay.bytes === 8 ? `((int64_t)RD64(${src}))` : `((int64_t)(int${lay.bytes * 8}_t)RD${lay.bytes * 8}(${src}))`;
    default:
      if (lay.bytes > 8) return `RD64((${src}) + ${lay.bytes - 8})`;
      return `RD${lay.bytes * 8}(${src})`;
  }
}

function zeroLines(dst: string, bytes: number): string {
  const out: string[] = [];
  let o = 0;
  for (; o + 8 <= bytes; o += 8) out.push(`ZERO8((${dst}) + ${o});`);
  for (; o < bytes; o++) out.push(`(${dst})[${o}] = 0;`);
  return out.join(" ");
}

/** Copie `bytes` octets de `src` vers `dst`, sans boucle ni appel (les deux zones sont distinctes ou identiques). */
function cpLines(dst: string, src: string, bytes: number): string {
  const out: string[] = [];
  let o = 0;
  for (; o + 8 <= bytes; o += 8) out.push(`*(uint64_t*)((${dst}) + ${o}) = *(const uint64_t*)((${src}) + ${o});`);
  for (; o < bytes; o++) out.push(`(${dst})[${o}] = (${src})[${o}];`);
  return out.join(" ");
}

function ctype(lay: Layout): string {
  return lay.kind === "i" ? "int64_t" : lay.kind === "bool" ? "int" : "uint64_t";
}

function umax(bits: number): string {
  return bits >= 64 ? "0xFFFFFFFFFFFFFFFFULL" : `0x${((1n << BigInt(bits)) - 1n).toString(16).toUpperCase()}ULL`;
}

/** Vérifie qu'un entier calculé sur 64 bits tient dans la largeur déclarée. */
function fit(ctx: Ctx, c: string, lay: Layout, err?: string): string {
  const e = err ?? ierr(ctx, "ArithmeticOverflow");
  if (lay.kind === "u" && lay.bits < 64) return `_ufit(${c}, ${umax(lay.bits)}, ${e})`;
  if (lay.kind === "i" && lay.bits < 64) return `_sfit(${c}, ${-(1n << BigInt(lay.bits - 1))}LL, ${(1n << BigInt(lay.bits - 1)) - 1n}LL, ${e})`;
  return c;
}

// ───────────────────────────── expressions

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>): string {
  const t = e.type;
  switch (t.k) {
    case "bool":
      return e.value === "true" ? "1" : "0";
    case "uint": {
      if (!/^\d+$/.test(e.value)) throw new Untranslatable(`littéral entier « ${e.value} »`);
      if (BigInt(e.value) > 0xffffffffffffffffn) throw new Untranslatable(`littéral ${e.value} : dépasse 64 bits`);
      return `${e.value}ULL`;
    }
    case "int": {
      if (!/^-?\d+$/.test(e.value)) throw new Untranslatable(`littéral entier « ${e.value} »`);
      const v = BigInt(e.value);
      if (v > 0x7fffffffffffffffn || v <= -0x8000000000000000n) throw new Untranslatable(`littéral ${e.value} : dépasse 64 bits`);
      return `${e.value}LL`;
    }
    case "named": {
      const td = ctx.m.types.find((x) => x.name === t.name);
      const i = td?.variants?.indexOf(e.value) ?? -1;
      if (td?.kind !== "enum" || i < 0) throw new Untranslatable(`littéral ${t.name}.${e.value}`);
      return `${i}ULL /* ${t.name}.${e.value} */`;
    }
    case "address":
    case "bytes32": {
      const n = t.k === "address" ? 20 : 32;
      const hex = e.value.replace(/^0x/, "");
      if (e.value === "0") return `((const uint8_t[${n}]){0})`; // adresse / clé nulle
      if (/^0x/.test(e.value) && hex.length === n * 2 && /^[0-9a-fA-F]+$/.test(hex)) return `((const uint8_t[${n}]){${hex.match(/../g)!.map((b) => `0x${b}`).join(",")}})`;
      if (t.k === "bytes32" && !/^0x/.test(e.value) && Buffer.byteLength(e.value) <= 32) return `((const uint8_t[32]){${[...Buffer.from(e.value)].join(",")}})`;
      throw new Untranslatable(`littéral ${t.k} « ${e.value} » (attendu : ${n} octets en hexadécimal ; une adresse classique r… doit être décodée à la main)`);
    }
    default:
      throw new Untranslatable(`littéral de type ${tname(t)}`);
  }
}

function useState(ctx: Ctx, name: string, layout?: StateVar["layout"]): StateInfo {
  const s = ctx.states.get(name);
  if (!s) throw new Untranslatable(`état inconnu « ${name} »`);
  if (s.bad) throw new Untranslatable(`état « ${name} » non représentable : ${s.bad}`);
  if (layout && s.st.layout !== layout) throw new Untranslatable(`« ${name} » n'est pas un état ${layout}`);
  return s;
}

/** Calcule la clé de stockage (32 octets) d'un état et renvoie le nom du tampon. */
function storageKey(ctx: Ctx, s: StateInfo, key?: Expr): string {
  if (s.st.layout === "value") return `SK_${cid(s.st.name)}`;
  const id = `${s.st.name}|${JSON.stringify(key)}`;
  const hit = ctx.keys.get(id);
  if (hit) return hit.buf;
  const k = tmp(ctx, "k");
  const kv = ex(ctx, key!, s.st.layout === "records" ? { k: "bytes32" } : s.st.key);
  ctx.pre.push(`uint8_t ${k}[32];`);
  if (s.st.layout === "records") ctx.pre.push(`_skey(${k}, ${s.index}, ${kv.c});`);
  else {
    const b = tmp(ctx, "b");
    ctx.pre.push(`uint8_t ${b}[${1 + s.key!.bytes}]; ${b}[0] = ${s.index}; ${wr(s.key!, `${b} + 1`, kv.c)}`, `_hash(${k}, ${b}, ${1 + s.key!.bytes});`);
  }
  ctx.keys.set(id, cached(k, s.st.name, key));
  return k;
}

/** Charge un enregistrement existant (rollback s'il est absent) ; renvoie [tampon, clé]. */
function loadRecord(ctx: Ctx, state: string, key: Expr): [string, string, StateInfo] {
  const s = useState(ctx, state, "records");
  const id = `${state}|${JSON.stringify(key)}`;
  const hit = ctx.loads.get(id);
  if (hit) return [hit.buf, hit.k!, s];
  const k = storageKey(ctx, s, key);
  const r = tmp(ctx, "r");
  ctx.pre.push(`uint8_t ${r}[${s.size}];`, `if (state((uint32_t)${r}, ${s.size}, (uint32_t)${k}, 32) != ${s.size}) ROLLBACK(${ierr(ctx, "RecordMissing")});`);
  ctx.loads.set(id, cached(r, state, key, k));
  return [r, k, s];
}

/** Charge une valeur `value` ou `map` (zéro si absente) ; renvoie [tampon, clé]. */
function loadValue(ctx: Ctx, state: string, key?: Expr): [string, string, StateInfo] {
  const s = useState(ctx, state);
  if (s.st.layout === "records") throw new Untranslatable(`« ${state} » est un état records`);
  const id = `${state}|${JSON.stringify(key ?? null)}`;
  const hit = ctx.loads.get(id);
  if (hit) return [hit.buf, hit.k!, s];
  const k = storageKey(ctx, s, key);
  const v = tmp(ctx, "v");
  ctx.pre.push(`uint8_t ${v}[${s.size}]; ${zeroLines(v, s.size)}`, `state((uint32_t)${v}, ${s.size}, (uint32_t)${k}, 32);`);
  ctx.loads.set(id, cached(v, state, key, k));
  return [v, k, s];
}

function isInt(t?: Type): t is { k: "uint" | "int"; bits: number } {
  return t?.k === "uint" || t?.k === "int";
}

/** Traduit une expression ; `want` aide à typer les littéraux. */
function ex(ctx: Ctx, e: Expr, want?: Type): Val {
  switch (e.k) {
    case "lit": {
      // un littéral entier prend le type attendu (ex. `1` dans `count + 1`)
      if (e.type.k === "uint" && want?.k === "int") return { c: lit(ctx, { ...e, type: want }), t: want };
      if (e.type.k === "uint" && want?.k === "uint" && want.bits < 64 && /^\d+$/.test(e.value) && BigInt(e.value) >= 1n << BigInt(want.bits)) throw new Untranslatable(`littéral ${e.value} : dépasse ${tname(want)}`);
      return { c: lit(ctx, e), t: e.type.k === "uint" && isInt(want) ? want : e.type };
    }
    case "var":
      if (ctx.failed.has(e.name)) throw new Untranslatable(`\`${e.name}\` dépend d'une instruction non traduite`);
      if (!ctx.scope.has(e.name)) throw new Untranslatable(`variable inconnue « ${e.name} »`);
      return { c: local(e.name), t: ctx.scope.get(e.name) };
    case "const": {
      const bad = ctx.badConsts.get(e.name);
      if (bad !== undefined) throw new Untranslatable(`constante ${e.name} non traduite (${bad})`);
      return { c: `C_${cid(e.name)}`, t: typeOf(ctx, e) };
    }
    case "caller":
      return { c: "g_caller", t: { k: "address" } };
    case "self":
      return { c: "g_self", t: { k: "address" } };
    case "now":
      return { c: `((uint64_t)(ledger_last_time() + ${RIPPLE_EPOCH}LL))`, t: { k: "uint", bits: 64 } };
    case "value":
      return { c: "g_value", t: { k: "uint", bits: 64 } };
    case "exists": {
      const s = useState(ctx, e.state, "records");
      const k = storageKey(ctx, s, e.key);
      const r = tmp(ctx, "r");
      ctx.pre.push(`uint8_t ${r}[${s.size}];`);
      return { c: `(state((uint32_t)${r}, ${s.size}, (uint32_t)${k}, 32) == ${s.size})`, t: { k: "bool" } };
    }
    case "field": {
      if (e.of.k !== "record") {
        // champ d'une valeur struct : variable locale, valeur d'un état `value` ou `map`, struct construit
        if (e.of.k === "var" && ctx.failed.has(e.of.name)) throw new Untranslatable(`\`${e.of.name}\` dépend d'une instruction non traduite`);
        const bt = typeOf(ctx, e.of);
        const si = structInfo(ctx.m, bt);
        if (!si) throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur ${bt ? tname(bt) : "de type inconnu"} (ni enregistrement ni struct déclaré)`);
        const f = si.fields.find((x) => x.name === e.name);
        if (!f) throw new Untranslatable(`champ inconnu « ${e.name} » dans le struct ${si.name}`);
        const base = structPtr(ctx, e.of, si);
        if (f.lay.kind === "u" || f.lay.kind === "i" || f.lay.kind === "bool") {
          const v = tmp(ctx, "f");
          ctx.pre.push(`${ctype(f.lay)} ${v} = ${rd(f.lay, `${base} + ${f.off}`)};`);
          return { c: v, t: f.type };
        }
        // adresse / bytes32 : copie aussi, la variable d'origine peut être réécrite avant l'usage
        const v = tmp(ctx, "f");
        ctx.pre.push(`uint8_t ${v}[${f.lay.bytes}]; CP${f.lay.bytes}(${v}, ${base} + ${f.off});`);
        return { c: v, t: f.type };
      }
      const [r, , s] = loadRecord(ctx, e.of.state, e.of.key);
      const f = s.fields.find((x) => x.name === e.name);
      if (!f) throw new Untranslatable(`champ inconnu « ${e.name} »`);
      if (f.lay.kind === "u" || f.lay.kind === "i" || f.lay.kind === "bool") {
        // copie dans une variable : le tampon peut être réécrit par l'instruction
        const v = tmp(ctx, "f");
        ctx.pre.push(`${ctype(f.lay)} ${v} = ${rd(f.lay, `${r} + ${f.off}`)};`);
        return { c: v, t: f.type };
      }
      return { c: `(${r} + ${f.off})`, t: f.type };
    }
    case "mapGet":
    case "stateVal": {
      const [v, , s] = loadValue(ctx, e.state, e.k === "mapGet" ? e.key : undefined);
      if (s.st.layout !== (e.k === "mapGet" ? "map" : "value")) throw new Untranslatable(`accès ${e.k} sur l'état ${s.st.layout} « ${e.state} »`);
      if (s.struct) return { c: v, t: s.st.value }; // le struct entier : pointeur sur ses champs
      return { c: rd(s.val!, v), t: s.st.value };
    }
    case "record": {
      // l'enregistrement entier, comme valeur struct : ses champs suivent le marqueur
      const [r, , s] = loadRecord(ctx, e.state, e.key);
      return { c: `(${r} + 1)`, t: s.st.value };
    }
    case "key": {
      const kf = ctx.m.keyFns.find((x) => x.name === e.fn);
      if (!kf) throw new Untranslatable(`fonction de clé inconnue « ${e.fn} »`);
      keyFnLayouts(ctx.m, kf.name); // lève si un paramètre n'est pas représentable
      const k = tmp(ctx, "k");
      const args = e.args.map((a, i) => coerce(ctx, a, kf.params[i].type));
      ctx.pre.push(`uint8_t ${k}[32];`, `key_${cid(kf.name)}(${[k, ...args].join(", ")});`);
      return { c: k, t: { k: "bytes32" } };
    }
    case "keyAddr":
      // comme sur EVM : les 20 derniers octets de la clé (compte que personne ne contrôle)
      return { c: `(${ex(ctx, e.key, { k: "bytes32" }).c} + 12)`, t: { k: "address" } };
    case "bin":
      return bin(ctx, e, want);
    case "un": {
      const v = ex(ctx, e.e, want);
      if (e.op === "!") {
        if (v.t?.k !== "bool") throw new Untranslatable("négation logique d'une valeur non booléenne");
        return { c: `(!${v.c})`, t: v.t };
      }
      if (e.op === "-" && v.t?.k === "int") return { c: fit(ctx, `_ssub(0, ${v.c}, ${ierr(ctx, "ArithmeticOverflow")})`, layoutOf(ctx.m, v.t)), t: v.t };
      throw new Untranslatable(`opérateur unaire ${e.op} sur ${v.t ? tname(v.t) : "un type inconnu"}`);
    }
    case "cast":
      return cast(ctx, e.e, e.to);
    case "cond": {
      const c = ex(ctx, e.c, { k: "bool" });
      const tt = typeOf(ctx, e) ?? want;
      const t = ex(ctx, e.t, tt);
      const f = ex(ctx, e.f, tt);
      if (structInfo(ctx.m, tt)) {
        if (t.t?.k !== "named" || f.t?.k !== "named" || t.t.name !== f.t.name) throw new Untranslatable("condition ternaire entre deux structs différents");
        const p = tmp(ctx, "s");
        ctx.pre.push(`const uint8_t* ${p} = ${c.c} ? ${t.c} : ${f.c};`);
        return { c: p, t: t.t };
      }
      return { c: `(${c.c} ? ${t.c} : ${f.c})`, t: tt };
    }
    case "call": {
      if (e.fn === "min" || e.fn === "max") {
        const tt = typeOf(ctx, e) ?? want;
        if (!isInt(tt)) throw new Untranslatable(`${e.fn} sur un type non entier`);
        const a = tmp(ctx, "a");
        const b = tmp(ctx, "a");
        const ct = tt.k === "int" ? "int64_t" : "uint64_t";
        ctx.pre.push(`${ct} ${a} = ${coerce(ctx, e.args[0], tt)};`, `${ct} ${b} = ${coerce(ctx, e.args[1], tt)};`);
        return { c: `((${a} ${e.fn === "min" ? "<" : ">"} ${b}) ? ${a} : ${b})`, t: tt };
      }
      if (e.fn === "len") {
        const a = e.args[0];
        if (a.k !== "var" || !listOf(ctx.m, ctx.scope.get(a.name))) throw new Untranslatable("len : seulement sur une liste reçue en paramètre");
        if (ctx.failed.has(a.name)) throw new Untranslatable(`\`${a.name}\` dépend d'une instruction non traduite`);
        return { c: `${local(a.name)}_len`, t: { k: "uint", bits: 64 } };
      }
      if (e.fn === "hash") {
        // SHA-256 des arguments, chacun sur un mot de 32 octets (comme la machine de référence)
        const n = e.args.length;
        if (!n || n > 32) throw new Untranslatable("hash : de 1 à 32 arguments");
        const buf = tmp(ctx, "h");
        const out = tmp(ctx, "o");
        const len = n * 32;
        const nb = Math.floor((len + 72) / 64);
        const lines = [`uint8_t ${buf}[${nb * 64}]; uint8_t ${out}[32];`];
        e.args.forEach((a, i) => {
          const t = typeOf(ctx, a);
          const lay = layoutOf(ctx.m, t);
          const v = coerce(ctx, a, t);
          const at = `${buf} + ${i * 32}`;
          if (lay.kind === "h256") lines.push(`CP32(${at}, ${v});`);
          else if (lay.kind === "u" || lay.kind === "bool") lines.push(`ZERO8(${at}); ZERO8((${at}) + 8); ZERO8((${at}) + 16); WR64((${at}) + 24, (uint64_t)(${v}));`);
          else throw new Untranslatable("hash : arguments entiers non signés, booléens ou bytes32 seulement");
        });
        // remplissage SHA-256 écrit ici (longueur connue) : la fonction n'a alors aucun test
        const pad: string[] = [];
        for (let o = len; o < nb * 64; o += 8) pad.push(`ZERO8(${buf} + ${o});`);
        lines.push(`${pad.join(" ")} ${buf}[${len}] = 0x80; WR32(${buf} + ${nb * 64 - 4}, ${len * 8});`);
        // le nœud plafonne un Hook à 65 535 instructions au pire, boucles comptées à leur maximum
        ctx.cost += nb * SHA_COST * ctx.mul;
        if (ctx.cost > MAX_HASH_COST) throw new Untranslatable(`hash : ${Math.round(ctx.cost / 1000)} milliers d'instructions de SHA-256 au pire dans ce point d'entrée, au-delà du plafond d'un Hook (65 535, boucles comptées à leur maximum) — une preuve de Merkle en SHA-256 n'y tient pas`);
        ctx.uses.add("sha");
        const gid = ctx.gen.guard + 1;
        ctx.gen.guard += 4;
        lines.push(`_sha256(${out}, ${buf}, ${nb}, ${gid}, ${ctx.mul});`);
        ctx.pre.push(...lines);
        return { c: out, t: { k: "bytes32" } };
      }
      if (e.fn === "balance") throw new Untranslatable("lecture d'un solde (balance) : à écrire à la main avec les slots du Hook (compte ou trustline)");
      if (e.fn === "decimals") throw new Untranslatable("decimals : un IOU XRPL n'a pas de décimales fixes (montant flottant)");
      throw new Untranslatable(`fonction ${e.fn} (pas de types de taille variable dans un Hook)`);
    }
    case "index": {
      const list = e.of.k === "var" ? listOf(ctx.m, ctx.scope.get(e.of.name)) : undefined;
      if (e.of.k !== "var" || !list) throw new Untranslatable("indexation : seulement dans une liste reçue en paramètre");
      if (ctx.failed.has(e.of.name)) throw new Untranslatable(`\`${e.of.name}\` dépend d'une instruction non traduite`);
      const i = tmp(ctx, "i");
      const base = local(e.of.name);
      ctx.pre.push(`uint64_t ${i} = ${coerce(ctx, e.index, { k: "uint", bits: 64 })};`, `if (${i} >= ${base}_len) ROLLBACK(${ierr(ctx, "IndexOutOfRange")});`);
      const at = `(${base} + ${i} * ${list.lay.bytes})`;
      // entiers de 128 / 256 bits : seuls les 64 bits de poids faible peuvent être non nuls
      if (list.lay.kind === "u") for (let o = 0; o + 8 < list.lay.bytes; o += 8) ctx.pre.push(`if (RD64(${at} + ${o}) != 0) ROLLBACK(${ierr(ctx, "BadParameter")});`);
      if (list.lay.kind === "bool") ctx.pre.push(`if (${at}[0] > 1) ROLLBACK(${ierr(ctx, "BadParameter")});`);
      return { c: rd(list.lay, at), t: list.of };
    }
    case "signed": {
      const who = ex(ctx, e.who, { k: "address" });
      if (who.t?.k !== "address") throw new Untranslatable("signataire qui n'est pas une adresse");
      ctx.cosigned = true;
      ctx.uses.add("cosign");
      const w = tmp(ctx, "w");
      ctx.pre.push(`const uint8_t* ${w} = ${who.c};`);
      return { c: `_signed(${w})`, t: { k: "bool" } };
    }
    case "struct": {
      // struct construit : un tampon temporaire, champs absents à zéro (comme la machine de référence)
      const si = structInfo(ctx.m, { k: "named", name: e.name });
      if (!si) throw new Untranslatable(`struct inconnu « ${e.name} »`);
      const vals = new Map<string, string>();
      for (const x of e.fields) {
        const f = si.fields.find((y) => y.name === x.name);
        if (!f) throw new Untranslatable(`champ inconnu « ${x.name} » dans le struct ${si.name}`);
        const v = coerce(ctx, x.value, f.type);
        if (f.lay.kind === "addr" || f.lay.kind === "h256") vals.set(f.name, v);
        else {
          const n = tmp(ctx, "n");
          ctx.pre.push(`${ctype(f.lay)} ${n} = ${v};`);
          vals.set(f.name, n);
        }
      }
      const b = tmp(ctx, "s");
      ctx.pre.push(`uint8_t ${b}[${si.size}];`, ...si.fields.map((f) => (vals.has(f.name) ? wr(f.lay, `${b} + ${f.off}`, vals.get(f.name)!) : zeroLines(`${b} + ${f.off}`, f.lay.bytes))));
      return { c: b, t: { k: "named", name: si.name } };
    }
    case "xcall":
      throw new Untranslatable("appel à un autre programme");
    case "icall":
      throw new Untranslatable(`sous-programme ${e.fn} : non dépliable ici (plusieurs \`return\`, liste passée autrement que par une variable, ou appel dans une condition de boucle)`);
    case "opaque":
      throw new Untranslatable(`[${e.lang}] ${oneLine(e.text)}${e.reason ? ` (${oneLine(e.reason)})` : ""}`);
  }
}

function bin(ctx: Ctx, e: Extract<Expr, { k: "bin" }>, want?: Type): Val {
  const B: Type = { k: "bool" };
  if (e.op === "&&" || e.op === "||") {
    const l = ex(ctx, e.l, B);
    const r = ex(ctx, e.r, B);
    if (l.t?.k !== "bool" || r.t?.k !== "bool") throw new Untranslatable(`opérateur ${e.op} sur des valeurs non booléennes`);
    return { c: `(${l.c} ${e.op} ${r.c})`, t: B };
  }
  const lt0 = typeOf(ctx, e.l);
  const rt0 = typeOf(ctx, e.r);
  // un littéral prend le type de l'autre opérande
  const hint = e.l.k === "lit" ? rt0 : e.r.k === "lit" ? lt0 : undefined;
  const l = ex(ctx, e.l, e.l.k === "lit" ? (hint ?? want) : undefined);
  const r = ex(ctx, e.r, e.r.k === "lit" ? (hint ?? want) : undefined);
  const lt = l.t;
  const rt = r.t;
  if (!lt || !rt) throw new Untranslatable(`opérateur ${e.op} : type d'un opérande inconnu`);
  const cmp = ["==", "!=", "<", "<=", ">", ">="].includes(e.op);
  if (lt.k === "address" || lt.k === "bytes32") {
    if (rt.k !== lt.k || (e.op !== "==" && e.op !== "!=")) throw new Untranslatable(`opérateur ${e.op} entre ${tname(lt)} et ${tname(rt)}`);
    return { c: `${e.op === "!=" ? "!" : ""}EQ${lt.k === "address" ? 20 : 32}(${l.c}, ${r.c})`, t: B };
  }
  if (lt.k === "bool" && rt.k === "bool" && (e.op === "==" || e.op === "!=")) return { c: `((${l.c} != 0) ${e.op} (${r.c} != 0))`, t: B };
  const ll = layoutOf(ctx.m, lt);
  const rl = layoutOf(ctx.m, rt);
  if ((ll.kind !== "u" && ll.kind !== "i") || ll.kind !== rl.kind) throw new Untranslatable(`opérateur ${e.op} entre ${tname(lt)} et ${tname(rt)}`);
  if (cmp) return { c: `(${l.c} ${e.op} ${r.c})`, t: B };
  const res = ll.bits >= rl.bits ? lt : rt;
  const lay = ll.bits >= rl.bits ? ll : rl;
  const s = ll.kind === "i" ? "s" : "u";
  const ovf = ierr(ctx, "ArithmeticOverflow");
  switch (e.op) {
    case "+":
      return { c: fit(ctx, `_${s}add(${l.c}, ${r.c}, ${ovf})`, lay), t: res };
    case "-":
      return { c: fit(ctx, `_${s}sub(${l.c}, ${r.c}, ${ovf})`, lay), t: res };
    case "*":
      return { c: fit(ctx, `_${s}mul(${l.c}, ${r.c}, ${ovf})`, lay), t: res };
    case "/":
      return { c: fit(ctx, `_${s}div(${l.c}, ${r.c}, ${ierr(ctx, "DivisionByZero")})`, lay), t: res };
    case "%":
      return { c: `_${s}mod(${l.c}, ${r.c}, ${ierr(ctx, "DivisionByZero")})`, t: res };
    case "&":
    case "|":
    case "^":
      if (s === "u") return { c: `(${l.c} ${e.op} ${r.c})`, t: res };
  }
  throw new Untranslatable(`opérateur ${e.op} sur ${tname(res)} (sémantique dépendante de la largeur : à porter à la main)`);
}

/** Conversion explicite, avec la sémantique EVM (troncature / réinterprétation) quand elle est exacte. */
function cast(ctx: Ctx, e: Expr, to: Type): Val {
  const v = ex(ctx, e, isInt(to) ? to : undefined);
  const from = e.k === "lit" && isInt(to) ? to : v.t;
  if (!from) throw new Untranslatable(`conversion vers ${tname(to)} d'une valeur de type inconnu`);
  if (from.k === "address" && to.k === "bytes32") {
    const b = tmp(ctx, "h");
    ctx.pre.push(`uint8_t ${b}[32]; ZERO8(${b}); (${b})[8] = 0; (${b})[9] = 0; (${b})[10] = 0; (${b})[11] = 0; CP20(${b} + 12, ${v.c});`);
    return { c: b, t: to };
  }
  if (from.k === "bytes32" && to.k === "address") return { c: `(${v.c} + 12)`, t: to };
  if (from.k === to.k && !isInt(from)) {
    layoutOf(ctx.m, to);
    return { c: v.c, t: to };
  }
  if (!isInt(from) || !isInt(to)) throw new Untranslatable(`conversion de ${tname(from)} vers ${tname(to)}`);
  const tl = layoutOf(ctx.m, to);
  layoutOf(ctx.m, from);
  if (to.k === "uint") {
    if (from.k === "int" && to.bits > 64) return { c: `_ufit_s(${v.c}, ${ierr(ctx, "ArithmeticOverflow")})`, t: to }; // négatif non représentable
    const u = from.k === "int" ? `((uint64_t)${v.c})` : v.c;
    return { c: tl.bits < 64 ? `(${u} & ${umax(tl.bits)})` : u, t: to };
  }
  // vers un entier signé (≤ 64 bits) : troncature puis extension de signe
  const u = from.k === "int" ? `((uint64_t)${v.c})` : v.c;
  return { c: tl.bits === 64 ? `((int64_t)${u})` : `(((int64_t)(${u} << ${64 - tl.bits})) >> ${64 - tl.bits})`, t: to };
}

/** Traduit une expression de type struct `si` ; rend un pointeur sur ses champs (`si.size` octets). */
function structPtr(ctx: Ctx, e: Expr, si: StructInfo): string {
  const v = ex(ctx, e, { k: "named", name: si.name });
  if (v.t?.k !== "named" || v.t.name !== si.name) throw new Untranslatable(`${v.t ? tname(v.t) : "valeur de type inconnu"} là où le struct ${si.name} est attendu`);
  return v.c;
}

/** Traduit `e` vers le type attendu `to` (élargissement implicite seulement). */
function coerce(ctx: Ctx, e: Expr, to: Type | undefined): string {
  if (!to) return ex(ctx, e).c;
  const sto = structInfo(ctx.m, to);
  if (sto) return structPtr(ctx, e, sto);
  const v = ex(ctx, e, to);
  const from = v.t;
  if (!from) throw new Untranslatable(`valeur de type inconnu là où ${tname(to)} est attendu`);
  const tl = layoutOf(ctx.m, to);
  const fl = layoutOf(ctx.m, from);
  if (fl.kind !== tl.kind) {
    if (e.k !== "lit" && isInt(from) && isInt(to)) return cast(ctx, { k: "cast", to, e }, to).c;
    throw new Untranslatable(`${tname(from)} là où ${tname(to)} est attendu`);
  }
  if ((tl.kind === "u" || tl.kind === "i") && fl.bits > tl.bits) return fit(ctx, v.c, tl);
  return v.c;
}

// ───────────────────────────── instructions

/** Entoure de parenthèses si l'expression n'en a pas déjà une paire englobante. */
function paren(s: string): string {
  if (s.startsWith("(") && s.endsWith(")")) {
    let d = 0;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "(") d++;
      else if (s[i] === ")") d--;
      if (d === 0 && i < s.length - 1) return `(${s})`;
    }
    // `((a == b))` déclenche un avertissement : une comparaison nue garde une seule paire
    return s;
  }
  return `(${s})`;
}

function flush(ctx: Ctx, lines: string[]): string[] {
  const out = [...ctx.pre, ...lines];
  ctx.pre = [];
  return out;
}

function stmts(ctx: Ctx, body: Stmt[]): string[] {
  const out: string[] = [];
  for (const s of body) {
    ctx.pre = [];
    const keys = new Map(ctx.keys);
    const loads = new Map(ctx.loads);
    try {
      const lines = stmt(ctx, s);
      // les blocs comptent leurs propres lignes (une boucle les multiplie)
      if (s.k !== "if" && s.k !== "while") weigh(ctx, lines);
      out.push(...lines);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      // les tampons déclarés par l'instruction abandonnée n'existent pas
      ctx.keys = keys;
      ctx.loads = loads;
      if (s.k === "let") ctx.failed.add(s.name);
      const msg = oneLine(e.message);
      ctx.todos.push(msg);
      out.push(`/* TODO(port): ${msg} */`);
    }
    ctx.pre = [];
  }
  return out;
}

/** Nombre maximal de tours d'une boucle, lu dans sa condition (`i < len(liste)`, `i < 12`…). */
function loopBound(ctx: Ctx, cond: Expr): number {
  const found: number[] = [];
  const scan = (e: Expr): void => {
    if (e.k !== "bin") return;
    if (e.op === "&&") {
      scan(e.l);
      scan(e.r);
    } else if (e.op === "<" || e.op === "<=") {
      const extra = e.op === "<=" ? 1 : 0;
      if (e.r.k === "call" && e.r.fn === "len" && e.r.args[0].k === "var") {
        const list = listOf(ctx.m, ctx.scope.get(e.r.args[0].name));
        if (list) found.push(list.cap + extra);
      } else if (e.r.k === "lit" && /^\d+$/.test(e.r.value) && Number(e.r.value) < 65_536) found.push(Number(e.r.value) + extra);
    }
  };
  scan(cond);
  return found.length ? Math.min(...found) : (ctx.opts.loopBound ?? 32);
}

function usedLater(ctx: Ctx, name: string): boolean {
  let n = 0;
  walkStmts(ctx.ep.body, (s) => {
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "var" && x.name === name && n++);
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

function stmt(ctx: Ctx, s: Stmt): string[] {
  for (const e of stmtExprs(s))
    walkExpr(e, (x) => {
      if (x.k === "opaque") throw new Untranslatable(`[${x.lang}] ${oneLine(x.text)}${x.reason ? ` (${oneLine(x.reason)})` : ""}`);
    });
  switch (s.k) {
    case "note":
      return [`/* ${oneLine(s.text)} */`];
    case "opaque": {
      const msg = `[${s.lang}]${s.reason ? ` (${oneLine(s.reason)})` : ""} ${oneLine(s.text)}`;
      ctx.todos.push(msg);
      return [`/* TODO(port) ${msg} */`];
    }
    case "let": {
      if (!usedLater(ctx, s.name) && pure(s.init)) return [];
      const t = s.type ?? typeOf(ctx, s.init);
      const si = structInfo(ctx.m, t);
      if (si) {
        // variable locale de type struct : un tampon, copie de la valeur (jamais une référence vers l'état)
        const src = structPtr(ctx, s.init, si);
        ctx.scope.set(s.name, t);
        touchVar(ctx, s.name);
        return flush(ctx, [`uint8_t ${local(s.name)}[${si.size}]; ${cpLines(local(s.name), src, si.size)}`]);
      }
      const lay = layoutOf(ctx.m, t);
      const v = coerce(ctx, s.init, t);
      ctx.scope.set(s.name, t);
      touchVar(ctx, s.name);
      const n = local(s.name);
      if (lay.kind === "addr" || lay.kind === "h256") return flush(ctx, [`uint8_t ${n}[${lay.bytes}]; CP${lay.bytes}(${n}, ${v});`]);
      return flush(ctx, [`${ctype(lay)} ${n} = ${v};`]);
    }
    case "assign":
      return assign(ctx, s);
    case "require": {
      const c = ex(ctx, s.cond, { k: "bool" });
      if (c.t?.k !== "bool") throw new Untranslatable("condition non booléenne");
      return flush(ctx, [`if (!${c.c}) ROLLBACK(${ctx.errs.user(s.error)});`]);
    }
    case "revert":
      return [`ROLLBACK(${ctx.errs.user(s.error)});`];
    case "emit": {
      const ev = ctx.m.events.find((e) => e.name === s.event);
      if (!ev) throw new Untranslatable(`event inconnu « ${s.event} »`);
      ctx.uses.add("event");
      const lines = [`trace(SBUF(${cstr(`event ${ev.name}`)}), 0, 0, 0);`];
      s.args.forEach((a, i) => {
        const f = ev.fields[i];
        if (f.type.k === "string" && a.k === "lit" && a.type.k === "string") {
          lines.push(`trace(SBUF(${cstr(`${ev.name}.${f.name}`)}), SBUF_STR(${cstr(a.value)}), 0);`);
          return;
        }
        const lay = layoutOf(ctx.m, f.type);
        const v = coerce(ctx, a, f.type);
        const label = `SBUF(${cstr(`${ev.name}.${f.name}`)})`;
        if (lay.kind === "addr" || lay.kind === "h256") lines.push(`trace(${label}, (uint32_t)(${v}), ${lay.bytes}, 1);`);
        else lines.push(`trace_num(${label}, (int64_t)(${v}));`);
      });
      return flush(ctx, lines);
    }
    case "transfer":
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "create": {
      const st = useState(ctx, s.state, "records");
      const k = storageKey(ctx, st, s.key);
      const r = tmp(ctx, "r");
      const err = s.error ? ctx.errs.user(s.error) : ierr(ctx, "AlreadyExists");
      const lines = [`uint8_t ${r}[${st.size}];`, `if (state((uint32_t)${r}, ${st.size}, (uint32_t)${k}, 32) >= 0) ROLLBACK(${err});`, `${r}[0] = 1;`];
      for (const f of st.fields) {
        const init = s.init?.find((x) => x.name === f.name);
        if (init) lines.push(wr(f.lay, `${r} + ${f.off}`, coerce(ctx, init.value, f.type)));
        else lines.push(zeroLines(`${r} + ${f.off}`, f.lay.bytes));
      }
      for (const i of s.init ?? []) if (!st.fields.some((f) => f.name === i.name)) throw new Untranslatable(`champ inconnu « ${i.name} »`);
      lines.push(`if (state_set((uint32_t)${r}, ${st.size}, (uint32_t)${k}, 32) != ${st.size}) ROLLBACK(${ierr(ctx, "StateWriteFailed")});`);
      touchState(ctx, s.state);
      return flush(ctx, lines);
    }
    case "delete": {
      const st = useState(ctx, s.state, "records");
      const k = storageKey(ctx, st, s.key);
      touchState(ctx, s.state);
      return flush(ctx, [`state_set(0, 0, (uint32_t)${k}, 32); /* longueur 0 = suppression */`]);
    }
    case "if": {
      const c = ex(ctx, s.cond, { k: "bool" });
      if (c.t?.k !== "bool") throw new Untranslatable("condition non booléenne");
      const head = flush(ctx, [`if ${paren(c.c)} {`]);
      weigh(ctx, head);
      // après le bloc ne reste en mémoire que ce qui l'était avant et qu'aucune branche n'a périmé
      const before = { keys: ctx.keys, loads: ctx.loads };
      const ends: { keys: Map<string, Cached>; loads: Map<string, Cached> }[] = [];
      const branch = (body: Stmt[]): string[] => {
        ctx.keys = new Map(before.keys);
        ctx.loads = new Map(before.loads);
        const lines = stmts(ctx, body).map((l) => "    " + l);
        ends.push({ keys: ctx.keys, loads: ctx.loads });
        return lines;
      };
      const out = [...head, ...branch(s.then)];
      if (s.else?.length) out.push("} else {", ...branch(s.else));
      out.push("}");
      const keep = (which: "keys" | "loads") => new Map([...before[which]].filter(([id, c]) => ends.every((e) => e[which].get(id) === c)));
      ctx.keys = keep("keys");
      ctx.loads = keep("loads");
      return out;
    }
    case "while": {
      const bound = loopBound(ctx, s.cond);
      const id = ++ctx.gen.guard;
      const outer = ctx.mul;
      ctx.gen.bounds.push(bound);
      ctx.mul = outer * (bound + 1);
      // boucle testée en fin de tour (la condition est donc écrite deux fois) : testée en tête, le
      // compilateur imbrique la suite du programme dans la boucle et le nœud refuse (16 niveaux)
      const go = tmp(ctx, "go");
      const cond = (): string[] => {
        const c = ex(ctx, s.cond, { k: "bool" });
        if (c.t?.k !== "bool") throw new Untranslatable("condition non booléenne");
        return flush(ctx, [`${go} = ${c.c};`]);
      };
      const first = cond();
      ctx.mul = outer * bound;
      // le corps s'exécute plusieurs fois : rien de ce qui a été lu avant n'y est sûr, ni après
      ctx.keys = new Map();
      ctx.loads = new Map();
      const body = stmts(ctx, s.body);
      const again = cond();
      weigh(ctx, first, outer);
      weigh(ctx, again, outer * bound);
      ctx.keys = new Map();
      ctx.loads = new Map();
      ctx.mul = outer;
      // la garde borne le nombre de tours : au-delà, le nœud annule la transaction
      return [`int ${go};`, ...first, `if (${go}) do { /* au plus ${bound} tour(s) */`, `    _g(${id}, ${bound * outer});`, ...body.map((l) => "    " + l), "    {", ...again.map((l) => "        " + l), "    }", `} while (${go});`];
    }
    case "icall":
      throw new Untranslatable(`sous-programme ${s.fn} : non dépliable (plusieurs \`return\`, ou liste passée autrement que par une variable)`);
    case "return":
      if (s.value) {
        // un Hook ne renvoie rien à l'appelant ; un entier tient dans le code de retour
        // de `accept`, publié dans les métadonnées (HookExecution.HookReturnCode)
        const t = ctx.ep.returns ?? typeOf(ctx, s.value);
        if (t?.k === "named" && ctx.m.types.find((x) => x.name === t.name)?.kind === "struct") throw new Untranslatable(`valeur de retour struct ${t.name} : un Hook ne renvoie qu'un code entier (lire l'état hors chaîne, commande ledger_entry / hook_state)`);
        const lay = layoutOf(ctx.m, t);
        if (lay.kind === "addr" || lay.kind === "h256") throw new Untranslatable(`valeur de retour ${tname(t!)} : un Hook ne renvoie qu'un code entier (lire l'état hors chaîne, commande ledger_entry / hook_state)`);
        const v = coerce(ctx, s.value, t);
        return flush(ctx, [`_finish_code(${cstr(ctx.ep.name)}, (int64_t)(${v})); return 0;`]);
      }
      return [`_finish(${cstr(ctx.ep.name)}); return 0;`];
  }
}

function assign(ctx: Ctx, s: Extract<Stmt, { k: "assign" }>): string[] {
  const t = s.target;
  const ovf = s.checked?.error ? ctx.errs.user(s.checked.error) : ierr(ctx, "ArithmeticOverflow");
  /** nouvelle valeur d'une cible entière, à partir de l'ancienne */
  const compute = (lay: Layout, type: Type, old: string): string => {
    if (!s.op) return coerce(ctx, s.value, type);
    if (lay.kind !== "u" && lay.kind !== "i") throw new Untranslatable(`opérateur ${s.op}= sur ${tname(type)}`);
    const sg = lay.kind === "i" ? "s" : "u";
    const v = coerce(ctx, s.value, type);
    const fn = { "+": "add", "-": "sub", "*": "mul", "/": "div" }[s.op];
    return fit(ctx, `_${sg}${fn}(${old}, ${v}, ${s.op === "/" ? ierr(ctx, "DivisionByZero") : ovf})`, lay, ovf);
  };
  if (t.k === "var") {
    if (ctx.failed.has(t.name)) throw new Untranslatable(`\`${t.name}\` dépend d'une instruction non traduite`);
    // le pivot n'a pas de déclaration implicite : la machine de référence refuse aussi cette affectation
    if (!ctx.scope.has(t.name)) throw new Untranslatable(`affectation à \`${t.name}\`, jamais déclarée (ni paramètre ni \`let\`)`);
    const type = ctx.scope.get(t.name);
    const si = structInfo(ctx.m, type);
    if (si) {
      if (s.op) throw new Untranslatable(`opérateur ${s.op}= sur le struct ${si.name}`);
      const src = structPtr(ctx, s.value, si);
      touchVar(ctx, t.name);
      return flush(ctx, [cpLines(local(t.name), src, si.size)]);
    }
    const lay = layoutOf(ctx.m, type);
    const v = compute(lay, type!, local(t.name));
    touchVar(ctx, t.name);
    if (lay.kind === "addr" || lay.kind === "h256") return flush(ctx, [`CP${lay.bytes}(${local(t.name)}, ${v});`]);
    return flush(ctx, [`${local(t.name)} = ${v};`]);
  }
  if (t.k === "field" && t.of.k === "record") {
    const st = useState(ctx, t.of.state, "records");
    const f = st.fields.find((x) => x.name === t.name);
    if (!f) throw new Untranslatable(`champ inconnu « ${t.name} »`);
    // la valeur est calculée AVANT de recharger l'enregistrement (elle peut lire l'état)
    let val: string;
    if (s.op) val = ""; // calculée après lecture de l'ancienne valeur
    else {
      const v = coerce(ctx, s.value, f.type);
      if (f.lay.kind === "addr" || f.lay.kind === "h256") val = v;
      else {
        val = tmp(ctx, "n");
        ctx.pre.push(`${ctype(f.lay)} ${val} = ${v};`);
      }
    }
    const rhs = s.op ? coerce(ctx, s.value, f.type) : "";
    let rhsVar = "";
    if (s.op) {
      if (f.lay.kind !== "u" && f.lay.kind !== "i") throw new Untranslatable(`opérateur ${s.op}= sur ${tname(f.type)}`);
      rhsVar = tmp(ctx, "n");
      ctx.pre.push(`${ctype(f.lay)} ${rhsVar} = ${rhs};`);
    }
    const [r, k] = loadRecord(ctx, t.of.state, t.of.key);
    if (s.op) {
      const sg = f.lay.kind === "i" ? "s" : "u";
      const fn = { "+": "add", "-": "sub", "*": "mul", "/": "div" }[s.op];
      val = fit(ctx, `_${sg}${fn}(${rd(f.lay, `${r} + ${f.off}`)}, ${rhsVar}, ${s.op === "/" ? ierr(ctx, "DivisionByZero") : ovf})`, f.lay, ovf);
    }
    touchState(ctx, t.of.state, r);
    return flush(ctx, [wr(f.lay, `${r} + ${f.off}`, val), `if (state_set((uint32_t)${r}, ${st.size}, (uint32_t)${k}, 32) != ${st.size}) ROLLBACK(${ierr(ctx, "StateWriteFailed")});`]);
  }
  if (t.k === "field" && t.of.k === "var") {
    // champ d'une variable locale de type struct : modifié en place dans son tampon
    if (ctx.failed.has(t.of.name)) throw new Untranslatable(`\`${t.of.name}\` dépend d'une instruction non traduite`);
    const vt = ctx.scope.get(t.of.name);
    const si = structInfo(ctx.m, vt);
    if (!si) throw new Untranslatable(`affectation au champ \`${t.name}\` d'une valeur ${vt ? tname(vt) : "de type inconnu"} (ni enregistrement ni struct déclaré)`);
    const f = si.fields.find((x) => x.name === t.name);
    if (!f) throw new Untranslatable(`champ inconnu « ${t.name} » dans le struct ${si.name}`);
    const at = `${local(t.of.name)} + ${f.off}`;
    const v = compute(f.lay, f.type, rd(f.lay, at));
    touchVar(ctx, t.of.name);
    if (f.lay.kind === "addr" || f.lay.kind === "h256") return flush(ctx, [wr(f.lay, at, v)]);
    const n = tmp(ctx, "n");
    return flush(ctx, [`${ctype(f.lay)} ${n} = ${v};`, wr(f.lay, at, n)]);
  }
  if (t.k === "field" && (t.of.k === "mapGet" || t.of.k === "stateVal")) {
    // champ d'un struct rangé dans un état `map` ou `value` : l'entrée est relue, modifiée, réécrite en entier
    const st = useState(ctx, t.of.state, t.of.k === "mapGet" ? "map" : "value");
    if (!st.struct) throw new Untranslatable(`affectation au champ \`${t.name}\` de l'état « ${t.of.state} », dont la valeur n'est pas un struct`);
    const f = st.struct.fields.find((x) => x.name === t.name);
    if (!f) throw new Untranslatable(`champ inconnu « ${t.name} » dans le struct ${st.struct.name}`);
    if (s.op && f.lay.kind !== "u" && f.lay.kind !== "i") throw new Untranslatable(`opérateur ${s.op}= sur ${tname(f.type)}`);
    // la valeur est calculée AVANT de relire l'entrée (elle peut lire l'état)
    let rhs = coerce(ctx, s.value, f.type);
    if (f.lay.kind !== "addr" && f.lay.kind !== "h256") {
      const n = tmp(ctx, "n");
      ctx.pre.push(`${ctype(f.lay)} ${n} = ${rhs};`);
      rhs = n;
    }
    const [v, k] = loadValue(ctx, t.of.state, t.of.k === "mapGet" ? t.of.key : undefined);
    const at = `${v} + ${f.off}`;
    if (s.op) {
      const sg = f.lay.kind === "i" ? "s" : "u";
      const fn = { "+": "add", "-": "sub", "*": "mul", "/": "div" }[s.op];
      rhs = fit(ctx, `_${sg}${fn}(${rd(f.lay, at)}, ${rhs}, ${s.op === "/" ? ierr(ctx, "DivisionByZero") : ovf})`, f.lay, ovf);
    }
    touchState(ctx, t.of.state, v);
    return flush(ctx, [wr(f.lay, at, rhs), `if (state_set((uint32_t)${v}, ${st.size}, (uint32_t)${k}, 32) != ${st.size}) ROLLBACK(${ierr(ctx, "StateWriteFailed")});`]);
  }
  if (t.k === "record") {
    // remplacement complet d'un enregistrement EXISTANT par une valeur struct (construite, variable, autre état) ;
    // absent : rejet, comme la machine de référence (`RecordMissing`) — pour le créer, c'est `create`
    if (s.op) throw new Untranslatable(`opérateur ${s.op}= sur un enregistrement entier`);
    const st = useState(ctx, t.state, "records");
    const si = structInfo(ctx.m, st.st.value)!;
    const src = structPtr(ctx, s.value, si);
    const k = storageKey(ctx, st, t.key);
    const r = tmp(ctx, "r");
    touchState(ctx, t.state);
    return flush(ctx, [
      `uint8_t ${r}[${st.size}];`,
      `if (state((uint32_t)${r}, ${st.size}, (uint32_t)${k}, 32) != ${st.size}) ROLLBACK(${ierr(ctx, "RecordMissing")});`,
      `${r}[0] = 1; ${cpLines(`${r} + 1`, src, si.size)}`,
      `if (state_set((uint32_t)${r}, ${st.size}, (uint32_t)${k}, 32) != ${st.size}) ROLLBACK(${ierr(ctx, "StateWriteFailed")});`,
    ]);
  }
  if (t.k === "mapGet" || t.k === "stateVal") {
    const st = useState(ctx, t.state, t.k === "mapGet" ? "map" : "value");
    if (st.struct) {
      // le struct entier : ses champs bout à bout dans l'entrée d'état
      if (s.op) throw new Untranslatable(`opérateur ${s.op}= sur le struct ${st.struct.name}`);
      const src = structPtr(ctx, s.value, st.struct);
      const k = storageKey(ctx, st, t.k === "mapGet" ? t.key : undefined);
      touchState(ctx, t.state);
      return flush(ctx, [`if (state_set((uint32_t)${src}, ${st.size}, (uint32_t)${k}, 32) != ${st.size}) ROLLBACK(${ierr(ctx, "StateWriteFailed")});`]);
    }
    const lay = st.val!;
    let nv: string;
    if (lay.kind === "addr" || lay.kind === "h256") {
      if (s.op) throw new Untranslatable(`opérateur ${s.op}= sur ${tname(st.st.value)}`);
      nv = coerce(ctx, s.value, st.st.value);
    } else {
      nv = tmp(ctx, "n");
      const rhs = coerce(ctx, s.value, st.st.value);
      ctx.pre.push(`${ctype(lay)} ${nv} = ${rhs};`);
    }
    const [v, k] = loadValue(ctx, t.state, t.k === "mapGet" ? t.key : undefined);
    if (s.op) {
      const sg = lay.kind === "i" ? "s" : "u";
      const fn = { "+": "add", "-": "sub", "*": "mul", "/": "div" }[s.op];
      nv = fit(ctx, `_${sg}${fn}(${rd(lay, v)}, ${nv}, ${s.op === "/" ? ierr(ctx, "DivisionByZero") : ovf})`, lay, ovf);
    }
    touchState(ctx, t.state, v);
    return flush(ctx, [wr(lay, v, nv), `if (state_set((uint32_t)${v}, ${st.size}, (uint32_t)${k}, 32) != ${st.size}) ROLLBACK(${ierr(ctx, "StateWriteFailed")});`]);
  }
  if (t.k === "field") throw new Untranslatable(`affectation au champ \`${t.name}\` d'une valeur ${t.of.k} (champ d'un champ, élément de liste… : seuls les champs d'un enregistrement, d'une variable struct ou d'un état struct sont pris en charge)`);
  throw new Untranslatable(`affectation à une cible ${t.k} (seuls variables, champs, enregistrements, maps et valeurs d'état sont pris en charge)`);
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): string[] {
  if (asset.kind === "fungible" && (ctx.opts.fungible ?? "iou") === "todo") throw new Untranslatable("transfert d'un jeton fongible (option fungible: \"todo\") : choisir IOU ou MPT et l'écrire à la main");
  const amt = coerce(ctx, amount, { k: "uint", bits: 64 });
  const lines: string[] = [];
  const a = tmp(ctx, "amt");
  ctx.pre.push(`uint64_t ${a} = ${amt};`);
  // 1. entrée : les fonds viennent du signataire, joints à la transaction (Payment)
  if (from.k === "address") {
    if (from.expr.k !== "caller") {
      const f = ex(ctx, from.expr, { k: "address" });
      if (f.t?.k !== "address") throw new Untranslatable("source du transfert qui n'est pas une adresse");
      lines.push(`if (!EQ20(${f.c}, g_caller)) ROLLBACK(${ierr(ctx, "TransferFromThirdParty")});`);
    }
    if (asset.kind === "native") lines.push(`if (g_pay != 1 || g_value != ${a}) ROLLBACK(${ierr(ctx, "IncorrectNativeAmount")});`);
    else {
      ctx.uses.add("iou");
      const tok = ex(ctx, asset.token, { k: "address" });
      if (tok.t?.k !== "address") throw new Untranslatable("jeton qui n'est pas une adresse (émetteur de l'IOU)");
      lines.push(`_iou_in(${tok.c}, ${a});`);
      useTool(ctx, COST.iouIn);
    }
    if (to.k === "contract") return flush(ctx, lines);
  }
  // 2. sortie : le compte du Hook émet un Payment
  const dest = to.k === "contract" ? undefined : ex(ctx, to.expr, { k: "address" });
  if (!dest) throw new Untranslatable("transfert du contrat vers lui-même");
  if (dest.t?.k !== "address") throw new Untranslatable("destinataire qui n'est pas une adresse");
  ctx.uses.add("emit");
  ctx.emits += ctx.mul;
  useTool(ctx, asset.kind === "native" ? COST.payNative : COST.payIou);
  if (asset.kind === "native") lines.push(`_pay_native(${dest.c}, ${a});`);
  else {
    ctx.uses.add("iou");
    const tok = ex(ctx, asset.token, { k: "address" });
    if (tok.t?.k !== "address") throw new Untranslatable("jeton qui n'est pas une adresse (émetteur de l'IOU)");
    lines.push(`_pay_iou(${dest.c}, ${tok.c}, ${a});`);
  }
  return flush(ctx, lines);
}

// ───────────────────────────── fonctions de clé

function keyFnLayouts(m: PivotModule, name: string): { lays: Layout[]; len: number } {
  const kf = m.keyFns.find((x) => x.name === name)!;
  const lays = kf.params.map((p) => layoutOf(m, p.type));
  let len = 0;
  for (const p of kf.parts) {
    if (p.k === "lit") {
      if (Buffer.byteLength(p.value) > 32) throw new Untranslatable(`fonction de clé ${name} : littéral de plus de 32 octets`);
      len += 32;
    } else {
      const i = kf.params.findIndex((x) => x.name === p.name);
      if (i < 0) throw new Untranslatable(`fonction de clé ${name} : paramètre inconnu « ${p.name} »`);
      len += lays[i].bytes;
    }
  }
  return { lays, len };
}

function keyFnDefs(m: PivotModule): string[] {
  const out: string[] = [];
  for (const kf of m.keyFns) {
    let info: ReturnType<typeof keyFnLayouts>;
    try {
      info = keyFnLayouts(m, kf.name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      out.push(`/* TODO(port): ${oneLine(e.message)} */`, "");
      continue;
    }
    const n = cid(kf.name);
    kf.parts.forEach((p, i) => {
      if (p.k === "lit") out.push(`static const uint8_t KL_${n}_${i}[32] = ${cstr(p.value)};`);
    });
    const ps = kf.params.map((p, i) => `${info.lays[i].kind === "addr" || info.lays[i].kind === "h256" ? "const uint8_t*" : ctype(info.lays[i])} ${local(p.name)}`);
    if (kf.doc) out.push(`/* ${oneLine(kf.doc)} */`);
    out.push(`INLINE void key_${n}(${["uint8_t* out", ...ps].join(", ")}) {`, `    uint8_t b[${Math.max(info.len, 1)}];`);
    let off = 0;
    kf.parts.forEach((p, i) => {
      if (p.k === "lit") {
        out.push(`    CP32(b + ${off}, KL_${n}_${i});`);
        off += 32;
      } else {
        const j = kf.params.findIndex((x) => x.name === p.name);
        out.push(`    ${wr(info.lays[j], `b + ${off}`, local(p.name))}`);
        off += info.lays[j].bytes;
      }
    });
    out.push(`    _hash(out, b, ${info.len});`, "}", "");
  }
  return out;
}

// ───────────────────────────── points d'entrée

interface EpCode {
  lines: string[];
  payable: boolean;
  tokenIn: boolean;
  emits: number;
  cosigned: boolean;
  todos: string[];
  /** réécrit `lines` d'après `todos` */
  render: () => string[];
  /** coût estimé du point d'entrée dans le Hook compilé (voir HOOK_BUDGET) */
  estimate: { instructions: number; bytes: number };
}

function entrypoint(ctx: Ctx, index: number): EpCode {
  const { ep, m } = ctx;
  const head: string[] = [];
  if (ep.params.length + 1 > MAX_PARAMS) ctx.todos.push(`${ep.params.length} paramètres : une transaction porte au plus ${MAX_PARAMS} HookParameters (dont EP)`);
  for (const p of ep.params) {
    try {
      if (p.name === "EP") throw new Untranslatable("paramètre nommé EP (réservé au choix du point d'entrée)");
      if (Buffer.byteLength(p.name) > 32) throw new Untranslatable(`paramètre ${p.name} : clé de HookParameter de plus de 32 octets`);
      const n = local(p.name);
      const key = `SBUF_STR(${cstr(p.name)})`;
      const bad = ierr(ctx, "BadParameter");
      const list = listOf(m, p.type);
      if (list) {
        // liste : les éléments bout à bout dans la valeur du paramètre ; paramètre absent = liste vide
        const got = tmp(ctx, "n");
        head.push(
          `uint8_t ${n}[${MAX_PARAM_BYTES}]; uint64_t ${n}_len = 0;`,
          `int64_t ${got} = otxn_param((uint32_t)${n}, ${MAX_PARAM_BYTES}, ${key});`,
          `if (${got} > 0) { if (${got} % ${list.lay.bytes}) ROLLBACK(${bad}); ${n}_len = (uint64_t)${got} / ${list.lay.bytes}; }`,
        );
        ctx.raw.push({ ptr: n, len: `${n}_len * ${list.lay.bytes}` });
        continue;
      }
      const lay = layoutOf(m, p.type);
      if (lay.kind === "addr" || lay.kind === "h256") {
        head.push(`uint8_t ${n}[${lay.bytes}];`, `if (otxn_param((uint32_t)${n}, ${lay.bytes}, ${key}) != ${lay.bytes}) ROLLBACK(${bad});`);
        ctx.raw.push({ ptr: n, len: String(lay.bytes) });
      } else {
        const b = tmp(ctx, "p");
        head.push(`uint8_t ${b}[${lay.bytes}];`, `if (otxn_param((uint32_t)${b}, ${lay.bytes}, ${key}) != ${lay.bytes}) ROLLBACK(${bad});`);
        // entiers de 128 / 256 bits : seuls les 64 bits de poids faible peuvent être non nuls
        for (let o = 0; o + 8 < lay.bytes; o += 8) head.push(`if (RD64(${b} + ${o}) != 0) ROLLBACK(${bad});`);
        if (lay.kind === "bool") head.push(`if (${b}[0] > 1) ROLLBACK(${bad});`);
        if (m.types.find((t) => p.type.k === "named" && t.name === p.type.name)?.kind === "enum") {
          const nv = m.types.find((t) => p.type.k === "named" && t.name === p.type.name)!.variants?.length ?? 0;
          head.push(`if (${b}[0] >= ${nv}) ROLLBACK(${bad});`);
        }
        head.push(`${ctype(lay)} ${n} = ${rd(lay, b)};`);
        ctx.raw.push({ ptr: b, len: String(lay.bytes) });
      }
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      ctx.failed.add(p.name);
      ctx.todos.push(oneLine(e.message));
      head.push(`/* TODO(port): paramètre ${p.name} : ${oneLine(e.message)} */`);
    }
  }
  const body = stmts(ctx, ep.body);
  weigh(ctx, head, 1);
  if (ctx.cosigned) {
    const cos = cosignLines(ctx, index);
    weigh(ctx, cos, Math.max(1, Math.min(MAX_COSIGNERS, MAX_PARAMS - 1 - ep.params.length)));
    head.push(...cos);
  }
  let payable = !!ep.payable;
  let tokenIn = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && s.from.k === "address") {
      if (s.asset.kind === "native") payable = true;
      else tokenIn = true;
    }
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "value" && (payable = true));
  });
  // écrit le point d'entrée d'après `ctx.todos` (relancé si le plafond du Hook le bloque après coup)
  const render = (): string[] => {
  const lines: string[] = [];
  if (ep.doc) lines.push(`/* ${oneLine(ep.doc)} */`);
  lines.push(`/* EP = ${index} — porté depuis \`${oneLine(ep.origin ?? ep.name)}\`. */`);
  for (const n of ep.notes ?? []) lines.push(`/* ${oneLine(n)} */`);
  lines.push(`EP_FN int64_t ep_${cid(ep.name)}(uint32_t reserved) {`);
  const inner: string[] = [];
  if (ctx.todos.length) inner.push(`ROLLBACK(${ierr(ctx, "NotPorted")}); /* des éléments n'ont pas été traduits (TODO ci-dessous) */`);
  if (!payable) inner.push(`if (g_pay == 1) ROLLBACK(${ierr(ctx, "NotPayable")});`);
  if (!tokenIn) inner.push(`if (g_pay == 2) ROLLBACK(${ierr(ctx, "NotPayable")});`);
  if (ctx.emits) inner.push(`if (etxn_reserve(${ctx.emits}) != ${ctx.emits}) ROLLBACK(${ierr(ctx, "EmitFailed")});`);
  // un point d'entrée bloqué ne compile pas son corps (il compterait dans le plafond d'instructions
  // du Hook) : la traduction partielle reste lisible, entre #if 0 et #endif
  if (ctx.todos.length) inner.push("#if 0 /* traduction partielle, à terminer à la main */", ...head, ...body, "#endif", "return 0;");
  else inner.push(...head, ...body, `_finish(${cstr(ep.name)});`, "return 0;");
  lines.push(...inner.map((l) => "    " + l), "}");
  return lines;
  };
  const estimate = { instructions: Math.ceil(ctx.weight * COST.perChar) + ctx.tools.instructions + ctx.cost, bytes: Math.ceil(ctx.chars * COST.bytesPerChar) + ctx.tools.bytes };
  return { lines: render(), render, payable, tokenIn, emits: ctx.emits, cosigned: ctx.cosigned, todos: ctx.todos, estimate };
}

/**
 * Lecture des cosignatures jointes à l'appel. Chaque cosignataire signe la même empreinte, qui
 * couvre le compte du Hook, l'appelant et le numéro de sa transaction (une cosignature ne sert
 * donc qu'une fois), le point d'entrée, le montant joint et tous les arguments.
 * Le même calcul côté client : `cosignDigest` (src/xahau-hook.ts).
 */
function cosignLines(ctx: Ctx, index: number): string[] {
  const bad = ierr(ctx, "BadCosignature");
  const slots = Math.max(0, Math.min(MAX_COSIGNERS, MAX_PARAMS - 1 - ctx.ep.params.length));
  const out = [
    "/* cosignatures : empreinte de l'appel, puis une vérification par signature jointe */",
    "{",
    "    uint8_t b_[69]; uint8_t c_[64];",
    `    CP16(b_, (const uint8_t*)${cstr(COSIGN_TAG.slice(0, 15))}); CP20(b_ + 16, g_self); CP20(b_ + 36, g_caller);`,
    `    if (otxn_field((uint32_t)(b_ + 56), 4, sfSequence) != 4 || RD32(b_ + 56) == 0) ROLLBACK(${bad});`,
    `    b_[60] = ${index}; WR64(b_ + 61, g_value);`,
    "    _hash(g_cd, b_, 69);",
  ];
  for (const r of ctx.raw) out.push(`    CP32(c_, g_cd); ZERO8(c_ + 32); ZERO8(c_ + 40); ZERO8(c_ + 48); ZERO8(c_ + 56); if ((${r.len}) > 0) _hash(c_ + 32, ${r.ptr}, (uint32_t)(${r.len})); _hash(g_cd, c_, 64);`);
  // la clé publique d'un cosignataire est celle qu'il a enregistrée lui-même (EP = 255)
  const gid = ++ctx.gen.guard;
  if (slots)
    out.push(
      "    uint8_t nm_[2]; nm_[0] = 'S';",
      "    uint32_t j_ = 0;",
      "    do {",
      `        _g(${gid}, ${slots});`,
      "        nm_[1] = (uint8_t)('0' + j_);",
      "        uint8_t s_[92]; uint8_t kb_[21]; uint8_t k_[32]; uint8_t pk_[33];",
      "        int64_t n_ = otxn_param((uint32_t)s_, 92, (uint32_t)nm_, 2);",
      "        if (n_ < 0) continue;",
      `        if (n_ <= 20) ROLLBACK(${bad});`,
      `        kb_[0] = ${COSIGN_KEY_INDEX}; CP20(kb_ + 1, s_); _hash(k_, kb_, 21);`,
      `        if (state((uint32_t)pk_, 33, (uint32_t)k_, 32) != 33) ROLLBACK(${bad});`,
      `        if (util_verify((uint32_t)g_cd, 32, (uint32_t)(s_ + 20), (uint32_t)(n_ - 20), (uint32_t)pk_, 33) != 1) ROLLBACK(${bad});`,
      "        CP20(g_cos[j_], s_); g_cok[j_] = 1;",
      `    } while (++j_ < ${slots});`,
    );
  out.push("}");
  return out;
}

// ───────────────────────────── prélude C

function prelude(uses: Set<string>, errs: Errors): string[] {
  const p: string[] = [];
  p.push(
    "#include <stdint.h>",
    "",
    "/* ───── API des Hooks (signatures de xahaud, hook/extern.h) */",
    "extern int32_t _g(uint32_t guard_id, uint32_t maxiter);",
    "extern int64_t accept(uint32_t read_ptr, uint32_t read_len, int64_t error_code);",
    "extern int64_t rollback(uint32_t read_ptr, uint32_t read_len, int64_t error_code);",
    "extern int64_t hook_account(uint32_t write_ptr, uint32_t write_len);",
    "extern int64_t hook_param(uint32_t write_ptr, uint32_t write_len, uint32_t read_ptr, uint32_t read_len);",
    "extern int64_t otxn_type(void);",
    "extern int64_t util_verify(uint32_t dread_ptr, uint32_t dread_len, uint32_t sread_ptr, uint32_t sread_len, uint32_t kread_ptr, uint32_t kread_len);",
    "extern int64_t otxn_field(uint32_t write_ptr, uint32_t write_len, uint32_t field_id);",
    "extern int64_t otxn_param(uint32_t write_ptr, uint32_t write_len, uint32_t read_ptr, uint32_t read_len);",
    "extern int64_t state(uint32_t write_ptr, uint32_t write_len, uint32_t kread_ptr, uint32_t kread_len);",
    "extern int64_t state_set(uint32_t read_ptr, uint32_t read_len, uint32_t kread_ptr, uint32_t kread_len);",
    "extern int64_t util_sha512h(uint32_t write_ptr, uint32_t write_len, uint32_t read_ptr, uint32_t read_len);",
    "extern int64_t util_keylet(uint32_t write_ptr, uint32_t write_len, uint32_t keylet_type, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint32_t f);",
    "extern int64_t slot_set(uint32_t read_ptr, uint32_t read_len, uint32_t slot);",
    "extern int64_t ledger_last_time(void);",
    "extern int64_t ledger_seq(void);",
    "extern int64_t etxn_reserve(uint32_t count);",
    "extern int64_t etxn_details(uint32_t write_ptr, uint32_t write_len);",
    "extern int64_t etxn_fee_base(uint32_t read_ptr, uint32_t read_len);",
    "extern int64_t emit(uint32_t write_ptr, uint32_t write_len, uint32_t read_ptr, uint32_t read_len);",
    "extern int64_t float_set(int32_t exponent, int64_t mantissa);",
    "extern int64_t float_int(int64_t float1, uint32_t decimal_places, uint32_t abs);",
    "extern int64_t float_compare(int64_t float1, int64_t float2, uint32_t mode);",
    "extern int64_t float_sto(uint32_t write_ptr, uint32_t write_len, uint32_t cread_ptr, uint32_t cread_len, uint32_t iread_ptr, uint32_t iread_len, int64_t float1, uint32_t field_code);",
    "extern int64_t float_sto_set(uint32_t read_ptr, uint32_t read_len);",
    "extern int64_t trace(uint32_t mread_ptr, uint32_t mread_len, uint32_t dread_ptr, uint32_t dread_len, uint32_t as_hex);",
    "extern int64_t trace_num(uint32_t read_ptr, uint32_t read_len, int64_t number);",
    "",
    "#define ttPAYMENT 0",
    "#define ttINVOKE 99",
    "#define sfFlags ((2U << 16U) + 2U)",
    "#define sfAmount ((6U << 16U) + 1U)",
    "#define sfAccount ((8U << 16U) + 1U)",
    "#define sfSequence ((2U << 16U) + 4U)",
    "#define sfSigningPubKey ((7U << 16U) + 3U)",
    "#define tfPartialPayment 0x00020000U",
    "#define KEYLET_ACCOUNT 3",
    "#define KEYLET_LINE 9",
    "#define COMPARE_EQUAL 1U",
    "",
    "/* ───── Outils : aucun appel de fonction (tout est en ligne) ; chaque boucle commence par sa garde */",
    "#define INLINE static inline __attribute__((always_inline))",
    "/* les points d'entrée sont en ligne aussi : le nœud n'accepte que la fonction hook */",
    "#define EP_FN INLINE",
    "#define SBUF(s) (uint32_t)(s), sizeof(s)",
    "#define SBUF_STR(s) (uint32_t)(s), (sizeof(s) - 1)",
    "#define ROLLBACK(e) { rollback(e); return 0; }",
    "#define ROLLBACK_V(e) { rollback(e); return; }",
    "#define RD8(p) ((uint64_t)((const uint8_t*)(p))[0])",
    "#define RD16(p) ((RD8(p) << 8) | RD8((const uint8_t*)(p) + 1))",
    "#define RD32(p) ((RD16(p) << 16) | RD16((const uint8_t*)(p) + 2))",
    "#define RD64(p) ((RD32(p) << 32) | RD32((const uint8_t*)(p) + 4))",
    "#define WR8(p, v) { ((uint8_t*)(p))[0] = (uint8_t)(v); }",
    "#define WR16(p, v) { uint64_t w_ = (v); WR8(p, w_ >> 8); WR8((uint8_t*)(p) + 1, w_); }",
    "#define WR32(p, v) { uint64_t x_ = (v); WR16(p, x_ >> 16); WR16((uint8_t*)(p) + 2, x_); }",
    "#define WR64(p, v) { uint64_t y_ = (v); WR32(p, y_ >> 32); WR32((uint8_t*)(p) + 4, y_); }",
    "#define ZERO8(p) { *(uint64_t*)(p) = 0; }",
    "#define CP16(d, s) { *(uint64_t*)(d) = *(const uint64_t*)(s); *(uint64_t*)((uint8_t*)(d) + 8) = *(const uint64_t*)((const uint8_t*)(s) + 8); }",
    "#define CP20(d, s) { *(uint64_t*)(d) = *(const uint64_t*)(s); *(uint64_t*)((uint8_t*)(d) + 8) = *(const uint64_t*)((const uint8_t*)(s) + 8); *(uint32_t*)((uint8_t*)(d) + 16) = *(const uint32_t*)((const uint8_t*)(s) + 16); }",
    "#define CP32(d, s) { *(uint64_t*)(d) = *(const uint64_t*)(s); *(uint64_t*)((uint8_t*)(d) + 8) = *(const uint64_t*)((const uint8_t*)(s) + 8); *(uint64_t*)((uint8_t*)(d) + 16) = *(const uint64_t*)((const uint8_t*)(s) + 16); *(uint64_t*)((uint8_t*)(d) + 24) = *(const uint64_t*)((const uint8_t*)(s) + 24); }",
    "#define EQ20(a, b) (*(const uint64_t*)(a) == *(const uint64_t*)(b) && *(const uint64_t*)((const uint8_t*)(a) + 8) == *(const uint64_t*)((const uint8_t*)(b) + 8) && *(const uint32_t*)((const uint8_t*)(a) + 16) == *(const uint32_t*)((const uint8_t*)(b) + 16))",
    "#define EQ32(a, b) (*(const uint64_t*)(a) == *(const uint64_t*)(b) && *(const uint64_t*)((const uint8_t*)(a) + 8) == *(const uint64_t*)((const uint8_t*)(b) + 8) && *(const uint64_t*)((const uint8_t*)(a) + 16) == *(const uint64_t*)((const uint8_t*)(b) + 16) && *(const uint64_t*)((const uint8_t*)(a) + 24) == *(const uint64_t*)((const uint8_t*)(b) + 24))",
    "",
    "/* ───── Erreurs : (message, longueur, code) passés à rollback */",
  );
  const errLines = () => errs.list.map((e) => `#define E_${cid(e.name)} (uint32_t)${cstr(e.name)}, ${e.name.length}, ${e.code}LL${e.message ? ` /* ${oneLine(e.message)} */` : ""}`);
  p.push("@@ERRORS@@", "");
  p.push(
    ...(uses.has("sha") ? hashesC() : []),
    "/* ───── Contexte de l'appel */",
    "static uint8_t g_self[20];   /* compte qui porte le Hook (le « contrat ») */",
    "static uint8_t g_caller[20]; /* sfAccount de la transaction : qui a signé */",
    "static uint8_t g_amt[48];    /* sfAmount d'un Payment entrant */",
    "static uint64_t g_value;     /* montant natif joint, en drops */",
    "static int g_pay;            /* 0 = Invoke, 1 = Payment natif, 2 = Payment d'un IOU */",
    "static int g_claimed;        /* l'IOU joint a été comptabilisé par un transfert */",
    ...(uses.has("cosign")
      ? [
          "static uint8_t g_cd[32];     /* empreinte de l'appel, signée par les cosignataires */",
          `static uint8_t g_cos[${MAX_COSIGNERS}][20]; /* comptes dont la cosignature jointe est valide */`,
          `static int g_cok[${MAX_COSIGNERS}];`,
          "/* sans branchement (| et &) : chaque && ou || ajouterait un bloc imbriqué, et le nœud en refuse plus de 16 */",
          "#define EQ20B(a, b) ((*(const uint64_t*)(a) == *(const uint64_t*)(b)) & (*(const uint64_t*)((const uint8_t*)(a) + 8) == *(const uint64_t*)((const uint8_t*)(b) + 8)) & (*(const uint32_t*)((const uint8_t*)(a) + 16) == *(const uint32_t*)((const uint8_t*)(b) + 16)))",
          `#define _signed(w) (EQ20B(w, g_caller)${[...Array(MAX_COSIGNERS).keys()].map((j) => ` | ((g_cok[${j}] != 0) & EQ20B(w, g_cos[${j}]))`).join("")})`,
        ]
      : []),
    "",
    "/* ───── Arithmétique vérifiée (64 bits) : un dépassement rejette la transaction */",
    "INLINE uint64_t _uadd(uint64_t a, uint64_t b, uint32_t ep, uint32_t el, int64_t ec) { if (a + b < a) rollback(ep, el, ec); return a + b; }",
    "INLINE uint64_t _usub(uint64_t a, uint64_t b, uint32_t ep, uint32_t el, int64_t ec) { if (b > a) rollback(ep, el, ec); return a - b; }",
    "/* produit par moitiés de 32 bits : écrit avec une division (`b > MAX / a`), le compilateur y reconnaît un produit sur 128 bits */",
    "/* et appelle `__multi3`, fonction absente de l'API des Hooks — le nœud refuse alors l'installation (temMALFORMED) */",
    "INLINE uint64_t _umul(uint64_t a, uint64_t b, uint32_t ep, uint32_t el, int64_t ec) {",
    "    uint64_t ah = a >> 32, al = a & 0xFFFFFFFFULL, bh = b >> 32, bl = b & 0xFFFFFFFFULL;",
    "    uint64_t mid = ah * bl + al * bh; /* si ah et bh sont non nuls, dépassement ; sinon l'un des deux produits est nul */",
    "    uint64_t lo = al * bl;",
    "    uint64_t r = (mid << 32) + lo;",
    "    if (((ah != 0) & (bh != 0)) | ((mid >> 32) != 0) | (r < lo)) rollback(ep, el, ec);",
    "    return r;",
    "}",
    "INLINE uint64_t _udiv(uint64_t a, uint64_t b, uint32_t ep, uint32_t el, int64_t ec) { if (b == 0) { rollback(ep, el, ec); return 0; } return a / b; }",
    "INLINE uint64_t _umod(uint64_t a, uint64_t b, uint32_t ep, uint32_t el, int64_t ec) { if (b == 0) { rollback(ep, el, ec); return 0; } return a % b; }",
    "INLINE uint64_t _ufit(uint64_t a, uint64_t max, uint32_t ep, uint32_t el, int64_t ec) { if (a > max) rollback(ep, el, ec); return a; }",
    "INLINE uint64_t _ufit_s(int64_t a, uint32_t ep, uint32_t el, int64_t ec) { if (a < 0) rollback(ep, el, ec); return (uint64_t)a; }",
    "#define I64_MAX 0x7FFFFFFFFFFFFFFFLL",
    "#define I64_MIN (-I64_MAX - 1)",
    "INLINE int64_t _sadd(int64_t a, int64_t b, uint32_t ep, uint32_t el, int64_t ec) { if ((b > 0 && a > I64_MAX - b) || (b < 0 && a < I64_MIN - b)) { rollback(ep, el, ec); return 0; } return a + b; }",
    "INLINE int64_t _ssub(int64_t a, int64_t b, uint32_t ep, uint32_t el, int64_t ec) { if ((b < 0 && a > I64_MAX + b) || (b > 0 && a < I64_MIN + b)) { rollback(ep, el, ec); return 0; } return a - b; }",
    "INLINE int64_t _smul(int64_t a, int64_t b, uint32_t ep, uint32_t el, int64_t ec) {",
    "    if (a == 0 || b == 0) return 0;",
    "    if ((a == -1 && b == I64_MIN) || (b == -1 && a == I64_MIN)) { rollback(ep, el, ec); return 0; }",
    "    int64_t r = (int64_t)((uint64_t)a * (uint64_t)b);",
    "    if (r / b != a) { rollback(ep, el, ec); return 0; }",
    "    return r;",
    "}",
    "INLINE int64_t _sdiv(int64_t a, int64_t b, uint32_t ep, uint32_t el, int64_t ec) { if (b == 0 || (a == I64_MIN && b == -1)) { rollback(ep, el, ec); return 0; } return a / b; }",
    "INLINE int64_t _smod(int64_t a, int64_t b, uint32_t ep, uint32_t el, int64_t ec) { if (b == 0 || (a == I64_MIN && b == -1)) { rollback(ep, el, ec); return 0; } return a % b; }",
    "INLINE int64_t _sfit(int64_t a, int64_t min, int64_t max, uint32_t ep, uint32_t el, int64_t ec) { if (a < min || a > max) rollback(ep, el, ec); return a; }",
    "",
    "/* ───── Clés d'état : SHA-512Half (util_sha512h) */",
    `INLINE void _hash(uint8_t* out, const uint8_t* in, uint32_t len) { if (util_sha512h((uint32_t)out, 32, (uint32_t)in, len) != 32) rollback(${errs.internal("StateWriteFailed", INTERNAL.StateWriteFailed)}); }`,
    "/* clé de stockage d'un enregistrement = hash(index de l'état ‖ clé) : deux états ne se recouvrent pas */",
    "INLINE void _skey(uint8_t* out, uint8_t idx, const uint8_t* key) { uint8_t b[33]; b[0] = idx; CP32(b + 1, key); _hash(out, b, 33); }",
    "",
  );
  if (uses.has("iou")) {
    p.push(
      "/* ───── Jetons : IOU à trustline. Émetteur = adresse du jeton ; devise et décimales fixées à l'installation. */",
      "static uint8_t g_cur[20]; /* HookParameter CUR : code de devise sur 20 octets */",
      "static uint8_t g_dec;     /* HookParameter DEC : 1 unité entière = 10^-DEC IOU (0..15) */",
      "static int g_cfg;",
      "INLINE void _cfg(void) {",
      "    if (g_cfg) return;",
      `    if (hook_param((uint32_t)g_cur, 20, SBUF_STR("CUR")) != 20) ROLLBACK(${errs.internal("ConfigMissing", INTERNAL.ConfigMissing)});`,
      `    if (hook_param((uint32_t)&g_dec, 1, SBUF_STR("DEC")) != 1 || g_dec > 15) ROLLBACK(E_ConfigMissing);`,
      "    g_cfg = 1;",
      "}",
      "/* Le Payment joint doit apporter exactement `amount` unités du jeton `issuer`. */",
      "INLINE void _iou_in(const uint8_t* issuer, uint64_t amount) {",
      `    if (g_pay != 2 || g_claimed) ROLLBACK(${errs.internal("IncorrectTokenAmount", INTERNAL.IncorrectTokenAmount)});`,
      "    _cfg();",
      "    if (!EQ20(g_amt + 8, g_cur) || !EQ20(g_amt + 28, issuer)) ROLLBACK(E_IncorrectTokenAmount);",
      "    int64_t xfl = float_sto_set((uint32_t)g_amt, 8);",
      "    if (xfl <= 0) ROLLBACK(E_IncorrectTokenAmount);",
      "    int64_t units = float_int(xfl, g_dec, 0);",
      "    if (units <= 0 || (uint64_t)units != amount) ROLLBACK(E_IncorrectTokenAmount);",
      "    /* refuse les fractions plus fines que 10^-DEC (float_int tronque) */",
      "    if (float_compare(float_set(-(int32_t)g_dec, units), xfl, COMPARE_EQUAL) != 1) ROLLBACK(E_IncorrectTokenAmount);",
      "    g_claimed = 1;",
      "}",
      "",
    );
  }
  if (uses.has("emit")) {
    const dm = errs.internal("DestinationMissing", INTERNAL.DestinationMissing);
    const ef = errs.internal("EmitFailed", INTERNAL.EmitFailed);
    const big = errs.internal("AmountTooLarge", INTERNAL.AmountTooLarge);
    p.push(
      "/* ───── Sortie d'actifs : le compte du Hook émet un Payment (appliqué APRÈS la transaction en cours) */",
      "/* `amt` : champ Amount déjà sérialisé (9 octets en natif, 49 pour un IOU). */",
      "INLINE void _emit_payment(const uint8_t* dest, const uint8_t* amt, uint32_t amt_len) {",
      "    uint8_t tx[300];",
      "    uint8_t* p = tx;",
      "    uint32_t seq = (uint32_t)ledger_seq();",
      "    p[0] = 0x12; p[1] = 0; p[2] = ttPAYMENT; p += 3;          /* TransactionType */",
      "    p[0] = 0x22; WR32(p + 1, 0x80000000U); p += 5;            /* Flags = tfCANONICAL */",
      "    p[0] = 0x24; WR32(p + 1, 0); p += 5;                      /* Sequence = 0 */",
      "    p[0] = 0x20; p[1] = 0x1A; WR32(p + 2, seq + 1); p += 6;   /* FirstLedgerSequence */",
      "    p[0] = 0x20; p[1] = 0x1B; WR32(p + 2, seq + 5); p += 6;   /* LastLedgerSequence */",
      "    if (amt_len == 9) { p[0] = amt[0]; *(uint64_t*)(p + 1) = *(const uint64_t*)(amt + 1); }",
      "    else { p[0] = amt[0]; CP32(p + 1, amt + 1); *(uint64_t*)(p + 33) = *(const uint64_t*)(amt + 33); *(uint64_t*)(p + 41) = *(const uint64_t*)(amt + 41); }",
      "    p += amt_len;                                             /* Amount */",
      "    uint8_t* fee = p;",
      "    p[0] = 0x68; WR64(p + 1, 0x4000000000000000ULL); p += 9;  /* Fee (fixé plus bas) */",
      "    p[0] = 0x73; p[1] = 0x00; p += 2;                         /* SigningPubKey vide */",
      "    p[0] = 0x81; p[1] = 0x14; CP20(p + 2, g_self); p += 22;   /* Account */",
      "    p[0] = 0x83; p[1] = 0x14; CP20(p + 2, dest); p += 22;     /* Destination */",
      "    int64_t dl = etxn_details((uint32_t)p, 138);              /* EmitDetails */",
      `    if (dl < 0) ROLLBACK(${ef});`,
      "    p += dl;",
      "    int64_t f = etxn_fee_base((uint32_t)tx, (uint32_t)(p - tx));",
      "    if (f < 0) ROLLBACK(E_EmitFailed);",
      "    WR64(fee + 1, 0x4000000000000000ULL | (uint64_t)f);",
      "    uint8_t h[32];",
      "    if (emit((uint32_t)h, 32, (uint32_t)tx, (uint32_t)(p - tx)) != 32) ROLLBACK(E_EmitFailed);",
      "}",
      "INLINE void _pay_native(const uint8_t* dest, uint64_t drops) {",
      `    if (drops > 100000000000000000ULL) ROLLBACK(${big});`,
      "    uint8_t kl[34];",
      "    /* le destinataire doit exister : sinon le paiement émis échouerait après coup */",
      `    if (util_keylet((uint32_t)kl, 34, KEYLET_ACCOUNT, (uint32_t)dest, 20, 0, 0, 0, 0) != 34 || slot_set((uint32_t)kl, 34, 1) != 1) ROLLBACK(${dm});`,
      "    uint8_t amt[9];",
      "    amt[0] = 0x61; WR64(amt + 1, 0x4000000000000000ULL | drops);",
      "    _emit_payment(dest, amt, 9);",
      "}",
    );
    if (uses.has("iou"))
      p.push(
        "INLINE void _pay_iou(const uint8_t* dest, const uint8_t* issuer, uint64_t amount) {",
        "    _cfg();",
        "    /* un IOU porte 16 chiffres significatifs : au-delà, le montant ne serait pas exact */",
        "    if (amount == 0 || amount >= 10000000000000000ULL) ROLLBACK(E_AmountTooLarge);",
        "    if (!EQ20(dest, issuer)) {",
        "        uint8_t kl[34];",
        "        /* le destinataire doit avoir une trustline vers l'émetteur */",
        "        if (util_keylet((uint32_t)kl, 34, KEYLET_LINE, (uint32_t)dest, 20, (uint32_t)issuer, 20, (uint32_t)g_cur, 20) != 34 || slot_set((uint32_t)kl, 34, 1) != 1) ROLLBACK(E_DestinationMissing);",
        "    }",
        "    int64_t xfl = float_set(-(int32_t)g_dec, (int64_t)amount);",
        "    if (xfl <= 0) ROLLBACK(E_AmountTooLarge);",
        "    uint8_t amt[49];",
        "    if (float_sto((uint32_t)amt, 49, (uint32_t)g_cur, 20, (uint32_t)issuer, 20, xfl, sfAmount) != 49) ROLLBACK(E_EmitFailed);",
        "    _emit_payment(dest, amt, 49);",
        "}",
      );
    p.push("");
  }
  errs.internal("UnclaimedTokens", INTERNAL.UnclaimedTokens);
  p.push(
    "/* Fin normale d'un point d'entrée : la transaction est acceptée. */",
    "#define _finish_code(name, code) { if (g_pay == 2 && !g_claimed) { rollback(E_UnclaimedTokens); } else { accept(SBUF(name), code); } }",
    "#define _finish(name) _finish_code(name, 0)",
    "",
  );
  // les erreurs internes déclarées par le prélude doivent figurer dans la table
  // les outils du prélude ne rendent rien : leur refus sort par ROLLBACK_V
  return p.map((l) => (l === "@@ERRORS@@" ? errLines().join("\n") : l.startsWith("#define ROLLBACK") ? l : l.replaceAll("ROLLBACK(", "ROLLBACK_V(")));
}

// ───────────────────────────── module

export function generateXrpl(m: PivotModule, opts: XrplOptions = {}): XrplOutput {
  // les sous-programmes sont dépliés dans les points d'entrée ; un appel à un autre programme bloque le sien
  m = inlineFunctions(m);
  m = {
    ...m,
    entrypoints: m.entrypoints.map((ep) => {
      let foreign = "";
      walkStmts(ep.body, (st) => {
        for (const e of stmtExprs(st)) walkExpr(e, (x) => (x.k === "xcall" || (x.k === "call" && x.fn === "ots_verify")) && (foreign = x.k === "xcall" ? "appel à un autre programme" : "ots_verify"));
      });
      return foreign ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: foreign, reason: "pas encore traduit pour cette cible" }] } : ep;
    }),
  };
  const gen = { guard: 1, bounds: [] as number[] };
  const base = opts.name ?? m.name;
  const states = stateInfo(m);
  const errs = new Errors(m);
  const uses: Ctx["uses"] = new Set();
  const badConsts = new Map<string, string>();
  const warnings: string[] = [];

  const mk = (ep: Entrypoint): Ctx => ({ m, opts, ep, states, errs, badConsts, scope: new Map(ep.params.map((p) => [p.name, p.type])), failed: new Set(), pre: [], tmp: 0, todos: [], uses, emits: 0, gen, mul: 1, cost: 0, cosigned: false, raw: [], keys: new Map(), loads: new Map(), chars: 0, weight: 0, tools: { instructions: 0, bytes: 0 } });

  // constantes
  const consts: string[] = [];
  for (const c of m.consts) {
    try {
      const ctx = mk({ name: "_", params: [], body: [] });
      const lay = layoutOf(m, c.type);
      if (lay.kind === "addr" || lay.kind === "h256") {
        if (c.value.k !== "lit") throw new Untranslatable("constante d'adresse non littérale");
        consts.push(`static const uint8_t C_${cid(c.name)}[${lay.bytes}] = ${lit(ctx, c.value).replace(/^\(\(const uint8_t\[\d+\]\)(\{.*\})\)$/, "$1")};`);
      } else {
        const v = coerce(ctx, c.value, c.type);
        if (ctx.pre.length) throw new Untranslatable("constante qui lit l'état");
        consts.push(`#define C_${cid(c.name)} ((${ctype(lay)})(${v}))`);
      }
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      badConsts.set(c.name, oneLine(e.message));
      consts.push(`/* TODO(port): constante ${c.name} non traduite : ${oneLine(e.message)} */`);
    }
  }

  // points d'entrée
  const eps: EpCode[] = [];
  const report: XrplEntrypointReport[] = [];
  m.entrypoints.forEach((ep, i) => {
    eps.push(entrypoint(mk(ep), i));
  });
  // plafond du Hook : tous les points d'entrée traduits partagent le même budget. S'il est dépassé,
  // les plus légers sont gardés et les autres bloqués — sinon le nœud refuserait le Hook ENTIER.
  const over = "plafond d'un Hook dépassé (65 535 instructions au pire, boucles comptées à leur maximum, et 65 535 octets, tous points d'entrée additionnés — estimation) : les points d'entrée les plus légers ont été gardés, celui-ci est à porter dans un autre Hook du même compte";
  const used = { ...COST.hook };
  for (const i of eps.map((_, j) => j).filter((j) => !eps[j].todos.length).sort((a, b) => eps[a].estimate.instructions - eps[b].estimate.instructions || a - b)) {
    const e = eps[i].estimate;
    if (used.instructions + e.instructions <= HOOK_BUDGET.instructions && used.bytes + e.bytes <= HOOK_BUDGET.bytes) {
      used.instructions += e.instructions;
      used.bytes += e.bytes;
    } else {
      eps[i].todos.push(over);
      eps[i].lines = eps[i].render();
    }
  }
  m.entrypoints.forEach((ep, i) => report.push({ name: ep.name, index: i, ported: eps[i].todos.length === 0, todos: eps[i].todos, estimate: eps[i].estimate }));
  if (m.entrypoints.length > 250 || m.state.length > 250) throw new Error("gen-xrpl : plus de 250 points d'entrée ou états (EP et l'indice d'état tiennent sur 1 octet, les dernières valeurs sont réservées)");

  // écarts de modèle
  warnings.push("Cible : Hook sur Xahau. Le XRPL principal n'exécute pas de Hooks ; la monnaie native de Xahau est XAH (en drops), pas XRP.");
  warnings.push("Non compilé par ce générateur : compiler en WASM (clang wasm32 + hook-cleaner + guard_checker, ou `buildHook` de src/xahau-hook.ts) puis tester sur un nœud Xahau avant tout usage.");
  warnings.push("Les entiers sont calculés sur 64 bits : un type plus large (uint128/uint256) est accepté tant que la valeur tient sur 64 bits, sinon la transaction est rejetée.");
  if (uses.has("emit")) warnings.push("Sorties d'actifs NON atomiques : le Payment émis est appliqué après la transaction. S'il échoue (réserve du compte du Hook insuffisante, trustline gelée ou plafonnée…), l'état du Hook reste modifié. Le Hook vérifie seulement que le destinataire (ou sa trustline) existe.");
  if (uses.has("iou")) warnings.push("Jetons fongibles → IOU à trustline : l'adresse du jeton est le compte ÉMETTEUR ; la devise (CUR, 20 octets) et l'échelle (DEC, 0..15) sont des HookParameters d'installation, communs à tous les jetons du Hook. Montants limités à 16 chiffres significatifs. MPT non pris en charge.");
  if (uses.has("cosign")) warnings.push(`Cosignataires : un Hook ne voit qu'un signataire, celui de la transaction. Chaque cosignataire enregistre d'abord sa clé publique, une fois, par un paiement de ${COSIGN_DEPOSIT} drops au Hook avec \`EP\` = ${COSIGN_REGISTER_EP} (la clé retenue est celle qui signe ce paiement ; le dépôt couvre la réserve de l'entrée d'état). Ensuite il joint aux appels sa signature en HookParameters \`S0\`, \`S1\`… (son compte sur 20 octets, puis la signature) sur une empreinte qui couvre le compte du Hook, l'appelant, le numéro de sa transaction, le point d'entrée, le montant joint et tous les arguments (calcul : \`cosignDigest\`, src/xahau-hook.ts). Au plus ${MAX_COSIGNERS} cosignatures ; une transaction par ticket (numéro 0) est refusée.`);
  if (gen.bounds.length) warnings.push(`Boucles : chacune est bornée par une garde (${gen.bounds.join(", ")} tour(s) au plus, d'après la taille des listes ou l'option loopBound) ; au-delà, le nœud annule la transaction. Une liste tient dans un HookParameter (${MAX_PARAM_BYTES} octets).`);
  if (uses.has("event")) warnings.push("Events → `trace` : visibles dans le journal de débogage d'un nœud, absents du ledger. Un indexeur doit lire les transactions et l'état du Hook.");
  if ([...states.values()].some((s) => !s.bad)) warnings.push("Chaque entrée d'état augmente la réserve du compte du Hook (payée par ce compte, pas par l'appelant). Lire ou modifier un enregistrement absent rejette la transaction.");
  if (m.keyFns.length) warnings.push("Clés dérivées par SHA-512Half : elles diffèrent des adresses de la chaîne d'origine (PDA Solana, keccak EVM).");
  for (const s of states.values()) if (s.bad) warnings.push(`État « ${s.st.name} » non représentable (${s.bad}) : les points d'entrée qui l'utilisent sont bloqués.`);

  // ───── fichier C
  const c: string[] = [];
  c.push(`/* SPDX-License-Identifier: ${spdx(m.source.license)} */`);
  c.push("/*");
  c.push(` * Hook Xahau \`${base}\` — porté depuis ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""} \`${m.name}\`${m.source.programId ? ` (${m.source.programId})` : ""} via le format pivot.`);
  c.push(` * ${opts.generator ?? "Généré par pivot-ir (gen-xrpl)"}. Lire ${base}.PORTAGE.md avant tout déploiement.`);
  c.push(" *");
  c.push(" * Appel : transaction Invoke (ou Payment pour joindre des fonds) vers le compte du Hook,");
  c.push(" * HookParameter EP = index du point d'entrée (1 octet), puis un HookParameter par paramètre.");
  c.push(" */");
  const pre = prelude(uses, errs);
  // le prélude peut avoir déclaré des erreurs : régénérer la table complète
  c.push(...pre);
  if (consts.length) c.push("/* ───── Constantes */", ...consts, "");
  const valueStates = [...states.values()].filter((s) => s.st.layout === "value" && !s.bad);
  if (m.state.length) {
    c.push("/* ───── État (valeurs sérialisées en gros-boutiste) */");
    for (const s of states.values()) {
      if (s.st.doc) c.push(`/* ${oneLine(s.st.doc)} */`);
      if (s.bad) c.push(`/* TODO(port): état ${s.st.name} non représentable : ${s.bad} */`);
      else if (s.st.layout === "records") c.push(`/* ${s.st.name} [index ${s.index}] : ${s.size} octets = marqueur(1) ${s.fields.map((f) => `${f.name}@${f.off}(${f.lay.bytes})`).join(" ")} */`);
      else if (s.struct) c.push(`/* ${s.st.name} [index ${s.index}] : ${s.st.layout} de struct ${s.struct.name}, ${s.size} octets = ${s.fields.map((f) => `${f.name}@${f.off}(${f.lay.bytes})`).join(" ")} (entrée absente = tout à zéro) */`);
      else c.push(`/* ${s.st.name} [index ${s.index}] : ${s.st.layout}, ${s.size} octets */`);
    }
    for (const s of valueStates) c.push(`static const uint8_t SK_${cid(s.st.name)}[32] = {0xFF, ${s.index}};`);
    c.push("");
  }
  const kd = keyFnDefs(m);
  if (kd.length) c.push("/* ───── Dérivation des clés */", ...kd);
  c.push("/* ───── Points d'entrée */");
  for (const e of eps) c.push(...e.lines, "");
  c.push(
    "/* ───── Entrée du Hook */",
    "int64_t hook(uint32_t reserved) {",
    "    _g(1, 1); /* garde obligatoire, même sans boucle */",
    "    hook_account((uint32_t)g_self, 20);",
    "    otxn_field((uint32_t)g_caller, 20, sfAccount);",
    "    /* transactions sortantes du compte (dont les paiements émis) : laissées passer */",
    '    if (EQ20(g_self, g_caller)) { accept(SBUF("outgoing"), 0); return 0; }',
    "    int64_t tt = otxn_type();",
    "    if (tt == ttPAYMENT) {",
    "        uint8_t fl[4];",
    `        if (otxn_field((uint32_t)fl, 4, sfFlags) == 4 && (RD32(fl) & tfPartialPayment)) { rollback(${errs.internal("PartialPayment", INTERNAL.PartialPayment)}); return 0; }`,
    "        int64_t n = otxn_field((uint32_t)g_amt, 48, sfAmount);",
    "        if (n == 8 && (g_amt[0] & 0xC0) == 0x40) { g_pay = 1; g_value = RD64(g_amt) & 0x3FFFFFFFFFFFFFFFULL; }",
    "        else if (n == 48) g_pay = 2;",
    `        else { rollback(${errs.internal("UnsupportedTransaction", INTERNAL.UnsupportedTransaction)}); return 0; }`,
    "    } else if (tt != ttINVOKE) { rollback(E_UnsupportedTransaction); return 0; }",
    "    /* volatile : relu à chaque test, sinon le compilateur fait de l'aiguillage une table de sauts, un bloc imbriqué par point d'entrée */",
    "    volatile uint8_t ep;",
    `    if (otxn_param((uint32_t)&ep, 1, SBUF_STR("EP")) != 1) { rollback(${errs.internal("NoEntrypoint", INTERNAL.NoEntrypoint)}); return 0; }`,
  );
  if (uses.has("cosign"))
    c.push(
      `    if (ep == ${COSIGN_REGISTER_EP}) { /* l'appelant enregistre la clé qui signe cette transaction comme sa clé de cosignature */`,
      "        uint8_t pk[34]; uint8_t kb[21]; uint8_t k[32]; /* le champ arrive précédé de sa longueur (1 octet) */",
      `        if (g_pay != 1 || g_value < ${COSIGN_DEPOSIT} || otxn_field((uint32_t)pk, 34, sfSigningPubKey) != 34 || pk[0] != 33) { rollback(${errs.internal("BadKeyRegistration", INTERNAL.BadKeyRegistration)}); return 0; }`,
      `        kb[0] = ${COSIGN_KEY_INDEX}; CP20(kb + 1, g_caller); _hash(k, kb, 21);`,
      `        if (state_set((uint32_t)(pk + 1), 33, (uint32_t)k, 32) != 33) { rollback(${errs.internal("StateWriteFailed", INTERNAL.StateWriteFailed)}); return 0; }`,
      '        accept(SBUF("cosign_key"), 0); return 0;',
      "    }",
    );
  // à plat (pas de `else if` en cascade) : le nœud refuse plus de 16 blocs imbriqués
  m.entrypoints.forEach((ep, i) => c.push(`    if (ep == ${i}) return ep_${cid(ep.name)}(reserved);`));
  c.push(`    rollback(${errs.internal("UnknownEntrypoint", INTERNAL.UnknownEntrypoint)});`, "    return 0;", "}", "");
  // table d'erreurs finale (toutes les erreurs internes sont maintenant connues)
  const errTable = errs.list.map((e) => `#define E_${cid(e.name)} (uint32_t)${cstr(e.name)}, ${e.name.length}, ${e.code}LL${e.message ? ` /* ${oneLine(e.message)} */` : ""}`).join("\n");
  const start = c.findIndex((l) => l.startsWith("#define E_"));
  if (start >= 0) c[start] = errTable;

  // ───── manifeste
  const manifest = {
    hook: base,
    network: "xahau",
    source: m.source,
    hookOn: ["Invoke", "Payment"],
    cosign: uses.has("cosign") ? { registerEp: COSIGN_REGISTER_EP, deposit: COSIGN_DEPOSIT, parameter: "S0, S1… : compte du cosignataire (20 octets) puis sa signature de l'empreinte de l'appel" } : null,
    installParameters: uses.has("iou")
      ? [
          { key: "CUR", hexKey: hex("CUR"), bytes: 20, doc: "code de devise de l'IOU (format 20 octets)" },
          { key: "DEC", hexKey: hex("DEC"), bytes: 1, doc: "échelle : 1 unité entière = 10^-DEC IOU (0..15)" },
        ]
      : [],
    entrypoints: m.entrypoints.map((ep, i) => ({
      name: ep.name,
      ep: i,
      transaction: eps[i].payable || eps[i].tokenIn ? "Payment" : "Invoke",
      attach: eps[i].tokenIn ? "iou" : eps[i].payable ? "native" : "none",
      emits: eps[i].emits,
      cosigners: eps[i].cosigned ? Math.max(0, Math.min(MAX_COSIGNERS, MAX_PARAMS - 1 - ep.params.length)) : 0,
      ported: report[i].ported,
      todos: report[i].todos,
      estimate: report[i].estimate,
      params: ep.params.map((p) => {
        let bytes: number | null = null;
        try {
          const list = listOf(m, p.type);
          if (list) return { name: p.name, hexKey: hex(p.name), type: tname(p.type), bytes: list.lay.bytes, max: list.cap, encoding: `liste : éléments de ${list.lay.bytes} octets bout à bout (au plus ${list.cap}) ; paramètre absent = liste vide` };
          bytes = layoutOf(m, p.type).bytes;
        } catch {
          /* paramètre non représentable : déjà signalé en TODO */
        }
        return { name: p.name, hexKey: hex(p.name), type: tname(p.type), bytes, encoding: bytes === null ? null : p.type.k === "address" ? "AccountID (20 octets)" : p.type.k === "bytes32" ? "32 octets" : "entier gros-boutiste" };
      }),
    })),
    state: [...states.values()].map((s) => ({
      name: s.st.name,
      index: s.index,
      layout: s.st.layout,
      unsupported: s.bad ?? null,
      bytes: s.bad ? null : s.size,
      storageKey: s.st.layout === "value" ? `0xFF ${s.index} puis 30 octets nuls` : `SHA-512Half(${s.index} ‖ clé)`,
      fields: s.fields.map((f) => ({ name: f.name, offset: f.off, bytes: f.lay.bytes, type: tname(f.type) })),
    })),
    keyFns: m.keyFns.map((k) => ({ name: k.name, derivation: `SHA-512Half(${k.parts.map((p) => (p.k === "lit" ? `"${p.value}" (32 octets)` : p.name)).join(" ‖ ")})` })),
    errors: errs.list.map((e) => ({ name: e.name, code: e.code, message: e.message ?? null })),
  };

  // ───── rapport
  const ok = report.filter((r) => r.ported).length;
  const md: string[] = [];
  md.push(`# Portage de \`${m.name}\` vers un Hook Xahau`, "");
  md.push(`Source : ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""}${m.source.license ? ` — licence ${m.source.license}` : ""}.`, "");
  md.push(`**${ok}/${report.length} point(s) d'entrée traduits sans TODO.** Un point d'entrée avec TODO rejette toute transaction (\`rollback("NotPorted")\`).`, "");
  md.push("| EP | Point d'entrée | Transaction | État |", "|---|---|---|---|");
  for (const r of report) md.push(`| ${r.index} | \`${r.name}\` | ${manifest.entrypoints[r.index].transaction} | ${r.ported ? "traduit" : `**TODO** (${r.todos.length})`} |`);
  md.push("");
  const total = report.filter((r) => r.ported).reduce((a, r) => ({ instructions: a.instructions + r.estimate.instructions, bytes: a.bytes + r.estimate.bytes }), { ...COST.hook });
  md.push(`Taille estimée du Hook compilé : ${total.instructions} instructions au pire (boucles comptées à leur maximum) et ${total.bytes} octets ; le nœud refuse au-delà de 65 535 pour l'une comme pour l'autre. Estimation prudente d'après le C écrit, pas une mesure : seule l'installation sur un nœud (ou \`guard_checker\`) tranche.`, "");
  if (report.some((r) => !r.ported)) {
    md.push("## À porter à la main", "");
    for (const r of report.filter((x) => !x.ported)) {
      md.push(`- \`${r.name}\``);
      for (const t of r.todos) md.push(`  - ${t}`);
    }
    md.push("");
  }
  md.push("## Écarts de modèle", "", ...warnings.map((w) => `- ${w}`), ...m.warnings.map((w) => `- (source) ${w}`), "");
  md.push(
    "## Compilation (non faite par le générateur)",
    "",
    "`buildHook` (src/xahau-hook.ts) le fait avec `zig cc` et nettoie le binaire ; à la main :",
    "",
    "```bash",
    `clang --target=wasm32-unknown-unknown -mcpu=mvp -O2 -mllvm -rotation-max-header-size=0 -nostdlib -fno-builtin -Wl,--no-entry -Wl,--export=hook -Wl,--allow-undefined -o ${base}.wasm ${base}.hook.c`,
    `hook-cleaner ${base}.wasm      # XRPLF/hook-cleaner-c`,
    `guard_checker ${base}.wasm     # Xahau/xahaud (include/xrpl/hook/guard_checker.cpp)`,
    "```",
    "",
    "Trois règles du nœud à connaître : chaque boucle commence par sa garde (d'où l'option du compilateur qui interdit de dupliquer l'en-tête des boucles) ; pas plus de 16 blocs imbriqués ; au plus 65 535 instructions au pire, boucles comptées à leur maximum (au-delà, l'installation est refusée sans message).",
    "",
  );
  md.push(`Installer avec \`SetHook\` (HookOn = Invoke + Payment)${uses.has("iou") ? ", HookParameters `CUR` et `DEC`" : ""}. Le détail des paramètres, de l'état et des codes d'erreur est dans \`${base}.hook.json\`.`, "");

  const blockedNames = report.filter((r) => !r.ported).map((r) => r.name);
  return { files: { [`${base}.hook.c`]: c.join("\n"), [`${base}.hook.json`]: JSON.stringify(manifest, null, 2) + "\n", [`${base}.PORTAGE.md`]: md.join("\n") }, entrypoints: report, stats: { entrypoints: report.length, blocked: blockedNames.length, blockedNames }, warnings };
}

function hex(s: string): string {
  return Buffer.from(s).toString("hex").toUpperCase();
}

function spdx(license?: string): string {
  if (!license) return "UNLICENSED";
  const id = license.split(" ")[0];
  return /^[A-Za-z0-9.\-+]+$/.test(id) && !/inconnue/.test(license) ? id : "UNLICENSED";
}
