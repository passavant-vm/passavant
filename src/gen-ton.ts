// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → TON : un contrat FunC (un seul fichier .fc, sans stdlib).
//
// Modèle d'exécution généré :
// - un appel est un MESSAGE INTERNE : opcode du point d'entrée (32 bits), identifiant de requête
//   (64 bits), montant joint annoncé (Coins), puis les paramètres dans l'ordre (voir `manifest`) ;
// - `caller` = hash (256 bits) de l'adresse de l'expéditeur, chaîne de travail 0 seulement ; une
//   adresse pivot est ce hash, `self` celui du contrat ;
// - le montant joint est ANNONCÉ dans le message : la valeur du message doit le couvrir, plus une
//   provision de gaz (`minGas`) ; le contrat garde le montant annoncé et rend le reste à l'appelant
//   (`excesses`, ou `result` quand le point d'entrée renvoie une valeur) ;
// - un échec est une exception TVM (code de sortie documenté dans `manifest.errors`) : rien n'est
//   écrit et le message revient à l'appelant ;
// - l'état vit dans la cellule persistante : valeurs à la suite, un dictionnaire (clé de 256 bits)
//   par `map` et par `records` ; une méthode de lecture `get_<état>` par état ;
// - événements : messages sortants externes (étiquette de 32 bits, puis les champs) ;
// - paiements natifs : messages sortants internes, depuis les fonds que le contrat doit au
//   programme (`storage::funds`, tenu à jour : montants joints moins paiements).
//
// - textes et octets : un « serpent » de cellules (127 octets par cellule, la suite dans la première
//   référence), toujours sous cette forme canonique dans le contrat ; vide = pas de cellule ;
// - listes de scalaires : en mémoire un tuple (255 éléments au plus), rangées en chaîne de cellules
//   (éléments à la suite, autant qu'il en tient, la suite dans la première référence) ;
// - sous-programmes (`icall`) : dépliés dans le pivot par `inlineSubprograms` (gen-anchor.ts) ;
// - cosignataires (`signed`) : même convention que l'interpréteur TON (ton-host/pivot_host.fc) : chaque
//   cosignataire envoie d'abord un message d'accord (`cosign::op_approve`) pour CET appel (empreinte du corps
//   du message) par CET appelant ; l'appel consomme l'accord (usage unique).
//
// Principe « ne jamais deviner » : ce que TON ne sait pas faire dans le même appel (jetons,
// appel d'un autre contrat avec valeur de retour, solde d'un tiers) ou que ce générateur n'écrit pas
// (listes de textes ou de structs, clés de table non scalaires, hachages) rend le point d'entrée
// bloquant : `throw(err::NotPorted)` en première instruction, et il est compté dans `stats`.
import { createHash } from "node:crypto";
import { inlineSubprograms } from "./gen-anchor.ts";
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type PivotModule, type StateVar, type Stmt, type Type } from "./ir.ts";

export interface TonOptions {
  /** nom de base des fichiers (défaut : nom du module) */
  name?: string;
  /** provision de gaz exigée en plus du montant joint, en nanotons (défaut : 0,05 TON) */
  minGas?: bigint;
  /**
   * `signed(x)` : un message TON n'a qu'un expéditeur. `"approve"` (défaut) : accord préalable de chaque
   * cosignataire par un message `op::approve`, comme l'interpréteur TON ; `"block"` bloque le point d'entrée ;
   * `"caller-only"` écrit `x == caller` (plus strict que la référence dès qu'il y a des cosignataires).
   */
  cosigners?: "approve" | "block" | "caller-only";
}

/** Un champ sérialisé dans une cellule. */
export interface TonField {
  name: string;
  /** type pivot (absent pour les champs propres au contrat généré) */
  type?: Type;
  /**
   * `uint`/`int` : entier de `bits` bits ; `bool` : 1 bit ; `coins` : VarUInteger 16 ; `dict` : HashmapE 256 ;
   * `bytes` (texte ou octets) et `list` : 1 bit de présence puis, s'il vaut 1, une référence (absent = vide).
   *   `bytes` : serpent de cellules, 127 octets au plus par cellule, la suite dans la première référence ;
   *   `list`  : éléments (`item`) à la suite, autant qu'il en tient dans 1 023 bits, la suite dans la première référence.
   */
  enc: "uint" | "int" | "bool" | "coins" | "dict" | "bytes" | "list";
  bits: number;
  /** `list` : forme d'un élément */
  item?: { enc: "uint" | "int" | "bool"; bits: number };
  /** `list` de taille fixe : nombre d'éléments */
  len?: number;
}

/** Des champs à la suite ; `cells[i]` = nombre de champs dans la i-ème cellule (chaque cellule suivante est la dernière référence de la précédente). */
export interface TonLayout {
  fields: TonField[];
  cells: number[];
}

export interface TonEntrypointReport {
  name: string;
  opcode: number;
  /** traduit entièrement (aucun TODO) */
  ported: boolean;
  todos: string[];
  payable: boolean;
  /** paramètres, après l'en-tête opcode(32) · query_id(64) · attached(Coins) */
  params: TonLayout;
  returns?: Type;
  /** méthode de lecture équivalente (points d'entrée `view` sans effet) */
  getter?: string;
  /** valeur renvoyée non scalaire : dans une cellule en référence du message `result`, selon cette disposition */
  returnsLayout?: TonLayout;
  /** le point d'entrée teste `signed` : ses paramètres commencent par l'ensemble `$cosigners` (voir `manifest.cosign`) */
  cosigners?: boolean;
}

export interface TonManifest {
  name: string;
  minGas: string;
  /** en-tête commun de tous les messages d'appel */
  header: string;
  entrypoints: TonEntrypointReport[];
  /** cellule de données : tout à zéro, dictionnaires vides, au dépôt */
  storage: TonLayout;
  states: { name: string; layout: StateVar["layout"]; getter: string; key?: Type; fields: TonField[]; struct: boolean }[];
  events: { name: string; tag: number; layout: TonLayout }[];
  /** code de sortie TVM → nom d'erreur */
  errors: Record<string, string>;
  replies: { excesses: number; result: number };
  keys: { name: string; params: string[] }[];
  /** formes des champs `bytes` et `list` (présent si le contrat en a) */
  encodings?: { bytes: string; list: string };
  /** cosignataires : message d'accord préalable (présent si un point d'entrée teste `signed`) */
  cosign?: { approve: number; message: string; set: string; note: string };
}

export interface TonOutput {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  /** le contrat FunC */
  contract: string;
  manifest: TonManifest;
  entrypoints: TonEntrypointReport[];
  stats: { entrypoints: number; blocked: number; blockedNames: string[] };
  warnings: string[];
}

/** `excesses` de la norme des jettons (TEP-74) : rend le surplus, sans autre effet attendu. */
export const TON_OP_EXCESSES = 0xd53276db;
/** Réponse qui porte la valeur renvoyée (Int257) et rend le surplus. */
export const TON_OP_RESULT = 0x70767201;
/** Bits déjà pris dans la première cellule d'un message d'appel : opcode, query_id, Coins (au plus 124). */
export const TON_HEADER_BITS = 32 + 64 + 124;
/** Place gardée dans une feuille de dictionnaire pour le reste de la clé (étiquette longue : 2 + 9 + 256 bits). */
const DICT_LABEL_BITS = 280;

const sha = (s: string | Uint8Array) => createHash("sha256").update(s).digest();
const tag32 = (s: string) => sha(s).readUInt32BE(0);
const hex256 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
const MASK256 = (1n << 256n) - 1n;

/** Clé dérivée, comme le contrat généré : SHA-256 de mots de 32 octets, repliés par groupes d'une cellule. */
export function tonKey(m: PivotModule, fn: string, words: bigint[]): string {
  const k = m.keyFns.find((x) => x.name === fn);
  if (!k) throw new Error(`fonction de clé ${fn} inconnue`);
  const parts = k.parts.map((p) => (p.k === "lit" ? BigInt(`0x${sha(p.value).toString("hex")}`) : BigInt.asUintN(256, words[k.params.findIndex((x) => x.name === p.name)])));
  const fold = (ws: bigint[]) => BigInt(`0x${sha(Buffer.concat(ws.map((w) => Buffer.from(w.toString(16).padStart(64, "0"), "hex")))).toString("hex")}`);
  let h = fold(parts.slice(0, 3));
  for (let i = 3; i < parts.length; i += 2) h = fold([h, ...parts.slice(i, i + 2)]);
  return hex256(h);
}

/** Répartit des champs en cellules : 1 023 bits et 3 références par cellule (la 4ᵉ mène à la suivante). */
export function packCells(fields: { enc: string; bits: number }[], usedBits = 0): number[] {
  const cells: number[] = [];
  let bits = usedBits;
  let refs = 0;
  let n = 0;
  for (const f of fields) {
    const ref = f.enc === "dict" || f.enc === "bytes" || f.enc === "list";
    const b = ref ? 1 : f.enc === "coins" ? 124 : f.bits;
    const r = ref ? 1 : 0;
    if (bits + b > 1023 || refs + r > 3) {
      cells.push(n);
      n = 0;
      bits = 0;
      refs = 0;
    }
    bits += b;
    refs += r;
    n++;
  }
  cells.push(n);
  return cells;
}

type Enc = { enc: "uint" | "int" | "bool"; bits: number };

/** Forme TVM d'un type pivot scalaire (undefined : pas un scalaire). */
export function tonScalar(m: PivotModule, t: Type | undefined): Enc | undefined {
  if (!t) return undefined;
  switch (t.k) {
    case "uint":
      return { enc: "uint", bits: t.bits };
    case "int":
      return { enc: "int", bits: t.bits };
    case "bool":
      return { enc: "bool", bits: 1 };
    case "address":
    case "bytes32":
      return { enc: "uint", bits: 256 };
    case "fbytes":
      return { enc: "uint", bits: t.len * 8 };
    case "named":
      return m.types.find((x) => x.name === t.name)?.kind === "enum" ? { enc: "uint", bits: 8 } : undefined;
    default:
      return undefined;
  }
}

const typeName = (t: Type | undefined): string => (!t ? "inconnu" : t.k === "uint" || t.k === "int" ? `${t.k}${t.bits}` : t.k === "named" ? t.name : t.k === "array" ? `${typeName(t.of)}[]` : t.k === "fbytes" ? `bytes${t.len}` : t.k);

/** Type FunC de la variable qui porte un champ : entier, cellule (texte, octets) ou tuple (liste). */
type Kind = "int" | "cell" | "tuple";
const kindOf = (f: { enc: string }): Kind => (f.enc === "bytes" || f.enc === "dict" ? "cell" : f.enc === "list" ? "tuple" : "int");
/** Largeur et signe d'un élément de liste (un booléen est rangé sur 1 bit signé : -1 = vrai). */
const itemArgs = (f: TonField) => `${f.item!.enc === "bool" ? 1 : f.item!.bits}, ${f.item!.enc === "uint" ? "false" : "true"}`;
const storeOp = (f: TonField, e: string) =>
  f.enc === "uint" ? `.store_uint(${e}, ${f.bits})` : f.enc === "int" ? `.store_int(${e}, ${f.bits})` : f.enc === "bool" ? `.store_int(${e}, 1)` : f.enc === "coins" ? `.store_coins(${e})` : f.enc === "list" ? `.store_dict(list::store(${e}, ${itemArgs(f)}))` : `.store_dict(${e})`;
const loadOp = (f: TonField, s: string) =>
  f.enc === "uint" ? `${s}~load_uint(${f.bits})` : f.enc === "int" ? `${s}~load_int(${f.bits})` : f.enc === "bool" ? `${s}~load_int(1)` : f.enc === "coins" ? `${s}~load_coins()` : f.enc === "list" ? `list::load(${s}~load_dict(), ${itemArgs(f)})` : `${s}~load_dict()`;

/** Expression FunC d'un constructeur qui range `exprs` selon `lay` (les cellules suivantes en références). */
function storeChain(lay: TonLayout, exprs: string[], head = "begin_cell()"): string {
  let acc: string | undefined;
  let end = lay.fields.length;
  for (let c = lay.cells.length - 1; c >= 0; c--) {
    const start = end - lay.cells[c];
    let b = c === 0 ? head : "begin_cell()";
    for (let i = start; i < end; i++) b += storeOp(lay.fields[i], exprs[i]);
    if (acc) b += `.store_ref(${acc}.end_cell())`;
    acc = b;
    end = start;
  }
  return acc ?? head;
}

/** Opcode du message d'accord d'un cosignataire : le même que celui de l'interpréteur TON (OP_APPROVE). */
export const TON_OP_APPROVE = 0x50560003;

/** Instructions FunC qui lisent `lay` depuis la tranche `s` vers `targets` (cibles complètes : `int x`, `storage::y`). */
function loadChain(lay: TonLayout, targets: string[], s: string): string[] {
  const out: string[] = [];
  let i = 0;
  lay.cells.forEach((n, c) => {
    if (c > 0) out.push(`${s} = ${s}~load_ref().begin_parse();`);
    for (let k = 0; k < n; k++, i++) out.push(`${targets[i]} = ${loadOp(lay.fields[i], s)};`);
  });
  return out;
}

const layoutOf = (fields: TonField[], usedBits = 0): TonLayout => ({ fields, cells: packCells(fields, usedBits) });

/** Erreurs que le contrat généré ajoute à celles du module (mêmes noms que la machine de référence). */
const BUILTIN_ERRORS = ["NotPorted", "NotPayable", "RecordMissing", "ArithmeticOverflow", "DivisionByZero", "IncorrectNativeAmount", "MissingAuthorization", "InsufficientBalance", "AlreadyExists", "UnknownAddress", "InsufficientGas"];
/** Erreurs ajoutées seulement si le contrat s'en sert (listes, textes, cosignataires), à code fixe. */
const EXTRA_ERRORS: Record<string, number> = { IndexOutOfBounds: 911, TextTooLong: 912, BadSignature: 913, BadArguments: 914 };

/** Noms qu'une variable locale ne peut pas porter : mots-clés de FunC et primitives déclarées. */
const RESERVED = new Set(
  "return var repeat do while until try catch if ifnot then else elseif elseifnot int cell slice builder cont tuple type forall extern global asm impure inline inline_ref auto_apply method_id operator infix infixl infixr const true false nil Nil null body min max abs now divmod moddiv muldiv muldivr muldivc throw throw_if throw_unless touch at begin_cell end_cell begin_parse store_ref store_dict store_coins store_uint store_int load_uint load_int load_coins load_ref load_dict load_msg_addr slice_empty? parse_std_addr my_address get_data set_data send_raw_message raw_reserve udict_get? udict_set_builder udict_delete? string_hash load_data save_data recv_internal cell_null? slice_bits slice_refs builder_bits store_slice load_bits cell_hash slice_hash udict_get_next? approval_key".split(" "),
);

class Blocked extends Error {}
const block = (why: string): never => {
  throw new Blocked(why);
};

const isInt = (t: Type | undefined): t is Extract<Type, { k: "uint" | "int" }> => t?.k === "uint" || t?.k === "int";
const CMP = ["==", "!=", "<", "<=", ">", ">="];
const bounds = (t: Extract<Type, { k: "uint" | "int" }>): [bigint, bigint] => (t.k === "uint" ? [0n, (1n << BigInt(t.bits)) - 1n] : [-(1n << BigInt(t.bits - 1)), (1n << BigInt(t.bits - 1)) - 1n]);
const num = (n: bigint): string => (n < 0n ? `(-${(-n).toString()})` : n > 0xffffffffn ? `0x${n.toString(16)}` : n.toString());

interface Local {
  /** variables FunC : une pour un scalaire, un texte ou une liste ; une par champ pour un struct */
  fc: string[];
  /** type FunC de chacune */
  kinds: Kind[];
  type?: Type;
}

interface Fn {
  ep: string;
  out: string[];
  ind: number;
  scopes: Map<string, Local>[];
  used: Set<string>;
  fresh: number;
  /** méthode de lecture : pas d'effet, pas d'appelant, `return` renvoie la valeur */
  getter: boolean;
  /** champs de la valeur renvoyée (un seul pour une valeur simple) */
  returns?: TonField[];
  returnType?: Type;
}

export function generateTon(module: PivotModule, opts: TonOptions = {}): TonOutput {
  // sous-programmes : dépliés dans le pivot (même comportement, vérifié sur la machine de référence)
  const { m, why } = inlineSubprograms(module);
  const cosignMode = opts.cosigners ?? "approve";
  const usesSigned = (ep: Entrypoint): boolean => {
    let found = false;
    walkStmts(ep.body, (s) => {
      for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "signed" && (found = true));
    });
    return found;
  };
  /** des accords de cosignataires sont tenus par le contrat */
  const approvals = cosignMode === "approve" && m.entrypoints.some(usesSigned);
  const name = opts.name ?? m.name;
  const minGas = opts.minGas ?? 50_000_000n;
  const warnings: string[] = [];
  const warn = (w: string) => void (warnings.includes(w) || warnings.push(w));
  const uses = new Set<string>();

  // ── erreurs : codes de sortie
  const errorCodes = new Map<string, number>();
  m.errors.forEach((e, i) => errorCodes.set(e.name, 1000 + i));
  BUILTIN_ERRORS.forEach((e, i) => errorCodes.has(e) || errorCodes.set(e, 900 + i));
  const ident = (s: string) => s.replace(/[^A-Za-z0-9_]/g, "_");
  const err = (n: string): string => {
    if (!errorCodes.has(n)) errorCodes.set(n, EXTRA_ERRORS[n] ?? 1000 + errorCodes.size);
    return `err::${ident(n)}`;
  };

  // ── types
  const structOf = (t: Type | undefined) => (t?.k === "named" ? m.types.find((x) => x.name === t.name && x.kind === "struct") : undefined);
  /** Forme d'une valeur tenue par UNE variable FunC : scalaire, texte ou octets (cellule), liste de scalaires (tuple). */
  const slot = (t: Type | undefined): Omit<TonField, "name" | "type"> | undefined => {
    const sc = tonScalar(m, t);
    if (sc) return sc;
    if (t?.k === "string" || t?.k === "bytes") return { enc: "bytes", bits: 0 };
    if (t?.k === "array") {
      const item = tonScalar(m, t.of);
      if (item && (t.len === undefined || t.len <= 255)) return { enc: "list", bits: 0, item, ...(t.len !== undefined ? { len: t.len } : {}) };
    }
    return undefined;
  };
  const single = (t: Type | undefined): boolean => !!slot(t);
  const fieldsOf = (t: Type, what: string): TonField[] => {
    const sc = slot(t);
    if (sc) return [{ name: "value", type: t, ...sc }];
    const d = structOf(t);
    if (!d) return block(`${what} : type ${typeName(t)} non traduit pour TON (liste dont les éléments ne sont pas des scalaires, ou de plus de 255 éléments)`);
    if (!d.fields?.length) return block(`${what} : struct ${d.name} sans champ`);
    return d.fields.map((f) => {
      const s = slot(f.type);
      if (!s) return block(`${what} : champ ${d.name}.${f.name} de type ${typeName(f.type)} non traduit pour TON`);
      return { name: f.name, type: f.type, ...s };
    });
  };
  const zeroOf = (f: TonField): string => (f.enc === "bool" ? "false" : f.enc === "bytes" ? "bytes::none()" : f.enc === "list" ? (f.len ? `list::zeros(${f.len})` : "list::none()") : "0");
  const zeros = (fs: TonField[]): string[] => fs.map(zeroOf);

  // ── état
  interface StateInfo {
    s: StateVar;
    fields: TonField[];
    struct: boolean;
    lay: TonLayout;
    /** pourquoi cet état n'est pas représenté (ses points d'entrée sont bloqués) */
    blocked?: string;
  }
  const states = new Map<string, StateInfo>();
  for (const s of m.state) {
    try {
      if (s.layout === "map" && !tonScalar(m, s.key)) block(`état ${s.name} : clé de type ${typeName(s.key)} non traduite pour TON`);
      const fields = fieldsOf(s.value, `état ${s.name}`);
      // une feuille de dictionnaire porte aussi le reste de la clé (jusqu'à 267 bits) : la valeur commence après
      states.set(s.name, { s, fields, struct: !single(s.value), lay: layoutOf(fields, s.layout === "value" ? 0 : DICT_LABEL_BITS) });
    } catch (e) {
      if (!(e instanceof Blocked)) throw e;
      states.set(s.name, { s, fields: [], struct: false, lay: { fields: [], cells: [0] }, blocked: e.message });
    }
  }
  const stateOf = (n: string): StateInfo => {
    const st = states.get(n);
    if (!st) return block(`état ${n} inconnu`);
    if (st.blocked) return block(st.blocked);
    return st;
  };
  const live = [...states.values()].filter((s) => !s.blocked);
  const sv = (s: StateInfo, f?: TonField) => (s.struct ? `storage::${s.s.name}::${f!.name}` : `storage::${s.s.name}`);
  // cellule de données : fonds, valeurs, puis un dictionnaire par table
  const storageFields: TonField[] = [{ name: "funds", enc: "coins", bits: 124 }];
  const storageVars: string[] = ["storage::funds"];
  for (const s of live.filter((x) => x.s.layout === "value"))
    for (const f of s.fields) {
      storageFields.push({ ...f, name: s.struct ? `${s.s.name}.${f.name}` : s.s.name });
      storageVars.push(sv(s, f));
    }
  for (const s of live.filter((x) => x.s.layout !== "value")) {
    storageFields.push({ name: s.s.name, enc: "dict", bits: 256 });
    storageVars.push(`storage::${s.s.name}`);
  }
  if (approvals) {
    storageFields.push({ name: "$approvals", enc: "dict", bits: 256 });
    storageVars.push("ctx::approvals");
  }
  const storage = layoutOf(storageFields);

  // ── opcodes, événements
  const opcodes = new Map<string, number>();
  for (const ep of m.entrypoints) {
    let op = tag32(`op:${ep.name}`);
    for (let salt = 0; op === 0 || op === 0xffffffff || op === TON_OP_EXCESSES || op === TON_OP_RESULT || op === TON_OP_APPROVE || [...opcodes.values()].includes(op); salt++) op = tag32(`op:${ep.name}:${salt}`);
    opcodes.set(ep.name, op);
  }
  const events = new Map<string, { tag: number; lay: TonLayout; blocked?: string }>();
  for (const ev of m.events) {
    const fields: TonField[] = [];
    let blocked: string | undefined;
    for (const f of ev.fields) {
      const s = slot(f.type);
      if (!s) blocked = `événement ${ev.name} : champ ${f.name} de type ${typeName(f.type)} non traduit pour TON`;
      else fields.push({ name: f.name, type: f.type, ...s });
    }
    events.set(ev.name, { tag: tag32(`event:${ev.name}`), lay: layoutOf(fields, 32), ...(blocked ? { blocked } : {}) });
  }

  // ── types statiques (mêmes règles que la machine de référence)
  const lookup = (c: Fn, n: string): Local => {
    for (let i = c.scopes.length - 1; i >= 0; i--) {
      const hit = c.scopes[i].get(n);
      if (hit) return hit;
    }
    return block(`variable ${n} inconnue`);
  };
  const typeOf = (c: Fn, e: Expr): Type | undefined => {
    const wider = (a: Type | undefined, b: Type | undefined) => (isInt(a) && isInt(b) ? (a.bits >= b.bits ? a : b) : (a ?? b));
    switch (e.k) {
      case "lit":
        return e.type;
      case "var":
        return lookup(c, e.name).type;
      case "const":
        return m.consts.find((x) => x.name === e.name)?.type;
      case "signed":
      case "exists":
        return { k: "bool" };
      case "icall":
        return (m.functions ?? []).find((x) => x.name === e.fn)?.returns;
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
      case "field": {
        const t = typeOf(c, e.of);
        return t?.k === "named" ? m.types.find((x) => x.name === t.name)?.fields?.find((x) => x.name === e.name)?.type : undefined;
      }
      case "index": {
        const t = typeOf(c, e.of);
        return t?.k === "array" ? t.of : t?.k === "bytes" || t?.k === "bytes32" || t?.k === "fbytes" ? { k: "uint", bits: 8 } : undefined;
      }
      case "key":
        return { k: "bytes32" };
      case "bin": {
        if (CMP.includes(e.op) || e.op === "&&" || e.op === "||") return { k: "bool" };
        const l = typeOf(c, e.l);
        const r = typeOf(c, e.r);
        if (e.op === "<<" || e.op === ">>" || e.op === "**") return l;
        if (e.l.k === "lit" && e.r.k !== "lit") return r ?? l;
        if (e.r.k === "lit" && e.l.k !== "lit") return l ?? r;
        return wider(l, r);
      }
      case "un":
        return typeOf(c, e.e);
      case "cast":
        return e.to;
      case "cond":
        return typeOf(c, e.t.k === "lit" ? e.f : e.t);
      case "xcall":
        return e.returns;
      case "call": {
        if (e.fn === "len") return { k: "uint", bits: 64 };
        if (e.fn === "balance") return { k: "uint", bits: 256 };
        if (e.fn === "decimals") return { k: "uint", bits: 8 };
        if (e.fn === "concat" || e.fn === "text") return { k: "string" };
        if (e.fn === "hash") return { k: "bytes32" };
        if (e.fn === "ots_verify") return { k: "bool" };
        const a = typeOf(c, e.args[0]);
        const b = typeOf(c, e.args[1]);
        if (e.args[0].k === "lit") return b ?? a;
        if (e.args[1].k === "lit") return a ?? b;
        return wider(a, b);
      }
      case "struct":
        return { k: "named", name: e.name };
      case "opaque":
        return undefined;
    }
  };

  // ── émission
  const line = (c: Fn, s: string) => void c.out.push(`${"  ".repeat(c.ind)}${s}`);
  const tmp = (c: Fn, base = "t") => `_${base}${++c.fresh}`;
  const fresh = (c: Fn, n: string): string => {
    let out = RESERVED.has(n) ? `${n}_` : n;
    for (let i = 2; c.used.has(out); i++) out = `${n}_${i}`;
    c.used.add(out);
    return out;
  };
  const declare = (c: Fn, n: string, t: Type | undefined, what: string): Local => {
    const fs = t ? fieldsOf(t, what) : block(`${what} : type non déterminé`);
    const base = fresh(c, n);
    const l: Local = { fc: single(t) ? [base] : fs.map((f) => fresh(c, `${base}__${f.name}`)), kinds: fs.map(kindOf), type: t };
    c.scopes[c.scopes.length - 1].set(n, l);
    return l;
  };
  const decl = (names: string[], kinds?: Kind[]) => (names.length === 1 ? `${kinds?.[0] ?? "int"} ${names[0]}` : `(${names.map((n, i) => `${kinds?.[i] ?? "int"} ${n}`).join(", ")})`);
  /** Texte ou octets écrits dans le programme : un serpent canonique, construit à la compilation. */
  const bytesLit = (buf: Buffer): string => {
    if (!buf.length) return "bytes::none()";
    let acc: string | undefined;
    for (let end = buf.length, start = Math.floor((buf.length - 1) / 127) * 127; end > 0; end = start, start -= 127) {
      const b = `begin_cell().store_slice("${buf.subarray(start, end).toString("hex")}"s)`;
      acc = `${b}${acc ? `.store_ref(${acc})` : ""}.end_cell()`;
    }
    return acc!;
  };
  const isBytes = (t: Type | undefined): boolean => t?.k === "string" || t?.k === "bytes";

  /** Mot de 256 bits non signé d'une valeur scalaire (clé de dictionnaire, partie de clé dérivée). */
  const word = (e: string, t: Type | undefined, what: string): string => {
    const sc = tonScalar(m, t) ?? block(`${what} : type ${typeName(t)} non traduit pour TON`);
    return sc.enc === "int" ? `(${e} & ${hex256(MASK256)})` : sc.enc === "bool" ? `(${e} & 1)` : e;
  };

  const pure = (e: Expr): boolean => {
    switch (e.k) {
      case "lit":
      case "var":
      case "caller":
      case "now":
      case "value":
      case "self":
        return true;
      case "bin":
        return (CMP.includes(e.op) || e.op === "&&" || e.op === "||") && pure(e.l) && pure(e.r);
      case "un":
        return e.op === "!" && pure(e.e);
      default:
        return false;
    }
  };

  const arith = (c: Fn, op: string, l: string, r: string, t: Type | undefined, lt: Type | undefined, rt: Type | undefined, error = "ArithmeticOverflow"): string => {
    if (!isInt(t)) return block(`opérateur ${op} : type du résultat non déterminé`);
    const [lo, hi] = bounds(t);
    const signed = t.k === "int" || lt?.k === "int" || rt?.k === "int" || !isInt(lt) || !isInt(rt);
    const tail = `${num(lo)}, ${num(hi)}, ${err(error)}`;
    switch (op) {
      case "+":
      case "-":
      case "*": {
        const f = op === "+" ? "add" : op === "-" ? "sub" : "mul";
        uses.add(f);
        return `math::${f}(${l}, ${r}, ${tail})`;
      }
      case "/":
      case "%": {
        const f = `${signed ? "s" : "u"}${op === "/" ? "div" : "mod"}`;
        uses.add(f);
        err("DivisionByZero");
        return signed ? `math::${f}(${l}, ${r}, ${tail})` : `math::${f}(${l}, ${r})`;
      }
      case "**":
        uses.add("pow");
        uses.add("mul");
        return `math::pow(${l}, ${r}, ${tail})`;
    }
    return block(`opérateur ${op}`);
  };

  /** Champs d'une expression de type struct. */
  const exS = (c: Fn, e: Expr): string[] => {
    switch (e.k) {
      case "var":
        return lookup(c, e.name).fc;
      case "stateVal": {
        const st = stateOf(e.state);
        return st.fields.map((f) => sv(st, f));
      }
      case "record":
      case "mapGet": {
        const st = stateOf(e.state);
        const names = st.fields.map((f) => tmp(c, f.name));
        line(c, `${decl(names, st.fields.map(kindOf))} = ${st.s.name}::get(${keyOf(c, st, e.key)});`);
        return names;
      }
      case "struct": {
        const fs = fieldsOf({ k: "named", name: e.name }, `struct ${e.name}`);
        const given = new Map(e.fields.map((x) => [x.name, ex(c, x.value)]));
        return fs.map((f) => given.get(f.name) ?? zeroOf(f));
      }
      default:
        return block(`valeur de type struct produite par « ${e.k} » : non traduite pour TON`);
    }
  };

  const keyOf = (c: Fn, st: StateInfo, key: Expr): string => {
    const k = ex(c, key);
    const t = st.s.layout === "map" ? st.s.key : typeOf(c, key);
    const w = word(k, t ?? typeOf(c, key), `clé de ${st.s.name}`);
    if (/^[\w:]+$/.test(w)) return w;
    const n = tmp(c, "k");
    line(c, `int ${n} = ${w};`);
    return n;
  };

  const scalarOf = (c: Fn, e: Expr, what: string): Enc => tonScalar(m, typeOf(c, e)) ?? block(`${what} : type ${typeName(typeOf(c, e))} non traduit pour TON`);

  const ex = (c: Fn, e: Expr): string => {
    switch (e.k) {
      case "lit": {
        const t = e.type;
        if (t.k === "uint" || t.k === "int") return num(BigInt(e.value));
        if (t.k === "bool") return e.value === "true" ? "true" : "false";
        if (t.k === "address") {
          if (/^(0x)?0*$/.test(e.value)) return "0";
          if (/^0x[0-9a-fA-F]{1,64}$/.test(e.value)) return num(BigInt(e.value));
          return block(`adresse littérale « ${e.value} » : pas une adresse TON (hash de 256 bits attendu)`);
        }
        if (t.k === "bytes32" || t.k === "fbytes") {
          const len = t.k === "bytes32" ? 32 : t.len;
          if (new RegExp(`^0x[0-9a-fA-F]{${len * 2}}$`).test(e.value)) return num(BigInt(e.value));
          return block(`littéral ${typeName(t)} « ${e.value} » : ${len} octets en hexadécimal attendus`);
        }
        if (t.k === "named") {
          const d = m.types.find((x) => x.name === t.name);
          const i = d?.kind === "enum" ? (d.variants ?? []).indexOf(e.value) : -1;
          if (i >= 0) return String(i);
        }
        if (t.k === "string") return bytesLit(Buffer.from(e.value, "utf8"));
        // octets : en hexadécimal (« 0x… »), sinon les octets UTF-8 du texte, comme la machine de référence
        if (t.k === "bytes") return bytesLit(/^0x([0-9a-fA-F]{2})*$/.test(e.value) ? Buffer.from(e.value.slice(2), "hex") : Buffer.from(e.value, "utf8"));
        return block(`littéral de type ${typeName(t)} non traduit pour TON`);
      }
      case "var": {
        const l = lookup(c, e.name);
        if (l.fc.length !== 1 || !single(l.type)) return block(`variable ${e.name} de type ${typeName(l.type)} utilisée comme une valeur simple`);
        return l.fc[0];
      }
      case "const": {
        const k = m.consts.find((x) => x.name === e.name) ?? block(`constante ${e.name} inconnue`);
        return ex(c, k.value);
      }
      case "caller":
        if (c.getter) return block("caller dans une méthode de lecture");
        return "ctx::caller";
      case "self":
        return "ctx::self";
      case "now":
        return "now()";
      case "value":
        if (c.getter) return block("value dans une méthode de lecture");
        return "ctx::attached";
      case "signed":
        if (c.getter) return block("signed dans une méthode de lecture");
        if (cosignMode === "approve") {
          uses.add("cosign");
          return `cosign::signed(${ex(c, e.who)})`;
        }
        if (cosignMode !== "caller-only") return block("signed (cosignataires) : un message TON n'a qu'un expéditeur — option cosigners: \"approve\" (accord préalable) ou \"caller-only\" pour écrire `x == caller`");
        warn("`signed(x)` est écrit `x == caller` : un cosignataire qui n'est pas l'expéditeur du message n'est pas reconnu (plus strict que la machine de référence).");
        return `(${ex(c, e.who)} == ${ex(c, { k: "caller" })})`;
      case "stateVal": {
        const st = stateOf(e.state);
        if (st.struct) return block(`état ${e.state} (struct) utilisé comme un scalaire`);
        return sv(st);
      }
      case "exists":
        return `${stateOf(e.state).s.name}::has(${keyOf(c, stateOf(e.state), e.key)})`;
      case "mapGet": {
        const st = stateOf(e.state);
        if (st.struct) return block(`élément de ${e.state} (struct) utilisé comme un scalaire`);
        return `${st.s.name}::get(${keyOf(c, st, e.key)})`;
      }
      case "record":
        return block(`enregistrement de ${e.state} utilisé comme un scalaire`);
      case "field": {
        const t = typeOf(c, e.of);
        const d = structOf(t) ?? block(`champ ${e.name} d'une valeur qui n'est pas un struct`);
        const i = (d.fields ?? []).findIndex((f) => f.name === e.name);
        if (i < 0) return block(`champ ${e.name} inconnu dans ${d.name}`);
        const fs = exS(c, e.of);
        // lecture d'un enregistrement : la valeur est figée ici, comme dans la machine de référence
        return fs[i];
      }
      case "index": {
        const t = typeOf(c, e.of);
        if (t?.k !== "array" || !single(t)) return block(`indexation d'une valeur de type ${typeName(t)} : seules les listes de scalaires sont traduites pour TON`);
        err("IndexOutOfBounds");
        return `list::at(${ex(c, e.of)}, ${ex(c, e.index)})`;
      }
      case "key": {
        const k = m.keyFns.find((x) => x.name === e.fn) ?? block(`dérivation de clé ${e.fn} inconnue`);
        return `key::${k.name}(${e.args.map((a, i) => word(ex(c, a), k.params[i].type, `clé ${k.name}`)).join(", ")})`;
      }
      case "keyAddr":
        uses.add("keyaddr");
        warn("`keyAddr` : l'adresse d'un enregistrement est une empreinte propre à TON (SHA-256), pas celle de la machine de référence.");
        return `key_address(${ex(c, e.key)})`;
      case "bin": {
        if (e.op === "&&" || e.op === "||") {
          if (pure(e.l) && pure(e.r)) return `(${ex(c, e.l)} ${e.op === "&&" ? "&" : "|"} ${ex(c, e.r)})`;
          // évaluation paresseuse : la partie droite peut échouer (enregistrement absent…)
          const t = tmp(c);
          line(c, `int ${t} = ${ex(c, e.l)};`);
          line(c, `${e.op === "&&" ? "if" : "ifnot"} (${t}) {`);
          c.ind++;
          const r = ex(c, e.r);
          line(c, `${t} = ${r};`);
          c.ind--;
          line(c, "}");
          return t;
        }
        const lt = typeOf(c, e.l);
        const rt = typeOf(c, e.r);
        if (CMP.includes(e.op)) {
          if ((e.op === "==" || e.op === "!=") && isBytes(lt) && isBytes(rt)) {
            // textes et octets : toujours en forme canonique dans le contrat, donc égaux si leurs cellules le sont
            const eq = `bytes::eq(${ex(c, e.l)}, ${ex(c, e.r)})`;
            return e.op === "==" ? eq : `(~ ${eq})`;
          }
          scalarOf(c, e.l, `opérateur ${e.op}`);
          scalarOf(c, e.r, `opérateur ${e.op}`);
          return `(${ex(c, e.l)} ${e.op} ${ex(c, e.r)})`;
        }
        const t = typeOf(c, e);
        const l = ex(c, e.l);
        const r = ex(c, e.r);
        if (e.op === "&" || e.op === "|" || e.op === "^") {
          if (!(isInt(lt) && isInt(rt)) && !(lt?.k === "bool" && rt?.k === "bool")) return block(`opérateur ${e.op} sur ${typeName(lt)} et ${typeName(rt)}`);
          return `(${l} ${e.op} ${r})`;
        }
        if (e.op === "<<" || e.op === ">>") {
          if (!isInt(t)) return block(`opérateur ${e.op} : type non déterminé`);
          if (e.r.k !== "lit" && rt?.k !== "uint") return block(`opérateur ${e.op} : décalage d'un nombre de bits signé`);
          uses.add(e.op === "<<" ? "shl" : "shr");
          return e.op === "<<" ? `math::shl(${l}, ${r}, ${t.bits}, ${t.k === "int" ? "true" : "false"})` : `math::shr(${l}, ${r})`;
        }
        return arith(c, e.op, l, r, t, lt, rt);
      }
      case "un": {
        const t = typeOf(c, e.e);
        const v = ex(c, e.e);
        if (e.op === "!") return `(~ ${v})`;
        if (!isInt(t)) return block(`opérateur ${e.op} sur ${typeName(t)}`);
        if (e.op === "-") return arith(c, "-", "0", v, t, t, t);
        return t.k === "uint" ? `((~ ${v}) & ${num(bounds(t)[1])})` : `(~ ${v})`;
      }
      case "cast": {
        const from = typeOf(c, e.e);
        const v = ex(c, e.e);
        const a = tonScalar(m, from) ?? block(`conversion depuis ${typeName(from)}`);
        if (isInt(e.to)) {
          if (!isInt(from) && from?.k !== "bytes32") return block(`conversion de ${typeName(from)} vers ${typeName(e.to)}`);
          const [lo, hi] = bounds(e.to);
          const [flo, fhi] = isInt(from) ? bounds(from) : [0n, MASK256];
          if (flo >= lo && fhi <= hi) return v;
          const mask = (1n << BigInt(e.to.bits)) - 1n;
          if (e.to.k === "uint") return `(${v} & ${num(mask)})`;
          uses.add("wrap");
          return `math::wrap(${v}, ${num(mask)}, ${num(1n << BigInt(e.to.bits - 1))})`;
        }
        const b = tonScalar(m, e.to) ?? block(`conversion vers ${typeName(e.to)}`);
        if (e.to.k === "bytes32" && from?.k === "uint") return v;
        if ((e.to.k === "address" || e.to.k === "bytes32") && (from?.k === "address" || from?.k === "bytes32")) return v;
        if (JSON.stringify(e.to) === JSON.stringify(from) && a.bits === b.bits) return v;
        return block(`conversion de ${typeName(from)} vers ${typeName(e.to)}`);
      }
      case "cond": {
        const ct = typeOf(c, e);
        const cf = fieldsOf(ct ?? block("expression conditionnelle : type non déterminé"), "expression conditionnelle");
        if (cf.length !== 1 || !single(ct)) return block(`expression conditionnelle de type ${typeName(ct)}`);
        const t = tmp(c);
        line(c, `${kindOf(cf[0])} ${t} = ${zeroOf(cf[0])};`);
        line(c, `if (${ex(c, e.c)}) {`);
        c.ind++;
        const a = ex(c, e.t);
        line(c, `${t} = ${a};`);
        c.ind--;
        line(c, "} else {");
        c.ind++;
        const b = ex(c, e.f);
        line(c, `${t} = ${b};`);
        c.ind--;
        line(c, "}");
        return t;
      }
      case "call": {
        if (e.fn === "min" || e.fn === "max") {
          if (!isInt(typeOf(c, e.args[0])) || !isInt(typeOf(c, e.args[1]))) return block(`${e.fn} sur des valeurs non entières`);
          return `${e.fn}(${ex(c, e.args[0])}, ${ex(c, e.args[1])})`;
        }
        if (e.fn === "balance") {
          if (e.asset && e.asset.kind !== "native") return block("solde en jetons : les jettons de TON sont asynchrones (le solde est dans un autre contrat)");
          if (e.args.length) return block("solde natif d'un tiers : illisible depuis un contrat TON");
          return "storage::funds";
        }
        if (e.fn === "decimals") {
          if (e.asset && e.asset.kind !== "native") return block("décimales d'un jeton : information d'un autre contrat (asynchrone sur TON)");
          warn("`decimals` de la monnaie native vaut 9 sur TON (la machine de référence dit 18 par défaut).");
          return "9";
        }
        if (e.fn === "len") {
          const t = typeOf(c, e.args[0]);
          if (isBytes(t)) return `bytes::len(${ex(c, e.args[0])})`;
          if (t?.k === "array" && single(t)) return `list::len(${ex(c, e.args[0])})`;
          return block(`len d'une valeur de type ${typeName(t)} : non traduit pour TON`);
        }
        if (e.fn === "concat") {
          if (!e.args.every((a) => typeOf(c, a)?.k === "string")) return block("concat : textes attendus");
          err("TextTooLong");
          return `bytes::concat(${e.args.reduce((acc, a) => `cells::push(${acc}, ${ex(c, a)})`, "list::none()")})`;
        }
        if (e.fn === "text") {
          if (typeOf(c, e.args[0])?.k !== "uint") return block("text : entier non signé attendu");
          return `bytes::text(${ex(c, e.args[0])})`;
        }
        if (e.fn === "hash") {
          // SHA256U hache les bits de la tranche : au plus 3 mots de 256 bits dans une cellule (1023 bits)
          if (!e.args.length || e.args.length > 3) return block("hash() : plus de 3 mots ne tiennent pas dans une cellule TON (1023 bits)");
          const words: string[] = [];
          for (const a of e.args) {
            const t = typeOf(c, a);
            if (t?.k === "bool") words.push(`(${ex(c, a)} ? 1 : 0)`);
            else if (t?.k === "uint" || t?.k === "bytes32") words.push(ex(c, a));
            else return block("hash() attend des entiers non signés, des booléens ou des bytes32");
          }
          return `string_hash(begin_cell()${words.map((w) => `.store_uint(${w}, 256)`).join("")}.end_cell().begin_parse())`;
        }
        return block(`${e.fn} : non traduit pour TON`);
      }
      case "struct":
        return block(`struct ${e.name} utilisé comme un scalaire`);
      case "xcall":
        return block("appel d'un autre contrat avec valeur de retour : asynchrone sur TON (la réponse arrive dans une autre transaction)");
      case "icall":
        return block(why.get(e) ?? `sous-programme ${e.fn} : non déplié`);
      case "opaque":
        return block(`[${e.lang}] ${e.reason ?? e.text}`);
    }
  };

  /** Écrit une valeur (un nom par champ) dans une cible d'affectation. */
  const write = (c: Fn, target: Expr, vals: string[]): void => {
    const effect = () => c.getter && block("écriture d'état dans une méthode de lecture");
    switch (target.k) {
      case "var": {
        const l = lookup(c, target.name);
        if (l.fc.length !== vals.length) return block(`affectation de ${target.name} : formes différentes`);
        l.fc.forEach((n, i) => line(c, `${n} = ${vals[i]};`));
        return;
      }
      case "stateVal": {
        effect();
        const st = stateOf(target.state);
        st.fields.forEach((f, i) => line(c, `${sv(st, f)} = ${vals[i]};`));
        return;
      }
      case "mapGet":
      case "record": {
        effect();
        const st = stateOf(target.state);
        const k = keyOf(c, st, target.key);
        if (target.k === "record") line(c, `throw_unless(${err("RecordMissing")}, ${st.s.name}::has(${k}));`);
        line(c, `${st.s.name}::put(${[k, ...vals].join(", ")});`);
        return;
      }
      case "field": {
        const t = typeOf(c, target.of);
        const d = structOf(t) ?? block(`champ ${target.name} d'une valeur qui n'est pas un struct`);
        const i = (d.fields ?? []).findIndex((f) => f.name === target.name);
        if (i < 0) return block(`champ ${target.name} inconnu dans ${d.name}`);
        if (target.of.k === "var") return void line(c, `${lookup(c, target.of.name).fc[i]} = ${vals[0]};`);
        if (target.of.k === "stateVal") {
          effect();
          const st = stateOf(target.of.state);
          return void line(c, `${sv(st, st.fields[i])} = ${vals[0]};`);
        }
        if (target.of.k !== "record" && target.of.k !== "mapGet") return block("affectation à un champ imbriqué");
        effect();
        const st = stateOf(target.of.state);
        const k = keyOf(c, st, target.of.key);
        const cur = st.fields.map((f) => tmp(c, f.name));
        line(c, `${decl(cur, st.fields.map(kindOf))} = ${st.s.name}::get(${k});`);
        cur[i] = vals[0];
        line(c, `${st.s.name}::put(${[k, ...cur].join(", ")});`);
        return;
      }
      case "index": {
        // un élément de liste : la liste entière est réécrite (valeur neuve, l'ancienne n'est pas modifiée)
        const t = typeOf(c, target.of);
        if (t?.k !== "array" || !single(t)) return block(`affectation à un élément d'une valeur de type ${typeName(t)}`);
        err("IndexOutOfBounds");
        const v = tmp(c);
        line(c, `tuple ${v} = list::set(${ex(c, target.of)}, ${ex(c, target.index)}, ${vals[0]});`);
        return write(c, target.of, [v]);
      }
      default:
        return block(`affectation à ${target.k}`);
    }
  };

  const payable = (ep: Entrypoint): boolean => {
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
  };

  const blockOf = (c: Fn, body: Stmt[]): void => {
    c.scopes.push(new Map());
    c.ind++;
    for (const s of body) stmt(c, s);
    c.ind--;
    c.scopes.pop();
  };

  const stmt = (c: Fn, s: Stmt): void => {
    const effect = (what: string) => c.getter && block(`${what} dans une méthode de lecture`);
    switch (s.k) {
      case "note":
        for (const l of s.text.split("\n")) line(c, `;; ${l}`);
        return;
      case "opaque":
        return block(`[${s.lang}] ${s.reason ?? s.text}`);
      case "let": {
        const t = s.type ?? typeOf(c, s.init);
        const vals = single(t) ? [ex(c, s.init)] : exS(c, s.init);
        const l = declare(c, s.name, t, `variable ${s.name}`);
        l.fc.forEach((n, i) => line(c, `${l.kinds[i]} ${n} = ${vals[i]};`));
        return;
      }
      case "require":
        return void line(c, `throw_unless(${err(s.error)}, ${ex(c, s.cond)});`);
      case "revert":
        return void line(c, `throw(${err(s.error)});`);
      case "emit": {
        effect("événement");
        const ev = events.get(s.event) ?? block(`événement ${s.event} inconnu`);
        if (ev.blocked) return block(ev.blocked);
        return void line(c, `emit::${ident(s.event)}(${s.args.map((a) => ex(c, a)).join(", ")});`);
      }
      case "create": {
        effect("création");
        const st = stateOf(s.state);
        const k = keyOf(c, st, s.key);
        line(c, `throw_if(${err(s.error ?? "AlreadyExists")}, ${st.s.name}::has(${k}));`);
        const vals = zeros(st.fields);
        for (const i of s.init ?? []) {
          const at = st.fields.findIndex((f) => f.name === i.name);
          if (at < 0) return block(`champ ${i.name} inconnu dans ${s.state}`);
          vals[at] = ex(c, i.value);
        }
        return void line(c, `${st.s.name}::put(${[k, ...vals].join(", ")});`);
      }
      case "delete": {
        effect("suppression");
        const st = stateOf(s.state);
        return void line(c, `${st.s.name}::del(${keyOf(c, st, s.key)});`);
      }
      case "assign": {
        const tt = typeOf(c, s.target);
        // un état non représenté bloque avec sa propre raison
        for (let r: Expr = s.target; ; r = r.of) {
          if (r.k === "stateVal" || r.k === "mapGet" || r.k === "record") stateOf(r.state);
          if (r.k !== "field" && r.k !== "index") break;
        }
        if (!tonScalar(m, tt)) {
          if (s.op) return block(`opération composée sur une valeur de type ${typeName(tt)}`);
          return write(c, s.target, single(tt) ? [ex(c, s.value)] : exS(c, s.value));
        }
        let v = ex(c, s.value);
        if (s.op) {
          if (!/^[\w:]+$/.test(v)) {
            const n = tmp(c);
            line(c, `int ${n} = ${v};`);
            v = n;
          }
          v = arith(c, s.op, ex(c, s.target), v, tt, tt, typeOf(c, s.value), s.checked?.error);
        }
        return write(c, s.target, [v]);
      }
      case "transfer": {
        effect("transfert");
        if (s.asset.kind !== "native") return block("transfert de jetons : les jettons de TON sont asynchrones (le solde est tenu par un autre contrat, le transfert se conclut dans d'autres transactions)");
        const amount = ex(c, s.amount);
        if (!isInt(typeOf(c, s.amount))) return block("montant d'un transfert : entier attendu");
        const to = s.to.k === "contract" ? "ctx::self" : ex(c, s.to.expr);
        const from = s.from.k === "contract" ? "ctx::self" : ex(c, s.from.expr);
        uses.add("transfer");
        return void line(c, `transfer_native(${from}, ${to}, ${amount});`);
      }
      case "if": {
        line(c, `if (${ex(c, s.cond)}) {`);
        blockOf(c, s.then);
        if (s.else?.length) {
          line(c, "} else {");
          blockOf(c, s.else);
        }
        return void line(c, "}");
      }
      case "while": {
        // la condition peut demander des instructions (lectures d'état) : elle est réévaluée dans la boucle
        const go = tmp(c, "go");
        line(c, `int ${go} = true;`);
        line(c, `while (${go}) {`);
        c.ind++;
        line(c, `${go} = ${ex(c, s.cond)};`);
        line(c, `if (${go}) {`);
        blockOf(c, s.body);
        line(c, "}");
        c.ind--;
        return void line(c, "}");
      }
      case "return": {
        const rf = c.returns;
        if (c.getter) {
          if (!s.value || !rf) return void line(c, `return ${rf ? (rf.length === 1 ? zeroOf(rf[0]) : `(${zeros(rf).join(", ")})`) : "0"};`);
          const vals = rf.length === 1 && single(c.returnType) ? [ex(c, s.value)] : exS(c, s.value);
          return void line(c, `return ${vals.length === 1 ? vals[0] : `(${vals.join(", ")})`};`);
        }
        if (s.value && rf && !(rf.length === 1 && rf[0].enc !== "bytes" && rf[0].enc !== "list" && single(c.returnType))) {
          // valeur non scalaire : dans une cellule en référence du message `result` (disposition : manifest.returnsLayout)
          const vals = single(c.returnType) ? [ex(c, s.value)] : exS(c, s.value);
          uses.add("value");
          line(c, `reply::value(${storeChain(layoutOf(rf), vals)}.end_cell());`);
        } else if (s.value) {
          scalarOf(c, s.value, "valeur renvoyée");
          uses.add("result");
          line(c, `reply::result(${ex(c, s.value)});`);
        } else line(c, "reply::excess();");
        return void line(c, "return ();");
      }
      case "icall":
        return block(why.get(s) ?? `sous-programme ${s.fn} : non déplié`);
    }
  };

  // ── points d'entrée
  const reports: TonEntrypointReport[] = [];
  const epCode: string[] = [];
  const getters: string[] = [];
  const paramFields = (ep: Entrypoint): TonField[] =>
    ep.params.map((p) => {
      const s = slot(p.type) ?? block(`paramètre ${p.name} de type ${typeName(p.type)} non traduit pour TON`);
      return { name: p.name, type: p.type, ...s };
    });
  const newFn = (ep: Entrypoint, getter: boolean): Fn => ({ ep: ep.name, out: [], ind: 1, scopes: [new Map()], used: new Set(), fresh: 0, getter, ...(ep.returns ? { returns: fieldsOf(ep.returns, "valeur renvoyée"), returnType: ep.returns } : {}) });
  /** Une valeur renvoyée qui tient dans l'entier du message `result`. */
  const plainReturn = (c: Fn): boolean => !c.returns || (c.returns.length === 1 && kindOf(c.returns[0]) === "int" && single(c.returnType));
  // Nom d'une méthode de lecture : jamais celui du lecteur d'un état (`get_<état>`). Un nom d'un seul mot peut
  // être une primitive de FunC (`now`) ou un mot de l'assembleur Fift (`count`) : la fonction s'appelle alors
  // `view::<nom>` et garde son nom à l'extérieur par un identifiant de méthode explicite (crc16 du nom).
  const takenGetters = new Set<string>(["get_funds", ...live.map((s) => `get_${s.s.name}`)]);
  const crc16 = (text: string): number => {
    let c = 0;
    for (const b of Buffer.from(text)) {
      c ^= b << 8;
      for (let i = 0; i < 8; i++) c = c & 0x8000 ? ((c << 1) ^ 0x1021) & 0xffff : (c << 1) & 0xffff;
    }
    return c;
  };
  const getterDecl = (g: string): string => (g.includes("_") && !RESERVED.has(g) ? `${g}(@) method_id` : `view::${g}(@) method_id(${crc16(g) | 0x10000})`);
  const getterName = (n: string): string => {
    let g = takenGetters.has(n) ? `view_${n}` : n;
    for (let i = 2; takenGetters.has(g); i++) g = `view_${n}_${i}`;
    takenGetters.add(g);
    return g;
  };

  for (const ep of m.entrypoints) {
    const opcode = opcodes.get(ep.name)!;
    const rep: TonEntrypointReport = { name: ep.name, opcode, ported: true, todos: [], payable: payable(ep), params: { fields: [], cells: [0] }, ...(ep.returns ? { returns: ep.returns } : {}) };
    const head = `() ep::${ep.name}(slice body) impure inline_ref {`;
    try {
      if (countOpaque(ep) > 0) {
        // l'élément opaque vient du lecteur : sa raison est reprise telle quelle
        let why = "élément opaque";
        const find = (b: Stmt[]) => b.forEach((s) => (s.k === "opaque" ? (why = `[${s.lang}] ${s.reason ?? s.text}`) : s.k === "if" ? (find(s.then), find(s.else ?? [])) : s.k === "while" ? find(s.body) : undefined));
        find(ep.body);
        block(why);
      }
      const c = newFn(ep, false);
      const fields = paramFields(ep);
      // cosignataires : leur ensemble précède les paramètres (dictionnaire à clés de 256 bits, valeurs vides)
      const cos = cosignMode === "approve" && usesSigned(ep);
      rep.params = layoutOf(cos ? [{ name: "$cosigners", enc: "dict", bits: 256 }, ...fields] : fields, TON_HEADER_BITS);
      if (!plainReturn(c)) rep.returnsLayout = layoutOf(c.returns!);
      if (cos) rep.cosigners = true;
      if (rep.payable) line(c, "storage::funds += ctx::attached;");
      else line(c, `throw_if(${err("NotPayable")}, ctx::attached > 0);`);
      const locals = ep.params.map((p) => declare(c, p.name, p.type, `paramètre ${p.name}`));
      for (const l of loadChain(rep.params, [...(cos ? ["ctx::cosigners"] : []), ...locals.map((l) => `${l.kinds[0]} ${l.fc[0]}`)], "body")) line(c, l);
      // un texte reçu est remis en forme canonique (127 octets par cellule) : l'égalité compare des cellules
      fields.forEach((f, i) => f.enc === "bytes" && line(c, `${locals[i].fc[0]} = bytes::canon(${locals[i].fc[0]});`));
      if (cos) {
        uses.add("cosign");
        line(c, "cosign::check();");
      }
      c.ind--;
      blockOf(c, ep.body);
      c.ind++;
      const last = ep.body[ep.body.length - 1];
      if (last?.k !== "return" && last?.k !== "revert") line(c, "reply::excess();");
      epCode.push([head, ...c.out, "}"].join("\n"));
    } catch (e) {
      if (!(e instanceof Blocked)) throw e;
      rep.ported = false;
      rep.todos.push(e.message);
      rep.params = { fields: [], cells: [0] };
      delete rep.returnsLayout;
      delete rep.cosigners;
      epCode.push([head, `  ;; TODO(port) [ton] ${e.message.replace(/\n/g, " ")}`, `  throw(${err("NotPorted")});`, "}"].join("\n"));
    }
    // méthode de lecture : seulement pour un point d'entrée `view` sans effet ni appelant
    if (rep.ported && ep.view && ep.returns) {
      try {
        const c = newFn(ep, true);
        if (!ep.params.every((p) => tonScalar(m, p.type))) block("méthode de lecture : paramètre non scalaire");
        const locals = ep.params.map((p) => declare(c, p.name, p.type, `paramètre ${p.name}`).fc[0]);
        line(c, "load_data();");
        line(c, "(_, ctx::self) = parse_std_addr(my_address());");
        c.ind--;
        blockOf(c, ep.body);
        c.ind++;
        const rf = c.returns!;
        if (ep.body[ep.body.length - 1]?.k !== "return") line(c, `return ${rf.length === 1 ? zeroOf(rf[0]) : `(${zeros(rf).join(", ")})`};`);
        const g = getterName(ep.name);
        getters.push([`${rf.length === 1 ? kindOf(rf[0]) : `(${rf.map(kindOf).join(", ")})`} ${getterDecl(g).replace("@", locals.map((n) => `int ${n}`).join(", "))} {`, ...c.out, "}"].join("\n"));
        rep.getter = g;
      } catch (e) {
        if (!(e instanceof Blocked)) throw e;
      }
    }
    reports.push(rep);
  }

  // ── le fichier
  const L: string[] = [];
  const sec = (t: string) => L.push("", `;; ───────────────────────────── ${t}`, "");
  L.push(`;; ${name} — contrat FunC généré depuis le format pivot (gen-ton).`);
  L.push(`;; Origine : ${m.source.chain}${m.source.framework ? ` (${m.source.framework})` : ""}${m.source.license ? ` — licence du programme d'origine : ${m.source.license}` : ""}.`);
  L.push(";;");
  L.push(";; Message d'appel : op:uint32 query_id:uint64 attached:Coins, puis les paramètres du point d'entrée.");
  L.push(";; La valeur du message doit couvrir `attached` plus MIN_GAS ; le surplus revient à l'appelant.");
  L.push(";; Une adresse est le hash de 256 bits d'une adresse de la chaîne de travail 0.");
  L.push(";;");
  L.push(";; NON AUDITÉ. Ne pas y déposer de valeur réelle.");
  L.push("#pragma version >=0.4.0;");
  sec("primitives TVM (pas de stdlib : seulement ce qui sert)");
  L.push(
    'builder begin_cell() asm "NEWC";',
    'cell end_cell(builder b) asm "ENDC";',
    'slice begin_parse(cell c) asm "CTOS";',
    'builder store_ref(builder b, cell c) asm(c b) "STREF";',
    'builder store_dict(builder b, cell c) asm(c b) "STDICT";',
    'builder store_coins(builder b, int x) asm "STGRAMS";',
    '(slice, int) ~load_coins(slice s) asm( -> 1 0) "LDGRAMS";',
    '(slice, cell) ~load_ref(slice s) asm( -> 1 0) "LDREF";',
    '(slice, cell) ~load_dict(slice s) asm( -> 1 0) "LDDICT";',
    '(slice, slice) ~load_msg_addr(slice s) asm( -> 1 0) "LDMSGADDR";',
    'int slice_empty?(slice s) asm "SEMPTY";',
    '(int, int) parse_std_addr(slice s) asm "REWRITESTDADDR";',
    'slice my_address() asm "MYADDR";',
    'int now() asm "NOW";',
    'cell get_data() asm "c4 PUSH";',
    '() set_data(cell c) impure asm "c4 POP";',
    '() send_raw_message(cell msg, int mode) impure asm "SENDRAWMSG";',
    '() raw_reserve(int amount, int mode) impure asm "RAWRESERVE";',
    'int string_hash(slice s) asm "SHA256U";',
    'int min(int x, int y) asm "MIN";',
    'int max(int x, int y) asm "MAX";',
    'int abs(int x) asm "ABS";',
    '(slice, int) udict_get?(cell dict, int key_len, int index) asm(index dict key_len) "DICTUGET" "NULLSWAPIFNOT";',
    'cell udict_set_builder(cell dict, int key_len, int index, builder value) asm(value index dict key_len) "DICTUSETB";',
    '(cell, int) udict_delete?(cell dict, int key_len, int index) asm(index dict key_len) "DICTUDEL";',
  );
  if (["add", "sub", "mul", "pow"].some((u) => uses.has(u))) L.push(";; arithmétique « silencieuse » : NaN au lieu d'une exception au-delà de 257 bits", '(int, int) qadd(int a, int b) asm "QADD" "DUP" "ISNAN";', '(int, int) qsub(int a, int b) asm "QSUB" "DUP" "ISNAN";', '(int, int) qmul(int a, int b) asm "QMUL" "DUP" "ISNAN";');

  sec("constantes");
  L.push(`const int MIN_GAS = ${minGas}; ;; provision de gaz exigée en plus du montant joint (nanotons)`);
  for (const ep of m.entrypoints) L.push(`const int op::${ep.name} = 0x${opcodes.get(ep.name)!.toString(16).padStart(8, "0")};`);
  L.push(`const int op::excesses = 0x${TON_OP_EXCESSES.toString(16)};`, `const int op::result = 0x${TON_OP_RESULT.toString(16)};`);
  if (approvals) L.push(`const int cosign::op_approve = 0x${TON_OP_APPROVE.toString(16)}; ;; accord d'un cosignataire : call_hash:uint256 caller:uint256`);
  for (const [n, ev] of events) L.push(`const int event::${ident(n)} = 0x${ev.tag.toString(16).padStart(8, "0")};`);
  const errLines = L.length;

  sec("état (cellule persistante) et contexte de l'appel");
  L.push("global int storage::funds; ;; monnaie native que le contrat doit au programme : montants joints moins paiements");
  for (const s of live) {
    if (s.s.layout === "value") for (const f of s.fields) L.push(`global ${kindOf(f)} ${sv(s, f)};`);
    else L.push(`global cell storage::${s.s.name}; ;; ${s.s.layout} : clé de 256 bits → ${s.fields.map((f) => f.name).join(", ")}`);
  }
  for (const s of states.values()) if (s.blocked) L.push(`;; TODO(port) [ton] ${s.blocked}`);
  if (approvals) L.push("global cell ctx::approvals; ;; accords de cosignataires en attente : SHA-256(empreinte de l'appel · appelant · signataire)", "global cell ctx::cosigners; ;; cosignataires annoncés par l'appel (accords vérifiés et consommés)", "global int ctx::call_hash;  ;; empreinte du corps du message reçu");
  L.push("global int ctx::caller;    ;; hash de l'adresse de l'expéditeur", "global int ctx::self;      ;; hash de l'adresse de ce contrat", "global int ctx::query_id;", "global int ctx::attached;  ;; montant joint annoncé", "global int ctx::balance;   ;; solde à l'entrée, valeur du message comprise", "global int ctx::msg_value;", "global int ctx::paid;      ;; monnaie native sortie pendant l'appel");
  L.push("", "() load_data() impure inline_ref {", "  slice s = get_data().begin_parse();", ...loadChain(storage, storageVars, "s").map((l) => `  ${l}`), "}");
  L.push("", "() save_data() impure inline_ref {", `  set_data(${storeChain(storage, storageVars)}.end_cell());`, "}");

  if ([...uses].some((u) => ["add", "sub", "mul", "sdiv", "udiv", "smod", "umod", "pow", "shl", "shr", "wrap"].includes(u))) sec("arithmétique vérifiée (bornes du type pivot)");
  for (const [f, q] of [["add", "qadd"], ["sub", "qsub"], ["mul", "qmul"]] as const)
    if (uses.has(f) || (f === "mul" && uses.has("pow"))) L.push(`int math::${f}(int a, int b, int lo, int hi, int error) impure inline_ref {`, `  (int v, int nan) = ${q}(a, b);`, "  throw_if(error, nan);", "  throw_if(error, (v < lo) | (v > hi));", "  return v;", "}");
  if (uses.has("udiv")) L.push("int math::udiv(int a, int b) impure inline_ref {", `  throw_unless(${err("DivisionByZero")}, b != 0);`, "  return a / b;", "}");
  if (uses.has("umod")) L.push("int math::umod(int a, int b) impure inline_ref {", `  throw_unless(${err("DivisionByZero")}, b != 0);`, "  return a % b;", "}");
  if (uses.has("sdiv")) L.push(";; division tronquée vers zéro (celle de FunC arrondit vers le bas)", "int math::sdiv(int a, int b, int lo, int hi, int error) impure inline_ref {", `  throw_unless(${err("DivisionByZero")}, b != 0);`, "  int q = abs(a) / abs(b);", "  if ((a < 0) != (b < 0)) {", "    q = - q;", "  }", "  throw_if(error, (q < lo) | (q > hi));", "  return q;", "}");
  if (uses.has("smod")) L.push(";; reste du signe du dividende", "int math::smod(int a, int b, int lo, int hi, int error) impure inline_ref {", `  throw_unless(${err("DivisionByZero")}, b != 0);`, "  int r = abs(a) % abs(b);", "  if (a < 0) {", "    r = - r;", "  }", "  return r;", "}");
  if (uses.has("pow"))
    L.push("int math::pow(int a, int b, int lo, int hi, int error) impure inline_ref {", "  throw_if(error, b < 0);", "  if ((a == 0) | (a == 1)) {", "    return (b == 0) ? 1 : a;", "  }", "  if (a == -1) {", "    return (b & 1) ? -1 : 1;", "  }", "  throw_if(error, b > 256);", "  int v = 1;", "  repeat (b) {", "    v = math::mul(v, a, lo, hi, error);", "  }", "  return v;", "}");
  if (uses.has("shl")) L.push(";; décalage à gauche replié sur la largeur du type", "int math::shl(int a, int r, int bits, int signed) impure inline_ref {", "  if (r >= bits) {", "    return 0;", "  }", "  int v = (a & ((1 << (bits - r)) - 1)) << r;", "  if (signed) {", "    int half = 1 << (bits - 1);", "    if (v >= half) {", "      v = (v - half) - half;", "    }", "  }", "  return v;", "}");
  if (uses.has("shr")) L.push("int math::shr(int a, int r) impure inline_ref {", "  return a >> min(r, 256);", "}");
  if (uses.has("wrap")) L.push(";; repli en complément à deux sur un entier signé", "int math::wrap(int v, int mask, int half) impure inline_ref {", "  int u = v & mask;", "  if (u >= half) {", "    u = (u - half) - half;", "  }", "  return u;", "}");

  const helpersAt = L.length;

  if (m.keyFns.length || uses.has("keyaddr")) sec("clés dérivées : SHA-256 de mots de 256 bits");
  const keyNotes: TonManifest["keys"] = [];
  for (const k of m.keyFns) {
    const ok = k.params.every((p) => tonScalar(m, p.type));
    if (!ok) {
      L.push(`;; TODO(port) [ton] clé ${k.name} : paramètre non scalaire`, `int key::${k.name}(${k.params.map((p) => `int ${p.name}`).join(", ")}) impure inline_ref {`, `  throw(${err("NotPorted")});`, "  return 0;", "}");
      continue;
    }
    const pn = new Map(k.params.map((p) => [p.name, RESERVED.has(p.name) ? `${p.name}_` : p.name]));
    const parts = k.parts.map((p) => (p.k === "lit" ? { e: `0x${sha(p.value).toString("hex")}`, note: `sha256("${p.value.replace(/[^\x20-\x7e]/g, "?")}")` } : { e: pn.get(p.name)!, note: "" }));
    const builder = (ws: string[]) => `string_hash(begin_cell()${ws.map((w) => `.store_uint(${w}, 256)`).join("")}.end_cell().begin_parse())`;
    L.push(`;; ${k.name} : ${k.parts.map((p) => (p.k === "lit" ? `sha256("${p.value.replace(/[^\x20-\x7e]/g, "?")}")` : p.name)).join(" · ")}`);
    L.push(`int key::${k.name}(${k.params.map((p) => `int ${pn.get(p.name)}`).join(", ")}) inline {`);
    if (parts.length <= 3) L.push(`  return ${builder(parts.map((p) => p.e))};`);
    else {
      L.push(`  int h = ${builder(parts.slice(0, 3).map((p) => p.e))};`);
      for (let i = 3; i < parts.length; i += 2) L.push(`  h = ${builder(["h", ...parts.slice(i, i + 2).map((p) => p.e)])};`);
      L.push("  return h;");
    }
    L.push("}");
    keyNotes.push({ name: k.name, params: k.params.map((p) => p.name) });
  }
  if (uses.has("keyaddr")) L.push("int key_address(int key) inline {", `  return string_hash(begin_cell().store_uint(0x${sha("addr").toString("hex")}, 256).store_uint(key, 256).end_cell().begin_parse());`, "}");

  if (live.some((s) => s.s.layout !== "value")) sec("tables : un dictionnaire par état");
  for (const s of live.filter((x) => x.s.layout !== "value")) {
    const n = s.s.name;
    const g = `storage::${n}`;
    const fs = s.fields.map((f) => (RESERVED.has(f.name) || f.name === "key" || f.name === "v" || f.name === "ok" ? `${f.name}_` : f.name));
    const ks = s.fields.map(kindOf);
    const ret = fs.length === 1 ? ks[0] : `(${ks.join(", ")})`;
    const loads = loadChain(s.lay, fs.map((f, i) => `${ks[i]} ${f}`), "v").map((l) => `  ${l}`);
    L.push(`int ${n}::has(int key) inline {`, `  (_, int ok) = ${g}.udict_get?(256, key);`, "  return ok;", "}");
    L.push(`${ret} ${n}::get(int key) impure inline_ref {`, `  (slice v, int ok) = ${g}.udict_get?(256, key);`);
    if (s.s.layout === "records") L.push(`  throw_unless(${err("RecordMissing")}, ok);`);
    else L.push("  ifnot (ok) {", `    return ${fs.length === 1 ? zeros(s.fields)[0] : `(${zeros(s.fields).join(", ")})`};`, "  }");
    L.push(...loads, `  return ${fs.length === 1 ? fs[0] : `(${fs.join(", ")})`};`, "}");
    L.push(`() ${n}::put(${["int key", ...fs.map((f, i) => `${ks[i]} ${f}`)].join(", ")}) impure inline_ref {`, `  ${g} = ${g}.udict_set_builder(256, key, ${storeChain(s.lay, fs)});`, "}");
    L.push(`() ${n}::del(int key) impure inline_ref {`, `  (cell d, _) = ${g}.udict_delete?(256, key);`, `  ${g} = d;`, "}");
  }

  sec("messages sortants");
  L.push(
    ";; fin d'un appel réussi : l'état est écrit, le contrat garde ce qu'il doit, le reste revient à l'appelant",
    "() reply::excess() impure inline_ref {",
    "  save_data();",
    "  raw_reserve(ctx::balance - ctx::msg_value + ctx::attached - ctx::paid, 2);",
    "  send_raw_message(begin_cell().store_uint(0x10, 6).store_uint(0x400, 11).store_uint(ctx::caller, 256).store_coins(0).store_uint(0, 107).store_uint(op::excesses, 32).store_uint(ctx::query_id, 64).end_cell(), 130);",
    "}",
  );
  if (uses.has("result"))
    L.push(
      ";; même chose, avec la valeur renvoyée",
      "() reply::result(int result) impure inline_ref {",
      "  save_data();",
      "  raw_reserve(ctx::balance - ctx::msg_value + ctx::attached - ctx::paid, 2);",
      "  send_raw_message(begin_cell().store_uint(0x10, 6).store_uint(0x400, 11).store_uint(ctx::caller, 256).store_coins(0).store_uint(0, 107).store_uint(op::result, 32).store_uint(ctx::query_id, 64).store_int(result, 257).end_cell(), 130);",
      "}",
    );
  if (uses.has("value"))
    L.push(
      ";; même chose, avec une valeur renvoyée qui n'est pas un entier : dans une cellule en référence",
      "() reply::value(cell value) impure inline_ref {",
      "  save_data();",
      "  raw_reserve(ctx::balance - ctx::msg_value + ctx::attached - ctx::paid, 2);",
      "  send_raw_message(begin_cell().store_uint(0x10, 6).store_uint(0x400, 11).store_uint(ctx::caller, 256).store_coins(0).store_uint(0, 107).store_uint(op::result, 32).store_uint(ctx::query_id, 64).store_ref(value).end_cell(), 130);",
      "}",
    );
  if (approvals)
    L.push(
      ";; cosignataires : un accord vaut pour UN appel (empreinte du corps de son message) fait par UN appelant",
      "int approval_key(int call_hash, int caller, int signer) inline {",
      "  return string_hash(begin_cell().store_uint(call_hash, 256).store_uint(caller, 256).store_uint(signer, 256).end_cell().begin_parse());",
      "}",
    );
  if (uses.has("cosign"))
    L.push(
      ";; chaque cosignataire annoncé doit avoir donné son accord ; l'accord est consommé (usage unique)",
      "() cosign::check() impure inline_ref {",
      "  int who = -1;",
      "  do {",
      "    (who, _, int ok) = ctx::cosigners.udict_get_next?(256, who);",
      "    if (ok) {",
      "      (cell rest, int found) = ctx::approvals.udict_delete?(256, approval_key(ctx::call_hash, ctx::caller, who));",
      `      throw_unless(${err("BadSignature")}, found);`,
      "      ctx::approvals = rest;",
      "    }",
      "  } until (~ ok);",
      "}",
      ";; cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire dont l'accord vient d'être consommé",
      "int cosign::signed(int who) inline {",
      "  if (who == ctx::caller) {",
      "    return true;",
      "  }",
      "  (_, int ok) = ctx::cosigners.udict_get?(256, who);",
      "  return ok;",
      "}",
    );
  if (uses.has("transfer"))
    L.push(
      ";; transfert natif : seuls le contrat (ses fonds) et l'appelant (le montant joint) paient",
      "() transfer_native(int from, int to, int amount) impure inline_ref {",
      `  throw_if(${err("ArithmeticOverflow")}, amount < 0);`,
      "  if (from != ctx::self) {",
      `    throw_unless(${err("MissingAuthorization")}, from == ctx::caller);`,
      `    throw_unless(${err("IncorrectNativeAmount")}, ctx::attached == amount);`,
      "  }",
      `  throw_unless(${err("InsufficientBalance")}, amount <= storage::funds);`,
      "  if (to != ctx::self) {",
      "    storage::funds -= amount;",
      "    ctx::paid += amount;",
      "    send_raw_message(begin_cell().store_uint(0x10, 6).store_uint(0x400, 11).store_uint(to, 256).store_coins(amount).store_uint(0, 107).end_cell(), 1);",
      "  }",
      "}",
    );
  for (const ev of m.events) {
    const e = events.get(ev.name)!;
    if (e.blocked) {
      L.push(`;; TODO(port) [ton] ${e.blocked}`);
      continue;
    }
    const ps = e.lay.fields.map((f) => (RESERVED.has(f.name) ? `${f.name}_` : f.name));
    L.push(`() emit::${ident(ev.name)}(${ps.map((p, i) => `${kindOf(e.lay.fields[i])} ${p}`).join(", ")}) impure inline_ref {`, `  send_raw_message(begin_cell().store_uint(0x30, 6).store_uint(0, 96).store_uint(1, 2).store_ref(${storeChain(e.lay, ps, `begin_cell().store_uint(event::${ident(ev.name)}, 32)`)}.end_cell()).end_cell(), 0);`, "}");
  }

  sec("points d'entrée");
  L.push(epCode.join("\n\n"));

  sec("réception d'un message interne");
  L.push(
    "() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {",
    "  if (in_msg_body.slice_empty?()) {",
    "    ;; simple versement : fonds de roulement du contrat (loyer de stockage, frais d'envoi)",
    "    return ();",
    "  }",
    "  slice cs = in_msg_full.begin_parse();",
    "  int flags = cs~load_uint(4);",
    "  if (flags & 1) {",
    "    ;; message revenu (un paiement refusé par son destinataire) : la somme reste au contrat",
    "    return ();",
    "  }",
    "  slice sender = cs~load_msg_addr();",
    "  (int wc, int caller) = parse_std_addr(sender);",
    `  throw_unless(${err("UnknownAddress")}, wc == 0);`,
    "  ctx::caller = caller;",
    "  (_, int self) = parse_std_addr(my_address());",
    "  ctx::self = self;",
    "  ctx::balance = my_balance;",
    "  ctx::msg_value = msg_value;",
    "  ctx::paid = 0;",
    ...(approvals ? ["  ctx::call_hash = slice_hash(in_msg_body);", "  ctx::cosigners = null();"] : []),
    "  int op = in_msg_body~load_uint(32);",
    "  ctx::query_id = in_msg_body~load_uint(64);",
    "  ctx::attached = in_msg_body~load_coins();",
    `  throw_unless(${err("InsufficientGas")}, msg_value >= ctx::attached + MIN_GAS);`,
    "  load_data();",
  );
  for (const ep of m.entrypoints) L.push(`  if (op == op::${ep.name}) {`, `    ep::${ep.name}(in_msg_body);`, "    return ();", "  }");
  if (approvals)
    L.push(
      "  if (op == cosign::op_approve) {",
      "    ;; accord d'un cosignataire (l'expéditeur) : empreinte du corps du message de l'appel, appelant attendu",
      `    throw_if(${err("NotPayable")}, ctx::attached > 0);`,
      "    int call_hash = in_msg_body~load_uint(256);",
      "    int for_caller = in_msg_body~load_uint(256);",
      "    ctx::approvals = ctx::approvals.udict_set_builder(256, approval_key(call_hash, for_caller, ctx::caller), begin_cell());",
      "    reply::excess();",
      "    return ();",
      "  }",
    );
  L.push("  throw(0xffff);", "}");

  sec("méthodes de lecture");
  L.push("int get_funds() method_id {", "  load_data();", "  return storage::funds;", "}");
  const stateNotes: TonManifest["states"] = [];
  for (const s of live) {
    const n = s.s.name;
    const ks = s.fields.map(kindOf);
    const ret = (k: number) => (k === 1 ? ks[0] : `(${[...(k > ks.length ? ["int"] : []), ...ks].join(", ")})`);
    const tuple = (xs: string[]) => (xs.length === 1 ? xs[0] : `(${xs.join(", ")})`);
    if (s.s.layout === "value") L.push(`${ret(s.fields.length)} get_${n}() method_id {`, "  load_data();", `  return ${tuple(s.fields.map((f) => sv(s, f)))};`, "}");
    else if (s.s.layout === "map") L.push(`${ret(s.fields.length)} get_${n}(int key) method_id {`, "  load_data();", `  return ${n}::get(key);`, "}");
    else {
      // enregistrement : drapeau d'existence, puis les champs (nuls s'il est absent)
      const ts = s.fields.map((_, i) => `f${i}`);
      L.push(`${ret(s.fields.length + 1)} get_${n}(int key) method_id {`, "  load_data();", `  ifnot (${n}::has(key)) {`, `    return ${tuple(["false", ...zeros(s.fields)])};`, "  }", `  ${decl(ts, ks)} = ${n}::get(key);`, `  return ${tuple(["true", ...ts])};`, "}");
    }
    stateNotes.push({ name: n, layout: s.s.layout, getter: `get_${n}`, ...(s.s.layout === "map" ? { key: s.s.key } : {}), fields: s.fields, struct: s.struct });
  }
  if (getters.length) L.push("", ";; points d'entrée `view` sans effet : aussi lisibles hors transaction", getters.join("\n\n"));

  // primitives et fonctions d'appui pour les textes et les listes : seulement celles que le code appelle
  const HELP: [string, string[]][] = [
    ["cell_null?", ['int cell_null?(cell c) asm "ISNULL";']],
    ["null", ['forall X -> X null() asm "PUSHNULL";']],
    ["bytes::none", ['cell bytes::none() asm "PUSHNULL";']],
    ["list::none", ['tuple list::none() asm "NIL";']],
    ["list::push", ['tuple list::push(tuple t, int v) asm "TPUSH";']],
    ["cells::push", ['tuple cells::push(tuple t, cell v) asm "TPUSH";']],
    ["parts::push", ['tuple parts::push(tuple t, builder v) asm "TPUSH";']],
    ["list::len", ['int list::len(tuple t) asm "TLEN";']],
    ["list::get", ['int list::get(tuple t, int i) asm "INDEXVAR";']],
    ["cells::get", ['cell cells::get(tuple t, int i) asm "INDEXVAR";']],
    ["parts::get", ['builder parts::get(tuple t, int i) asm "INDEXVAR";']],
    ["list::put", ['tuple list::put(tuple t, int v, int i) asm "SETINDEXVAR";']],
    ["slice_bits", ['int slice_bits(slice s) asm "SBITS";']],
    ["slice_refs", ['int slice_refs(slice s) asm "SREFS";']],
    ["builder_bits", ['int builder_bits(builder b) asm "BBITS";']],
    ["store_slice", ['builder store_slice(builder b, slice s) asm "STSLICER";']],
    ["load_bits", ['(slice, slice) ~load_bits(slice s, int len) asm(s len -> 1 0) "LDSLICEX";']],
    ["cell_hash", ['int cell_hash(cell c) asm "HASHCU";']],
    ["slice_hash", ['int slice_hash(slice s) asm "HASHSU";']],
    ["udict_get_next?", ['(int, slice, int) udict_get_next?(cell dict, int key_len, int pivot) asm(pivot dict key_len -> 1 0 2) "DICTUGETNEXT" "NULLSWAPIFNOT2";']],
    [
      "bytes::join",
      [
        ";; textes et octets mis bout à bout, en forme canonique : 127 octets par cellule, la suite dans la première référence ; vide = null",
        "cell bytes::join(tuple cells) impure inline_ref {",
        "  tuple full = list::none();",
        "  builder b = begin_cell();",
        "  int n = list::len(cells);",
        "  int i = 0;",
        "  while (i < n) {",
        "    cell c = cells::get(cells, i);",
        "    while (~ cell_null?(c)) {",
        "      slice s = c.begin_parse();",
        "      int bits = slice_bits(s);",
        "      throw_if(err::BadArguments, bits & 7);",
        "      while (bits > 0) {",
        "        int room = 1016 - builder_bits(b);",
        "        if (room == 0) {",
        "          full = parts::push(full, b);",
        "          b = begin_cell();",
        "          room = 1016;",
        "        }",
        "        int take = min(room, bits);",
        "        b = b.store_slice(s~load_bits(take));",
        "        bits -= take;",
        "      }",
        "      if (slice_refs(s)) {",
        "        c = s~load_ref();",
        "      } else {",
        "        c = bytes::none();",
        "      }",
        "    }",
        "    i += 1;",
        "  }",
        "  int k = list::len(full);",
        "  if ((builder_bits(b) == 0) & (k == 0)) {",
        "    return bytes::none();",
        "  }",
        "  cell tail = b.end_cell();",
        "  while (k > 0) {",
        "    k -= 1;",
        "    tail = parts::get(full, k).store_ref(tail).end_cell();",
        "  }",
        "  return tail;",
        "}",
      ],
    ],
    ["bytes::canon", [";; un texte reçu, remis en forme canonique", "cell bytes::canon(cell c) impure inline {", "  return bytes::join(cells::push(list::none(), c));", "}"]],
    ["bytes::len", [";; longueur en octets", "int bytes::len(cell c) inline_ref {", "  int n = 0;", "  while (~ cell_null?(c)) {", "    slice s = c.begin_parse();", "    n += slice_bits(s) / 8;", "    if (slice_refs(s)) {", "      c = s~load_ref();", "    } else {", "      c = bytes::none();", "    }", "  }", "  return n;", "}"]],
    ["bytes::eq", [";; égalité de deux textes en forme canonique", "int bytes::eq(cell a, cell b) inline {", "  if (cell_null?(a) | cell_null?(b)) {", "    return cell_null?(a) & cell_null?(b);", "  }", "  return cell_hash(a) == cell_hash(b);", "}"]],
    ["bytes::concat", [";; concat : même plafond que la machine de référence (1 024 octets)", "cell bytes::concat(tuple cells) impure inline_ref {", "  cell r = bytes::join(cells);", "  throw_if(err::TextTooLong, bytes::len(r) > 1024);", "  return r;", "}"]],
    ["bytes::text", [";; écriture décimale d'un entier non signé", "cell bytes::text(int n) inline_ref {", "  if (n == 0) {", "    return begin_cell().store_uint(48, 8).end_cell();", "  }", "  tuple digits = list::none();", "  while (n > 0) {", "    digits = list::push(digits, 48 + n % 10);", "    n /= 10;", "  }", "  builder b = begin_cell();", "  int k = list::len(digits);", "  while (k > 0) {", "    k -= 1;", "    b = b.store_uint(list::get(digits, k), 8);", "  }", "  return b.end_cell();", "}"]],
    [
      "list::load",
      [
        ";; liste rangée : éléments de `bits` bits à la suite, la suite dans la première référence ; absente = vide",
        "tuple list::load(cell c, int bits, int signed) inline_ref {",
        "  tuple t = list::none();",
        "  while (~ cell_null?(c)) {",
        "    slice s = c.begin_parse();",
        "    while (slice_bits(s) >= bits) {",
        "      if (signed) {",
        "        t = list::push(t, s~load_int(bits));",
        "      } else {",
        "        t = list::push(t, s~load_uint(bits));",
        "      }",
        "    }",
        "    if (slice_refs(s)) {",
        "      c = s~load_ref();",
        "    } else {",
        "      c = bytes::none();",
        "    }",
        "  }",
        "  return t;",
        "}",
      ],
    ],
    [
      "list::store",
      [
        "cell list::store(tuple t, int bits, int signed) inline_ref {",
        "  int end = list::len(t);",
        "  if (end == 0) {",
        "    return bytes::none();",
        "  }",
        "  int per = 1023 / bits;",
        "  int start = ((end - 1) / per) * per;",
        "  cell tail = bytes::none();",
        "  while (end > 0) {",
        "    builder b = begin_cell();",
        "    int i = start;",
        "    while (i < end) {",
        "      if (signed) {",
        "        b = b.store_int(list::get(t, i), bits);",
        "      } else {",
        "        b = b.store_uint(list::get(t, i), bits);",
        "      }",
        "      i += 1;",
        "    }",
        "    ifnot (cell_null?(tail)) {",
        "      b = b.store_ref(tail);",
        "    }",
        "    tail = b.end_cell();",
        "    end = start;",
        "    start -= per;",
        "  }",
        "  return tail;",
        "}",
      ],
    ],
    ["list::at", ["int list::at(tuple t, int i) impure inline {", "  throw_unless(err::IndexOutOfBounds, (i >= 0) & (i < list::len(t)));", "  return list::get(t, i);", "}"]],
    ["list::set", ["tuple list::set(tuple t, int i, int v) impure inline {", "  throw_unless(err::IndexOutOfBounds, (i >= 0) & (i < list::len(t)));", "  return list::put(t, v, i);", "}"]],
    ["list::zeros", ["tuple list::zeros(int n) inline {", "  tuple t = list::none();", "  repeat (n) {", "    t = list::push(t, 0);", "  }", "  return t;", "}"]],
  ];
  {
    const calls = (name: string, text: string) => new RegExp(`(^|[^\\w:])${name.replace(/[?]/g, "\\?")}\\(`).test(text);
    const picked = new Set<string>();
    let text = L.join("\n");
    for (let again = true; again; ) {
      again = false;
      for (const [name, code] of HELP)
        if (!picked.has(name) && calls(name, text)) {
          picked.add(name);
          text += `\n${code.join("\n")}`;
          again = true;
        }
    }
    const H = HELP.filter(([name]) => picked.has(name)).flatMap(([, code]) => code);
    for (const n of Object.keys(EXTRA_ERRORS)) if (H.some((l) => l.includes(`err::${n},`))) err(n);
    if (H.length) L.splice(helpersAt, 0, "", ";; ───────────────────────────── textes, octets et listes", "", ...H);
  }

  // les codes d'erreur sont connus une fois tout le code écrit
  const errs = [...errorCodes].sort((a, b) => a[1] - b[1]);
  L.splice(errLines, 0, ";; erreurs : codes de sortie de la TVM", ...errs.map(([n, code]) => `const int err::${ident(n)} = ${code};`));
  const contract = `${L.join("\n")}\n`;

  const blockedNames = reports.filter((r) => !r.ported).map((r) => r.name);
  if (approvals) warn("Cosignataires : chaque cosignataire envoie d'abord au contrat un message d'accord (opcode `cosign::op_approve`, empreinte du corps du message de l'appel, adresse de l'appelant) ; l'appel annonce ses cosignataires dans `$cosigners` et consomme leurs accords (usage unique ; `BadSignature` si un accord manque). Un accord jamais utilisé reste rangé dans le contrat.");
  if (/\bbytes::canon\(|\blist::load\(/.test(L.join("\n"))) warn("Textes, octets et listes : formes décrites dans le manifeste (`enc: bytes | list`). Une liste tient en mémoire dans un tuple de la TVM : au-delà de 255 éléments l'appel échoue.");
  warn("Adresses : hash de 256 bits d'une adresse de la chaîne de travail 0 ; un appel venu d'une autre chaîne de travail est refusé (UnknownAddress).");
  warn("Montant joint : annoncé dans le message (`attached`) ; la valeur du message doit le couvrir plus MIN_GAS, le surplus revient à l'appelant après le gaz.");
  warn("Sorties ASYNCHRONES : un paiement est un message traité dans une autre transaction ; s'il est refusé par son destinataire, la somme revient au contrat sans être recomptée dans `storage::funds`.");
  warn("Une valeur qui dépasse la largeur de son champ de stockage fait échouer l'appel (code de sortie 5 de la TVM), là où la machine de référence ne borne que l'arithmétique.");
  const manifest: TonManifest = {
    name,
    minGas: minGas.toString(),
    header: "op:uint32 query_id:uint64 attached:Coins",
    entrypoints: reports,
    storage,
    states: stateNotes,
    events: m.events.filter((e) => !events.get(e.name)!.blocked).map((e) => ({ name: e.name, tag: events.get(e.name)!.tag, layout: events.get(e.name)!.lay })),
    errors: { ...Object.fromEntries(errs.map(([n, code]) => [String(code), n])), "13": "OutOfGas", "-14": "OutOfGas", "65535": "UnknownOp" },
    replies: { excesses: TON_OP_EXCESSES, result: TON_OP_RESULT },
    keys: keyNotes,
    ...(/\b(bytes|list)::/.test(contract)
      ? {
          encodings: {
            bytes: "texte (UTF-8) ou octets : 1 bit de présence (0 = vide), puis une référence vers un serpent de cellules — 127 octets au plus par cellule, la suite dans la première référence. Le contrat accepte tout découpage en octets entiers et range toujours la forme pleine (127 octets par cellule).",
            list: "liste de scalaires : 1 bit de présence (0 = vide), puis une référence vers une chaîne de cellules — éléments de `item.bits` bits à la suite (booléen : 1 bit), autant qu'il en tient dans 1 023 bits, la suite dans la première référence. 255 éléments au plus.",
          },
        }
      : {}),
    ...(approvals
      ? {
          cosign: {
            approve: TON_OP_APPROVE,
            message: "op:uint32 query_id:uint64 attached:Coins(0) call_hash:uint256 caller:uint256",
            set: "$cosigners : HashmapE 256 (clé = adresse du cosignataire, valeur vide), premier champ des paramètres",
            note: "call_hash = empreinte (hash de représentation) de la cellule du corps du message de l'appel, ensemble $cosigners compris ; caller = adresse de l'appelant attendu. L'accord est consommé par l'appel ; un accord manquant arrête l'appel (BadSignature).",
          },
        }
      : {}),
  };
  const notes = [
    `# ${name} : portage vers TON (FunC)`,
    "",
    `**${reports.length - blockedNames.length}/${reports.length} point(s) d'entrée traduits sans TODO.**`,
    "",
    ...(m.source.license ? [`Licence du programme d'origine : **${m.source.license}**. Elle s'applique à ce portage.`, ""] : []),
    "| point d'entrée | opcode | état | raison |",
    "|---|---|---|---|",
    ...reports.map((r) => `| \`${r.name}\` | \`0x${r.opcode.toString(16).padStart(8, "0")}\` | ${r.ported ? "traduit" : "BLOQUÉ"} | ${r.todos.join(" ; ").replace(/\|/g, "\\|")} |`),
    "",
    "## Écarts de modèle",
    "",
    ...warnings.map((w) => `- ${w}`),
    "",
    "NON AUDITÉ. Ne pas y déposer de valeur réelle.",
    "",
  ].join("\n");
  return {
    files: { [`${name}.fc`]: contract, [`${name}.ton.json`]: `${JSON.stringify(manifest, null, 2)}\n`, [`${name}.PORTAGE.md`]: notes },
    contract,
    manifest,
    entrypoints: reports,
    stats: { entrypoints: reports.length, blocked: blockedNames.length, blockedNames },
    warnings,
  };
}
