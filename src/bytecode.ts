// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Compilateur pivot → programme pour l'interpréteur en chaîne (contracts/PivotHost.sol).
//
// Le programme est une suite d'octets : un en-tête (une ligne par point d'entrée) puis
// le code d'une petite machine à pile dont toutes les valeurs sont des mots de 256 bits.
// Conséquence : seuls les types « un mot » sont pris en charge (entiers, booléens,
// adresses, octets fixes, enums) et les structs faites de ces types. Un point d'entrée
// qui utilise autre chose (texte, octets dynamiques, tableaux) ou un élément `opaque`
// est marqué bloqué : l'interpréteur le refuse avec `NotPorted`. Rien n'est deviné.
//
// Ce que la machine n'a pas, le compilateur le DÉPLIE en instructions existantes (aucun interpréteur
// ne change) :
// - une struct dans une variable locale, un paramètre ou une valeur renvoyée de sous-programme :
//   une variable locale par mot, dans l'ordre des champs (le même que dans l'état, voir `flatten`) ;
// - un sous-programme qui renvoie une struct : son corps est recopié à l'endroit de l'appel (CALLI
//   ne rend qu'un mot) ;
// - l'égalité de deux structs : mot par mot ;
// - les octets de longueur variable (`bytes`) : portés comme le TEXTE de leur écriture hexadécimale
//   (« 0x » puis deux chiffres minuscules par octet), donc par les mêmes mots et les mêmes instructions
//   que les textes (voir `bytesText`).
// À l'entrée et à la sortie d'un point d'entrée, il ne passe qu'UN mot par paramètre et par valeur
// renvoyée : une struct n'y est admise que si elle tient en un mot (voir `entryWord`).
import { AbiCoder, id as keccakText, keccak256 } from "ethers";
import { countOpaque, walkExpr, type Asset, type Entrypoint, type Expr, type FieldDef, type FunctionDef, type Party, type PivotModule, type Stmt, type Type } from "./ir.ts";

export interface ProgramEntry {
  name: string;
  index: number;
  params: { name: string; type: Type }[];
  returns?: Type;
  payable: boolean;
  blocked: boolean;
  /** pourquoi le point d'entrée est bloqué */
  reason?: string;
}

export interface StateLayout {
  index: number;
  layout: "value" | "map" | "records";
  /** type de la valeur, et position de chaque mot (chemin "a.b" → décalage) */
  words: { path: string; offset: number; type: Type }[];
}

export interface Program {
  /** octets du programme, en hexadécimal ("0x…") */
  code: string;
  entries: ProgramEntry[];
  state: Record<string, StateLayout>;
  /** topic0 → événement */
  events: Record<string, { name: string; types: Type[] }>;
  /** sélecteur (8 chiffres hexadécimaux) → nom d'erreur */
  errors: Record<string, string>;
  stats: { entrypoints: number; blocked: number; blockedNames: string[] };
  warnings: string[];
}

class Untranslatable extends Error {}

const isInt = (t: Type | undefined): t is Extract<Type, { k: "uint" | "int" }> => t?.k === "uint" || t?.k === "int";
const CMP = ["==", "!=", "<", "<=", ">", ">="];
const MASK = (1n << 256n) - 1n;

const OP = { PUSH32: 0x01, PUSH1: 0x02, LOADL: 0x10, STOREL: 0x11, CALLER: 0x12, SELF: 0x13, NOW: 0x14, VALUE: 0x15, POP: 0x16, SLOTK: 0x20, SLOTV: 0x21, ADDK: 0x22, SLOAD: 0x23, SSTORE: 0x24, RECCHK: 0x25, CREATE: 0x26, DELETE: 0x27, ARITH: 0x30, CMP: 0x31, NOT: 0x32, BIT: 0x33, BNOT: 0x34, CAST: 0x35, MINMAX: 0x36, MASKADDR: 0x37, JUMP: 0x40, JZ: 0x41, JNZ: 0x42, REVERT: 0x43, EMIT: 0x44, RET0: 0x45, RET1: 0x46, KEY: 0x50, NATIVE: 0x60, TOKEN: 0x61, NATBAL: 0x65, TOKBAL: 0x66, TOKBALOF: 0x67, TOKDEC: 0x68, XCALL: 0x70, TLIT: 0x71, TCAT: 0x72, TDEC: 0x73, TLEN: 0x74, SIGNED: 0x17, CALLI: 0x18, HASH: 0x19, OTSV: 0x1a, ALEN: 0x75, AGET: 0x76 } as const;

/** Sélecteur d'une erreur sans argument : 4 premiers octets de keccak("Nom()"). */
export function errorSelector(name: string): string {
  return keccakText(`${name}()`).slice(2, 10);
}

/** Longueur maximale, en octets UTF-8, d'un texte tenu dans un mot. */
export const MAX_TEXT_BYTES = 31;

/** Texte court → mot : octets UTF-8 à gauche, longueur dans le dernier octet. */
export function textWord(text: string): string {
  const b = Buffer.from(text, "utf8");
  if (b.length > MAX_TEXT_BYTES) throw new Untranslatable(`texte de ${b.length} octets : la machine ne tient que ${MAX_TEXT_BYTES} octets par texte`);
  return `0x${b.toString("hex").padEnd(62, "0")}${b.length.toString(16).padStart(2, "0")}`;
}

/** Mot → texte court (inverse de textWord ; une longueur invalide est ramenée à 31). */
export function wordText(word: string): string {
  const h = word.slice(2).padStart(64, "0");
  const n = Math.min(parseInt(h.slice(62), 16), MAX_TEXT_BYTES);
  return Buffer.from(h.slice(0, n * 2), "hex").toString("utf8");
}

const wordCoder = AbiCoder.defaultAbiCoder();

/** Valeur → mot de 256 bits (hex), selon son type. */
export function encodeWord(m: PivotModule, t: Type, v: unknown): string {
  if (isBytes(t)) return textWord(bytesText(v));
  if (t.k === "string") return textWord(String(v));
  const sole = soleWord(m, t);
  if (sole) {
    // struct d'un seul mot : ce mot (voir `entryWord`)
    let x = v;
    for (const f of sole.path) x = (x as Record<string, unknown> | undefined)?.[f];
    if (sole.type.k === "named" && typeof x === "string") x = BigInt((m.types.find((d) => d.name === (sole.type as { name: string }).name)?.variants ?? []).indexOf(x));
    return encodeWord(m, sole.type, x);
  }
  return wordCoder.encode([wordAbiType(m, t)], [v]);
}

/**
 * Octets de longueur variable (`bytes`). La machine n'a pas de valeur « suite d'octets » : ils sont
 * portés comme le TEXTE de leur écriture hexadécimale, « 0x » puis deux chiffres minuscules par octet.
 * Tout ce qui vaut pour un texte vaut donc pour eux : mot court jusqu'à 31 caractères (14 octets),
 * au-delà désignation d'un texte long (1 024 caractères au plus, soit 511 octets), passage en argument
 * par `textBlob`, égalité mot à mot. Leur longueur est (longueur du texte − 2) / 2. Dans l'état, un mot
 * nul (jamais écrit) vaut la suite vide, comme le texte « 0x ».
 */
export function bytesText(v: unknown): string {
  const s = String(v);
  return /^0x([0-9a-fA-F]{2})*$/.test(s) ? s.toLowerCase() : `0x${Buffer.from(s, "utf8").toString("hex")}`;
}

/**
 * Type sous lequel un mot `bytes` est annoncé aux pilotes (dispositions de l'état, événements) : un
 * texte — ils le relisent donc comme tel, textes longs compris — marqué pour que `decodeWord` rende
 * « 0x » et non « » quand le mot est nul.
 */
const BYTES_AS_TEXT = { k: "string", bytes: true } as Type;
const isBytes = (t: Type | undefined): boolean => t?.k === "bytes" || (t?.k === "string" && (t as { bytes?: boolean }).bytes === true);
const carried = (t: Type): Type => (t.k === "bytes" ? BYTES_AS_TEXT : t);

/**
 * Texte long (plus de 31 octets, 1 024 au plus). Sur une chaîne il est désigné par un mot :
 * 31 octets de l'empreinte de son contenu, puis l'octet 0xFF. Ses octets sont rangés une fois
 * pour toutes dans l'état de l'interpréteur, à l'« état » réservé TEXT_STATE : la longueur au
 * décalage 0, puis les octets par mots de 32. L'empreinte dépend de la chaîne (keccak ou
 * blake2b) : hors chaîne on ne calcule jamais ce mot, on le relit.
 */
export const MAX_TEXT_LENGTH = 1024;
export const TEXT_STATE = 255;

/** Ce texte demande-t-il la forme longue ? */
export function isLongText(t: Type, v: unknown): boolean {
  if (isBytes(t)) return bytesText(v).length > MAX_TEXT_BYTES;
  return t.k === "string" && Buffer.byteLength(String(v), "utf8") > MAX_TEXT_BYTES;
}

/** Ce mot désigne-t-il un texte long ? */
export function isTextHandle(w: string): boolean {
  return w.toLowerCase().endsWith("ff") && w.length === 66;
}

/**
 * Textes longs passés en arguments : ils suivent les mots des arguments, chacun sous la forme
 * rang de l'argument (1 octet), longueur (2 octets), octets. L'interpréteur les range et met
 * leur mot à la place de l'argument (dont le mot, dans l'appel, vaut zéro).
 */
export function textBlob(texts: { index: number; text: string }[]): string {
  let out = "";
  for (const { index, text } of texts) {
    const b = Buffer.from(text, "utf8");
    if (b.length > MAX_TEXT_LENGTH) throw new Error(`texte de ${b.length} octets : ${MAX_TEXT_LENGTH} au plus`);
    out += index.toString(16).padStart(2, "0") + b.length.toString(16).padStart(4, "0") + b.toString("hex");
  }
  return out;
}

/**
 * Listes passées en arguments (paramètre de type tableau, éléments d'un mot). Elles suivent les
 * arguments, comme les textes longs : 0xFE, rang de l'argument (1 octet), nombre d'éléments
 * (2 octets), puis un mot de 32 octets par élément. Le programme n'en lit que la longueur et les
 * éléments (opcodes ALEN, AGET).
 */
export const LIST_RECORD = 0xfe;
/** Marque d'une cosignature jointe à l'appel (interpréteurs sans signatures multiples natives). */
export const COSIGN_RECORD = 0xff;
export const MAX_LIST_LENGTH = 128;

export function listBlob(lists: { index: number; words: string[] }[]): string {
  let out = "";
  for (const { index, words } of lists) {
    if (words.length > MAX_LIST_LENGTH) throw new Error(`liste de ${words.length} éléments : ${MAX_LIST_LENGTH} au plus`);
    out += "fe" + index.toString(16).padStart(2, "0") + words.length.toString(16).padStart(4, "0") + words.map((w) => w.slice(2).padStart(64, "0")).join("");
  }
  return out;
}

/** Type d'élément d'un paramètre liste accepté par l'interpréteur (sinon undefined). */
export function listOf(m: PivotModule, t: Type): Type | undefined {
  if (t.k !== "array" || t.of.k === "string" || t.of.k === "bytes") return undefined;
  try {
    wordAbiType(m, t.of);
    return t.of;
  } catch {
    return undefined;
  }
}

/** Octets d'un texte long à partir des mots relus dans l'état (longueur, puis données). */
export function textFromWords(words: string[]): string {
  const n = Number(BigInt(words[0]));
  return Buffer.from(words.slice(1).map((w) => w.slice(2).padStart(64, "0")).join("").slice(0, n * 2), "hex").toString("utf8");
}

/** Mot de 256 bits (hex) → valeur, selon son type. `texts` : textes longs relus (mot → texte). */
export function decodeWord(m: PivotModule, t: Type, w: string, texts?: Map<string, string>): unknown {
  if ((t.k === "string" || t.k === "bytes") && isTextHandle(w)) {
    const s = texts?.get(w.toLowerCase());
    if (s === undefined) throw new Error(`texte long ${w} : contenu non relu`);
    return s;
  }
  // octets : le texte de leur écriture hexadécimale ; un mot nul (jamais écrit) est la suite vide
  if (isBytes(t)) return wordText(w) || "0x";
  if (t.k === "string") return wordText(w);
  const sole = soleWord(m, t);
  if (sole) {
    // struct d'un seul mot : ce mot, remis dans ses champs
    let v = decodeWord(m, sole.type, w, texts);
    for (const f of [...sole.path].reverse()) v = { [f]: v };
    return v;
  }
  return wordCoder.decode([wordAbiType(m, t)], w)[0];
}

/** Struct qui tient en un seul mot : le chemin de champs jusqu'à ce mot, et son type (sinon undefined). */
function soleWord(m: PivotModule, t: Type): { path: string[]; type: Type } | undefined {
  if (!structOf(m, t)) return undefined;
  let words: StateLayout["words"];
  try {
    words = flatten(m, t, "", 0);
  } catch {
    return undefined;
  }
  return words.length === 1 ? { path: words[0].path.split("."), type: words[0].type } : undefined;
}

/**
 * Type d'un paramètre ou de la valeur renvoyée d'un POINT D'ENTRÉE. Les pilotes ne passent qu'un mot
 * par paramètre et n'en relisent qu'un en retour : une struct n'est admise que si elle tient en un mot,
 * et si ce mot se lit de la même façon sur toutes les chaînes sans l'aide du pilote (entier, booléen,
 * enum — pas une adresse ni un texte, que chaque pilote traduit lui-même d'après le type déclaré).
 */
function entryWord(m: PivotModule, t: Type, what: "paramètre" | "valeur renvoyée"): void {
  const d = structOf(m, t);
  if (!d) {
    wordAbiType(m, t);
    // un texte renvoyé est relu par le pilote d'après son type déclaré (`string`) : pas encore `bytes`
    if (t.k === "bytes" && what === "valeur renvoyée") throw new Untranslatable("valeur renvoyée de type bytes par un point d'entrée : les pilotes ne relisent que les textes déclarés `string`");
    return;
  }
  const n = size(m, t);
  if (n !== 1) throw new Untranslatable(`struct ${d.name} en ${what} d'un point d'entrée : ${n} mots, il n'en passe qu'un par ${what}`);
  const w = soleWord(m, t)!.type;
  const plain = w.k === "uint" || w.k === "int" || w.k === "bool" || (w.k === "named" && !structOf(m, w));
  if (!plain) throw new Untranslatable(`struct ${d.name} en ${what} d'un point d'entrée : son mot est de type ${w.k}, que les pilotes ne traduisent pas dans une struct`);
}

/** Type Solidity d'un type « un mot » (pour encoder les arguments et décoder les événements). */
export function wordAbiType(m: PivotModule, t: Type): string {
  switch (t.k) {
    case "uint":
      return `uint${t.bits}`;
    case "int":
      return `int${t.bits}`;
    case "bool":
      return "bool";
    case "address":
      return "address";
    case "bytes32":
      return "bytes32";
    case "fbytes":
      return `bytes${t.len}`;
    case "string":
      // texte court : au plus 31 octets UTF-8 à gauche, longueur dans le dernier octet (voir textWord)
      return "bytes32";
    case "bytes":
      // octets de longueur variable : le texte de leur écriture hexadécimale (voir bytesText)
      return "bytes32";
    case "named":
      if (m.types.find((x) => x.name === t.name)?.kind === "enum") return "uint8";
  }
  throw new Untranslatable(`type ${t.k === "named" ? t.name : t.k} : pas un mot de 256 bits`);
}

/** Clé dérivée, identique à ce que calcule l'interpréteur (pour les scénarios et les applications). */
export function deriveKey(m: PivotModule, fn: string, words: string[]): string {
  const k = m.keyFns.find((x) => x.name === fn);
  if (!k) throw new Error(`fonction de clé ${fn} inconnue`);
  const parts = k.parts.map((p) => (p.k === "lit" ? keccakText(p.value) : words[k.params.findIndex((x) => x.name === p.name)]));
  return keccak256(`0x${parts.map((p) => p.slice(2).padStart(64, "0")).join("")}`);
}

class Asm {
  b: number[] = [];
  private base: number;
  constructor(base: number) {
    this.base = base;
  }
  get here(): number {
    return this.base + this.b.length;
  }
  op(o: number, ...imm: number[]): void {
    this.b.push(o, ...imm);
  }
  hex(h: string): void {
    for (let i = 0; i < h.length; i += 2) this.b.push(parseInt(h.slice(i, i + 2), 16));
  }
  push(v: bigint): void {
    const w = ((v % (MASK + 1n)) + MASK + 1n) % (MASK + 1n);
    if (w < 256n) this.op(OP.PUSH1, Number(w));
    else {
      this.op(OP.PUSH32);
      this.hex(w.toString(16).padStart(64, "0"));
    }
  }
  /** Saut dont la cible sera fixée plus tard ; renvoie la position à corriger. */
  jump(o: number): number {
    this.op(o, 0, 0);
    return this.b.length - 2;
  }
  land(at: number, target = this.here): void {
    this.b[at] = target >> 8;
    this.b[at + 1] = target & 0xff;
  }
}

/** Variable locale. Une struct occupe `size` variables consécutives à partir de `slot`, dans l'ordre de `flatten`. */
interface Local {
  slot: number;
  type?: Type;
}

type FnInfo =
  | { off: number; nParams: number; nLocals: number; returns?: Type; params: FieldDef[] }
  /** renvoie une struct : pas d'adresse, le corps est recopié à chaque appel */
  | { inline: FunctionDef }
  | { blocked: string };

interface Ctx {
  m: PivotModule;
  ep: Entrypoint;
  a: Asm;
  scopes: Map<string, Local>[];
  nLocals: number;
  errors: Map<string, string>;
  events: Map<string, { name: string; types: Type[] }>;
  stateIndex: Map<string, number>;
  warnings: Set<string>;
  links: Record<string, string[]>;
  /** sous-programmes déjà compilés : où ils commencent, ou pourquoi ils sont bloqués */
  fns: Map<string, FnInfo>;
  /** variable de travail (normalisation d'un mot `bytes` lu dans l'état), prise à la première utilisation */
  scratch?: number;
  /** corps d'un sous-programme en cours de recopie : où ranger la struct renvoyée, et les sauts de ses `return` */
  inl?: { result: LocalPlace; ends: number[] };
  /** compteur des noms de variables cachées (clés évaluées une seule fois) */
  hidden: number;
}

type LocalPlace = { kind: "local"; slot: number; type?: Type };
type StoragePlace = { kind: "storage"; slot: () => void; type?: Type };
type Place = LocalPlace | StoragePlace;

/**
 * `links` : pour chaque interface appelée (`xcall.iface`), les noms des points d'entrée du programme
 * visé, dans l'ordre de son module. Sans lien, le point d'entrée appelant est bloqué.
 */
/**
 * ESSAIS SEULEMENT. Un interpréteur accepte n'importe quel code d'octets, pas seulement celui que ce
 * compilateur écrit : il doit donc tenir face à un programme écrit à la main par un attaquant. Un essai
 * inscrit ici, par nom de module, une retouche du code compilé (remplacer une instruction par une autre) ;
 * tous les pilotes déposent alors ce code hostile. Rien d'autre ne doit s'en servir.
 */
export const HOSTILE = new Map<string, (code: number[]) => number[]>();

export function compileProgram(m: PivotModule, opts: { links?: Record<string, string[]> } = {}): Program {
  const warnings = new Set<string>();
  const errors = new Map<string, string>();
  const events = new Map<string, { name: string; types: Type[] }>();
  const stateIndex = new Map(m.state.map((s, i) => [s.name, i]));
  if (m.state.length > 254 || m.entrypoints.length > 255) throw new Error("module trop grand pour l'interpréteur (255 états ou points d'entrée au plus)");
  for (const e of ["NotPorted", "NotPayable", "RecordMissing", "ArithmeticOverflow", "DivisionByZero", "IncorrectNativeAmount", "MissingAuthorization", "InsufficientBalance", "NativeTransferFailed", "UnknownProgram", "UnknownEntry", "BadArguments", "CallTooDeep", "TextTooLong", "IndexOutOfBounds", "BadSignature"]) errors.set(errorSelector(e), e);

  const headerSize = 4 + 6 * m.entrypoints.length;
  const header: number[] = [0x50, 0x56, 0x31, m.entrypoints.length]; // "PV1"
  const body: number[] = [];
  const entries: ProgramEntry[] = [];
  // les sous-programmes d'abord : leur adresse est connue quand un point d'entrée les appelle
  const fns: Ctx["fns"] = new Map();
  for (const fn of m.functions ?? []) {
    const a = new Asm(headerSize + body.length);
    const ctx: Ctx = { m, ep: { name: fn.name, params: fn.params, body: fn.body, ...(fn.returns ? { returns: fn.returns } : {}) }, a, scopes: [new Map()], nLocals: 0, errors, events, stateIndex, warnings, links: opts.links ?? {}, fns, hidden: 0 };
    try {
      if (countOpaque(ctx.ep) > 0) throw new Untranslatable("élément non traduit par le lecteur");
      for (const p of fn.params) {
        // une struct en paramètre : un mot (une variable) par champ, à la suite
        const n = listOf(m, p.type) ? 1 : size(m, p.type);
        ctx.scopes[0].set(p.name, { slot: alloc(ctx, n), type: p.type });
      }
      const nParams = ctx.nLocals;
      if (fn.returns && structOf(m, fn.returns)) {
        // CALLI ne rend qu'un mot : un sous-programme qui renvoie une struct est recopié à chaque appel
        size(m, fn.returns);
        fns.set(fn.name, { inline: fn });
        continue;
      }
      if (fn.returns) wordAbiType(m, fn.returns);
      block(ctx, fn.body);
      a.op(OP.RET0);
      if (ctx.nLocals > 255) throw new Untranslatable("plus de 255 variables locales");
      fns.set(fn.name, { off: headerSize + body.length, nParams, nLocals: ctx.nLocals, params: fn.params, ...(fn.returns ? { returns: fn.returns } : {}) });
      body.push(...a.b);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      fns.set(fn.name, { blocked: e.message });
    }
  }
  m.entrypoints.forEach((ep, index) => {
    const a = new Asm(headerSize + body.length);
    const ctx: Ctx = { m, ep, a, scopes: [new Map()], nLocals: 0, errors, events, stateIndex, warnings, links: opts.links ?? {}, fns, hidden: 0 };
    const entry: ProgramEntry = { name: ep.name, index, params: ep.params.map((p) => ({ name: p.name, type: p.type })), ...(ep.returns ? { returns: ep.returns } : {}), payable: payable(ep), blocked: false };
    try {
      if (countOpaque(ep) > 0) throw new Untranslatable("élément non traduit par le lecteur");
      if (ep.params.length > 253) throw new Untranslatable("plus de 253 paramètres");
      for (const p of ep.params) {
        if (!listOf(m, p.type)) entryWord(m, p.type, "paramètre");
        ctx.scopes[0].set(p.name, { slot: ctx.nLocals++, type: p.type });
      }
      if (ep.returns) entryWord(m, ep.returns, "valeur renvoyée");
      block(ctx, ep.body);
      a.op(OP.RET0);
      if (ctx.nLocals > 255) throw new Untranslatable("plus de 255 variables locales");
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      entry.blocked = true;
      entry.reason = e.message;
      warnings.add(`\`${ep.name}\` bloqué : ${e.message}.`);
    }
    const off = headerSize + body.length;
    if (!entry.blocked) body.push(...a.b);
    if (headerSize + body.length > 0xffff) throw new Error("programme trop long (64 ko au plus)");
    header.push(off >> 8, off & 0xff, entry.blocked ? 0 : ep.params.length, entry.blocked ? 0 : ctx.nLocals, (entry.payable ? 1 : 0) | (entry.blocked ? 2 : 0) | (ep.returns ? 4 : 0), 0);
    entries.push(entry);
  });

  const state: Record<string, StateLayout> = {};
  for (const s of m.state) {
    let words: StateLayout["words"] = [];
    try {
      words = flatten(m, s.value, "", s.layout === "records" ? 1 : 0).map((w) => ({ ...w, type: carried(w.type) }));
    } catch {
      /* état non représentable : les points d'entrée qui l'utilisent sont déjà bloqués */
    }
    state[s.name] = { index: stateIndex.get(s.name)!, layout: s.layout, words };
  }
  const blockedNames = entries.filter((e) => e.blocked).map((e) => e.name);
  const bytes = HOSTILE.get(m.name)?.([...header, ...body]) ?? [...header, ...body];
  return {
    code: `0x${Buffer.from(bytes).toString("hex")}`,
    entries,
    state,
    events: Object.fromEntries(events),
    errors: Object.fromEntries(errors),
    stats: { entrypoints: entries.length, blocked: blockedNames.length, blockedNames },
    warnings: [...warnings],
  };
}

function payable(ep: Entrypoint): boolean {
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

// ───────────────────────────── types et disposition en mémoire

function structOf(m: PivotModule, t: Type | undefined) {
  if (t?.k !== "named") return undefined;
  const d = m.types.find((x) => x.name === t.name);
  return d?.kind === "struct" ? d : undefined;
}

/** Nombre de mots d'un type (1, ou la somme des champs d'une struct). */
function size(m: PivotModule, t: Type): number {
  const d = structOf(m, t);
  if (!d) {
    wordAbiType(m, t);
    return 1;
  }
  return (d.fields ?? []).reduce((n, f) => n + size(m, f.type), 0);
}

function fieldOffset(m: PivotModule, t: Type, name: string): { offset: number; type: Type } {
  const d = structOf(m, t);
  if (!d) throw new Untranslatable(`champ ${name} d'une valeur non structurée`);
  let offset = 0;
  for (const f of d.fields ?? []) {
    if (f.name === name) return { offset, type: f.type };
    offset += size(m, f.type);
  }
  throw new Untranslatable(`champ ${name} absent de ${d.name}`);
}

function flatten(m: PivotModule, t: Type, prefix: string, base: number): StateLayout["words"] {
  const d = structOf(m, t);
  if (!d) {
    wordAbiType(m, t);
    return [{ path: prefix, offset: base, type: t }];
  }
  const out: StateLayout["words"] = [];
  let off = base;
  for (const f of d.fields ?? []) {
    out.push(...flatten(m, f.type, prefix ? `${prefix}.${f.name}` : f.name, off));
    off += size(m, f.type);
  }
  return out;
}

/** Octet de type : nombre d'octets (0 = 32) + 0x80 si signé. */
function tyByte(t: Type | undefined): number {
  if (!isInt(t)) return 0;
  const bytes = Math.ceil(t.bits / 8);
  return (bytes >= 32 ? 0 : bytes) | (t.k === "int" ? 0x80 : 0);
}

// ───────────────────────────── instructions

function lookup(ctx: Ctx, name: string): Local {
  for (let i = ctx.scopes.length - 1; i >= 0; i--) {
    const hit = ctx.scopes[i].get(name);
    if (hit) return hit;
  }
  throw new Untranslatable(`variable ${name} inconnue`);
}

function block(ctx: Ctx, body: Stmt[]): void {
  ctx.scopes.push(new Map());
  for (const s of body) stmt(ctx, s);
  ctx.scopes.pop();
}

function sel(ctx: Ctx, name: string): string {
  const s = errorSelector(name);
  ctx.errors.set(s, name);
  return s;
}

function stateOf(ctx: Ctx, name: string, layout: "value" | "map" | "records") {
  const st = ctx.m.state.find((x) => x.name === name);
  if (!st || st.layout !== layout) throw new Untranslatable(`état ${name} utilisé comme ${layout}`);
  return st;
}

function stmt(ctx: Ctx, s: Stmt): void {
  const a = ctx.a;
  switch (s.k) {
    case "note":
      return;
    case "opaque":
      throw new Untranslatable("élément non traduit par le lecteur");
    case "let": {
      const t = s.type ?? typeOf(ctx, s.init);
      if (t && structOf(ctx.m, t)) {
        // struct locale : une variable par mot ; l'initialisation ne voit pas encore le nom
        const p: LocalPlace = { kind: "local", slot: alloc(ctx, size(ctx.m, t)), type: t };
        storeStruct(ctx, p, s.init);
        ctx.scopes[ctx.scopes.length - 1].set(s.name, { slot: p.slot, type: t });
        return;
      }
      if (t) wordAbiType(ctx.m, t);
      expr(ctx, s.init);
      const slot = ctx.nLocals++;
      ctx.scopes[ctx.scopes.length - 1].set(s.name, { slot, type: t });
      a.op(OP.STOREL, slot);
      return;
    }
    case "require": {
      expr(ctx, s.cond);
      const ok = a.jump(OP.JNZ);
      a.op(OP.REVERT);
      a.hex(sel(ctx, s.error));
      a.land(ok);
      return;
    }
    case "revert":
      a.op(OP.REVERT);
      a.hex(sel(ctx, s.error));
      return;
    case "emit": {
      const ev = ctx.m.events.find((e) => e.name === s.event);
      if (!ev) throw new Untranslatable(`événement ${s.event} inconnu`);
      const types = ev.fields.map((f) => f.type);
      const topic = keccakText(`${ev.name}(${types.map((t) => wordAbiType(ctx.m, t)).join(",")})`);
      ctx.events.set(topic, { name: ev.name, types: types.map(carried) });
      for (const arg of s.args) expr(ctx, arg);
      a.op(OP.EMIT);
      a.hex(topic.slice(2));
      a.op(s.args.length);
      return;
    }
    case "create": {
      const st = stateOf(ctx, s.state, "records");
      const idx = ctx.stateIndex.get(s.state)!;
      expr(ctx, s.key);
      a.op(OP.SLOTK, idx);
      a.op(OP.CREATE);
      a.hex(sel(ctx, s.error ?? "AlreadyExists"));
      const base: Place = {
        kind: "storage",
        type: st.value,
        slot: () => {
          expr(ctx, s.key);
          a.op(OP.SLOTK, idx);
          addk(a, 1);
        },
      };
      for (const i of s.init ?? []) {
        const f = fieldOffset(ctx.m, st.value, i.name);
        store(ctx, { kind: "storage", type: f.type, slot: () => (base.slot(), addk(a, f.offset)) }, i.value);
      }
      return;
    }
    case "delete": {
      const st = stateOf(ctx, s.state, "records");
      expr(ctx, s.key);
      a.op(OP.SLOTK, ctx.stateIndex.get(s.state)!);
      a.op(OP.DELETE, size(ctx.m, st.value));
      return;
    }
    case "assign": {
      if (!assignable(s.target)) throw new Untranslatable("affectation à un élément de tableau ou à une expression");
      const p = place(ctx, s.target);
      if (!s.op) return store(ctx, p, s.value);
      if (!isInt(p.type)) throw new Untranslatable(`opération ${s.op}= sur une valeur non entière`);
      load(ctx, p);
      expr(ctx, s.value);
      arith(ctx, s.op, p.type, s.checked?.error, typeOf(ctx, s.value));
      save(ctx, p);
      return;
    }
    case "transfer":
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "if": {
      expr(ctx, s.cond);
      const toElse = a.jump(OP.JZ);
      block(ctx, s.then);
      if (s.else?.length) {
        const toEnd = a.jump(OP.JUMP);
        a.land(toElse);
        block(ctx, s.else);
        a.land(toEnd);
      } else a.land(toElse);
      return;
    }
    case "while": {
      const start = a.here;
      expr(ctx, s.cond);
      const toEnd = a.jump(OP.JZ);
      block(ctx, s.body);
      a.land(a.jump(OP.JUMP), start);
      a.land(toEnd);
      return;
    }
    case "return":
      if (ctx.inl) {
        // corps recopié d'un sous-programme : la struct va dans les variables du résultat, puis on sort du corps
        if (s.value) storeStruct(ctx, ctx.inl.result, s.value);
        ctx.inl.ends.push(a.jump(OP.JUMP));
        return;
      }
      if (s.value && ctx.ep.returns) {
        // struct d'un mot (voir entryWord) : ce mot
        if (structOf(ctx.m, ctx.ep.returns)) pushStruct(ctx, s.value, ctx.ep.returns);
        else expr(ctx, s.value);
        a.op(OP.RET1);
      } else a.op(OP.RET0);
      return;
    case "icall": {
      const fn = ctx.fns.get(s.fn);
      if (fn && "inline" in fn) {
        // la struct renvoyée est ignorée, les effets du corps restent
        inlineCall(ctx, fn.inline, s.args, { kind: "local", slot: alloc(ctx, size(ctx.m, fn.inline.returns!)), type: fn.inline.returns });
        return;
      }
      icall(ctx, s.fn, s.args);
      a.op(OP.POP);
      return;
    }
  }
}

/** Réserve `n` variables locales consécutives. */
function alloc(ctx: Ctx, n: number): number {
  const slot = ctx.nLocals;
  ctx.nLocals += n;
  if (ctx.nLocals > 255) throw new Untranslatable("plus de 255 variables locales");
  return slot;
}

/** Une cible d'affectation : une variable ou un emplacement de l'état, et leurs champs. */
function assignable(e: Expr): boolean {
  return e.k === "field" ? assignable(e.of) : e.k === "var" || e.k === "stateVal" || e.k === "mapGet" || e.k === "record" || e.k === "index";
}

/** Appel d'un sous-programme : arguments sur la pile, puis CALLI (adresse, nombre d'arguments, de variables). Laisse un mot. */
function icall(ctx: Ctx, name: string, args: Expr[]): void {
  const fn = ctx.fns.get(name);
  if (!fn) throw new Untranslatable(`sous-programme ${name} inconnu (ou déclaré plus loin)`);
  if ("blocked" in fn) throw new Untranslatable(`sous-programme ${name} : ${fn.blocked}`);
  if ("inline" in fn) throw new Untranslatable(`sous-programme ${name} : struct renvoyée utilisée comme une valeur d'un mot`);
  if (fn.params.length !== args.length) throw new Untranslatable(`sous-programme ${name} : nombre d'arguments`);
  for (const [i, x] of args.entries()) {
    // une liste se passe telle quelle (sa désignation tient dans un mot)
    if (x.k === "var" && lookup(ctx, x.name).type?.k === "array") ctx.a.op(OP.LOADL, lookup(ctx, x.name).slot);
    // une struct : ses mots, dans l'ordre des champs
    else if (structOf(ctx.m, fn.params[i].type)) pushStruct(ctx, x, fn.params[i].type);
    else expr(ctx, x);
  }
  ctx.a.op(OP.CALLI, fn.off >> 8, fn.off & 0xff, fn.nParams, fn.nLocals);
}

/**
 * Appel d'un sous-programme qui renvoie une struct. CALLI ne rend qu'un mot : le corps est recopié ici,
 * avec ses propres variables (il ne voit aucune de celles de l'appelant), ses arguments évalués une fois
 * et rangés dans des variables neuves. Chaque `return` range la struct dans `result` et saute à la fin.
 * Pas de récursion possible : un sous-programme n'appelle que ceux déclarés avant lui.
 */
function inlineCall(ctx: Ctx, fn: FunctionDef, args: Expr[], result: LocalPlace): void {
  if (fn.params.length !== args.length) throw new Untranslatable(`sous-programme ${fn.name} : nombre d'arguments`);
  const scope = new Map<string, Local>();
  for (const [i, p] of fn.params.entries()) {
    const x = args[i];
    if (listOf(ctx.m, p.type)) {
      // une liste : la même désignation, sous le nom du paramètre
      if (x.k !== "var" || lookup(ctx, x.name).type?.k !== "array") throw new Untranslatable("liste utilisée autrement que par sa longueur ou un de ses éléments");
      scope.set(p.name, lookup(ctx, x.name));
    } else if (structOf(ctx.m, p.type)) {
      const at: LocalPlace = { kind: "local", slot: alloc(ctx, size(ctx.m, p.type)), type: p.type };
      storeStruct(ctx, at, x);
      scope.set(p.name, { slot: at.slot, type: p.type });
    } else {
      wordAbiType(ctx.m, p.type);
      expr(ctx, x);
      const slot = alloc(ctx, 1);
      ctx.a.op(OP.STOREL, slot);
      scope.set(p.name, { slot, type: p.type });
    }
  }
  const saved = { scopes: ctx.scopes, ep: ctx.ep, inl: ctx.inl };
  const inl = { result, ends: [] as number[] };
  ctx.scopes = [scope];
  ctx.ep = { name: fn.name, params: fn.params, body: fn.body, ...(fn.returns ? { returns: fn.returns } : {}) };
  ctx.inl = inl;
  try {
    block(ctx, fn.body);
  } catch (e) {
    if (e instanceof Untranslatable && !e.message.startsWith(`sous-programme ${fn.name} : `)) throw new Untranslatable(`sous-programme ${fn.name} : ${e.message}`);
    throw e;
  } finally {
    ctx.scopes = saved.scopes;
    ctx.ep = saved.ep;
    ctx.inl = saved.inl;
  }
  for (const at of inl.ends) ctx.a.land(at);
}

function addk(a: Asm, n: number): void {
  for (; n > 255; n -= 255) a.op(OP.ADDK, 255);
  if (n > 0) a.op(OP.ADDK, n);
}

function place(ctx: Ctx, e: Expr): Place {
  const a = ctx.a;
  switch (e.k) {
    case "var": {
      const l = lookup(ctx, e.name);
      return { kind: "local", slot: l.slot, type: l.type };
    }
    case "stateVal": {
      const st = stateOf(ctx, e.state, "value");
      return { kind: "storage", type: st.value, slot: () => a.op(OP.SLOTV, ctx.stateIndex.get(e.state)!) };
    }
    case "mapGet": {
      const st = stateOf(ctx, e.state, "map");
      return { kind: "storage", type: st.value, slot: () => (expr(ctx, e.key), a.op(OP.SLOTK, ctx.stateIndex.get(e.state)!)) };
    }
    case "record": {
      const st = stateOf(ctx, e.state, "records");
      return {
        kind: "storage",
        type: st.value,
        slot: () => {
          expr(ctx, e.key);
          a.op(OP.SLOTK, ctx.stateIndex.get(e.state)!);
          a.op(OP.RECCHK); // lire ou modifier un enregistrement absent échoue
          addk(a, 1);
        },
      };
    }
    case "field": {
      // champ d'une struct de l'état, d'une struct locale, ou d'une struct calculée (rangée alors dans des variables)
      const p = isPlace(e.of) ? place(ctx, e.of) : valuePlace(ctx, e.of);
      if (!p.type) throw new Untranslatable(`champ ${e.name} d'une valeur de type inconnu`);
      const f = fieldOffset(ctx.m, p.type, e.name);
      if (p.kind === "local") return { kind: "local", slot: p.slot + f.offset, type: f.type };
      return { kind: "storage", type: f.type, slot: () => (p.slot(), addk(a, f.offset)) };
    }
    default:
      throw new Untranslatable("affectation à un élément de tableau ou à une expression");
  }
}

/** Empile la valeur (un mot) d'une place. */
function load(ctx: Ctx, p: Place): void {
  if (p.type && structOf(ctx.m, p.type)) throw new Untranslatable("struct utilisée comme une valeur entière (seuls ses champs sont lisibles)");
  if (p.kind === "local") return ctx.a.op(OP.LOADL, p.slot);
  p.slot();
  ctx.a.op(OP.SLOAD);
  if (isBytes(p.type)) emptyBytes(ctx);
}

/** Mot de la suite d'octets vide : le texte « 0x ». */
const EMPTY_BYTES = BigInt(textWord("0x"));

/**
 * Un mot `bytes` vient d'être lu dans l'état : s'il est nul (jamais écrit), le remplace par la suite
 * vide, pour que toute valeur `bytes` manipulée soit le texte de son écriture (longueur, égalité).
 */
function emptyBytes(ctx: Ctx): void {
  const a = ctx.a;
  const t = (ctx.scratch ??= alloc(ctx, 1));
  a.op(OP.STOREL, t);
  a.op(OP.LOADL, t);
  const set = a.jump(OP.JNZ);
  a.push(EMPTY_BYTES);
  a.op(OP.STOREL, t);
  a.land(set);
  a.op(OP.LOADL, t);
}

/** Écrit le mot au sommet de la pile dans une place. */
function save(ctx: Ctx, p: Place): void {
  if (p.kind === "local") return ctx.a.op(OP.STOREL, p.slot);
  p.slot();
  ctx.a.op(OP.SSTORE);
}

function store(ctx: Ctx, p: Place, value: Expr): void {
  const d = p.type ? structOf(ctx.m, p.type) : undefined;
  if (!d) {
    expr(ctx, value);
    return save(ctx, p);
  }
  // tout sauf « littéral écrit dans l'état » : variables locales, copies, sous-programmes, choix
  if (p.kind !== "storage" || value.k !== "struct") return storeStruct(ctx, p, value);
  for (const f of d.fields ?? []) {
    const o = fieldOffset(ctx.m, p.type!, f.name);
    const init = value.fields.find((x) => x.name === f.name);
    const fp: Place = { kind: "storage", type: f.type, slot: () => (p.slot(), addk(ctx.a, o.offset)) };
    if (init) store(ctx, fp, init.value);
    else if (structOf(ctx.m, f.type)) store(ctx, fp, { k: "struct", name: (f.type as { name: string }).name, fields: [] });
    else {
      ctx.a.push(0n);
      save(ctx, fp);
    }
  }
}

/** Les mots d'un type struct : décalage et type de chacun, dans l'ordre des champs. */
const wordsOf = (ctx: Ctx, t: Type) => flatten(ctx.m, t, "", 0);

/** Une expression qui désigne un emplacement (variable, état, et leurs champs). */
function isPlace(e: Expr): boolean {
  return e.k === "field" ? isPlace(e.of) : e.k === "var" || e.k === "stateVal" || e.k === "mapGet" || e.k === "record";
}

const sameStruct = (x: Type | undefined, y: Type | undefined): boolean => x?.k === "named" && y?.k === "named" && x.name === y.name;

/**
 * Clé d'une table évaluée une seule fois. Lire ou écrire une struct mot par mot réévalue la clé de
 * son emplacement à chaque mot : si la clé appelle du code (sous-programme, autre programme), elle est
 * d'abord rangée dans une variable cachée, et l'expression rendue lit cette variable.
 */
function pinned(ctx: Ctx, e: Expr): Expr {
  if (e.k === "field") return { ...e, of: pinned(ctx, e.of) };
  if (e.k !== "mapGet" && e.k !== "record") return e;
  let calls = false;
  walkExpr(e.key, (x) => (x.k === "icall" || x.k === "xcall") && (calls = true));
  if (!calls) return e;
  const t = typeOf(ctx, e.key);
  expr(ctx, e.key);
  const slot = alloc(ctx, 1);
  ctx.a.op(OP.STOREL, slot);
  const name = `\u0000clé${ctx.hidden++}`;
  ctx.scopes[ctx.scopes.length - 1].set(name, { slot, type: t });
  return { ...e, key: { k: "var", name } };
}

/**
 * Emplacement qui tient la valeur d'une expression de type struct : l'emplacement lui-même si elle
 * en désigne un (rien n'est copié), sinon des variables neuves où elle est calculée.
 */
function valuePlace(ctx: Ctx, e: Expr): Place {
  if (isPlace(e)) return place(ctx, pinned(ctx, e));
  const t = typeOf(ctx, e);
  if (!t || !structOf(ctx.m, t)) throw new Untranslatable(`champ ou copie d'une valeur qui n'est pas une struct (${e.k})`);
  const p: LocalPlace = { kind: "local", slot: alloc(ctx, size(ctx.m, t)), type: t };
  storeStruct(ctx, p, e);
  return p;
}

/** Empile le mot de rang `w` (voir wordsOf) d'une struct tenue par une place. */
function loadWord(ctx: Ctx, p: Place, w: { offset: number; type: Type }): void {
  if (p.kind === "local") return ctx.a.op(OP.LOADL, p.slot + w.offset);
  p.slot();
  addk(ctx.a, w.offset);
  ctx.a.op(OP.SLOAD);
  if (isBytes(w.type)) emptyBytes(ctx);
}

/** Empile tous les mots d'une valeur de type struct, dans l'ordre des champs. */
function pushStruct(ctx: Ctx, e: Expr, type: Type): void {
  const p = valuePlace(ctx, e);
  if (!sameStruct(p.type, type)) throw new Untranslatable(`struct ${(type as { name: string }).name} attendue`);
  for (const w of wordsOf(ctx, type)) loadWord(ctx, p, w);
}

/** Les variables locales [slot, slot + n) sont-elles lues par l'expression ? */
function reads(ctx: Ctx, e: Expr, slot: number, n: number): boolean {
  let hit = false;
  walkExpr(e, (x) => {
    if (x.k !== "var") return;
    const l = lookup(ctx, x.name);
    const len = l.type && structOf(ctx.m, l.type) ? size(ctx.m, l.type) : 1;
    if (l.slot < slot + n && slot < l.slot + len) hit = true;
  });
  return hit;
}

/**
 * Range une valeur de type struct dans une place (variables locales ou état), mot par mot. Sources
 * admises : un littéral, un emplacement (variable, état, champ), un sous-programme qui renvoie une
 * struct, un choix `c ? a : b`, une constante. Comme dans la machine de référence c'est une COPIE :
 * modifier ensuite l'original ne touche pas la copie.
 */
function storeStruct(ctx: Ctx, p: Place, value: Expr): void {
  const a = ctx.a;
  const type = p.type!;
  const d = structOf(ctx.m, type)!;
  const check = (t: Type | undefined) => {
    if (!sameStruct(t, type)) throw new Untranslatable(`copie d'une struct entière : la valeur doit être de même type (${d.name} attendue, ${t?.k === "named" ? t.name : (t?.k ?? "type inconnu")} donnée)`);
  };
  /** copie depuis des variables locales */
  const fromLocal = (src: LocalPlace) => {
    for (const w of wordsOf(ctx, type)) {
      if (p.kind === "local" && p.slot === src.slot) return;
      a.op(OP.LOADL, src.slot + w.offset);
      if (p.kind === "local") a.op(OP.STOREL, p.slot + w.offset);
      else {
        p.slot();
        addk(a, w.offset);
        a.op(OP.SSTORE);
      }
    }
  };
  /** calcule la valeur dans des variables neuves, puis la copie (la cible est lue par la valeur, ou n'est pas locale) */
  const viaTemp = () => {
    const tmp: LocalPlace = { kind: "local", slot: alloc(ctx, size(ctx.m, type)), type };
    storeStruct(ctx, tmp, value);
    fromLocal(tmp);
  };
  switch (value.k) {
    case "struct": {
      if (p.kind === "storage") return store(ctx, p, value);
      if (value.name !== d.name) throw new Untranslatable(`struct ${value.name} écrite à la place d'une struct ${d.name}`);
      // la référence évalue tout le littéral avant d'écrire : si un champ lit la cible, passer par une copie
      if (reads(ctx, value, p.slot, size(ctx.m, type))) return viaTemp();
      // champs absents du littéral : valeur nulle (les variables peuvent garder une valeur d'un tour précédent)
      for (const f of d.fields ?? []) {
        if (value.fields.some((x) => x.name === f.name)) continue;
        const o = fieldOffset(ctx.m, type, f.name);
        if (structOf(ctx.m, f.type)) storeStruct(ctx, { kind: "local", slot: p.slot + o.offset, type: f.type }, { k: "struct", name: (f.type as { name: string }).name, fields: [] });
        else {
          a.push(isBytes(f.type) ? EMPTY_BYTES : 0n);
          a.op(OP.STOREL, p.slot + o.offset);
        }
      }
      // puis les champs donnés, dans l'ordre où ils sont écrits (comme la référence)
      for (const x of value.fields) {
        const o = fieldOffset(ctx.m, type, x.name);
        const fp: LocalPlace = { kind: "local", slot: p.slot + o.offset, type: o.type };
        if (structOf(ctx.m, o.type)) storeStruct(ctx, fp, x.value);
        else {
          expr(ctx, x.value);
          a.op(OP.STOREL, fp.slot);
        }
      }
      return;
    }
    case "var":
    case "stateVal":
    case "mapGet":
    case "record":
    case "field": {
      if (!isPlace(value)) {
        // champ d'une struct calculée : `f(x).champ`
        const src = place(ctx, value);
        check(src.type);
        return src.kind === "local" ? fromLocal(src) : undefined;
      }
      const src = place(ctx, pinned(ctx, value));
      check(src.type);
      if (src.kind === "local") return fromLocal(src);
      // copie d'une struct de l'état vers l'état : pas d'instruction pour cela, le compilateur la déplie
      // champ par champ (aucun interpréteur n'a à changer)
      if (p.kind === "storage") return copyStruct(ctx, p, src, type);
      for (const w of wordsOf(ctx, type)) {
        loadWord(ctx, src, w);
        a.op(OP.STOREL, p.slot + w.offset);
      }
      return;
    }
    case "cond": {
      expr(ctx, value.c);
      const toElse = a.jump(OP.JZ);
      storeStruct(ctx, p, value.t);
      const toEnd = a.jump(OP.JUMP);
      a.land(toElse);
      storeStruct(ctx, p, value.f);
      return a.land(toEnd);
    }
    case "const": {
      const c = ctx.m.consts.find((x) => x.name === value.name);
      if (!c) throw new Untranslatable(`constante ${value.name} inconnue`);
      return storeStruct(ctx, p, c.value);
    }
    case "icall": {
      const fn = ctx.fns.get(value.fn);
      if (!fn) throw new Untranslatable(`sous-programme ${value.fn} inconnu (ou déclaré plus loin)`);
      if ("blocked" in fn) throw new Untranslatable(`sous-programme ${value.fn} : ${fn.blocked}`);
      if (!("inline" in fn)) throw new Untranslatable(`sous-programme ${value.fn} : ne renvoie pas une struct ${d.name}`);
      check(fn.inline.returns);
      // le corps ne voit pas les variables de l'appelant : il peut écrire son résultat droit dans la cible
      if (p.kind === "local") return inlineCall(ctx, fn.inline, value.args, p);
      return viaTemp();
    }
    default:
      throw new Untranslatable(`valeur de type struct ${d.name} : expression \`${value.k}\` non prise en charge`);
  }
}

/** Égalité de deux structs de même type : tous leurs mots sont égaux. Laisse un booléen. */
function structEq(ctx: Ctx, l: Expr, r: Expr, type: Type): void {
  const a = ctx.a;
  const pl = valuePlace(ctx, l);
  const pr = valuePlace(ctx, r);
  if (!sameStruct(pl.type, type) || !sameStruct(pr.type, type)) throw new Untranslatable("comparaison de deux structs de types différents");
  const words = wordsOf(ctx, type);
  if (!words.length) return a.push(1n);
  for (const [i, w] of words.entries()) {
    loadWord(ctx, pl, w);
    loadWord(ctx, pr, w);
    a.op(OP.CMP, 0, 0);
    if (i > 0) a.op(OP.BIT, 0, 0);
  }
}

/** Copie, champ par champ, une struct d'un emplacement de l'état vers un autre (les structs imbriquées aussi). */
function copyStruct(ctx: Ctx, dst: Place & { kind: "storage" }, src: Place & { kind: "storage" }, type: Type): void {
  for (const f of structOf(ctx.m, type)!.fields ?? []) {
    const o = fieldOffset(ctx.m, type, f.name);
    const at = (p: Place & { kind: "storage" }): Place & { kind: "storage" } => ({ kind: "storage", type: f.type, slot: () => (p.slot(), addk(ctx.a, o.offset)) });
    if (structOf(ctx.m, f.type)) copyStruct(ctx, at(dst), at(src), f.type);
    else {
      at(src).slot();
      ctx.a.op(OP.SLOAD);
      at(dst).slot();
      ctx.a.op(OP.SSTORE);
    }
  }
}

/**
 * Puissance d'un entier signé. Les interpréteurs n'ont que la puissance non signée : le compilateur
 * la déplie en exponentiation rapide (au plus 256 tours), avec les multiplications signées et leur
 * contrôle de dépassement. Pile en entrée : base, exposant (non signé) ; en sortie : le résultat.
 * Un carré n'est calculé que s'il reste de l'exposant : aucun dépassement n'est signalé à tort.
 */
function signedPow(ctx: Ctx, t: Type, error: string): void {
  const a = ctx.a;
  const [b, e, r] = [ctx.nLocals++, ctx.nLocals++, ctx.nLocals++];
  if (ctx.nLocals > 255) throw new Untranslatable("plus de 255 variables locales");
  const mul = () => (a.op(OP.ARITH, 2, tyByte(t)), a.hex(sel(ctx, error)));
  const half = () => (a.op(OP.ARITH, 3, 0), a.hex(sel(ctx, "ArithmeticOverflow")));
  a.op(OP.STOREL, e);
  a.op(OP.STOREL, b);
  a.push(1n);
  a.op(OP.STOREL, r);
  const start = a.here;
  a.op(OP.LOADL, e);
  const toEnd = a.jump(OP.JZ);
  // bit de poids faible de l'exposant : multiplier le résultat par la base courante
  a.op(OP.LOADL, e);
  a.push(1n);
  a.op(OP.BIT, 0, 0);
  const even = a.jump(OP.JZ);
  a.op(OP.LOADL, r);
  a.op(OP.LOADL, b);
  mul();
  a.op(OP.STOREL, r);
  a.land(even);
  a.op(OP.LOADL, e);
  a.push(2n);
  half();
  a.op(OP.STOREL, e);
  a.op(OP.LOADL, e);
  const last = a.jump(OP.JZ);
  a.op(OP.LOADL, b);
  a.op(OP.LOADL, b);
  mul();
  a.op(OP.STOREL, b);
  a.land(last);
  a.land(a.jump(OP.JUMP), start);
  a.land(toEnd);
  a.op(OP.LOADL, r);
}

function arith(ctx: Ctx, op: string, t: Type | undefined, error?: string, exponent?: Type): void {
  const code = ["+", "-", "*", "/", "%", "**"].indexOf(op);
  if (code < 0) throw new Untranslatable(`opérateur ${op}`);
  if (!isInt(t)) ctx.warnings.add(`\`${ctx.ep.name}\` : calcul sur un type inconnu, traité comme uint256.`);
  if (op === "**" && t?.k === "int") {
    if (exponent?.k !== "uint") throw new Untranslatable("puissance sur un entier signé : l'exposant doit être un entier non signé");
    return signedPow(ctx, t, error ?? "ArithmeticOverflow");
  }
  ctx.a.op(OP.ARITH, code, tyByte(t));
  ctx.a.hex(sel(ctx, error ?? "ArithmeticOverflow"));
}

function party(ctx: Ctx, p: Party): void {
  if (p.k === "contract") return ctx.a.op(OP.SELF);
  expr(ctx, p.expr);
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): void {
  if (asset.kind === "fungible") expr(ctx, asset.token);
  party(ctx, from);
  party(ctx, to);
  expr(ctx, amount);
  ctx.a.op(asset.kind === "native" ? OP.NATIVE : OP.TOKEN);
}

// ───────────────────────────── expressions (chacune empile exactement un mot)

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>): bigint {
  const left = (hex: string, len: number) => {
    if (hex.length > len * 2) throw new Untranslatable(`littéral trop long pour ${len} octets`);
    return BigInt(`0x${hex.padEnd(64, "0") || "0"}`);
  };
  const bytes = (v: string, len: number) => (/^0x([0-9a-fA-F]{2})*$/.test(v) ? left(v.slice(2), len) : left(Buffer.from(v, "utf8").toString("hex"), len));
  switch (e.type.k) {
    case "uint":
    case "int":
      return BigInt(e.value);
    case "bool":
      return e.value === "true" ? 1n : 0n;
    case "address":
      if (/^(0x)?0*$/.test(e.value)) return 0n;
      if (/^0x[0-9a-fA-F]{40}$/.test(e.value)) return BigInt(e.value);
      throw new Untranslatable(`adresse littérale ${e.value} (pas une adresse EVM)`);
    case "bytes32":
      return bytes(e.value, 32);
    case "string":
      return BigInt(textWord(e.value));
    case "bytes":
      return BigInt(textWord(bytesText(e.value)));
    case "fbytes":
      return bytes(e.value, e.type.len);
    case "named": {
      const d = ctx.m.types.find((x) => x.name === (e.type as { name: string }).name);
      const i = d?.kind === "enum" ? (d.variants ?? []).indexOf(e.value) : -1;
      if (i < 0) throw new Untranslatable(`littéral ${e.value} de type ${e.type.name}`);
      return BigInt(i);
    }
    default:
      throw new Untranslatable(`littéral de type ${e.type.k} (pas un mot de 256 bits)`);
  }
}

function expr(ctx: Ctx, e: Expr): void {
  const a = ctx.a;
  switch (e.k) {
    case "lit": {
      // un littéral `bytes` est le texte de son écriture hexadécimale (voir bytesText)
      const bytes = e.type.k === "string" ? Buffer.from(e.value, "utf8") : e.type.k === "bytes" ? Buffer.from(bytesText(e.value), "utf8") : undefined;
      if (bytes && bytes.length > MAX_TEXT_BYTES) {
        if (bytes.length > MAX_TEXT_LENGTH) throw new Untranslatable(`texte de ${bytes.length} octets : ${MAX_TEXT_LENGTH} au plus`);
        return a.op(OP.TLIT, bytes.length >> 8, bytes.length & 0xff, ...bytes);
      }
      return a.push(lit(ctx, e));
    }
    case "var":
      if (lookup(ctx, e.name).type?.k === "array") throw new Untranslatable("liste utilisée autrement que par sa longueur ou un de ses éléments");
      if (structOf(ctx.m, lookup(ctx, e.name).type)) throw new Untranslatable("struct utilisée comme une valeur entière (seuls ses champs sont lisibles)");
      return a.op(OP.LOADL, lookup(ctx, e.name).slot);
    case "signed":
      expr(ctx, e.who);
      return a.op(OP.SIGNED);
    case "icall": {
      const fn = ctx.fns.get(e.fn);
      if (fn && "off" in fn && !fn.returns) throw new Untranslatable(`sous-programme ${e.fn} : ne renvoie rien`);
      return icall(ctx, e.fn, e.args);
    }
    case "const": {
      const c = ctx.m.consts.find((x) => x.name === e.name);
      if (!c) throw new Untranslatable(`constante ${e.name} inconnue`);
      return expr(ctx, c.value);
    }
    case "caller":
      return a.op(OP.CALLER);
    case "self":
      return a.op(OP.SELF);
    case "now":
      return a.op(OP.NOW);
    case "value":
      return a.op(OP.VALUE);
    case "stateVal":
    case "mapGet":
    case "record":
    case "field":
      return load(ctx, place(ctx, e));
    case "exists":
      stateOf(ctx, e.state, "records");
      expr(ctx, e.key);
      a.op(OP.SLOTK, ctx.stateIndex.get(e.state)!);
      return a.op(OP.SLOAD);
    case "index":
      // élément d'une liste passée en paramètre ; hors bornes : IndexOutOfBounds
      if (e.of.k === "var" && lookup(ctx, e.of.name).type?.k === "array") {
        a.op(OP.LOADL, lookup(ctx, e.of.name).slot);
        expr(ctx, e.index);
        return a.op(OP.AGET);
      }
      throw new Untranslatable("tableaux et indexation d'octets (pas de valeurs de plus d'un mot)");
    case "key": {
      const k = ctx.m.keyFns.find((x) => x.name === e.fn);
      if (!k) throw new Untranslatable(`fonction de clé ${e.fn} inconnue`);
      for (const p of k.parts) {
        if (p.k === "lit") a.push(BigInt(keccakText(p.value)));
        else {
          const i = k.params.findIndex((x) => x.name === p.name);
          wordAbiType(ctx.m, k.params[i].type);
          expr(ctx, e.args[i]);
        }
      }
      return a.op(OP.KEY, k.parts.length);
    }
    case "keyAddr":
      expr(ctx, e.key);
      return a.op(OP.MASKADDR);
    case "bin": {
      if (e.op === "&&" || e.op === "||") {
        // court-circuit : le second opérande n'est évalué que si nécessaire
        expr(ctx, e.l);
        const short = a.jump(e.op === "&&" ? OP.JZ : OP.JNZ);
        expr(ctx, e.r);
        a.op(OP.NOT);
        a.op(OP.NOT);
        const end = a.jump(OP.JUMP);
        a.land(short);
        a.push(e.op === "&&" ? 0n : 1n);
        return a.land(end);
      }
      const lt = typeOf(ctx, e.l);
      const rt = typeOf(ctx, e.r);
      const st = structOf(ctx.m, lt) ? lt : structOf(ctx.m, rt) ? rt : undefined;
      if (st) {
        // deux structs : égales si tous leurs mots le sont
        if (e.op !== "==" && e.op !== "!=") throw new Untranslatable(`opérateur ${e.op} sur des structs`);
        structEq(ctx, e.l, e.r, st);
        if (e.op === "!=") a.op(OP.NOT);
        return;
      }
      // des octets ne se comparent qu'à des octets : leur mot est un texte, pas celui d'un bytes32
      if (lt && rt && isBytes(lt) !== isBytes(rt)) throw new Untranslatable("octets de longueur variable comparés à une valeur d'un autre type");
      expr(ctx, e.l);
      expr(ctx, e.r);
      if (CMP.includes(e.op)) return a.op(OP.CMP, CMP.indexOf(e.op), lt?.k === "int" || rt?.k === "int" ? 1 : 0);
      const t = typeOf(ctx, e);
      const bit = ["&", "|", "^", "<<", ">>"].indexOf(e.op);
      if (bit >= 0) return a.op(OP.BIT, bit, tyByte(t));
      return arith(ctx, e.op, t, undefined, rt);
    }
    case "un": {
      if (e.op === "!") {
        expr(ctx, e.e);
        return a.op(OP.NOT);
      }
      const t = typeOf(ctx, e.e);
      if (e.op === "-") {
        a.push(0n);
        expr(ctx, e.e);
        return arith(ctx, "-", t);
      }
      expr(ctx, e.e);
      return a.op(OP.BNOT, tyByte(t));
    }
    case "cast":
      // les octets de longueur variable sont portés comme un texte : aucune conversion ne les relie aux autres types
      if (isBytes(e.to) !== isBytes(typeOf(ctx, e.e))) throw new Untranslatable("conversion entre des octets de longueur variable et un autre type");
      expr(ctx, e.e);
      if (isInt(e.to)) return a.op(OP.CAST, tyByte(e.to));
      wordAbiType(ctx.m, e.to);
      if (e.to.k === "address") a.op(OP.MASKADDR);
      return;
    case "cond": {
      expr(ctx, e.c);
      const toElse = a.jump(OP.JZ);
      expr(ctx, e.t);
      const toEnd = a.jump(OP.JUMP);
      a.land(toElse);
      expr(ctx, e.f);
      return a.land(toEnd);
    }
    case "call": {
      if (e.fn === "min" || e.fn === "max") {
        const signed = typeOf(ctx, e.args[0])?.k === "int" || typeOf(ctx, e.args[1])?.k === "int";
        expr(ctx, e.args[0]);
        expr(ctx, e.args[1]);
        return a.op(OP.MINMAX, e.fn === "min" ? 0 : 1, signed ? 1 : 0);
      }
      if (e.fn === "len") {
        const l = e.args[0];
        if (l.k === "var" && lookup(ctx, l.name).type?.k === "array") {
          a.op(OP.LOADL, lookup(ctx, l.name).slot);
          return a.op(OP.ALEN);
        }
        const lt = typeOf(ctx, e.args[0]);
        if (lt?.k === "bytes") {
          // octets : le texte « 0x… » compte deux caractères de préfixe, puis deux par octet
          expr(ctx, e.args[0]);
          a.op(OP.TLEN);
          a.push(2n);
          arith(ctx, "-", { k: "uint", bits: 64 });
          a.push(1n);
          return a.op(OP.BIT, 4, 0);
        }
        if (lt?.k !== "string") throw new Untranslatable("longueur (seulement celle d'un texte, d'octets ou d'une liste reçue en paramètre)");
        expr(ctx, e.args[0]);
        return a.op(OP.TLEN);
      }
      if (e.fn === "hash") {
        // SHA-256 des arguments, chacun sur un mot ; les adresses n'ont pas la même forme sur toutes les chaînes
        if (!e.args.length || e.args.length > 16) throw new Untranslatable("hash() : de 1 à 16 arguments");
        for (const x of e.args) {
          const t = typeOf(ctx, x);
          if (t?.k !== "uint" && t?.k !== "bool" && t?.k !== "bytes32") throw new Untranslatable("hash() : seulement des entiers non signés, des booléens et des bytes32");
          expr(ctx, x);
        }
        return a.op(OP.HASH, e.args.length);
      }
      if (e.fn === "ots_verify") {
        // signature à usage unique à base de hachage : clé, message, liste des 67 mots de la signature
        const [key, msg, sig] = e.args;
        if (e.args.length !== 3 || typeOf(ctx, key)?.k !== "bytes32" || typeOf(ctx, msg)?.k !== "bytes32") throw new Untranslatable("ots_verify(clé bytes32, message bytes32, signature)");
        if (sig.k !== "var" || lookup(ctx, sig.name).type?.k !== "array") throw new Untranslatable("ots_verify : la signature est un paramètre liste de bytes32");
        expr(ctx, key);
        expr(ctx, msg);
        a.op(OP.LOADL, lookup(ctx, sig.name).slot);
        return a.op(OP.OTSV);
      }
      if (e.fn === "concat") {
        if (!e.args.length) return a.push(0n);
        for (const x of e.args) if (typeOf(ctx, x)?.k !== "string") throw new Untranslatable("concaténation d'autre chose que du texte");
        expr(ctx, e.args[0]);
        for (const x of e.args.slice(1)) {
          expr(ctx, x);
          a.op(OP.TCAT);
        }
        return;
      }
      if (e.fn === "text") {
        if (typeOf(ctx, e.args[0])?.k !== "uint") throw new Untranslatable("text() : seulement un entier non signé");
        expr(ctx, e.args[0]);
        return a.op(OP.TDEC);
      }
      const native = !e.asset || e.asset.kind === "native";
      if (e.fn === "decimals") {
        if (native) return a.push(18n);
        expr(ctx, (e.asset as { token: Expr }).token);
        return a.op(OP.TOKDEC);
      }
      if (native) {
        if (e.args[0] && e.args[0].k !== "self") throw new Untranslatable("solde natif d'un compte tiers");
        return a.op(OP.NATBAL);
      }
      expr(ctx, (e.asset as { token: Expr }).token);
      if (!e.args[0] || e.args[0].k === "self") return a.op(OP.TOKBAL);
      expr(ctx, e.args[0]);
      return a.op(OP.TOKBALOF);
    }
    case "xcall": {
      // pile : adresse du programme visé, puis ses arguments ; résultat : un mot (0 si rien n'est renvoyé)
      const entries = ctx.links[e.iface];
      if (!entries) throw new Untranslatable(`appel à un autre programme : interface ${e.iface} non liée`);
      const index = entries.indexOf(e.fn);
      if (index < 0) throw new Untranslatable(`appel à un autre programme : ${e.iface}.${e.fn} absent du programme lié`);
      if (e.returns) wordAbiType(ctx.m, e.returns);
      expr(ctx, e.target);
      for (const x of e.args) expr(ctx, x);
      return a.op(OP.XCALL, index, e.args.length);
    }
    case "struct":
      throw new Untranslatable("struct utilisée comme une valeur (seul un littéral écrit dans l'état est pris en charge)");
    case "opaque":
      throw new Untranslatable("élément non traduit par le lecteur");
  }
}

function typeOf(ctx: Ctx, e: Expr): Type | undefined {
  const m = ctx.m;
  const wider = (x: Type | undefined, y: Type | undefined) => (isInt(x) && isInt(y) ? (x.bits >= y.bits ? x : y) : (x ?? y));
  switch (e.k) {
    case "lit":
      return e.type;
    case "var":
      return lookup(ctx, e.name).type;
    case "const":
      return m.consts.find((c) => c.name === e.name)?.type;
    case "signed":
      return { k: "bool" };
    case "icall":
      return (m.functions ?? []).find((f) => f.name === e.fn)?.returns;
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
      const t = typeOf(ctx, e.of);
      if (t?.k !== "named") return undefined;
      return m.types.find((x) => x.name === t.name)?.fields?.find((x) => x.name === e.name)?.type;
    }
    case "index": {
      const t = typeOf(ctx, e.of);
      return t?.k === "array" ? t.of : undefined;
    }
    case "key":
      return { k: "bytes32" };
    case "bin": {
      if (CMP.includes(e.op) || e.op === "&&" || e.op === "||") return { k: "bool" };
      const l = typeOf(ctx, e.l);
      const r = typeOf(ctx, e.r);
      if (e.op === "<<" || e.op === ">>" || e.op === "**") return l;
      if (e.l.k === "lit" && e.r.k !== "lit") return r ?? l;
      if (e.r.k === "lit" && e.l.k !== "lit") return l ?? r;
      return wider(l, r);
    }
    case "un":
      return typeOf(ctx, e.e);
    case "cast":
      return e.to;
    case "cond":
      return typeOf(ctx, e.t.k === "lit" ? e.f : e.t);
    case "call": {
      if (e.fn === "len") return { k: "uint", bits: 64 };
      if (e.fn === "balance") return { k: "uint", bits: 256 };
      if (e.fn === "decimals") return { k: "uint", bits: 8 };
      if (e.fn === "concat" || e.fn === "text") return { k: "string" };
      if (e.fn === "hash") return { k: "bytes32" };
      if (e.fn === "ots_verify") return { k: "bool" };
      const x = typeOf(ctx, e.args[0]);
      const y = typeOf(ctx, e.args[1]);
      if (e.args[0].k === "lit") return y ?? x;
      if (e.args[1].k === "lit") return x ?? y;
      return wider(x, y);
    }
    case "xcall":
      return e.returns;
    case "struct":
      return { k: "named", name: e.name };
    case "opaque":
      return undefined;
  }
}
