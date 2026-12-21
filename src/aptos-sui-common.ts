// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Cœur commun des générateurs pivot → Move (src/gen-aptos.ts et src/gen-sui.ts).
//
// Les deux dialectes partagent les expressions, les instructions, les codes d'erreur et la règle
// de largeur ; ils ne diffèrent que par l'endroit où vit l'état :
//   - Aptos : une ressource `State` sous l'adresse du module (variables et tables), et une
//     ressource par enregistrement sous l'adresse qui lui sert de clé ;
//   - Sui : un objet partagé `Registry` (variables, tables, et une table par état `records`).
//
// Règles tenues ici, celles de la machine de référence (src/vm.ts) :
//   - `+ - *` débordent à la largeur du type PIVOT de l'opération (`typeOfExpr`), pas à celle d'un
//     type Move choisi par commodité : chaque calcul passe par une fonction `pv_add_u8`… qui
//     vérifie avant de calculer et abandonne avec le code d'`ArithmeticOverflow` ;
//   - `/` et `%` par zéro abandonnent avec le code de `DivisionByZero` ;
//   - chaque nom d'erreur du pivot a son code d'abandon, écrit en constante (`E_…`) et rendu
//     dans `errorCodes` ;
//   - un enregistrement absent, lu ou modifié : `RecordMissing` ; créé deux fois : l'erreur du
//     `create` ; supprimé absent : rien ;
//   - ce qui ne s'écrit pas (entier signé, jeton, montant joint, heure, événement, appel externe,
//     sous-programme, clé dérivée, texte, octets…) BLOQUE le point d'entrée : il est écrit quand
//     même, vide, et abandonne avec le code de `NotPorted`, la raison au-dessus. Jamais de code
//     approché.
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type PivotModule, type StateVar, type Stmt, type Type } from "./ir.ts";
import { typeOfExpr, type Locals } from "./gen-typing.ts";

export type Dialect = "aptos" | "sui";

export interface MoveOptions {
  /** ajoute les fonctions `#[test_only]` dont le rejeu a besoin (initialisation, lecture de l'état) */
  test?: boolean;
}

/** Ce qu'un appelant (le rejeu) doit savoir d'une fonction écrite. */
export interface MoveFn {
  /** nom de la fonction Move */
  fn: string;
  blocked: boolean;
  /** Aptos : premier paramètre `account: &signer` */
  signer: boolean;
  /** Sui : premier paramètre `reg: &Registry` ou `reg: &mut Registry` */
  reg: "none" | "ref" | "mut";
  /** Sui : dernier paramètre `ctx: &TxContext` */
  ctx: boolean;
}

export interface MoveStats {
  entrypoints: number;
  blocked: number;
  blockedNames: string[];
  translatedNames: string[];
  reasons: Record<string, string[]>;
}

export interface MoveModule {
  moduleName: string;
  source: string;
  stats: MoveStats;
  /** nom d'erreur pivot → code d'abandon Move */
  errorCodes: Record<string, number>;
  /** point d'entrée pivot → fonction Move */
  abi: Record<string, MoveFn>;
  /** il y a un état à initialiser (`State` sur Aptos, `Registry` sur Sui) */
  hasState: boolean;
  /** état pivot → comment le lire depuis un essai (fonctions `#[test_only]`, avec `test`) */
  peeks: Record<string, { kind: "value" | "map"; fn: string; type: Type } | { kind: "records"; has: string; fields: { name: string; fn: string; type: Type }[] }>;
}

export class Untranslatable extends Error {}

const KEYWORDS = new Set([
  "abort", "acquires", "address", "as", "assert", "break", "const", "continue", "copy", "else", "entry", "enum", "false", "for", "friend", "fun", "has", "if", "in", "invariant", "let", "loop", "macro", "match", "module", "move", "mut", "native", "public", "return", "script", "spec", "struct", "true", "type", "use", "while",
  // noms que le code produit utilise lui-même
  "account", "ctx", "reg", "signer", "table", "object", "transfer", "tx_context", "option", "vector", "std", "sui", "aptos_std", "aptos_framework", "init", "init_module", "init_for_test", "init_for_testing",
]);
const WIDTHS = [8, 16, 32, 64, 128, 256];
/** Codes réservés : les erreurs que la machine de référence lève d'elle-même. */
const BUILTIN: Record<string, number> = { ArithmeticOverflow: 901, DivisionByZero: 902, RecordMissing: 903, AlreadyExists: 904, NotPorted: 999 };

const one = (s: string): string => s.replace(/\s+/g, " ").trim();
const ascii = (s: string): string => one(s).replace(/\*\//g, "* /");

/** Identifiant Move qui commence par une minuscule (fonction, variable, champ, module). */
function lowerIdent(s: string): string {
  let x = s.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "") || "f";
  if (/^[0-9]/.test(x)) x = `f_${x}`;
  x = x.slice(0, 1).toLowerCase() + x.slice(1);
  if (KEYWORDS.has(x) || x.startsWith("pv_")) x = `${x}_`;
  return x;
}
/** Nom de struct : commence par une majuscule. */
function pascal(s: string): string {
  const x = s.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "") || "T";
  const y = /^[0-9]/.test(x) ? `T${x}` : x;
  return y.slice(0, 1).toUpperCase() + y.slice(1);
}
/** Nom de constante : majuscules. */
function upper(s: string): string {
  const x = s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "").toUpperCase() || "C";
  return /^[0-9]/.test(x) ? `C_${x}` : x;
}
function claim(taken: Set<string>, base: string): string {
  let name = base;
  for (let i = 2; taken.has(name); i++) name = `${base}_${i}`;
  taken.add(name);
  return name;
}

const show = (t: Type | undefined): string => (!t ? "type inconnu" : t.k === "uint" || t.k === "int" ? `${t.k}${t.bits}` : t.k === "named" ? t.name : t.k);
const isUint = (t: Type | undefined): t is Extract<Type, { k: "uint" }> => t?.k === "uint";
const sameType = (a: Type, b: Type): boolean => a.k === b.k && (a.k !== "uint" || a.bits === (b as typeof a).bits);

/** Type Move d'un type pivot simple ; tout le reste n'est pas écrit. */
function mtype(t: Type | undefined): string {
  if (!t) throw new Untranslatable("type inconnu : le calcul ne peut pas être borné");
  if (t.k === "uint") {
    if (!WIDTHS.includes(t.bits)) throw new Untranslatable(`uint${t.bits} : Move n'a pas cette largeur`);
    return `u${t.bits}`;
  }
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "address";
  if (t.k === "int") throw new Untranslatable(`int${t.bits} : entier signé, pas encore écrit en Move`);
  throw new Untranslatable(`type ${show(t)} : pas encore écrit en Move`);
}
function zero(t: Type): string {
  if (t.k === "uint") return `0u${t.bits}`;
  if (t.k === "bool") return "false";
  if (t.k === "address") return "@0x0";
  throw new Untranslatable(`type ${show(t)} : pas de valeur nulle en Move`);
}
function uintLit(value: string, t: Extract<Type, { k: "uint" }>): string {
  mtype(t);
  let v: bigint;
  try {
    v = BigInt(value);
  } catch {
    throw new Untranslatable(`littéral ${value} : pas un entier`);
  }
  if (v < 0n || v >= 1n << BigInt(t.bits)) throw new Untranslatable(`littéral ${value} hors des bornes de uint${t.bits}`);
  return `${v}u${t.bits}`;
}

const WHY: Partial<Record<Expr["k"] | Stmt["k"], string>> = {
  xcall: "appel à un autre contrat : pas encore écrit en Move",
  signed: "cosignataires : pas encore écrit en Move",
  icall: "sous-programme : pas encore écrit en Move",
  value: "montant natif joint : pas encore écrit en Move",
  now: "heure du bloc : pas encore écrite en Move",
  key: "clé dérivée : pas encore écrite en Move",
  keyAddr: "adresse d'une clé dérivée : pas encore écrite en Move",
  index: "indexation : pas encore écrite en Move",
  struct: "struct en valeur : pas encore écrite en Move",
  record: "enregistrement entier en valeur : pas encore écrit en Move (lire un champ)",
  transfer: "transfert : pas encore écrit en Move",
  emit: "événement : pas encore écrit en Move",
  opaque: "élément opaque",
};

interface Rec {
  state: string;
  /** nom du struct Move */
  type: string;
  /** nom du champ de table (Sui) et suffixe des fonctions d'accès */
  id: string;
  fields: { pivot: string; name: string; type: Type }[];
  /** Sui : type de la clé, fixé par le premier usage */
  key?: Type;
}
interface Cell {
  state: string;
  id: string;
  layout: "value" | "map";
  key?: Type;
  type: Type;
}

interface Fx {
  ep: Entrypoint;
  /** nom pivot → nom Move, pour toute la fonction (une variable masquée garde son nom) */
  names: Map<string, string>;
  taken: Set<string>;
  /** types des variables visibles ; copié à l'entrée de chaque bloc */
  locals: Locals;
  assigned: Set<string>;
  tmp: number;
  signer: boolean;
  ctx: boolean;
  reg: "none" | "ref" | "mut";
}

export function generateMove(m: PivotModule, dialect: Dialect, opts: MoveOptions = {}): MoveModule {
  const sui = dialect === "sui";
  const moduleName = lowerIdent(m.name);
  const types = new Set<string>(["State", "Registry"]);
  const consts = new Set<string>();
  const fns = new Set<string>();
  const notes: string[] = [];

  // ── codes d'erreur
  const codes = new Map<string, number>(Object.entries(BUILTIN));
  const usedCodes = new Set<number>(Object.values(BUILTIN));
  const errConst = new Map<string, string>();
  for (const e of m.errors) {
    if (codes.has(e.name) || e.code === undefined) continue;
    if (Number.isInteger(e.code) && e.code >= 0 && e.code < 2 ** 32 && !usedCodes.has(e.code)) {
      codes.set(e.name, e.code);
      usedCodes.add(e.code);
    }
  }
  let nextCode = 1;
  const codeOf = (name: string): string => {
    if (!codes.has(name)) {
      while (usedCodes.has(nextCode)) nextCode++;
      codes.set(name, nextCode);
      usedCodes.add(nextCode);
    }
    let c = errConst.get(name);
    if (!c) {
      c = claim(consts, `E_${upper(name)}`);
      errConst.set(name, c);
    }
    return c;
  };
  for (const e of m.errors) codeOf(e.name);

  // ── constantes
  const constName = new Map<string, string>();
  const constLines: string[] = [];
  for (const c of m.consts) {
    try {
      const ty = mtype(c.type);
      if (c.value.k !== "lit") throw new Untranslatable("valeur non littérale");
      const name = claim(consts, upper(c.name));
      constLines.push(`const ${name}: ${ty} = ${literal(c.value, c.type)};`);
      constName.set(c.name, name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      notes.push(`constante ${c.name} : ${e.message}`);
    }
  }

  // ── état
  const recs = new Map<string, Rec>();
  const cells = new Map<string, Cell>();
  const badState = new Map<string, string>();
  const fieldIds = new Set<string>(["id"]);
  for (const s of m.state) {
    try {
      if (s.layout === "records") {
        if (s.value.k !== "named") throw new Untranslatable("enregistrements sans struct");
        const name = s.value.name;
        const def = m.types.find((t) => t.kind === "struct" && t.name === name);
        if (!def) throw new Untranslatable(`struct ${name} inconnue`);
        const taken = new Set<string>();
        const fields = (def.fields ?? []).map((f) => ({ pivot: f.name, name: claim(taken, lowerIdent(f.name)), type: f.type }));
        for (const f of fields) mtype(f.type);
        recs.set(s.name, { state: s.name, type: claim(types, pascal(def.name)), id: claim(fieldIds, lowerIdent(s.name)), fields });
      } else {
        mtype(s.value);
        if (s.layout === "map") {
          if (!s.key) throw new Untranslatable("table sans type de clé");
          mtype(s.key);
        }
        cells.set(s.name, { state: s.name, id: claim(fieldIds, lowerIdent(s.name)), layout: s.layout, ...(s.key ? { key: s.key } : {}), type: s.value });
      }
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      badState.set(s.name, e.message);
      notes.push(`état ${s.name} : ${e.message}`);
    }
  }
  const stateOf = (name: string): StateVar | undefined => m.state.find((s) => s.name === name);
  const noState = (name: string): never => {
    throw new Untranslatable(`état ${name} : ${badState.get(name) ?? "inconnu"}`);
  };
  const cellOf = (name: string, layout: "value" | "map"): Cell => {
    const c = cells.get(name);
    if (!c) return noState(name);
    if (c.layout !== layout) throw new Untranslatable(`état ${name} : ${c.layout === "map" ? "une table se lit par sa clé" : "une variable n'a pas de clé"}`);
    return c;
  };
  const recOf = (name: string): Rec => recs.get(name) ?? noState(name);

  // ── fonctions d'accès et de calcul, écrites à la demande
  const helpers = new Map<string, string[]>();
  const helper = (name: string, lines: () => string[]): string => {
    if (!helpers.has(name)) helpers.set(name, lines());
    return name;
  };
  const self = `@${moduleName}`;
  const arith = (op: "+" | "-" | "*" | "/" | "%", t: Type | undefined): string => {
    if (!isUint(t)) throw new Untranslatable(t?.k === "int" ? `int${t.bits} : entier signé, pas encore écrit en Move` : `opérateur ${op} sur ${show(t)}`);
    const ty = mtype(t);
    const max = `${(1n << BigInt(t.bits)) - 1n}${ty}`;
    const word = { "+": "add", "-": "sub", "*": "mul", "/": "div", "%": "rem" }[op];
    return helper(`pv_${word}_${ty}`, () => {
      const head = `fun pv_${word}_${ty}(a: ${ty}, b: ${ty}, code: u64): ${ty} {`;
      if (op === "+") return [head, `    assert!(a <= ${max} - b, code);`, "    a + b", "}"];
      if (op === "-") return [head, "    assert!(a >= b, code);", "    a - b", "}"];
      if (op === "*") return [head, `    assert!(b == 0${ty} || a <= ${max} / b, code);`, "    a * b", "}"];
      // un quotient ou un reste d'entiers non signés ne déborde pas : `code` ne sert pas
      return [`fun pv_${word}_${ty}(a: ${ty}, b: ${ty}, _code: u64): ${ty} {`, `    assert!(b != 0${ty}, ${codeOf("DivisionByZero")});`, `    a ${op} b`, "}"];
    });
  };

  // Aptos : l'état commun est une ressource sous l'adresse du module. Sui : un objet partagé, passé en paramètre.
  const stateRef = (fx: Fx, mut: boolean): string => {
    if (sui) {
      if (mut) fx.reg = "mut";
      else if (fx.reg === "none") fx.reg = "ref";
      return "reg";
    }
    return mut ? `borrow_global_mut<State>(${self})` : `borrow_global<State>(${self})`;
  };
  const regArg = (fx: Fx, mut: boolean): string => (sui ? `${stateRef(fx, mut)}, ` : "");
  const mapGet = (fx: Fx, c: Cell): string => {
    const k = mtype(c.key);
    const v = mtype(c.type);
    stateRef(fx, false);
    return helper(`pv_map_get_${c.id}`, () =>
      sui
        ? [`fun pv_map_get_${c.id}(reg: &Registry, k: ${k}): ${v} {`, `    if (table::contains(&reg.${c.id}, k)) *table::borrow(&reg.${c.id}, k) else ${zero(c.type)}`, "}"]
        : [`fun pv_map_get_${c.id}(k: ${k}): ${v} {`, `    let s = borrow_global<State>(${self});`, `    if (table::contains(&s.${c.id}, k)) *table::borrow(&s.${c.id}, k) else ${zero(c.type)}`, "}"],
    );
  };
  const mapSet = (fx: Fx, c: Cell): string => {
    const k = mtype(c.key);
    const v = mtype(c.type);
    stateRef(fx, true);
    return helper(`pv_map_set_${c.id}`, () =>
      sui
        ? [`fun pv_map_set_${c.id}(reg: &mut Registry, k: ${k}, v: ${v}) {`, `    if (table::contains(&reg.${c.id}, k)) { *table::borrow_mut(&mut reg.${c.id}, k) = v } else { table::add(&mut reg.${c.id}, k, v) }`, "}"]
        : [`fun pv_map_set_${c.id}(k: ${k}, v: ${v}) {`, `    table::upsert(&mut borrow_global_mut<State>(${self}).${c.id}, k, v);`, "}"],
    );
  };
  /** Clé d'un enregistrement : une adresse sur Aptos ; sur Sui, le type du premier usage. */
  const recKey = (fx: Fx, r: Rec, key: Expr): string => {
    const got = ex(fx, key);
    if (!got.t) throw new Untranslatable(`clé de ${r.state} : type inconnu`);
    if (!sui) {
      if (got.t.k !== "address") throw new Untranslatable(`clé de ${r.state} de type ${show(got.t)} : une ressource Aptos vit sous une adresse`);
      return got.code;
    }
    mtype(got.t);
    if (!r.key) r.key = got.t;
    return coerce(fx, key, r.key);
  };
  const recHas = (fx: Fx, r: Rec, k: string): string => (sui ? `table::contains(&${stateRef(fx, false)}.${r.id}, ${k})` : `exists<${r.type}>(${k})`);
  const recGet = (fx: Fx, r: Rec, k: string, field: string): string => {
    const f = r.fields.find((x) => x.pivot === field);
    if (!f) throw new Untranslatable(`champ ${field} inconnu dans ${r.state}`);
    if (sui) {
      const kt = mtype(r.key);
      const h = helper(`pv_rec_${r.id}`, () => [`fun pv_rec_${r.id}(reg: &Registry, k: ${kt}): &${r.type} {`, `    assert!(table::contains(&reg.${r.id}, k), ${codeOf("RecordMissing")});`, `    table::borrow(&reg.${r.id}, k)`, "}"]);
      return `${h}(${regArg(fx, false)}${k}).${f.name}`;
    }
    const h = helper(`pv_get_${r.id}_${f.name}`, () => [`fun pv_get_${r.id}_${f.name}(k: address): ${mtype(f.type)} {`, `    assert!(exists<${r.type}>(k), ${codeOf("RecordMissing")});`, `    borrow_global<${r.type}>(k).${f.name}`, "}"]);
    return `${h}(${k})`;
  };
  const recSet = (fx: Fx, r: Rec, k: string, field: string, v: string): string => {
    const f = r.fields.find((x) => x.pivot === field);
    if (!f) throw new Untranslatable(`champ ${field} inconnu dans ${r.state}`);
    if (sui) {
      const kt = mtype(r.key);
      const h = helper(`pv_rec_${r.id}_mut`, () => [`fun pv_rec_${r.id}_mut(reg: &mut Registry, k: ${kt}): &mut ${r.type} {`, `    assert!(table::contains(&reg.${r.id}, k), ${codeOf("RecordMissing")});`, `    table::borrow_mut(&mut reg.${r.id}, k)`, "}"]);
      return `${h}(${regArg(fx, true)}${k}).${f.name} = ${v};`;
    }
    const h = helper(`pv_set_${r.id}_${f.name}`, () => [`fun pv_set_${r.id}_${f.name}(k: address, v: ${mtype(f.type)}) {`, `    assert!(exists<${r.type}>(k), ${codeOf("RecordMissing")});`, `    borrow_global_mut<${r.type}>(k).${f.name} = v;`, "}"]);
    return `${h}(${k}, ${v});`;
  };

  // ── expressions
  function literal(e: Extract<Expr, { k: "lit" }>, want?: Type): string {
    const t = want ?? e.type;
    if (isUint(t) && (e.type.k === "uint" || e.type.k === "int")) return uintLit(e.value, t);
    if (!sameType(t, e.type)) throw new Untranslatable(`littéral ${show(e.type)} là où ${show(t)} est attendu`);
    if (t.k === "bool") {
      if (e.value !== "true" && e.value !== "false") throw new Untranslatable(`littéral booléen ${e.value}`);
      return e.value;
    }
    if (t.k === "address") {
      if (!/^0x[0-9a-fA-F]{1,64}$/.test(e.value)) throw new Untranslatable(`adresse littérale ${e.value} : pas une adresse Move`);
      return `@${e.value}`;
    }
    return mtype(t); // lève : int, octets, texte…
  }

  /** Écrit `e` au type `want` : un littéral entier prend ce type, un uint plus étroit est élargi. Jamais de rétrécissement. */
  function coerce(fx: Fx, e: Expr, want: Type | undefined): string {
    mtype(want);
    if (e.k === "lit") return literal(e, want);
    const got = ex(fx, e);
    if (!got.t) throw new Untranslatable("type inconnu : le calcul ne peut pas être borné");
    if (sameType(got.t, want!)) return got.code;
    if (isUint(got.t) && isUint(want) && want.bits > got.t.bits) return `(${got.code} as u${want.bits})`;
    throw new Untranslatable(`${show(got.t)} là où ${show(want)} est attendu`);
  }

  /** Type commun de deux opérandes entiers : la règle de `PivotVM.typeOf` pour un opérateur binaire. */
  function common(fx: Fx, l: Expr, r: Expr): Type | undefined {
    return typeOfExpr(m, fx.locals, { k: "bin", op: "+", l, r });
  }

  function ex(fx: Fx, e: Expr): { code: string; t: Type | undefined } {
    switch (e.k) {
      case "lit":
        return { code: literal(e), t: e.type };
      case "var": {
        const name = fx.names.get(e.name);
        if (!name || !fx.locals.has(e.name)) throw new Untranslatable(`variable ${e.name} inconnue`);
        return { code: name, t: fx.locals.get(e.name) };
      }
      case "const": {
        const name = constName.get(e.name);
        if (!name) throw new Untranslatable(`constante ${e.name} : pas écrite en Move`);
        return { code: name, t: m.consts.find((c) => c.name === e.name)?.type };
      }
      case "caller":
        if (sui) {
          fx.ctx = true;
          return { code: "tx_context::sender(ctx)", t: { k: "address" } };
        }
        fx.signer = true;
        return { code: "signer::address_of(account)", t: { k: "address" } };
      case "self":
        if (sui) throw new Untranslatable("adresse du contrat : un paquet Sui n'a pas d'adresse de compte");
        return { code: self, t: { k: "address" } };
      case "stateVal": {
        const c = cellOf(e.state, "value");
        return { code: `${stateRef(fx, false)}.${c.id}`, t: c.type };
      }
      case "mapGet": {
        const c = cellOf(e.state, "map");
        const k = coerce(fx, e.key, c.key);
        return { code: `${mapGet(fx, c)}(${regArg(fx, false)}${k})`, t: c.type };
      }
      case "exists": {
        const r = recOf(e.state);
        return { code: recHas(fx, r, recKey(fx, r, e.key)), t: { k: "bool" } };
      }
      case "field": {
        if (e.of.k !== "record") throw new Untranslatable("champ d'une valeur qui n'est pas un enregistrement : pas encore écrit en Move");
        const r = recOf(e.of.state);
        const code = recGet(fx, r, recKey(fx, r, e.of.key), e.name);
        return { code, t: r.fields.find((f) => f.pivot === e.name)!.type };
      }
      case "bin": {
        if (e.op === "&&" || e.op === "||") return { code: `(${coerce(fx, e.l, { k: "bool" })} ${e.op} ${coerce(fx, e.r, { k: "bool" })})`, t: { k: "bool" } };
        const lt = typeOfExpr(m, fx.locals, e.l);
        const rt = typeOfExpr(m, fx.locals, e.r);
        if (e.op === "==" || e.op === "!=" || e.op === "<" || e.op === "<=" || e.op === ">" || e.op === ">=") {
          if (isUint(lt) && isUint(rt)) {
            const t = common(fx, e.l, e.r);
            return { code: `(${coerce(fx, e.l, t)} ${e.op} ${coerce(fx, e.r, t)})`, t: { k: "bool" } };
          }
          if ((e.op === "==" || e.op === "!=") && lt && rt && sameType(lt, rt) && (lt.k === "bool" || lt.k === "address")) return { code: `(${coerce(fx, e.l, lt)} ${e.op} ${coerce(fx, e.r, lt)})`, t: { k: "bool" } };
          throw new Untranslatable(`comparaison ${e.op} entre ${show(lt)} et ${show(rt)} : pas encore écrite en Move`);
        }
        if (e.op === "+" || e.op === "-" || e.op === "*" || e.op === "/" || e.op === "%") {
          const t = typeOfExpr(m, fx.locals, e);
          const f = arith(e.op, t);
          return { code: `${f}(${coerce(fx, e.l, t)}, ${coerce(fx, e.r, t)}, ${codeOf("ArithmeticOverflow")})`, t };
        }
        throw new Untranslatable(`opérateur ${e.op} : pas encore écrit en Move`);
      }
      case "un":
        if (e.op === "!") return { code: `(!${coerce(fx, e.e, { k: "bool" })})`, t: { k: "bool" } };
        throw new Untranslatable(e.op === "-" ? "négation : pas d'entier signé écrit en Move" : `opérateur ${e.op} : pas encore écrit en Move`);
      case "cast": {
        const got = ex(fx, e.e);
        if (!isUint(got.t) || !isUint(e.to)) throw new Untranslatable(`conversion de ${show(got.t)} vers ${show(e.to)} : pas encore écrite en Move`);
        const to = mtype(e.to);
        if (e.to.bits === got.t.bits) return { code: got.code, t: e.to };
        if (e.to.bits > got.t.bits) return { code: `(${got.code} as ${to})`, t: e.to };
        // rétrécir : le pivot replie (complément à deux), `as` de Move abandonnerait
        return { code: `((${got.code} & ${(1n << BigInt(e.to.bits)) - 1n}u${got.t.bits}) as ${to})`, t: e.to };
      }
      case "cond": {
        const t = typeOfExpr(m, fx.locals, e);
        return { code: `(if (${coerce(fx, e.c, { k: "bool" })}) ${coerce(fx, e.t, t)} else ${coerce(fx, e.f, t)})`, t };
      }
      case "call":
        throw new Untranslatable(`fonction ${e.fn} : pas encore écrite en Move`);
      case "opaque":
        throw new Untranslatable(e.reason ?? "élément opaque");
      default:
        throw new Untranslatable(WHY[e.k] ?? `${e.k} : pas encore écrit en Move`);
    }
  }

  // ── instructions
  const ends = (s: Stmt | undefined): boolean => s?.k === "return" || s?.k === "revert";
  /** Toutes les issues du bloc rendent une valeur ou abandonnent. */
  const alwaysReturns = (body: Stmt[]): boolean => {
    for (const s of body) {
      if (ends(s)) return true;
      if (s.k === "if" && s.else && alwaysReturns(s.then) && alwaysReturns(s.else)) return true;
    }
    return false;
  };

  function block(fx: Fx, body: Stmt[]): string[] {
    const saved = fx.locals;
    fx.locals = new Map(saved);
    const out: string[] = [];
    for (const s of body) {
      out.push(...stmt(fx, s));
      if (alwaysReturns([s])) break; // le reste du bloc n'est jamais exécuté
    }
    fx.locals = saved;
    return out;
  }
  const braces = (head: string, lines: string[], tail = "};"): string[] => [head, ...lines.map((l) => `    ${l}`), tail];
  const localName = (fx: Fx, pivot: string): string => {
    let name = fx.names.get(pivot);
    if (!name) {
      name = claim(fx.taken, lowerIdent(pivot));
      fx.names.set(pivot, name);
    }
    return name;
  };

  function stmt(fx: Fx, s: Stmt): string[] {
    switch (s.k) {
      case "note":
        return [];
      case "let": {
        const t = s.type ?? typeOfExpr(m, fx.locals, s.init);
        const ty = mtype(t);
        const init = coerce(fx, s.init, t);
        const name = localName(fx, s.name);
        fx.locals.set(s.name, t);
        return [`let ${sui && fx.assigned.has(s.name) ? "mut " : ""}${name}: ${ty} = ${init};`];
      }
      case "assign":
        return assign(fx, s);
      case "require":
        return [`assert!(${coerce(fx, s.cond, { k: "bool" })}, ${codeOf(s.error)});`];
      case "revert":
        return [`abort ${codeOf(s.error)}`];
      case "if": {
        const cond = coerce(fx, s.cond, { k: "bool" });
        const then = block(fx, s.then);
        const els = s.else ? block(fx, s.else) : [];
        return els.length ? [...braces(`if (${cond}) {`, then, "} else {"), ...els.map((l) => `    ${l}`), "};"] : braces(`if (${cond}) {`, then);
      }
      case "while":
        return braces(`while (${coerce(fx, s.cond, { k: "bool" })}) {`, block(fx, s.body));
      case "return": {
        if (!fx.ep.returns) {
          if (s.value) throw new Untranslatable("valeur renvoyée par un point d'entrée sans type de retour");
          return ["return"];
        }
        if (!s.value) throw new Untranslatable("retour sans valeur dans un point d'entrée qui en renvoie une");
        return [`return ${coerce(fx, s.value, fx.ep.returns)}`];
      }
      case "create": {
        const r = recOf(s.state);
        const code = codeOf(s.error ?? "AlreadyExists");
        if (!sui && s.key.k !== "caller") throw new Untranslatable("création d'un enregistrement sous une adresse qui n'est pas l'appelant : `move_to` ne publie que sous le signataire");
        const k = recKey(fx, r, s.key);
        const given = new Map((s.init ?? []).map((i) => [i.name, i.value]));
        for (const name of given.keys()) if (!r.fields.some((f) => f.pivot === name)) throw new Untranslatable(`champ ${name} inconnu dans ${s.state}`);
        // la machine de référence teste l'existence avant de calculer les champs
        const head = `assert!(!${recHas(fx, r, k)}, ${code});`;
        const fields = r.fields.map((f) => `${f.name}: ${given.has(f.pivot) ? coerce(fx, given.get(f.pivot)!, f.type) : zero(f.type)}`);
        const value = `${r.type} { ${fields.join(", ")} }`;
        if (sui) return [head, `table::add(&mut ${stateRef(fx, true)}.${r.id}, ${k}, ${value});`];
        fx.signer = true;
        return [head, `move_to(account, ${value});`];
      }
      case "delete": {
        const r = recOf(s.state);
        const k = recKey(fx, r, s.key);
        // supprimer un enregistrement absent ne fait rien
        if (sui) return braces(`if (${recHas(fx, r, k)}) {`, [`table::remove(&mut ${stateRef(fx, true)}.${r.id}, ${k});`]);
        return braces(`if (exists<${r.type}>(${k})) {`, [`let ${r.type} { ${r.fields.map((f) => `${f.name}: _`).join(", ")} } = move_from<${r.type}>(${k});`]);
      }
      case "opaque":
        throw new Untranslatable(s.reason ?? "élément opaque");
      default:
        throw new Untranslatable(WHY[s.k] ?? `${s.k} : pas encore écrit en Move`);
    }
  }

  function assign(fx: Fx, s: Extract<Stmt, { k: "assign" }>): string[] {
    const t = typeOfExpr(m, fx.locals, s.target);
    mtype(t);
    // `x op= v` : borné par le type de la cible ; `checked` remplace le nom de l'erreur de débordement
    const next = (cur: string, v: string): string => (s.op ? `${arith(s.op, t)}(${cur}, ${v}, ${codeOf(s.checked?.error ?? "ArithmeticOverflow")})` : v);
    const value = coerce(fx, s.value, t);
    if (s.target.k === "var") {
      const name = fx.names.get(s.target.name);
      if (!name || !fx.locals.has(s.target.name)) throw new Untranslatable(`variable ${s.target.name} inconnue`);
      return [`${name} = ${next(name, value)};`];
    }
    // La valeur est calculée avant que la cible soit lue ou que sa clé soit évaluée, comme dans la machine de référence.
    const tmp = `t__${++fx.tmp}`;
    const first = `let ${tmp}: ${mtype(t)} = ${value};`;
    if (s.target.k === "stateVal") {
      const c = cellOf(s.target.state, "value");
      const cur = `${stateRef(fx, false)}.${c.id}`;
      if (!s.op) return [`${stateRef(fx, true)}.${c.id} = ${value};`];
      const res = `t__${++fx.tmp}`;
      return braces("{", [first, `let ${res}: ${mtype(t)} = ${next(cur, tmp)};`, `${stateRef(fx, true)}.${c.id} = ${res};`]);
    }
    if (s.target.k === "mapGet") {
      const c = cellOf(s.target.state, "map");
      const k = coerce(fx, s.target.key, c.key);
      const set = mapSet(fx, c);
      const cur = `${mapGet(fx, c)}(${regArg(fx, false)}${k})`;
      if (!s.op) return braces("{", [first, `${set}(${regArg(fx, true)}${k}, ${tmp});`]);
      const res = `t__${++fx.tmp}`;
      return braces("{", [first, `let ${res}: ${mtype(t)} = ${next(cur, tmp)};`, `${set}(${regArg(fx, true)}${k}, ${res});`]);
    }
    if (s.target.k === "field" && s.target.of.k === "record") {
      const r = recOf(s.target.of.state);
      const k = recKey(fx, r, s.target.of.key);
      if (!s.op) return braces("{", [first, recSet(fx, r, k, s.target.name, tmp)]);
      const res = `t__${++fx.tmp}`;
      return braces("{", [first, `let ${res}: ${mtype(t)} = ${next(recGet(fx, r, k, s.target.name), tmp)};`, recSet(fx, r, k, s.target.name, res)]);
    }
    throw new Untranslatable(`affectation à ${s.target.k} : pas encore écrite en Move`);
  }

  // ── points d'entrée
  const firstOpaque = (ep: Entrypoint): string => {
    let reason = "élément opaque";
    walkStmts(ep.body, (s) => {
      if (s.k === "opaque" && s.reason) reason = s.reason;
      for (const e of stmtExprs(s)) walkExpr(e, (x) => void (x.k === "opaque" && x.reason && (reason = x.reason)));
    });
    return reason;
  };
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const abi: Record<string, MoveFn> = {};
  const body: string[] = [];
  const notPorted = codeOf("NotPorted");
  const epName = new Map(m.entrypoints.map((ep) => [ep, claim(fns, lowerIdent(ep.name))]));

  for (const ep of m.entrypoints) {
    const fn = epName.get(ep)!;
    const snapshot = new Map(helpers);
    const keys = new Map([...recs.values()].map((r) => [r, r.key]));
    try {
      if (countOpaque(ep) > 0) throw new Untranslatable(firstOpaque(ep));
      if (ep.payable) throw new Untranslatable("montant natif joint : pas encore écrit en Move");
      const fx: Fx = { ep, names: new Map(), taken: new Set(), locals: new Map(), assigned: new Set(), tmp: 0, signer: false, ctx: false, reg: "none" };
      walkStmts(ep.body, (s) => void (s.k === "assign" && s.target.k === "var" && fx.assigned.add(s.target.name)));
      const params = ep.params.map((p) => {
        const ty = mtype(p.type);
        fx.locals.set(p.name, p.type);
        return { pivot: p.name, name: localName(fx, p.name), ty };
      });
      if (ep.returns) {
        mtype(ep.returns);
        if (!alwaysReturns(ep.body)) throw new Untranslatable("un chemin du corps ne renvoie pas de valeur : une fonction Move qui a un type de retour doit toujours en rendre une");
      }
      const lines = block(fx, ep.body);
      // Le corps se termine par un `if … else …` dont chaque branche renvoie : Move veut quand même une
      // dernière expression du bon type. Cet abandon n'est jamais atteint (voir `alwaysReturns`).
      if (ep.returns && lines[lines.length - 1] === "};") lines.push(`abort ${notPorted}`);
      const sig = [
        ...(sui && fx.reg !== "none" ? [`reg: &${fx.reg === "mut" ? "mut " : ""}Registry`] : []),
        ...(!sui && fx.signer ? ["account: &signer"] : []),
        ...params.map((p) => `${sui && fx.assigned.has(p.pivot) ? "mut " : ""}${p.name}: ${p.ty}`),
        ...(sui && fx.ctx ? ["ctx: &TxContext"] : []),
      ];
      const ret = ep.returns ? `: ${mtype(ep.returns)}` : "";
      // Aptos : une fonction `entry` ne renvoie rien ; une lecture sans signataire est une `#[view]`
      const kind = sui ? "public fun" : ep.returns ? "public fun" : "public entry fun";
      if (!sui && ep.returns && ep.view && !fx.signer) body.push("#[view]");
      body.push(`${kind} ${fn}(${sig.join(", ")})${ret} {`, ...lines.map((l) => `    ${l}`), "}", "");
      translatedNames.push(ep.name);
      abi[ep.name] = { fn, blocked: false, signer: fx.signer, reg: fx.reg, ctx: fx.ctx };
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      // rien de ce que ce point d'entrée avait commencé à demander ne reste
      for (const k of [...helpers.keys()]) if (!snapshot.has(k)) helpers.delete(k);
      for (const [r, k] of keys) if (k === undefined) delete r.key;
      const why = ascii(e.message);
      blockedNames.push(ep.name);
      reasons[ep.name] = [why];
      body.push(`// TODO(port): ${why}`, `public fun ${fn}() {`, `    abort ${notPorted}`, "}", "");
      abi[ep.name] = { fn, blocked: true, signer: false, reg: "none", ctx: false };
    }
  }

  // ── état écrit : seulement ce dont une fonction traduite se sert, ou tout ce qui est représentable
  const liveCells = [...cells.values()];
  const liveRecs = [...recs.values()].filter((r) => !sui || r.key);
  for (const r of recs.values()) if (sui && !r.key) notes.push(`état ${r.state} : aucun point d'entrée traduit ne s'en sert, sa table n'est pas écrite`);
  const hasState = sui ? liveCells.length + liveRecs.length > 0 : liveCells.length > 0;
  const needsTable = liveCells.some((c) => c.layout === "map") || (sui && liveRecs.length > 0);
  const cellType = (c: Cell): string => (c.layout === "map" ? `Table<${mtype(c.key)}, ${mtype(c.type)}>` : mtype(c.type));
  const cellInit = (c: Cell): string => (c.layout === "map" ? (sui ? "table::new(ctx)" : "table::new()") : zero(c.type));

  const peeks: MoveModule["peeks"] = {};
  const test: string[] = [];
  if (opts.test) {
    if (hasState) test.push("#[test_only]", sui ? "public fun init_for_testing(ctx: &mut TxContext) {" : "public fun init_for_test(account: &signer) {", sui ? "    init(ctx)" : "    init_module(account)", "}", "");
    const fx: Fx = { ep: m.entrypoints[0]!, names: new Map(), taken: new Set(), locals: new Map(), assigned: new Set(), tmp: 0, signer: false, ctx: false, reg: "none" };
    const regParam = sui ? "reg: &Registry" : "";
    for (const c of liveCells) {
      const fn = `pv_peek_${c.id}`;
      peeks[c.state] = { kind: c.layout, fn, type: c.type };
      if (c.layout === "value") test.push("#[test_only]", `public fun ${fn}(${regParam}): ${mtype(c.type)} {`, `    ${stateRef(fx, false)}.${c.id}`, "}", "");
      else test.push("#[test_only]", `public fun ${fn}(${regParam}${sui ? ", " : ""}k: ${mtype(c.key)}): ${mtype(c.type)} {`, `    ${mapGet(fx, c)}(${regArg(fx, false)}k)`, "}", "");
    }
    for (const r of liveRecs) {
      const kt = sui ? mtype(r.key) : "address";
      const has = `pv_has_${r.id}`;
      test.push("#[test_only]", `public fun ${has}(${regParam}${sui ? ", " : ""}k: ${kt}): bool {`, `    ${recHas(fx, r, "k")}`, "}", "");
      const fields = r.fields.map((f) => {
        const fn = `pv_peek_${r.id}_${f.name}`;
        test.push("#[test_only]", `public fun ${fn}(${regParam}${sui ? ", " : ""}k: ${kt}): ${mtype(f.type)} {`, `    ${recGet(fx, r, "k", f.pivot)}`, "}", "");
        return { name: f.pivot, fn, type: f.type };
      });
      peeks[r.state] = { kind: "records", has, fields };
    }
  }

  // ── assemblage
  const decl: string[] = [];
  for (const r of sui ? liveRecs : recs.values()) {
    decl.push(sui ? `public struct ${r.type} has store, drop {` : `struct ${r.type} has key {`, ...r.fields.map((f) => `    ${f.name}: ${mtype(f.type)},`), "}", "");
  }
  if (hasState) {
    if (sui) {
      decl.push("public struct Registry has key {", "    id: UID,", ...liveCells.map((c) => `    ${c.id}: ${cellType(c)},`), ...liveRecs.map((r) => `    ${r.id}: Table<${mtype(r.key)}, ${r.type}>,`), "}", "");
      const fields = ["id: object::new(ctx)", ...liveCells.map((c) => `${c.id}: ${cellInit(c)}`), ...liveRecs.map((r) => `${r.id}: table::new(ctx)`)];
      decl.push("fun init(ctx: &mut TxContext) {", `    transfer::share_object(Registry { ${fields.join(", ")} });`, "}", "");
    } else {
      decl.push("struct State has key {", ...liveCells.map((c) => `    ${c.id}: ${cellType(c)},`), "}", "");
      decl.push("fun init_module(account: &signer) {", `    move_to(account, State { ${liveCells.map((c) => `${c.id}: ${cellInit(c)}`).join(", ")} });`, "}", "");
    }
  }
  const errorCodes = Object.fromEntries([...errConst.keys()].map((n) => [n, codes.get(n)!]));
  const errLines = [...errConst].map(([name, c]) => `const ${c}: u64 = ${codes.get(name)};`);
  const uses = [
    ...(!sui && /signer::/.test(body.join("\n")) ? ["use std::signer;"] : []),
    ...(needsTable ? [sui ? "use sui::table::{Self, Table};" : "use aptos_std::table::{Self, Table};"] : []),
  ];
  const inner = [
    ...uses,
    ...(uses.length ? [""] : []),
    "// Codes d'abandon : un par nom d'erreur du pivot.",
    ...errLines,
    "",
    ...constLines,
    ...(constLines.length ? [""] : []),
    ...decl,
    ...[...helpers.values()].flatMap((h) => [...h, ""]),
    ...body,
    ...test,
    ...notes.map((n) => `// ${ascii(n)}`),
  ];
  while (inner[inner.length - 1] === "") inner.pop();
  const head = [
    `// ${moduleName} — porté vers ${sui ? "Sui" : "Aptos"} (Move) depuis ${ascii(m.source.chain)}${m.source.framework ? ` / ${ascii(m.source.framework)}` : ""}.`,
    `// Généré depuis le format pivot ${m.pivot}. Licence d'origine : ${ascii(m.source.license ?? "inconnue")}.`,
    "// NON AUDITÉ. Un point d'entrée que le générateur ne sait pas écrire est vide et abandonne (E_NOT_PORTED), la raison au-dessus de lui.",
    sui
      ? "// L'état vit dans l'objet partagé Registry, créé par `init` à la publication : chaque fonction le reçoit en paramètre."
      : "// Les variables et les tables vivent dans la ressource State, publiée par `init_module` sous l'adresse du module ; un enregistrement est une ressource sous l'adresse qui lui sert de clé.",
    "// Un calcul déborde à la largeur du type pivot (pv_add_u8…) et abandonne avec E_ARITHMETIC_OVERFLOW ; diviser par zéro : E_DIVISION_BY_ZERO.",
    "// Une boucle `while` est écrite telle quelle : c'est le gaz qui la borne, pas le plafond de tours de la machine de référence.",
  ];
  const text = sui ? [...head, `module ${moduleName}::${moduleName};`, "", ...inner] : [...head, `module ${moduleName}::${moduleName} {`, ...inner.map((l) => (l ? `    ${l}` : "")), "}"];
  return {
    moduleName,
    source: `${text.join("\n").replace(/\n{3,}/g, "\n\n")}\n`,
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
    errorCodes,
    abi,
    hasState,
    peeks,
  };
}
