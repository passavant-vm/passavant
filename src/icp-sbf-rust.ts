// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Corps Rust commun aux deux petits générateurs Rust : Internet Computer (gen-icp.ts) et Solana
// natif (gen-sbf.ts). Chacun fournit sa cible (`RustTarget`) : comment lire et écrire l'état,
// comment échouer avec le NOM d'une erreur pivot, comment rendre une valeur.
//
// Règle : chaque construction est écrite avec le comportement de la machine de référence
// (src/vm.ts), ou le point d'entrée est bloqué avec la raison (`Untranslatable`). Rien d'approché.
//
// - Un entier pivot est l'entier Rust de MÊME largeur et de même signe. Un calcul se fait dans le
//   type que la machine lui donne (`typeOfExpr`), avec `checked_*` : hors des bornes de CE type →
//   `ArithmeticOverflow`. Diviseur nul → `DivisionByZero`.
// - Les opérandes sont amenés à ce type sans perte (élargissement de même signe) ; un littéral est
//   écrit dans ce type s'il y tient. Tout autre mélange (signé avec non signé, rétrécissement
//   implicite) bloque : la machine calcule sur des entiers sans largeur, Rust non.
// - `cast` : repli en complément à deux, c'est `as` entre entiers Rust.
// - Une boucle compte ses tours : au-delà de 100 000 (MAX_LOOP_TURNS de la machine) → `OutOfGas`.
// - Portée : un `let` dans un bloc ne dépasse pas ce bloc.
import { stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "./ir.ts";
import { bounds, isInt, typeOfExpr, type IntType, type Locals } from "./gen-typing.ts";

export class Untranslatable extends Error {}

export const MAX_LOOP_TURNS = 100_000;

export const RUST_RESERVED = new Set(["as", "async", "await", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while", "dyn", "box", "abstract", "become", "do", "final", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen", "macro", "union"]);

export function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}
export function ascii(s: string): string {
  return one(s).normalize("NFD").replace(/\p{M}/gu, "").replace(/[^\x20-\x7E]/g, "-");
}
export function ident(s: string): string {
  const x = s.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "") || "f";
  const name = /^[0-9]/.test(x) ? `f_${x}` : x;
  return RUST_RESERVED.has(name) ? `${name}_` : name;
}
export function claim(taken: Set<string>, preferred: string): string {
  const base = ident(preferred);
  if (!taken.has(base)) {
    taken.add(base);
    return base;
  }
  let i = 2;
  let name = `${base}_`;
  while (taken.has(name)) name = `${base}_${i++}`;
  taken.add(name);
  return name;
}
/** Chaîne Rust entre guillemets, quel que soit le texte. */
export function rustStr(s: string): string {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (ch === '"' || ch === "\\") out += `\\${ch}`;
    else if (c >= 0x20 && c <= 0x7e) out += ch;
    else out += `\\u{${c.toString(16)}}`;
  }
  return `${out}"`;
}
export const typeName = (t: Type | undefined): string => (!t ? "type inconnu" : isInt(t) ? `${t.k}${t.bits}` : t.k === "named" ? `type ${t.name}` : t.k);

/** Ce qu'une cible Rust sait faire ; tout ce qu'elle refuse lève `Untranslatable`. */
export interface RustTarget {
  /** type Rust d'un type pivot ; lève si la cible ne le porte pas */
  rustType(t: Type): string;
  /** expression Rust qui ne rend pas la main : l'appel échoue avec ce nom d'erreur pivot */
  fail(error: string): string;
  /** état lisible : type de la valeur et, pour une table, de la clé ; lève avec la raison sinon */
  state(name: string): { layout: "value" | "map"; key?: Type; value: Type };
  readValue(state: string): string;
  /** instructions qui rangent `v` (expression sans effet de bord sur l'état, déjà du bon type) */
  writeValue(state: string, v: string): string[];
  readMap(state: string, key: string): string;
  writeMap(state: string, key: string, v: string): string[];
  caller(): string;
  self(): string;
  /** instructions de retour ; `v` déjà du type `t` */
  ret(v: string | undefined, t: Type | undefined): string[];
}

interface Var {
  rust: string;
  type: Type;
}

export interface BodyCtx {
  m: PivotModule;
  target: RustTarget;
  constName: Map<string, string>;
  /** noms Rust pris dans la fonction */
  taken: Set<string>;
  scopes: Map<string, Var>[];
  returns?: Type;
}

function lookup(ctx: BodyCtx, name: string): Var {
  for (let i = ctx.scopes.length - 1; i >= 0; i--) {
    const v = ctx.scopes[i]!.get(name);
    if (v) return v;
  }
  throw new Untranslatable(`variable ${name} inconnue`);
}
function localsOf(ctx: BodyCtx): Locals {
  const out: Locals = new Map();
  for (const s of ctx.scopes) for (const [k, v] of s) out.set(k, v.type);
  return out;
}
function typeOf(ctx: BodyCtx, e: Expr): Type {
  const t = typeOfExpr(ctx.m, localsOf(ctx), e);
  if (!t) throw new Untranslatable(`type de l'expression ${e.k} inconnu`);
  return t;
}
function intType(ctx: BodyCtx, t: Type, what: string): IntType {
  if (!isInt(t)) throw new Untranslatable(`${what} : ${typeName(t)} n'est pas un entier`);
  ctx.target.rustType(t);
  return t;
}

/** Littéral entier écrit dans le type `t`, s'il y tient. */
export function intLit(value: string, t: IntType, rust: string): string {
  let v: bigint;
  try {
    v = BigInt(value);
  } catch {
    throw new Untranslatable(`littéral ${value} : pas un entier`);
  }
  const [lo, hi] = bounds(t);
  if (v < lo || v > hi) throw new Untranslatable(`littéral ${value} hors des bornes de ${typeName(t)}`);
  return v < 0n ? `(${v}${rust})` : `${v}${rust}`;
}

/** `e`, amené sans perte au type `to`. */
function conv(ctx: BodyCtx, e: Expr, to: Type): string {
  if (e.k === "lit" && isInt(e.type) && isInt(to)) return intLit(e.value, to, ctx.target.rustType(to));
  const from = typeOf(ctx, e);
  const x = emit(ctx, e);
  if (isInt(from) && isInt(to)) {
    if (from.k === to.k && from.bits === to.bits) return x;
    const lossless = (from.k === to.k && to.bits >= from.bits) || (from.k === "uint" && to.k === "int" && to.bits > from.bits);
    if (!lossless) throw new Untranslatable(`${typeName(from)} employé comme ${typeName(to)} sans conversion explicite : la machine de référence calcule sans largeur, Rust non`);
    return `((${x}) as ${ctx.target.rustType(to)})`;
  }
  if (from.k === to.k && (from.k === "bool" || from.k === "address")) return x;
  throw new Untranslatable(`${typeName(from)} employé comme ${typeName(to)}`);
}

/** Type commun de deux opérandes entiers (règle de la machine : un littéral prend le type de l'autre). */
function common(ctx: BodyCtx, l: Expr, r: Expr, what: string): IntType {
  const lt = typeOf(ctx, l);
  const rt = typeOf(ctx, r);
  if (!isInt(lt) || !isInt(rt)) throw new Untranslatable(`${what} entre ${typeName(lt)} et ${typeName(rt)} : pas des entiers`);
  // un littéral n'impose pas son type (souvent uint256 par défaut) : seul celui de l'autre opérande doit être porté
  if (l.k === "lit" && r.k !== "lit") return intType(ctx, rt, what);
  if (r.k === "lit" && l.k !== "lit") return intType(ctx, lt, what);
  const li = intType(ctx, lt, what);
  const ri = intType(ctx, rt, what);
  if (li.k === ri.k) return li.bits >= ri.bits ? li : ri;
  // signe différent : le type signé, s'il contient l'autre (sinon `conv` refusera)
  return li.k === "int" ? li : ri;
}

function checked(ctx: BodyCtx, op: "+" | "-" | "*" | "/" | "%", l: string, r: string, t: IntType, overflow = "ArithmeticOverflow"): string {
  const fail = ctx.target.fail;
  if (op === "/" || op === "%") {
    const d = claim(ctx.taken, "d");
    // signé : MIN / -1 sort des bornes (ArithmeticOverflow) ; MIN % -1 vaut 0, comme dans la machine
    const body = op === "/" ? `match (${l}).checked_div(${d}) { Some(v) => v, None => ${fail(overflow)} }` : `(${l}).wrapping_rem(${d})`;
    return `{ let ${d}: ${ctx.target.rustType(t)} = ${r}; if ${d} == 0 { ${fail("DivisionByZero")} } else { ${body} } }`;
  }
  const f = op === "+" ? "checked_add" : op === "-" ? "checked_sub" : "checked_mul";
  return `(match (${l}).${f}(${r}) { Some(v) => v, None => ${fail(overflow)} })`;
}

function boolean(ctx: BodyCtx, e: Expr, what: string): string {
  const t = typeOf(ctx, e);
  if (t.k !== "bool") throw new Untranslatable(`${what} : ${typeName(t)} au lieu d'un booléen`);
  return emit(ctx, e);
}

/** Expression Rust de `e`, dans le type Rust de son type pivot. */
function emit(ctx: BodyCtx, e: Expr): string {
  const T = ctx.target;
  switch (e.k) {
    case "lit":
      if (e.type.k === "bool") {
        if (e.value !== "true" && e.value !== "false") throw new Untranslatable(`littéral booléen ${e.value}`);
        return e.value;
      }
      if (isInt(e.type)) return intLit(e.value, e.type, T.rustType(e.type));
      throw new Untranslatable(`littéral ${typeName(e.type)} : pas encore écrit`);
    case "var":
      return lookup(ctx, e.name).rust;
    case "const": {
      const n = ctx.constName.get(e.name);
      if (!n) throw new Untranslatable(`constante ${e.name} non écrite`);
      return n;
    }
    case "caller":
      return T.caller();
    case "self":
      return T.self();
    case "stateVal": {
      if (T.state(e.state).layout !== "value") throw new Untranslatable(`état ${e.state} : pas une variable`);
      return T.readValue(e.state);
    }
    case "mapGet": {
      const st = T.state(e.state);
      if (st.layout !== "map" || !st.key) throw new Untranslatable(`état ${e.state} : pas une table`);
      return T.readMap(e.state, conv(ctx, e.key, st.key));
    }
    case "bin": {
      const op = e.op;
      if (op === "&&" || op === "||") return `(${boolean(ctx, e.l, `opérande de ${op}`)} ${op} ${boolean(ctx, e.r, `opérande de ${op}`)})`;
      if (op === "==" || op === "!=" || op === "<" || op === "<=" || op === ">" || op === ">=") {
        const lt = typeOf(ctx, e.l);
        const rt = typeOf(ctx, e.r);
        if (isInt(lt) && isInt(rt)) {
          const c = common(ctx, e.l, e.r, `comparaison ${op}`);
          return `(${conv(ctx, e.l, c)} ${op} ${conv(ctx, e.r, c)})`;
        }
        if ((op === "==" || op === "!=") && lt.k === rt.k && (lt.k === "bool" || lt.k === "address")) return `(${emit(ctx, e.l)} ${op} ${emit(ctx, e.r)})`;
        throw new Untranslatable(`comparaison ${op} entre ${typeName(lt)} et ${typeName(rt)} : pas encore écrite`);
      }
      if (op === "+" || op === "-" || op === "*" || op === "/" || op === "%") {
        const c = common(ctx, e.l, e.r, `opérateur ${op}`);
        return checked(ctx, op, conv(ctx, e.l, c), conv(ctx, e.r, c), c);
      }
      throw new Untranslatable(`opérateur ${op} : pas encore écrit`);
    }
    case "un": {
      if (e.op === "!") return `(!${boolean(ctx, e.e, "opérande de !")})`;
      if (e.op === "-") {
        // la machine : 0 - v dans le type de v (un non signé non nul déborde)
        const t = intType(ctx, typeOf(ctx, e.e), "négation");
        return checked(ctx, "-", intLit("0", t, T.rustType(t)), emit(ctx, e.e), t);
      }
      throw new Untranslatable(`opérateur ${e.op} : pas encore écrit`);
    }
    case "cast": {
      const from = typeOf(ctx, e.e);
      if (!isInt(from) || !isInt(e.to)) throw new Untranslatable(`conversion de ${typeName(from)} vers ${typeName(e.to)} : pas encore écrite`);
      T.rustType(from);
      return `((${emit(ctx, e.e)}) as ${T.rustType(e.to)})`;
    }
    case "cond": {
      const t = typeOf(ctx, e);
      T.rustType(t);
      return `(if ${boolean(ctx, e.c, "condition")} { ${conv(ctx, e.t, t)} } else { ${conv(ctx, e.f, t)} })`;
    }
    case "call": {
      if ((e.fn === "min" || e.fn === "max") && e.args.length === 2) {
        const c = common(ctx, e.args[0]!, e.args[1]!, e.fn);
        return `core::cmp::${e.fn}(${conv(ctx, e.args[0]!, c)}, ${conv(ctx, e.args[1]!, c)})`;
      }
      throw new Untranslatable(`fonction ${e.fn} : pas encore écrite`);
    }
    case "xcall":
      throw new Untranslatable("appel à un autre programme : pas encore écrit");
    case "signed":
      throw new Untranslatable("cosignataires : pas encore écrits");
    case "icall":
      throw new Untranslatable("sous-programme : pas encore écrit");
    case "value":
      throw new Untranslatable("montant natif joint : pas encore écrit");
    case "now":
      throw new Untranslatable("heure du bloc : pas encore écrite");
    case "record":
    case "exists":
      throw new Untranslatable("enregistrement : pas encore écrit");
    case "opaque":
      throw new Untranslatable(e.reason ?? "élément opaque");
    default:
      throw new Untranslatable(`${e.k} : pas encore écrit`);
  }
}

/** Toutes les issues du bloc sont-elles un `return` ou un `revert` ? */
export function terminates(body: Stmt[]): boolean {
  const last = body.filter((s) => s.k !== "note").at(-1);
  if (!last) return false;
  if (last.k === "return" || last.k === "revert") return true;
  if (last.k === "if") return terminates(last.then) && terminates(last.else ?? []);
  return false;
}

function block(ctx: BodyCtx, body: Stmt[]): string[] {
  ctx.scopes.push(new Map());
  try {
    const out: string[] = [];
    for (const s of body) {
      out.push(...stmt(ctx, s));
      // rien après un retour ou un échec : le code mort ne compilerait pas toujours pareil
      if (s.k === "return" || s.k === "revert") break;
    }
    return out;
  } finally {
    ctx.scopes.pop();
  }
}

const indent = (lines: string[]): string[] => lines.map((l) => `    ${l}`);

function stmt(ctx: BodyCtx, s: Stmt): string[] {
  const T = ctx.target;
  switch (s.k) {
    case "let": {
      const t = s.type ?? typeOf(ctx, s.init);
      const rust = T.rustType(t);
      const value = conv(ctx, s.init, t);
      const n = claim(ctx.taken, s.name);
      ctx.scopes.at(-1)!.set(s.name, { rust: n, type: t });
      return [`let mut ${n}: ${rust} = ${value};`];
    }
    case "assign": {
      let t: Type;
      if (s.target.k === "var") t = lookup(ctx, s.target.name).type;
      else if (s.target.k === "stateVal") {
        const st = T.state(s.target.state);
        if (st.layout !== "value") throw new Untranslatable(`état ${s.target.state} : pas une variable`);
        t = st.value;
      } else if (s.target.k === "mapGet") {
        const st = T.state(s.target.state);
        if (st.layout !== "map" || !st.key) throw new Untranslatable(`état ${s.target.state} : pas une table`);
        t = st.value;
      } else throw new Untranslatable(`affectation à ${s.target.k} : pas encore écrite`);
      let value: string;
      const pre: string[] = [];
      if (s.op) {
        // la machine évalue la valeur, puis la cible, et calcule `cible op valeur` dans le type de la CIBLE ;
        // hors bornes → l'erreur de `checked` si elle est donnée, sinon ArithmeticOverflow
        const it = intType(ctx, t, `affectation ${s.op}=`);
        const rhs = claim(ctx.taken, "rhs");
        pre.push(`let ${rhs}: ${T.rustType(it)} = ${conv(ctx, s.value, it)};`);
        value = checked(ctx, s.op, emit(ctx, s.target), rhs, it, s.checked?.error ?? "ArithmeticOverflow");
      } else value = conv(ctx, s.value, t);
      if (s.target.k === "var") return [...pre, `${lookup(ctx, s.target.name).rust} = ${value};`];
      if (s.target.k === "stateVal") {
        const n = claim(ctx.taken, "next");
        return [...pre, `let ${n}: ${T.rustType(t)} = ${value};`, ...T.writeValue(s.target.state, n)];
      }
      const st = T.state(s.target.state);
      const k = claim(ctx.taken, "k");
      const v = claim(ctx.taken, "v");
      // la valeur d'abord, puis la clé : l'ordre de la machine
      return [...pre, `let ${v}: ${T.rustType(t)} = ${value};`, `let ${k}: ${T.rustType(st.key!)} = ${conv(ctx, (s.target as Extract<Expr, { k: "mapGet" }>).key, st.key!)};`, ...T.writeMap(s.target.state, k, v)];
    }
    case "require":
      return [`if !(${boolean(ctx, s.cond, "condition de require")}) { ${T.fail(s.error)} }`];
    case "revert":
      return [`${T.fail(s.error)};`];
    case "if": {
      const cond = boolean(ctx, s.cond, "condition de if");
      const lines = [`if ${cond} {`, ...indent(block(ctx, s.then))];
      if (s.else?.length) lines.push("} else {", ...indent(block(ctx, s.else)));
      lines.push("}");
      return lines;
    }
    case "while": {
      const turns = claim(ctx.taken, "turns");
      const cond = boolean(ctx, s.cond, "condition de while");
      return [`let mut ${turns}: u32 = 0;`, `while ${cond} {`, `    ${turns} += 1;`, `    if ${turns} > ${MAX_LOOP_TURNS} { ${T.fail("OutOfGas")} }`, ...indent(block(ctx, s.body)), "}"];
    }
    case "return": {
      if (!s.value) {
        if (ctx.returns) throw new Untranslatable("return sans valeur dans un point d'entrée qui en renvoie une");
        return T.ret(undefined, undefined);
      }
      if (!ctx.returns) throw new Untranslatable("return avec une valeur dans un point d'entrée sans type de retour");
      return T.ret(conv(ctx, s.value, ctx.returns), ctx.returns);
    }
    case "note":
      return [`// ${ascii(s.text)}`];
    case "opaque":
      throw new Untranslatable(s.reason ?? "élément opaque");
    case "transfer":
      throw new Untranslatable("transfert : pas encore écrit");
    case "create":
    case "delete":
      throw new Untranslatable("enregistrement : pas encore écrit");
    case "emit":
      throw new Untranslatable("événement : pas encore écrit");
    case "icall":
      throw new Untranslatable("sous-programme : pas encore écrit");
  }
}

/** Le corps écrit-il l'état ? (une vue qui écrit n'est pas une lecture seule) */
export function writesState(ep: Entrypoint): boolean {
  let w = false;
  const visit = (b: Stmt[]) => {
    for (const s of b) {
      if (s.k === "assign" && s.target.k !== "var") w = true;
      if (s.k === "create" || s.k === "delete" || s.k === "transfer") w = true;
      if (s.k === "if") {
        visit(s.then);
        visit(s.else ?? []);
      }
      if (s.k === "while") visit(s.body);
    }
  };
  visit(ep.body);
  return w;
}

/**
 * Corps Rust d'un point d'entrée. `params` : nom pivot → nom Rust déjà déclaré par l'appelant.
 * Lève `Untranslatable` : le point d'entrée entier est alors bloqué.
 */
export function rustBody(m: PivotModule, target: RustTarget, constName: Map<string, string>, ep: Entrypoint, params: Map<string, string>, taken: Set<string>): string[] {
  if (ep.returns) {
    target.rustType(ep.returns);
    if (!terminates(ep.body)) throw new Untranslatable("un chemin du corps finit sans valeur de retour");
  }
  const scope = new Map<string, Var>();
  for (const p of ep.params) scope.set(p.name, { rust: params.get(p.name)!, type: p.type });
  const ctx: BodyCtx = { m, target, constName, taken, scopes: [scope], ...(ep.returns ? { returns: ep.returns } : {}) };
  return block(ctx, ep.body);
}

/** Constantes littérales, écrites dans leur type. Les autres sont notées et ne sont pas écrites. */
export function rustConsts(m: PivotModule, target: RustTarget, taken: Set<string>, notes: string[]): { constName: Map<string, string>; lines: string[] } {
  const constName = new Map<string, string>();
  const lines: string[] = [];
  for (const c of m.consts) {
    try {
      if (c.value.k !== "lit") throw new Untranslatable("constante non littérale");
      const rust = target.rustType(c.type);
      let value: string;
      if (c.type.k === "bool") {
        if (c.value.value !== "true" && c.value.value !== "false") throw new Untranslatable("booléen illisible");
        value = c.value.value;
      } else if (isInt(c.type) && isInt(c.value.type)) value = intLit(c.value.value, c.type, rust);
      else throw new Untranslatable(`constante ${typeName(c.type)} : pas encore écrite`);
      const name = claim(taken, ident(c.name).toUpperCase());
      constName.set(c.name, name);
      lines.push(`const ${name}: ${rust} = ${value};`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      notes.push(`constante ${c.name} : ${e.message}`);
    }
  }
  return { constName, lines };
}

/** Première raison opaque d'un point d'entrée (ce que le lecteur n'a pas lu). */
export function firstOpaque(ep: Entrypoint): string | undefined {
  let reason: string | undefined;
  const see = (o: { lang: string; text: string; reason?: string }): void => {
    reason = reason ?? o.reason ?? `[${o.lang}] ${one(o.text).slice(0, 70)}`;
  };
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") see(s);
    for (const e of stmtExprs(s)) walkExpr(e, (x) => {
      if (x.k === "opaque") see(x);
    });
  });
  return reason;
}
