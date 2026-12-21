// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Cairo (contrat Starknet). PETIT générateur : peu de constructions, tout le
// reste est bloqué avec sa raison. Ce qui est écrit suit la machine de référence (src/vm.ts).
//
// Ce qui est écrit :
// - état : une variable ou une Map à clé simple (u8…u256, bool, ContractAddress). Une Map jamais
//   écrite rend la valeur nulle, comme le pivot ;
// - entiers NON SIGNÉS de 8, 16, 32, 64, 128 ou 256 bits. Chaque +, -, *, /, % passe par une
//   fonction `pv_…_uN` qui échoue avec 'ArithmeticOverflow' ou 'DivisionByZero' : la largeur est
//   celle que la machine de référence donne à l'opération (`typeOfExpr`, src/gen-typing.ts). Un
//   opérande plus étroit est élargi ; un littéral prend le type de l'autre opérande. Ce qui ne
//   tombe pas juste (littéral hors bornes, valeur plus large que sa destination, entier signé)
//   bloque le point d'entrée ;
// - `require` / `revert` : panique avec le NOM de l'erreur pivot en chaîne courte (31 octets
//   ASCII au plus) ; sinon un code `E<n>`, listé dans PORTING_NOTES.md et dans `errors` ;
// - `caller` → get_caller_address, `self` → get_contract_address, if / while / return, && et ||
//   (Cairo, comme le pivot, n'évalue pas le second opérande pour rien) ;
// - une « vue » du pivot qui écrit l'état est écrite avec `ref self` : ce n'est plus une vue Starknet.
//
// Ce qui est bloqué (le point d'entrée garde sa signature quand ses types s'écrivent, et panique
// avec 'NotPorted') : enregistrements, événements, transferts, jetons, montant joint (un appel
// Starknet n'en porte pas : `NotPayable` n'a donc pas lieu d'être), heure, appels externes,
// sous-programmes, cosignataires, entiers signés, conversions, puissance, opérations sur les bits,
// textes, octets, listes, structs.
//
// Preuve : `scarb build` (test/gen-cairo.test.ts, PIVOT_STARKNET=1 ou PIVOT_SCARB=1) et rejeu
// d'un scénario contre la machine de référence dans `scarb cairo-test` (src/run-cairo-gen.ts).
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "./ir.ts";
import { bounds, isInt, typeOfExpr, type Locals } from "./gen-typing.ts";

export interface CairoProject {
  files: Record<string, string>;
  moduleName: string;
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
  /** chaîne courte d'une panique → nom de l'erreur pivot */
  errors: Record<string, string>;
  /** nom pivot → nom Cairo, pour l'état et les points d'entrée */
  names: { state: Record<string, string>; entry: Record<string, string> };
}

const RESERVED = new Set(["as", "break", "const", "continue", "else", "enum", "extern", "false", "fn", "hint", "if", "impl", "implicits", "let", "loop", "match", "mod", "mut", "nopanic", "of", "pub", "ref", "return", "self", "struct", "super", "trait", "true", "type", "use", "while", "and", "or", "not", "assert", "crate", "storage", "contract", "for", "in", "macro", "Self", "do", "dyn", "static", "typeof", "unsafe", "where", "with", "yield", "virt", "final", "override", "priv", "try", "abstract", "become", "box"]);
const ARITH: Record<string, string> = { "+": "add", "-": "sub", "*": "mul", "/": "div", "%": "rem" };
const CMP = new Set(["==", "!=", "<", "<=", ">", ">="]);
const WIDTHS = [8, 16, 32, 64, 128, 256];
/** Erreurs que la machine de référence lève d'elle-même. */
const BUILTIN = ["ArithmeticOverflow", "DivisionByZero", "NotPorted"];

class Untranslatable extends Error {}

function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}
function ascii(s: string): string {
  return one(s).normalize("NFD").replace(/\p{M}/gu, "").replace(/[^\x00-\x7F]/g, "-");
}
function ident(s: string): string {
  const x = s.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "") || "f";
  const name = /^[0-9]/.test(x) || x.startsWith("pv_") ? `f_${x}` : x;
  return RESERVED.has(name) ? `${name}_` : name;
}
function pascal(s: string): string {
  const x = ident(s);
  return x.slice(0, 1).toUpperCase() + x.slice(1);
}
function claim(taken: Set<string>, preferred: string): string {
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
function show(t: Type | undefined): string {
  if (!t) return "type inconnu";
  return t.k === "uint" || t.k === "int" ? `${t.k}${t.bits}` : t.k;
}
function ctype(t: Type | undefined): string {
  if (!t) throw new Untranslatable("type inconnu : rien ne le donne dans le module pivot");
  if (t.k === "uint") {
    if (!WIDTHS.includes(t.bits)) throw new Untranslatable(`uint${t.bits} : Cairo n'a pas cette largeur`);
    return `u${t.bits}`;
  }
  if (t.k === "int") throw new Untranslatable(`entier signé (${show(t)}) : pas encore écrit en Cairo`);
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "ContractAddress";
  throw new Untranslatable(`type ${t.k} : pas encore écrit en Cairo`);
}
/** Dit à quoi tient un refus (« paramètre x : type bytes32… »). */
function named<T>(what: string, f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof Untranslatable) throw new Untranslatable(`${what} : ${e.message}`);
    throw e;
  }
}
function primitive(t: Type): boolean {
  try {
    ctype(t);
    return true;
  } catch (e) {
    if (e instanceof Untranslatable) return false;
    throw e;
  }
}

interface Field {
  name: string;
  layout: "value" | "map";
  key?: Type;
  type: Type;
}

function fieldsOf(m: PivotModule): { fields: Map<string, Field>; notes: string[] } {
  const fields = new Map<string, Field>();
  const notes: string[] = [];
  const taken = new Set<string>();
  for (const s of m.state) {
    try {
      if (s.layout === "records") throw new Untranslatable("enregistrement : le stockage Starknet n'a pas d'existence, pas encore écrit");
      if (s.layout === "map") {
        if (!s.key || !primitive(s.key) || !primitive(s.value)) throw new Untranslatable(`map ${show(s.key)} → ${show(s.value)} : clé ou valeur pas encore écrite en Cairo`);
        fields.set(s.name, { name: claim(taken, s.name), layout: "map", key: s.key, type: s.value });
      } else {
        if (!primitive(s.value)) throw new Untranslatable(`variable de type ${show(s.value)} : pas encore écrite en Cairo`);
        fields.set(s.name, { name: claim(taken, s.name), layout: "value", type: s.value });
      }
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      notes.push(`état ${s.name} : ${e.message}`);
    }
  }
  return { fields, notes };
}

function firstOpaque(ep: Entrypoint): string | undefined {
  let reason: string | undefined;
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") reason = reason ?? s.reason ?? "élément opaque";
    for (const e of stmtExprs(s)) walkExpr(e, (x) => {
      if (x.k === "opaque") reason = reason ?? x.reason ?? "élément opaque";
    });
  });
  return reason;
}

interface Var {
  name: string;
  type: Type | undefined;
}
interface Gen {
  m: PivotModule;
  fields: Map<string, Field>;
  notes: Map<string, string>;
  constName: Map<string, string>;
  /** chaîne courte → nom pivot */
  errors: Map<string, string>;
  errorOf: Map<string, string>;
  helpers: Set<string>;
  flags: { caller: boolean; self: boolean; address: boolean };
}
interface Ctx {
  g: Gen;
  ep: Entrypoint;
  vars: Map<string, Var>;
  taken: Set<string>;
  mut: Set<string>;
}

/** Chaîne courte Cairo d'une erreur pivot : son nom s'il tient, sinon un code stable `E<n>`. */
function errFelt(g: Gen, name: string): string {
  const known = g.errorOf.get(name);
  if (known) return known;
  let short = /^[A-Za-z0-9_ .:-]{1,31}$/.test(name) && !/^E[0-9]+$/.test(name) ? name : "";
  if (!short || g.errors.has(short)) {
    let i = 1;
    while (g.errors.has(`E${i}`)) i++;
    short = `E${i}`;
  }
  g.errors.set(short, name);
  g.errorOf.set(name, short);
  return short;
}

const localsOf = (ctx: Ctx): Locals => new Map([...ctx.vars].map(([k, v]) => [k, v.type]));
const typeOf = (ctx: Ctx, e: Expr): Type | undefined => typeOfExpr(ctx.g.m, localsOf(ctx), e);
const same = (a: Type, b: Type): boolean => a.k === b.k && (!isInt(a) || (isInt(b) && a.bits === b.bits));

function uintLit(value: string, t: Type): string {
  if (t.k !== "uint") throw new Untranslatable(`littéral entier là où il faut ${show(t)}`);
  ctype(t);
  let v: bigint;
  try {
    v = BigInt(value);
  } catch {
    throw new Untranslatable(`littéral ${value} : pas un entier`);
  }
  const [lo, hi] = bounds(t);
  if (v < lo || v > hi) throw new Untranslatable(`littéral ${value} hors des bornes de ${show(t)} : Cairo le refuse, le pivot le calcule`);
  return `${v}_u${t.bits}`;
}

/** Écrit `e` au type `want` : littéral typé, élargissement sans perte, ou refus. */
function as(ctx: Ctx, e: Expr, want: Type | undefined): string {
  if (!want) throw new Untranslatable("type inconnu : rien ne le donne dans le module pivot");
  ctype(want);
  if (e.k === "lit" && (e.type.k === "uint" || e.type.k === "int")) return uintLit(e.value, want);
  const t = typeOf(ctx, e);
  if (!t) throw new Untranslatable("type d'une expression inconnu");
  const code = expr(ctx, e);
  if (same(t, want)) return code;
  if (t.k === "uint" && want.k === "uint" && t.bits < want.bits) return `core::traits::Into::<${ctype(t)}, ${ctype(want)}>::into(${code})`;
  throw new Untranslatable(`valeur ${show(t)} là où il faut ${show(want)} : le pivot la range telle quelle, Cairo non`);
}

/** Type commun de deux opérandes, selon la règle de la machine de référence. */
function common(ctx: Ctx, l: Expr, r: Expr): Type | undefined {
  return typeOf(ctx, { k: "bin", op: "+", l, r });
}

function expr(ctx: Ctx, e: Expr): string {
  const g = ctx.g;
  switch (e.k) {
    case "lit":
      if (e.type.k === "bool") return e.value === "true" ? "true" : "false";
      if (e.type.k === "uint") return uintLit(e.value, e.type);
      throw new Untranslatable(`littéral ${show(e.type)} : pas encore écrit en Cairo`);
    case "var": {
      const v = ctx.vars.get(e.name);
      if (!v) throw new Untranslatable(`variable ${e.name} inconnue`);
      return v.name;
    }
    case "const": {
      const n = g.constName.get(e.name);
      if (!n) throw new Untranslatable(`constante ${e.name} : ${g.notes.get(e.name) ?? "non écrite"}`);
      return n;
    }
    case "caller":
      g.flags.caller = true;
      return "get_caller_address()";
    case "self":
      g.flags.self = true;
      return "get_contract_address()";
    case "stateVal": {
      const f = g.fields.get(e.state);
      if (!f || f.layout !== "value") throw new Untranslatable(`état ${e.state} : ${g.notes.get(e.state) ?? "pas une variable"}`);
      return `self.${f.name}.read()`;
    }
    case "mapGet": {
      const f = g.fields.get(e.state);
      if (!f || f.layout !== "map") throw new Untranslatable(`état ${e.state} : ${g.notes.get(e.state) ?? "pas une map"}`);
      return `self.${f.name}.read(${as(ctx, e.key, f.key)})`;
    }
    case "bin": {
      if (e.op === "&&" || e.op === "||") {
        if (typeOf(ctx, e.l)?.k !== "bool" || typeOf(ctx, e.r)?.k !== "bool") throw new Untranslatable(`${e.op} sur autre chose que des booléens`);
        return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
      }
      if (CMP.has(e.op)) {
        const t = common(ctx, e.l, e.r);
        if (!t) throw new Untranslatable("comparaison : type des opérandes inconnu");
        if (!isInt(t)) {
          if (e.op !== "==" && e.op !== "!=") throw new Untranslatable(`${e.op} sur ${show(t)}`);
          const [lt, rt] = [typeOf(ctx, e.l), typeOf(ctx, e.r)];
          if (!lt || !rt || !same(lt, rt)) throw new Untranslatable(`comparaison ${show(lt)} ${e.op} ${show(rt)}`);
          ctype(lt);
          return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
        }
        return `(${as(ctx, e.l, t)} ${e.op} ${as(ctx, e.r, t)})`;
      }
      const fn = ARITH[e.op];
      if (!fn) throw new Untranslatable(`opérateur ${e.op} : pas encore écrit en Cairo`);
      const t = typeOf(ctx, e);
      if (!t) throw new Untranslatable(`opérateur ${e.op} : type des opérandes inconnu`);
      return arith(ctx, e.op, as(ctx, e.l, t), as(ctx, e.r, t), t, "ArithmeticOverflow");
    }
    case "un":
      if (e.op === "!") {
        if (typeOf(ctx, e.e)?.k !== "bool") throw new Untranslatable("! sur autre chose qu'un booléen");
        return `!(${expr(ctx, e.e)})`;
      }
      if (e.op === "-") throw new Untranslatable("négation : pas d'entier signé dans ce générateur");
      throw new Untranslatable(`opérateur ${e.op} : pas encore écrit en Cairo`);
    case "cond": {
      if (typeOf(ctx, e.c)?.k !== "bool") throw new Untranslatable("condition qui n'est pas un booléen");
      const t = typeOf(ctx, e);
      return `(if ${expr(ctx, e.c)} { ${as(ctx, e.t, t)} } else { ${as(ctx, e.f, t)} })`;
    }
    case "cast":
      throw new Untranslatable("conversion d'entier (repli en complément à deux) : pas encore écrite en Cairo");
    case "call":
      throw new Untranslatable(`fonction ${e.fn} : pas encore écrite en Cairo`);
    case "xcall":
      throw new Untranslatable("appel à un autre contrat : pas encore écrit en Cairo");
    case "signed":
      throw new Untranslatable("cosignataires : pas encore écrit en Cairo");
    case "icall":
      throw new Untranslatable("sous-programme : pas encore écrit en Cairo");
    case "value":
      throw new Untranslatable("montant natif joint : un appel Starknet n'en porte pas");
    case "now":
      throw new Untranslatable("heure du bloc : pas encore écrite en Cairo");
    case "record":
    case "exists":
      throw new Untranslatable("enregistrement : le stockage Starknet n'a pas d'existence, pas encore écrit");
    default:
      throw new Untranslatable(`${e.k} : pas encore écrit en Cairo`);
  }
}

/** Une opération bornée à la largeur `t` ; `error` : l'erreur pivot si le résultat sort des bornes. */
function arith(ctx: Ctx, op: string, l: string, r: string, t: Type, error: string): string {
  if (t.k !== "uint") throw new Untranslatable(`opérateur ${op} sur ${show(t)} : seulement les entiers non signés`);
  const ty = ctype(t);
  const fn = `pv_${ARITH[op]}_${ty}`;
  ctx.g.helpers.add(`${ARITH[op]}:${ty}`);
  return op === "/" || op === "%" ? `${fn}(${l}, ${r})` : `${fn}(${l}, ${r}, '${errFelt(ctx.g, error)}')`;
}

function helperText(key: string): string[] {
  const [op, ty] = key.split(":") as [string, string];
  if (op === "div" || op === "rem")
    return [`fn pv_${op}_${ty}(a: ${ty}, b: ${ty}) -> ${ty} {`, `    assert(b != 0, 'DivisionByZero');`, `    a ${op === "div" ? "/" : "%"} b`, "}"];
  return [
    `fn pv_${op}_${ty}(a: ${ty}, b: ${ty}, err: felt252) -> ${ty} {`,
    `    match core::num::traits::Checked${op.slice(0, 1).toUpperCase()}${op.slice(1)}::checked_${op}(a, b) {`,
    "        Option::Some(v) => v,",
    "        Option::None => core::panic_with_felt252(err),",
    "    }",
    "}",
  ];
}

function assigned(stmts: Stmt[], out: Set<string>): void {
  walkStmts(stmts, (s) => {
    if (s.k === "assign" && s.target.k === "var") out.add(s.target.name);
  });
}

/** Toutes les issues de cette suite d'instructions rendent-elles la main (return ou revert) ? */
function terminates(body: Stmt[]): boolean {
  for (const s of body) {
    if (s.k === "return" || s.k === "revert") return true;
    if (s.k === "if" && s.else && terminates(s.then) && terminates(s.else)) return true;
  }
  return false;
}

function writesState(ep: Entrypoint): boolean {
  let w = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "assign" && (s.target.k === "stateVal" || s.target.k === "mapGet")) w = true;
  });
  return w;
}

/** Un bloc a sa propre portée : un `let` du bloc n'existe plus après lui. */
function block(ctx: Ctx, body: Stmt[]): string[] {
  const saved = ctx.vars;
  ctx.vars = new Map(saved);
  try {
    const out: string[] = [];
    for (const s of body) out.push(...stmt(ctx, s));
    return out;
  } finally {
    ctx.vars = saved;
  }
}

function stmt(ctx: Ctx, s: Stmt): string[] {
  const g = ctx.g;
  switch (s.k) {
    case "let": {
      const t = s.type ?? typeOf(ctx, s.init);
      const ty = ctype(t);
      const code = as(ctx, s.init, t);
      const n = claim(ctx.taken, s.name);
      ctx.vars.set(s.name, { name: n, type: t });
      return [`let ${ctx.mut.has(s.name) ? "mut " : ""}${n}: ${ty} = ${code};`];
    }
    case "assign": {
      let read: string;
      let write: (v: string) => string;
      let t: Type | undefined;
      if (s.target.k === "var") {
        const v = ctx.vars.get(s.target.name);
        if (!v) throw new Untranslatable(`variable ${s.target.name} inconnue`);
        [read, t, write] = [v.name, v.type, (x) => `${v.name} = ${x};`];
      } else if (s.target.k === "stateVal") {
        const f = g.fields.get(s.target.state);
        if (!f || f.layout !== "value") throw new Untranslatable(`état ${s.target.state} : ${g.notes.get(s.target.state) ?? "pas une variable"}`);
        [read, t, write] = [`self.${f.name}.read()`, f.type, (x) => `self.${f.name}.write(${x});`];
      } else if (s.target.k === "mapGet") {
        const f = g.fields.get(s.target.state);
        if (!f || f.layout !== "map") throw new Untranslatable(`état ${s.target.state} : ${g.notes.get(s.target.state) ?? "pas une map"}`);
        const key = as(ctx, s.target.key, f.key);
        [read, t, write] = [`self.${f.name}.read(${key})`, f.type, (x) => `self.${f.name}.write(${key}, ${x});`];
      } else throw new Untranslatable(`affectation à ${s.target.k} : pas encore écrite en Cairo`);
      if (!t) throw new Untranslatable("affectation : type de la destination inconnu");
      const value = as(ctx, s.value, t);
      // affectation composée : bornée au type de la DESTINATION, avec l'erreur du pivot si elle est nommée
      return [write(s.op ? arith(ctx, s.op, read, value, t, s.checked?.error ?? "ArithmeticOverflow") : value)];
    }
    case "require":
      if (typeOf(ctx, s.cond)?.k !== "bool") throw new Untranslatable("require sur autre chose qu'un booléen");
      return [`assert(${expr(ctx, s.cond)}, '${errFelt(g, s.error)}');`];
    case "revert":
      return [`core::panic_with_felt252('${errFelt(g, s.error)}');`];
    case "if": {
      if (typeOf(ctx, s.cond)?.k !== "bool") throw new Untranslatable("condition qui n'est pas un booléen");
      const lines = [`if ${expr(ctx, s.cond)} {`, ...block(ctx, s.then).map((l) => `    ${l}`)];
      if (s.else?.length) lines.push("} else {", ...block(ctx, s.else).map((l) => `    ${l}`));
      lines.push("}");
      return lines;
    }
    case "while": {
      if (typeOf(ctx, s.cond)?.k !== "bool") throw new Untranslatable("condition qui n'est pas un booléen");
      return [`while ${expr(ctx, s.cond)} {`, ...block(ctx, s.body).map((l) => `    ${l}`), "}"];
    }
    case "return":
      if (s.value && !ctx.ep.returns) throw new Untranslatable("valeur renvoyée par un point d'entrée sans type de retour");
      if (!s.value && ctx.ep.returns) throw new Untranslatable("retour sans valeur dans un point d'entrée qui en renvoie une");
      return [s.value ? `return ${as(ctx, s.value, ctx.ep.returns)};` : "return;"];
    case "note":
      return [`// ${ascii(s.text)}`];
    case "opaque":
      throw new Untranslatable(s.reason ?? "élément opaque");
    case "transfer":
      throw new Untranslatable("transfert : pas encore écrit en Cairo");
    case "create":
    case "delete":
      throw new Untranslatable("enregistrement : le stockage Starknet n'a pas d'existence, pas encore écrit");
    case "emit":
      throw new Untranslatable("événement : pas encore écrit en Cairo");
    case "icall":
      throw new Untranslatable("sous-programme : pas encore écrit en Cairo");
  }
}

export function generateCairo(m: PivotModule): CairoProject {
  const moduleName = ident(m.name);
  const { fields, notes } = fieldsOf(m);
  const whyNot = new Map<string, string>();
  for (const n of notes) {
    const hit = /^état (.*?) : (.*)$/.exec(n);
    if (hit) whyNot.set(hit[1]!, hit[2]!);
  }
  const taken = new Set<string>([moduleName]);
  const g: Gen = { m, fields, notes: whyNot, constName: new Map(), errors: new Map(), errorOf: new Map(), helpers: new Set(), flags: { caller: false, self: false, address: false } };
  for (const b of BUILTIN) errFelt(g, b);
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const entryNames: Record<string, string> = {};
  const trait: string[] = [];
  const impl: string[] = [];
  const flags = { value: false, map: false };
  for (const f of fields.values()) {
    if (f.layout === "map") flags.map = true;
    else flags.value = true;
    if (f.type.k === "address" || f.key?.k === "address") g.flags.address = true;
  }

  const constLines: string[] = [];
  for (const c of m.consts) {
    try {
      if (c.value.k !== "lit") throw new Untranslatable("constante non littérale");
      const ty = ctype(c.type);
      const value = c.type.k === "bool" ? (c.value.value === "true" ? "true" : "false") : c.type.k === "uint" ? uintLit(c.value.value, c.type) : undefined;
      if (value === undefined) throw new Untranslatable(`constante de type ${show(c.type)} : pas encore écrite en Cairo`);
      const name = claim(taken, ident(c.name).toUpperCase());
      g.constName.set(c.name, name);
      constLines.push(`const ${name}: ${ty} = ${value};`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      notes.push(`constante ${c.name} : ${e.message}`);
      whyNot.set(c.name, e.message);
    }
  }

  const traitName = `I${pascal(moduleName)}`;
  for (const ep of m.entrypoints) {
    const fn = claim(taken, ep.name);
    entryNames[ep.name] = fn;
    const blocked = (why: string) => {
      blockedNames.push(ep.name);
      reasons[ep.name] = [one(why)];
      // la signature est gardée quand tous ses types s'écrivent ; sinon le point d'entrée n'a plus de paramètre
      let args = "";
      let ret = "";
      try {
        const names = new Set<string>(["self"]);
        args = ep.params.map((p) => `, ${claim(names, p.name)}: ${ctype(p.type)}`).join("");
        ret = ep.returns ? ` -> ${ctype(ep.returns)}` : "";
        for (const t of [...ep.params.map((p) => p.type), ...(ep.returns ? [ep.returns] : [])]) if (t.k === "address") g.flags.address = true;
      } catch (e) {
        if (!(e instanceof Untranslatable)) throw e;
        args = "";
        ret = "";
      }
      trait.push(`    fn ${fn}(ref self: T${args})${ret};`);
      impl.push(`        fn ${fn}(ref self: ContractState${args})${ret} {`);
      impl.push(`            // TODO(port): ${ascii(why)}`);
      impl.push(`            core::panic_with_felt252('${errFelt(g, "NotPorted")}')`);
      impl.push("        }");
    };
    if (countOpaque(ep) > 0) {
      blocked(firstOpaque(ep) ?? "élément opaque");
      continue;
    }
    if (ep.payable) {
      blocked("montant natif joint : un appel Starknet n'en porte pas, pas encore écrit en Cairo");
      continue;
    }
    // un point d'entrée abandonné en cours de route ne doit rien laisser derrière lui
    const before = { helpers: new Set(g.helpers), errors: new Map(g.errors), errorOf: new Map(g.errorOf), flags: { ...g.flags } };
    try {
      const localTaken = new Set<string>([...taken, "self"]);
      const mut = new Set<string>();
      assigned(ep.body, mut);
      const ctx: Ctx = { g, ep, vars: new Map(), taken: localTaken, mut };
      const sig: string[] = [];
      const head: string[] = [];
      for (const p of ep.params) {
        const ty = named(`paramètre ${p.name}`, () => ctype(p.type));
        if (p.type.k === "address") g.flags.address = true;
        const n = claim(localTaken, p.name);
        ctx.vars.set(p.name, { name: n, type: p.type });
        sig.push(`${n}: ${ty}`);
        // un paramètre Cairo ne se réaffecte pas : on le reprend dans une variable
        if (mut.has(p.name)) head.push(`let mut ${n} = ${n};`);
      }
      const ret = ep.returns ? ` -> ${named("valeur renvoyée", () => ctype(ep.returns))}` : "";
      if (ep.returns?.k === "address") g.flags.address = true;
      if (ep.returns && !terminates(ep.body)) throw new Untranslatable("chemin sans valeur de retour : le pivot ne renvoie rien, Cairo exige une valeur");
      const body = [...head, ...block(ctx, ep.body)];
      const args = sig.length ? `, ${sig.join(", ")}` : "";
      const view = ep.view && !writesState(ep);
      trait.push(`    fn ${fn}(${view ? "self: @T" : "ref self: T"}${args})${ret};`);
      if (ep.view && !view) impl.push("        // vue du pivot qui écrit l'état : ce n'est pas une vue Starknet");
      impl.push(`        fn ${fn}(${view ? "self: @ContractState" : "ref self: ContractState"}${args})${ret} {`);
      for (const l of body) impl.push(`            ${l}`);
      impl.push("        }");
      translatedNames.push(ep.name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      g.helpers = before.helpers;
      g.errors = before.errors;
      g.errorOf = before.errorOf;
      g.flags = before.flags;
      blocked(e.message);
    }
  }

  const uses: string[] = [];
  const storageUses = [...(flags.value ? ["StoragePointerReadAccess", "StoragePointerWriteAccess"] : []), ...(flags.map ? ["Map", "StorageMapReadAccess", "StorageMapWriteAccess"] : [])];
  if (storageUses.length) uses.push(`    use starknet::storage::{${storageUses.join(", ")}};`);
  const stark = [...(g.flags.address ? ["ContractAddress"] : []), ...(g.flags.caller ? ["get_caller_address"] : []), ...(g.flags.self ? ["get_contract_address"] : [])];
  if (stark.length) uses.push(`    use starknet::{${stark.join(", ")}};`);

  const storage = [...fields.values()].map((f) => `        ${f.name}: ${f.layout === "map" ? `Map<${ctype(f.key!)}, ${ctype(f.type)}>` : ctype(f.type)},`);
  const coded = [...g.errors].filter(([short, name]) => short !== name);
  const lines: string[] = [];
  lines.push(`// ${moduleName} — porté vers Starknet (Cairo) depuis ${ascii(m.source.chain)}${m.source.framework ? ` / ${ascii(m.source.framework)}` : ""}.`);
  lines.push(`// Généré depuis le format pivot ${m.pivot}. Licence d'origine : ${ascii(m.source.license ?? "inconnue")}.`);
  lines.push("// NON AUDITÉ. Un point d'entrée qui n'a pas pu être écrit panique avec 'NotPorted', et la raison est au-dessus de la panique.");
  lines.push("// Une erreur du pivot est une panique dont la chaîne courte est le nom de l'erreur.");
  for (const [short, name] of coded) lines.push(`// Erreur '${short}' : ${ascii(name)}`);
  lines.push("");
  if (g.flags.address) lines.push("use starknet::ContractAddress;", "");
  lines.push("#[starknet::interface]");
  lines.push(`pub trait ${traitName}<T> {`);
  lines.push(...(trait.length ? trait : ["    fn rien(self: @T);"]));
  lines.push("}");
  lines.push("");
  lines.push("#[starknet::contract]");
  lines.push(`pub mod ${moduleName} {`);
  for (const u of uses) lines.push(u);
  if (uses.length) lines.push("");
  for (const c of constLines) lines.push(`    ${c}`);
  if (constLines.length) lines.push("");
  lines.push("    #[storage]");
  lines.push("    struct Storage {");
  lines.push(...storage);
  lines.push("    }");
  lines.push("");
  for (const h of [...g.helpers].sort()) lines.push(...helperText(h).map((l) => `    ${l}`), "");
  lines.push("    #[abi(embed_v0)]");
  lines.push(`    impl ${pascal(moduleName)}Impl of super::${traitName}<ContractState> {`);
  if (!impl.length) lines.push("        fn rien(self: @ContractState) {}");
  else lines.push(...impl);
  lines.push("    }");
  lines.push("}");
  for (const n of notes) lines.push(`// ${ascii(n)}`);
  const src = `${lines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`;
  const toml = `[package]
name = "${moduleName}"
version = "0.1.0"
edition = "2024_07"

[dependencies]
starknet = "2.22.0"

[[target.starknet-contract]]
sierra = true
`;
  const md: string[] = [];
  md.push(`# ${moduleName} — notes de portage vers Starknet (Cairo)`, "");
  md.push("NON AUDITÉ. Généré par un petit générateur : peu de constructions sont écrites, le reste est bloqué.", "");
  md.push(`- Points d'entrée : ${m.entrypoints.length}, écrits : ${translatedNames.length}, bloqués : ${blockedNames.length}.`);
  md.push("- Un point d'entrée bloqué panique avec `NotPorted`.");
  md.push("- Calculs : chaque opération échoue avec `ArithmeticOverflow` hors des bornes du type pivot, `DivisionByZero` pour une division par zéro.");
  md.push("- Un appel Starknet ne porte pas de montant : `NotPayable` n'existe pas ici, et aucun point d'entrée payable n'est écrit.");
  md.push("- Preuve : `scarb build` et rejeu contre la machine de référence dans `scarb cairo-test` (test/gen-cairo.test.ts, src/run-cairo-gen.ts). Ce module-ci n'a été ni compilé ni joué par le générateur : il n'écrit que les sources.", "");
  if (coded.length) md.push("## Erreurs codées", "", ...coded.map(([short, name]) => `- \`${short}\` : ${name}`), "");
  if (blockedNames.length) md.push("## Bloqués", "", ...blockedNames.map((n) => `- \`${n}\` : ${reasons[n]!.join(" ; ")}`), "");
  if (notes.length) md.push("## État et constantes non écrits", "", ...notes.map((n) => `- ${one(n)}`), "");
  return {
    moduleName,
    files: { "Scarb.toml": toml, "src/lib.cairo": src, "PORTING_NOTES.md": `${md.join("\n")}\n` },
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
    errors: Object.fromEntries(g.errors),
    names: { state: Object.fromEntries([...fields].map(([k, f]) => [k, f.name])), entry: entryNames },
  };
}
