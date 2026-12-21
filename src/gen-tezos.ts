// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → CameLIGO (contrat Tezos). PETIT générateur : peu de constructions, tout le
// reste est bloqué avec sa raison. Ce qui est écrit suit la machine de référence (src/vm.ts).
//
// Ce qui est écrit :
// - état : le stockage est un enregistrement, un champ par variable, un big_map par table à clé
//   simple. Une clé jamais écrite rend la valeur nulle, comme le pivot. `initial_storage` est l'état
//   de départ (tout à zéro) : c'est avec lui que le contrat doit être originé ;
// - entiers : `uint` → nat, `int` → int. Ni l'un ni l'autre n'a de plafond sur Tezos : chaque
//   +, -, *, /, % et chaque négation passe donc par `pv_nat` / `pv_int`, qui échoue avec
//   "ArithmeticOverflow" hors des bornes du type que la machine de référence donne à l'opération
//   (`typeOfExpr`, src/gen-typing.ts). Division par zéro : "DivisionByZero". La division d'entiers
//   signés est tronquée vers zéro, comme le pivot (celle de Michelson est euclidienne). Ranger une
//   valeur ne vérifie rien, comme le pivot ;
// - `require` / `revert` : FAILWITH avec le NOM de l'erreur pivot ; un nom qui ne s'écrit pas dans
//   une chaîne simple devient un code `E<n>`, listé dans PORTING_NOTES.md et dans `errors` ;
// - un point d'entrée qui écrit est `[@entry]` et refuse tout montant joint ("NotPayable") ; une
//   lecture qui renvoie une valeur est `[@view]` ;
// - `caller` → Tezos.get_sender : dans une vue appelée depuis un autre contrat, c'est ce contrat ;
// - if / return au milieu d'un corps / while (une fonction récursive, sans `return` dedans),
//   && et || écrits avec `if` : le second opérande n'est pas évalué pour rien, comme dans le pivot ;
// - l'adresse nulle du pivot est tz1Ke2h7sDdakHJQh8WX4Z372du1KChsksyU (clé publique nulle).
//
// Ce qui est bloqué (le point d'entrée existe, garde ses paramètres quand leurs types s'écrivent, et
// échoue avec "NotPorted") : enregistrements, événements, transferts, jetons, montant joint, heure,
// appels externes, sous-programmes, cosignataires, conversions, puissance, opérations sur les bits,
// entiers signés et non signés mêlés, textes, octets, listes, structs ; une fonction qui écrit ET
// renvoie une valeur (Tezos ne renvoie que par une vue) ; une vue qui écrit.
//
// Preuve : `ligo compile contract` (test/gen-tezos.externe-test.ts, PIVOT_TEZOS=1 ou PIVOT_LIGO=1) et rejeu
// d'un scénario contre la machine de référence par `ligo run test` (src/run-tezos-gen.ts).
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "./ir.ts";
import { isInt, typeOfExpr, type IntType, type Locals } from "./gen-typing.ts";

export interface TezosProject {
  files: Record<string, string>;
  moduleName: string;
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
  /** chaîne d'un FAILWITH → nom de l'erreur pivot */
  errors: Record<string, string>;
  /** point d'entrée pivot → fonction CameLIGO, sa nature, et les types de ses paramètres tels qu'ils sont écrits (aucun : `unit`) */
  entries: Record<string, { fn: string; view: boolean; params: Type[]; returns?: Type }>;
  /** état pivot → champ du stockage */
  fields: Record<string, string>;
}

/** Adresse nulle du pivot sur Tezos : le hachage de la clé publique nulle. */
export const TEZOS_ZERO_ADDRESS = "tz1Ke2h7sDdakHJQh8WX4Z372du1KChsksyU";

const RESERVED = new Set(
  "let in rec match with type of and or not if then else true false unit nat int bool address operation storage list option big_map map set string bytes fail failwith assert Some None Tezos Big_map Option mutez tez contract key key_hash signature timestamp chain_id st abs is_nat mod land lor lxor lsl lsr begin end fun function module struct sig include open val while for do done to downto upto mut lazy when as class object private virtual constraint external exception try new method inherit initializer functor nonrec import export const var ediv size assert_with_error ignore".split(" "),
);
/** Erreurs que la machine de référence lève d'elle-même. */
const BUILTIN = ["ArithmeticOverflow", "DivisionByZero", "NotPayable", "NotPorted"];
const RET_ENTRY = "operation list * storage";
/** Au-delà, un corps dont les branches renvoient chacune de leur côté est refusé plutôt que recopié sans fin. */
const MAX_BODY = 200_000;

class Untranslatable extends Error {}

function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}
function ascii(s: string): string {
  return one(s).normalize("NFD").replace(/\p{M}/gu, "").replace(/[^\x00-\x7F]/g, "-").replace(/\*\)/g, "* )").replace(/\(\*/g, "( *");
}
function ident(s: string): string {
  const x = s.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "") || "f";
  // un nom CameLIGO commence par une minuscule ; `pv_` et `loop_` sont à ce générateur
  const lower = /^[a-z]/.test(x) && !/^(pv|loop)_/.test(x) ? x : `v_${x}`;
  return RESERVED.has(lower) ? `${lower}_` : lower;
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
function ltype(t: Type | undefined): string {
  if (!t) throw new Untranslatable("type inconnu : rien ne le donne dans le module pivot");
  if (t.k === "uint" || t.k === "int") {
    if (t.bits < 8 || t.bits > 256 || t.bits % 8 !== 0) throw new Untranslatable(`${show(t)} : largeur refusée`);
    return t.k === "uint" ? "nat" : "int";
  }
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "address";
  throw new Untranslatable(`type ${t.k} : pas encore écrit en CameLIGO`);
}
function named<T>(what: string, f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof Untranslatable) throw new Untranslatable(`${what} : ${e.message}`);
    throw e;
  }
}
/**
 * Le compilateur LIGO de cette machine plante (`Z.Overflow` dans son générateur de Michelson) sur une
 * constante qui ne tient pas dans un entier OCaml de 63 bits : un grand nombre est donc écrit en
 * tranches de 60 bits, décalées.
 */
const BIG = 1n << 60n;
function bigNat(v: bigint): string {
  if (v < BIG) return `${v}n`;
  const parts: string[] = [];
  for (let i = 0n; v > 0n; v >>= 60n, i += 60n) {
    const c = v & (BIG - 1n);
    if (c) parts.push(i ? `(${c}n lsl ${i}n)` : `${c}n`);
  }
  return `(${parts.join(" + ")})`;
}
function intLit(value: string, want: Type): string {
  let v: bigint;
  try {
    v = BigInt(value);
  } catch {
    throw new Untranslatable(`littéral ${value} : pas un entier`);
  }
  if (want.k === "uint") {
    if (v < 0n) throw new Untranslatable(`littéral ${value} négatif là où il faut un entier non signé`);
    return bigNat(v);
  }
  if (want.k === "int") return v < 0n ? (-v < BIG ? `(${v})` : `(0 - int ${bigNat(-v)})`) : v < BIG ? `${v}` : `(int ${bigNat(v)})`;
  throw new Untranslatable(`littéral entier là où il faut ${show(want)}`);
}

/** Un entier pivot écrit en CameLIGO (nat pour un `uint`, int pour un `int`) : pour qui appelle le contrat généré. */
export function ligoInt(value: bigint | number | string, type: Type): string {
  return intLit(String(value), type);
}

interface Field {
  name: string;
  layout: "value" | "map";
  key?: Type;
  type: Type;
}
interface Var {
  name: string;
  type: Type | undefined;
}
type Scope = Map<string, Var>;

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

function hasReturn(body: Stmt[]): boolean {
  let yes = false;
  walkStmts(body, (s) => {
    if (s.k === "return") yes = true;
  });
  return yes;
}

/** Variables réaffectées dans `body` et déclarées AVANT lui (un `let` du bloc masque celle du dehors). */
function assignedOuter(body: Stmt[], out: Set<string> = new Set(), declared: Set<string> = new Set()): Set<string> {
  const mine = new Set(declared);
  for (const s of body) {
    if (s.k === "let") mine.add(s.name);
    else if (s.k === "assign" && s.target.k === "var" && !mine.has(s.target.name)) out.add(s.target.name);
    else if (s.k === "if") {
      assignedOuter(s.then, out, mine);
      assignedOuter(s.else ?? [], out, mine);
    } else if (s.k === "while") assignedOuter(s.body, out, mine);
  }
  return out;
}

export function generateTezos(m: PivotModule): TezosProject {
  const moduleName = ident(m.name);
  const notes: string[] = [];
  const whyNot = new Map<string, string>();
  const top = new Set<string>(["st", "storage", "initial_storage", "pv_p", "pv_acc"]);
  const helpers = new Set<string>();
  const errors = new Map<string, string>();
  const errorOf = new Map<string, string>();

  /** Chaîne d'un FAILWITH pour une erreur pivot : son nom s'il s'écrit tel quel, sinon un code stable `E<n>`. */
  function err(name: string): string {
    const known = errorOf.get(name);
    if (known) return `"${known}"`;
    let text = /^[A-Za-z0-9_ .:-]+$/.test(name) && !/^E[0-9]+$/.test(name) ? name : "";
    if (!text || errors.has(text)) {
      let i = 1;
      while (errors.has(`E${i}`)) i++;
      text = `E${i}`;
    }
    errors.set(text, name);
    errorOf.set(name, text);
    return `"${text}"`;
  }
  for (const b of BUILTIN) err(b);

  // ── état
  const fields = new Map<string, Field>();
  function zeroOf(t: Type): string {
    if (t.k === "uint") return "0n";
    if (t.k === "int") return "0";
    if (t.k === "bool") return "false";
    if (t.k === "address") {
      helpers.add("zero");
      return "pv_zero";
    }
    throw new Untranslatable(`pas de valeur nulle pour ${show(t)}`);
  }
  {
    const taken = new Set<string>(["st"]);
    for (const s of m.state) {
      try {
        if (s.layout === "records") throw new Untranslatable("enregistrement : pas encore écrit en CameLIGO");
        ltype(s.value);
        if (s.layout === "map") {
          if (!s.key) throw new Untranslatable("table sans clé");
          named("clé", () => ltype(s.key));
        }
        fields.set(s.name, { name: claim(taken, s.name), layout: s.layout === "map" ? "map" : "value", ...(s.key ? { key: s.key } : {}), type: s.value });
      } catch (e) {
        if (!(e instanceof Untranslatable)) throw e;
        notes.push(`état ${s.name} : ${e.message}`);
        whyNot.set(s.name, e.message);
      }
    }
  }

  // ── constantes
  const constName = new Map<string, string>();
  const constLines: string[] = [];
  for (const c of m.consts) {
    try {
      const t = ltype(c.type);
      if (c.value.k !== "lit") throw new Untranslatable("constante non littérale");
      const value = c.type.k === "bool" ? (c.value.value === "true" ? "true" : "false") : isInt(c.type) ? intLit(c.value.value, c.type) : undefined;
      if (value === undefined) throw new Untranslatable(`constante de type ${show(c.type)} : pas encore écrite en CameLIGO`);
      const name = claim(top, c.name);
      constName.set(c.name, name);
      constLines.push(`let ${name} : ${t} = ${value}`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      notes.push(`constante ${c.name} : ${e.message}`);
      whyNot.set(c.name, e.message);
    }
  }
  const fnName = new Map<string, string>();
  for (const ep of m.entrypoints) fnName.set(ep.name, claim(top, ep.name));

  // ── expressions
  interface Ctx {
    ep: Entrypoint;
    taken: Set<string>;
    /** type du résultat de la fonction en cours d'écriture (le corps, ou une boucle) */
    rt: string;
    loops: number;
  }
  const localsOf = (sc: Scope): Locals => new Map([...sc].map(([k, v]) => [k, v.type]));
  const typeOf = (sc: Scope, e: Expr): Type | undefined => typeOfExpr(m, localsOf(sc), e);

  /** Résultat d'une opération, ramené dans les bornes de `t` ; `raw` est un `int` CameLIGO. */
  function bounded(raw: string, t: IntType, error: string): string {
    ltype(t);
    // la borne est donnée par son nombre de bits : 2^bits écrit en dur ferait planter le compilateur LIGO
    if (t.k === "uint") {
      helpers.add("nat");
      return `pv_nat (${raw}) ${t.bits}n ${err(error)}`;
    }
    helpers.add("int");
    return `pv_int (${raw}) ${t.bits - 1}n ${err(error)}`;
  }
  function arith(op: string, l: string, r: string, t: Type | undefined, error: string): string {
    if (!isInt(t)) throw new Untranslatable(`opérateur ${op} sur ${show(t)}`);
    const k = t.k === "uint" ? "nat" : "int";
    switch (op) {
      case "+":
      case "*":
        return bounded(k === "nat" ? `int (${l} ${op} ${r})` : `${l} ${op} ${r}`, t, error);
      case "-":
        return bounded(`${l} - ${r}`, t, error);
      case "/":
      case "%": {
        const h = `${op === "/" ? "div" : "mod"}_${k}`;
        helpers.add(h);
        return bounded(k === "nat" ? `int (pv_${h} ${l} ${r})` : `pv_${h} ${l} ${r}`, t, error);
      }
    }
    throw new Untranslatable(`opérateur ${op} : pas encore écrit en CameLIGO`);
  }

  /** Écrit `e` là où il faut une valeur de la nature de `want` (nat, int, bool, address). */
  function as(sc: Scope, e: Expr, want: Type | undefined): string {
    if (!want) throw new Untranslatable("type inconnu : rien ne le donne dans le module pivot");
    ltype(want);
    if (e.k === "lit" && isInt(e.type)) return intLit(e.value, want);
    const t = typeOf(sc, e);
    if (!t) throw new Untranslatable("type d'une expression inconnu");
    if (t.k !== want.k) throw new Untranslatable(`valeur ${show(t)} là où il faut ${show(want)} : entiers signés et non signés ne se mêlent pas en CameLIGO`);
    return expr(sc, e);
  }

  function expr(sc: Scope, e: Expr): string {
    switch (e.k) {
      case "lit":
        if (e.type.k === "bool") return e.value === "true" ? "true" : "false";
        if (isInt(e.type)) return intLit(e.value, e.type);
        if (e.type.k === "address" && /^(@0|0x0*)$/.test(e.value)) return zeroOf(e.type);
        throw new Untranslatable(`littéral ${show(e.type)} : pas encore écrit en CameLIGO`);
      case "var": {
        const v = sc.get(e.name);
        if (!v) throw new Untranslatable(`variable ${e.name} inconnue`);
        return v.name;
      }
      case "const": {
        const n = constName.get(e.name);
        if (!n) throw new Untranslatable(`constante ${e.name} : ${whyNot.get(e.name) ?? "non écrite"}`);
        return n;
      }
      case "caller":
        return "(Tezos.get_sender ())";
      case "self":
        return "(Tezos.get_self_address ())";
      case "stateVal": {
        const f = fields.get(e.state);
        if (!f || f.layout !== "value") throw new Untranslatable(`état ${e.state} : ${whyNot.get(e.state) ?? "pas une variable"}`);
        return `st.${f.name}`;
      }
      case "mapGet": {
        const f = fields.get(e.state);
        if (!f || f.layout !== "map") throw new Untranslatable(`état ${e.state} : ${whyNot.get(e.state) ?? "pas une table"}`);
        return `(match Big_map.find_opt (${as(sc, e.key, f.key)}) st.${f.name} with Some pv_v -> pv_v | None -> ${zeroOf(f.type)})`;
      }
      case "un": {
        if (e.op === "!") {
          if (typeOf(sc, e.e)?.k !== "bool") throw new Untranslatable("! sur autre chose qu'un booléen");
          return `(not (${expr(sc, e.e)}))`;
        }
        if (e.op === "-") {
          const t = typeOf(sc, e.e);
          if (!isInt(t)) throw new Untranslatable(`négation de ${show(t)}`);
          return `(${bounded(`${t.k === "uint" ? "0n" : "0"} - ${as(sc, e.e, t)}`, t, "ArithmeticOverflow")})`;
        }
        throw new Untranslatable(`opérateur ${e.op} : pas encore écrit en CameLIGO`);
      }
      case "bin": {
        if (e.op === "&&" || e.op === "||") {
          if (typeOf(sc, e.l)?.k !== "bool" || typeOf(sc, e.r)?.k !== "bool") throw new Untranslatable(`${e.op} sur autre chose que des booléens`);
          // `&&` et `||` de CameLIGO évaluent les deux côtés : le pivot s'arrête au premier qui décide
          return e.op === "&&" ? `(if ${expr(sc, e.l)} then ${expr(sc, e.r)} else false)` : `(if ${expr(sc, e.l)} then true else ${expr(sc, e.r)})`;
        }
        const cmp: Record<string, string> = { "==": "=", "!=": "<>", "<": "<", "<=": "<=", ">": ">", ">=": ">=" };
        if (cmp[e.op]) {
          const t = typeOf(sc, { k: "bin", op: "+", l: e.l, r: e.r });
          if (!t) throw new Untranslatable("comparaison : type des opérandes inconnu");
          if (!isInt(t) && e.op !== "==" && e.op !== "!=") throw new Untranslatable(`${e.op} sur ${show(t)}`);
          return `(${as(sc, e.l, t)} ${cmp[e.op]} ${as(sc, e.r, t)})`;
        }
        if (!["+", "-", "*", "/", "%"].includes(e.op)) throw new Untranslatable(`opérateur ${e.op} : pas encore écrit en CameLIGO`);
        const t = typeOf(sc, e);
        if (!t) throw new Untranslatable(`opérateur ${e.op} : type des opérandes inconnu`);
        return `(${arith(e.op, as(sc, e.l, t), as(sc, e.r, t), t, "ArithmeticOverflow")})`;
      }
      case "cond": {
        if (typeOf(sc, e.c)?.k !== "bool") throw new Untranslatable("condition qui n'est pas un booléen");
        const t = typeOf(sc, e);
        return `(if ${expr(sc, e.c)} then ${as(sc, e.t, t)} else ${as(sc, e.f, t)})`;
      }
      case "cast":
        throw new Untranslatable("conversion d'entier (repli en complément à deux) : pas encore écrite en CameLIGO");
      case "call":
        throw new Untranslatable(`fonction ${e.fn} : pas encore écrite en CameLIGO`);
      case "xcall":
        throw new Untranslatable("appel à un autre contrat : pas encore écrit en CameLIGO");
      case "signed":
        throw new Untranslatable("cosignataires : pas encore écrit en CameLIGO");
      case "icall":
        throw new Untranslatable("sous-programme : pas encore écrit en CameLIGO");
      case "value":
        throw new Untranslatable("montant natif joint : pas encore écrit en CameLIGO");
      case "now":
        throw new Untranslatable("heure du bloc : pas encore écrite en CameLIGO");
      case "record":
      case "exists":
        throw new Untranslatable("enregistrement : pas encore écrit en CameLIGO");
      default:
        throw new Untranslatable(`${e.k} : pas encore écrit en CameLIGO`);
    }
  }

  // ── instructions : chaque suite est écrite avec ce qui la suit (`then`), parce qu'en CameLIGO un
  //    `return` au milieu d'un corps n'existe pas : la suite est simplement absente de cette branche
  function seq(ctx: Ctx, sc: Scope, body: Stmt[], then: (sc: Scope) => string): string {
    if (!body.length) return then(sc);
    const [s, ...rest] = body as [Stmt, ...Stmt[]];
    const next = (scope: Scope = sc) => seq(ctx, scope, rest, then);
    switch (s.k) {
      case "note":
        return next();
      case "let": {
        const t = s.type ?? typeOf(sc, s.init);
        const ty = ltype(t);
        const init = as(sc, s.init, t);
        const scope = new Map(sc);
        scope.set(s.name, { name: claim(ctx.taken, s.name), type: t });
        return `let ${scope.get(s.name)!.name} : ${ty} = ${init} in\n${next(scope)}`;
      }
      case "assign": {
        let read: string;
        let write: (v: string) => string;
        let t: Type | undefined;
        if (s.target.k === "var") {
          const v = sc.get(s.target.name);
          if (!v) throw new Untranslatable(`variable ${s.target.name} inconnue`);
          [read, t, write] = [v.name, v.type, (x) => `let ${v.name} : ${ltype(v.type)} = ${x} in`];
        } else if (s.target.k === "stateVal") {
          const f = fields.get(s.target.state);
          if (!f || f.layout !== "value") throw new Untranslatable(`état ${s.target.state} : ${whyNot.get(s.target.state) ?? "pas une variable"}`);
          [read, t, write] = [`st.${f.name}`, f.type, (x) => `let st = { st with ${f.name} = ${x} } in`];
        } else if (s.target.k === "mapGet") {
          const f = fields.get(s.target.state);
          if (!f || f.layout !== "map") throw new Untranslatable(`état ${s.target.state} : ${whyNot.get(s.target.state) ?? "pas une table"}`);
          const key = as(sc, s.target.key, f.key);
          [read, t, write] = [expr(sc, s.target), f.type, (x) => `let st = { st with ${f.name} = Big_map.update (${key}) (Some (${x})) st.${f.name} } in`];
        } else throw new Untranslatable(`affectation à ${s.target.k} : pas encore écrite en CameLIGO`);
        if (!t) throw new Untranslatable("affectation : type de la destination inconnu");
        if (ctx.ep.view && s.target.k !== "var") throw new Untranslatable("une vue Tezos ne modifie pas le stockage");
        const value = as(sc, s.value, t);
        // affectation composée : bornée au type de la DESTINATION, avec l'erreur du pivot si elle est nommée
        return `${write(s.op ? arith(s.op, read, value, t, s.checked?.error ?? "ArithmeticOverflow") : value)}\n${next()}`;
      }
      case "require":
        if (typeOf(sc, s.cond)?.k !== "bool") throw new Untranslatable("require sur autre chose qu'un booléen");
        return `let () = if ${expr(sc, s.cond)} then () else failwith ${err(s.error)} in\n${next()}`;
      case "revert":
        return `(failwith ${err(s.error)} : ${ctx.rt})`;
      case "return":
        return finish(ctx, sc, s.value);
      case "if": {
        if (typeOf(sc, s.cond)?.k !== "bool") throw new Untranslatable("condition qui n'est pas un booléen");
        const cond = expr(sc, s.cond);
        if (hasReturn(s.then) || hasReturn(s.else ?? [])) {
          // une branche sort du point d'entrée : chaque branche porte sa propre suite
          return `if ${cond} then (\n${seq(ctx, new Map(sc), s.then, () => next())}\n) else (\n${seq(ctx, new Map(sc), s.else ?? [], () => next())}\n)`;
        }
        // sinon les deux branches se rejoignent : elles rendent l'état et les variables qu'elles ont changés
        const pack = packOf(sc, assignedOuter([s]));
        const saved = ctx.rt;
        ctx.rt = pack.type;
        try {
          const a = seq(ctx, new Map(sc), s.then, () => pack.value);
          const b = seq(ctx, new Map(sc), s.else ?? [], () => pack.value);
          ctx.rt = saved;
          return `let ${pack.pattern} = if ${cond} then (\n${a}\n) else (\n${b}\n) in\n${next()}`;
        } finally {
          ctx.rt = saved;
        }
      }
      case "while": {
        if (hasReturn(s.body)) throw new Untranslatable("retour au milieu d'une boucle : pas encore écrit en CameLIGO");
        const pack = packOf(sc, assignedOuter(s.body));
        const name = `loop_${++ctx.loops}`;
        const saved = ctx.rt;
        ctx.rt = pack.type;
        try {
          if (typeOf(sc, s.cond)?.k !== "bool") throw new Untranslatable("condition qui n'est pas un booléen");
          const body = seq(ctx, new Map(sc), s.body, () => `${name} ${pack.value}`);
          ctx.rt = saved;
          return `let rec ${name} (pv_acc : ${pack.type}) : ${pack.type} =\nlet ${pack.pattern} = pv_acc in\nif ${expr(sc, s.cond)} then (\n${body}\n) else ${pack.value}\nin\nlet ${pack.pattern} = ${name} ${pack.value} in\n${next()}`;
        } finally {
          ctx.rt = saved;
        }
      }
      case "opaque":
        throw new Untranslatable(s.reason ?? "élément opaque");
      case "transfer":
        throw new Untranslatable("transfert : pas encore écrit en CameLIGO");
      case "create":
      case "delete":
        throw new Untranslatable("enregistrement : pas encore écrit en CameLIGO");
      case "emit":
        throw new Untranslatable("événement : pas encore écrit en CameLIGO");
      case "icall":
        throw new Untranslatable("sous-programme : pas encore écrit en CameLIGO");
    }
  }

  /** L'état et les variables qu'un bloc peut avoir changés, en un seul n-uplet. */
  function packOf(sc: Scope, names: Set<string>): { pattern: string; value: string; type: string } {
    const vars = [...names].map((n) => {
      const v = sc.get(n);
      if (!v) throw new Untranslatable(`variable ${n} inconnue`);
      return v;
    });
    if (!vars.length) return { pattern: "st", value: "st", type: "storage" };
    const tuple = `(${["st", ...vars.map((v) => v.name)].join(", ")})`;
    return { pattern: tuple, value: tuple, type: ["storage", ...vars.map((v) => ltype(v.type))].join(" * ") };
  }

  /** Fin d'un point d'entrée : l'état pour une écriture, la valeur pour une vue. */
  function finish(ctx: Ctx, sc: Scope, value: Expr | undefined): string {
    const ep = ctx.ep;
    if (ctx.rt !== (ep.view && ep.returns ? ltype(ep.returns) : RET_ENTRY)) throw new Untranslatable("retour au milieu d'un bloc qui se referme : pas encore écrit en CameLIGO");
    if (ep.view && ep.returns) {
      if (!value) throw new Untranslatable("retour sans valeur dans une vue qui en renvoie une");
      return as(sc, value, ep.returns);
    }
    if (value) throw new Untranslatable("valeur renvoyée par un point d'entrée qui n'est pas une vue : Tezos ne renvoie que par une vue");
    return "(([] : operation list), st)";
  }

  // ── points d'entrée
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const entries: TezosProject["entries"] = {};
  const fns: string[] = [];

  function head(params: { name: string; type: Type }[]): { head: string; bind: string } {
    if (params.length === 0) return { head: "(() : unit)", bind: "" };
    if (params.length === 1) return { head: `(${params[0]!.name} : ${ltype(params[0]!.type)})`, bind: "" };
    return { head: `(pv_p : ${params.map((p) => ltype(p.type)).join(" * ")})`, bind: `let (${params.map((p) => p.name).join(", ")}) = pv_p in\n` };
  }

  for (const ep of m.entrypoints) {
    const fn = fnName.get(ep.name)!;
    const blocked = (why: string) => {
      blockedNames.push(ep.name);
      reasons[ep.name] = [one(why)];
      // les paramètres sont gardés quand tous leurs types s'écrivent ; sinon le point d'entrée prend `unit`
      let params: Type[] = [];
      let h = "(() : unit)";
      try {
        const names = new Set<string>();
        h = head(ep.params.map((p) => ({ name: `_${claim(names, p.name)}`, type: p.type }))).head.replace("pv_p", "_pv_p");
        params = ep.params.map((p) => p.type);
      } catch (e) {
        if (!(e instanceof Untranslatable)) throw e;
      }
      let ret: string | undefined;
      try {
        ret = ep.view && ep.returns ? ltype(ep.returns) : undefined;
      } catch (e) {
        if (!(e instanceof Untranslatable)) throw e;
      }
      const rt = ret ?? RET_ENTRY;
      entries[ep.name] = { fn, view: ret !== undefined, params, ...(ret !== undefined && ep.returns ? { returns: ep.returns } : {}) };
      fns.push(`(* TODO(port): ${ascii(why)} *)`, `[@${ret !== undefined ? "view" : "entry"}]`, `let ${fn} ${h} (_st : storage) : ${rt} =`, `  (failwith ${err("NotPorted")} : ${rt})`, "");
    };
    if (countOpaque(ep) > 0) {
      blocked(firstOpaque(ep) ?? "élément opaque");
      continue;
    }
    // un point d'entrée abandonné en cours de route ne doit rien laisser derrière lui
    const before = { helpers: new Set(helpers), errors: new Map(errors), errorOf: new Map(errorOf) };
    try {
      if (fn.length > 31) throw new Untranslatable("nom de plus de 31 caractères : Tezos le refuse pour un point d'entrée");
      if (ep.payable) throw new Untranslatable("montant natif joint : pas encore écrit en CameLIGO");
      if (!ep.view && ep.returns) throw new Untranslatable("une fonction qui écrit ne peut pas renvoyer de valeur : Tezos ne renvoie que par une vue");
      const view = !!(ep.view && ep.returns);
      const rt = view ? named("valeur renvoyée", () => ltype(ep.returns)) : RET_ENTRY;
      const ctx: Ctx = { ep, taken: new Set(top), rt, loops: 0 };
      const scope: Scope = new Map();
      const params = ep.params.map((p) => {
        named(`paramètre ${p.name}`, () => ltype(p.type));
        const name = claim(ctx.taken, p.name);
        scope.set(p.name, { name, type: p.type });
        return { name, type: p.type };
      });
      const sig = head(params);
      const body = seq(ctx, scope, ep.body, (sc) => {
        if (view) throw new Untranslatable("chemin sans valeur de retour : le pivot ne renvoie rien, une vue Tezos exige une valeur");
        return finish(ctx, sc, undefined);
      });
      if (body.length > MAX_BODY) throw new Untranslatable("trop de branches qui renvoient chacune de leur côté : le corps serait recopié sans fin");
      // un point d'entrée Tezos accepte des tez par défaut : le pivot refuse tout montant joint à un point d'entrée non payable
      const guard = view ? "" : `let () = if Tezos.get_amount () > 0mutez then failwith ${err("NotPayable")} else () in\n`;
      entries[ep.name] = { fn, view, params: ep.params.map((p) => p.type), ...(view && ep.returns ? { returns: ep.returns } : {}) };
      fns.push(`(* ${ascii(ep.name)} *)`, `[@${view ? "view" : "entry"}]`, `let ${fn} ${sig.head} (st : storage) : ${rt} =`, `${sig.bind}${guard}${body}`, "");
      translatedNames.push(ep.name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      helpers.clear();
      for (const h of before.helpers) helpers.add(h);
      errors.clear();
      for (const [k, v] of before.errors) errors.set(k, v);
      errorOf.clear();
      for (const [k, v] of before.errorOf) errorOf.set(k, v);
      blocked(e.message);
    }
  }
  if (!Object.values(entries).some((e) => !e.view)) fns.push("[@entry]", `let ${claim(top, "rien")} (() : unit) (st : storage) : ${RET_ENTRY} =`, "  (([] : operation list), st)", "");

  // ── état de départ (l'adresse nulle a besoin de pv_zero : avant d'écrire les fonctions d'aide)
  const init = fields.size === 0 ? "()" : `{\n${[...fields.values()].map((f) => `  ${f.name} = ${f.layout === "map" ? `(Big_map.empty : (${ltype(f.key!)}, ${ltype(f.type)}) big_map)` : zeroOf(f.type)}`).join(" ;\n")}\n}`;

  const HELPERS: Record<string, string[]> = {
    zero: [`let pv_zero : address = ("${TEZOS_ZERO_ADDRESS}" : address)`],
    // un uint de `bits` bits : 0 ≤ v < 2^bits
    nat: ["let pv_nat (v : int) (bits : nat) (e : string) : nat =", "  match is_nat v with", "  | Some r -> if r >= (1n lsl bits) then (failwith e : nat) else r", "  | None -> (failwith e : nat)"],
    // un int de `bits + 1` bits : -2^bits ≤ v < 2^bits
    int: ["let pv_int (v : int) (bits : nat) (e : string) : int =", "  let lim : int = int (1n lsl bits) in", "  if v < 0 - lim then (failwith e : int) else if v >= lim then (failwith e : int) else v"],
    div_nat: ["let pv_div_nat (a : nat) (b : nat) : nat =", `  if b = 0n then (failwith ${err("DivisionByZero")} : nat) else a / b`],
    mod_nat: ["let pv_mod_nat (a : nat) (b : nat) : nat =", `  if b = 0n then (failwith ${err("DivisionByZero")} : nat) else a mod b`],
    // division tronquée vers zéro, reste du signe du dividende : la règle du pivot (celle de Michelson est euclidienne)
    div_int: ["let pv_div_int (a : int) (b : int) : int =", `  if b = 0 then (failwith ${err("DivisionByZero")} : int) else`, "  let q : int = int (abs a / abs b) in", "  if (a < 0) = (b < 0) then q else 0 - q"],
    mod_int: ["let pv_mod_int (a : int) (b : int) : int =", `  if b = 0 then (failwith ${err("DivisionByZero")} : int) else`, "  let r : int = int (abs a mod abs b) in", "  if a < 0 then 0 - r else r"],
  };

  const coded = [...errors].filter(([text, name]) => text !== name);
  const lines: string[] = [];
  lines.push(`(* ${moduleName} — porté vers Tezos (CameLIGO) depuis ${ascii(m.source.chain)}${m.source.framework ? ` / ${ascii(m.source.framework)}` : ""}. *)`);
  lines.push(`(* Généré depuis le format pivot ${m.pivot}. Licence d'origine : ${ascii(m.source.license ?? "inconnue")}. *)`);
  lines.push('(* NON AUDITÉ. Un point d\'entrée qui n\'a pas pu être écrit échoue avec "NotPorted", et la raison est au-dessus de lui. *)');
  lines.push("(* Une erreur du pivot est un FAILWITH dont la chaîne est le nom de l'erreur. Le contrat s'origine avec initial_storage. *)");
  for (const [text, name] of coded) lines.push(`(* Erreur "${text}" : ${ascii(name)} *)`);
  lines.push("");
  for (const h of Object.keys(HELPERS)) if (helpers.has(h)) lines.push(...HELPERS[h]!, "");
  lines.push(...constLines);
  if (constLines.length) lines.push("");
  if (fields.size === 0) lines.push("type storage = unit");
  else lines.push(`type storage = {\n${[...fields.values()].map((f) => (f.layout === "map" ? `  ${f.name} : (${ltype(f.key!)}, ${ltype(f.type)}) big_map` : `  ${f.name} : ${ltype(f.type)}`)).join(" ;\n")}\n}`);
  lines.push("", `let initial_storage : storage = ${init}`, "");
  lines.push(...fns);
  if (notes.length) lines.push("(*", ...notes.map((n) => `   ${ascii(n)}`), "*)");
  const src = `${lines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`;

  const md: string[] = [];
  md.push(`# ${moduleName} — notes de portage vers Tezos (CameLIGO)`, "");
  md.push("NON AUDITÉ. Généré par un petit générateur : peu de constructions sont écrites, le reste est bloqué.", "");
  md.push(`- Points d'entrée : ${m.entrypoints.length}, écrits : ${translatedNames.length}, bloqués : ${blockedNames.length}.`);
  md.push('- Un point d\'entrée bloqué échoue avec `"NotPorted"`.');
  md.push('- Calculs : chaque opération échoue avec `"ArithmeticOverflow"` hors des bornes du type pivot, `"DivisionByZero"` pour une division par zéro.');
  md.push('- Un point d\'entrée qui écrit refuse tout montant joint (`"NotPayable"`).');
  md.push("- Origination : avec `initial_storage` (tout à zéro). Une variable d'adresse jamais écrite vaut l'adresse nulle du pivot, " + TEZOS_ZERO_ADDRESS + ".");
  md.push("- `caller` est `Tezos.get_sender` : dans une vue lue par un autre contrat, c'est ce contrat.");
  md.push("- Preuve : `ligo compile contract` et rejeu contre la machine de référence par `ligo run test` (test/gen-tezos.externe-test.ts, src/run-tezos-gen.ts). Ce module-ci n'a été ni compilé ni joué par le générateur : il n'écrit que les sources.", "");
  if (coded.length) md.push("## Erreurs codées", "", ...coded.map(([text, name]) => `- \`${text}\` : ${name}`), "");
  if (blockedNames.length) md.push("## Bloqués", "", ...blockedNames.map((n) => `- \`${n}\` : ${reasons[n]!.join(" ; ")}`), "");
  if (notes.length) md.push("## État et constantes non écrits", "", ...notes.map((n) => `- ${one(n)}`), "");

  return {
    files: { [`${moduleName}.mligo`]: src, "PORTING_NOTES.md": `${md.join("\n")}\n` },
    moduleName,
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
    errors: Object.fromEntries(errors),
    entries,
    fields: Object.fromEntries([...fields].map(([k, f]) => [k, f.name])),
  };
}
