// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → TEAL (application Algorand, AVM 8).
//
// Petit générateur : il écrit peu de choses, mais ce qu'il écrit suit la machine de référence
// (src/vm.ts). Tout le reste bloque le point d'entrée, avec la raison (`stats.reasons`) : son
// étiquette existe quand même, et l'appel échoue toujours (erreur 1, NotPorted).
//
// Ce qui est écrit :
// - état : variables `value` de type uint8…uint64 ou bool → une clé globale chacune (entier AVM,
//   0/1 pour un booléen). Une clé jamais écrite vaut 0, comme une variable pivot jamais écrite ;
// - calculs sur uint de 8 à 64 bits. L'AVM n'a qu'un entier, de 64 bits : chaque + - * / % est
//   revérifié à la largeur que la machine de référence lui donne (`typeOfExpr`,
//   src/gen-typing.ts) — un uint8 déborde à 255 — et la division par zéro est testée avant ;
// - `&&` et `||` s'arrêtent au premier résultat (un saut), comme le pivot ;
// - `return` quitte le point d'entrée (saut vers la fin) ; `while` est un saut arrière, borné par
//   le budget d'opcodes de l'appel (700 sans transactions d'appoint) : au-delà l'AVM refuse l'appel ;
// - seul un appel NoOp atteint un point d'entrée : mise à jour, suppression, inscription et
//   désinscription de l'application sont refusées (erreur 6). La création est acceptée, sans argument.
//
// Ce qui bloque : entiers signés, entiers de plus de 64 bits, adresses (appelant compris), tables
// (boîtes), enregistrements, événements, transferts, montant joint, heure, hash, décalages,
// puissance, sous-programmes, appels externes, cosignataires.
//
// Convention d'appel (pas l'ARC-4) : ApplicationArgs[0] = nom du point d'entrée (octets UTF-8),
// puis un argument par paramètre, sur 8 octets exactement, gros-boutiste (un bool vaut 0 ou 1).
// Un argument d'une autre taille, ou hors de la largeur de son type, est refusé (erreur 4).
// Valeur renvoyée : le dernier journal (`log`) de la transaction, 8 octets gros-boutistes.
//
// Erreurs : une transaction refusée ne garde aucun journal. Chaque échec exécute donc
// `pushint <numéro>` puis `err` : algod recopie les derniers opcodes dans son message
// (« … opcodes=pushint 12; err »), et `AlgorandProject.errors` donne le nom pivot du numéro
// (table recopiée en tête du fichier produit). Numéros réservés : 1 NotPorted,
// 2 ArithmeticOverflow, 3 DivisionByZero, 4 BadArguments, 5 UnknownEntry, 6 NotNoOp.
//
// Comportement : src/run-algorand-gen.ts dépose le programme sur le nœud privé de
// algorand-host/node.ts et rejoue un scénario ; test/gen-algorand.externe-test.ts compare la trace à celle
// de la machine de référence (PIVOT_ALGORAND=1). `goal clerk compile` assemble, il ne dépose rien.
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "./ir.ts";
import { typeOfExpr, type Locals } from "./gen-typing.ts";

export interface AlgorandProject {
  /** `<module>.teal` (approbation) en premier, puis `<module>.clear.teal` */
  files: Record<string, string>;
  moduleName: string;
  /** numéro d'erreur (`pushint N; err`) → nom de l'erreur pivot */
  errors: Record<number, string>;
  /** point d'entrée pivot → octets d'ApplicationArgs[0] (hexadécimal) */
  selectors: Record<string, string>;
  /** état pivot écrit → clé globale (hexadécimal) */
  stateKeys: Record<string, string>;
  /** schéma global à déclarer à la création de l'application */
  schema: { globalInts: number; globalBytes: number };
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
}

const BUILTIN: Record<number, string> = { 1: "NotPorted", 2: "ArithmeticOverflow", 3: "DivisionByZero", 4: "BadArguments", 5: "UnknownEntry", 6: "NotNoOp" };
const [NOT_PORTED, OVERFLOW, DIV_ZERO, BAD_ARGS, UNKNOWN, NOT_NOOP] = [1, 2, 3, 4, 5, 6];
/** Clés globales d'une application : au plus 64, de 64 octets au plus. */
const MAX_GLOBALS = 64;
const MAX_SLOTS = 256;

class Untranslatable extends Error {}

function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}
function ascii(s: string): string {
  return one(s).normalize("NFD").replace(/\p{M}/gu, "").replace(/[^\x00-\x7F]/g, "-");
}
function ident(s: string): string {
  const x = s.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "") || "f";
  return /^[0-9]/.test(x) ? `f_${x}` : x;
}
const hex = (s: string): string => Buffer.from(s, "utf8").toString("hex");
/** Les octets du nom, tels quels : deux noms différents ne se confondent jamais. */
const bytesOf = (s: string): string => (/^[A-Za-z0-9_]+$/.test(s) ? `byte "${s}"` : `byte 0x${hex(s)}`);

type Small = Extract<Type, { k: "uint" | "bool" }>;
/** Ce qu'un entier AVM porte sans rien perdre : un bool, ou un uint de 8 à 64 bits. */
function small(t: Type | undefined, what: string): Small {
  if (t?.k === "bool") return t;
  if (t?.k === "uint") {
    if (t.bits < 8 || t.bits > 64) throw new Untranslatable(`${what} : uint${t.bits}, l'AVM calcule sur 64 bits`);
    return t;
  }
  if (t?.k === "int") throw new Untranslatable(`${what} : entier signé (int${t.bits}), pas encore écrit en TEAL`);
  throw new Untranslatable(`${what} : type ${t?.k ?? "inconnu"}, pas encore écrit en TEAL`);
}
const maxOf = (bits: number): bigint => (1n << BigInt(bits)) - 1n;

interface Field {
  key: string;
  type: Small;
}
interface Local {
  slot: number;
  type: Small;
}

function allocErrors(m: PivotModule): Map<string, number> {
  const names: string[] = m.errors.map((e) => e.name);
  for (const ep of m.entrypoints)
    walkStmts(ep.body, (s) => {
      if (s.k === "require" || s.k === "revert") names.push(s.error);
    });
  const out = new Map<string, number>();
  const used = new Set<number>(Object.keys(BUILTIN).map(Number));
  // une erreur qui porte le nom d'un échec de la machine garde le numéro de cet échec
  for (const [code, name] of Object.entries(BUILTIN)) if (names.includes(name)) out.set(name, Number(code));
  for (const e of m.errors) {
    if (out.has(e.name) || e.code === undefined || !Number.isInteger(e.code) || e.code < 0 || e.code > Number.MAX_SAFE_INTEGER || used.has(e.code)) continue;
    out.set(e.name, e.code);
    used.add(e.code);
  }
  let next = 10;
  for (const name of names) {
    if (out.has(name)) continue;
    while (used.has(next)) next++;
    out.set(name, next);
    used.add(next);
  }
  return out;
}

function firstOpaque(ep: Entrypoint): string | undefined {
  let reason: string | undefined;
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") reason = reason ?? s.reason ?? "élément opaque";
    for (const e of stmtExprs(s))
      walkExpr(e, (x) => {
        if (x.k === "opaque") reason = reason ?? x.reason ?? "élément opaque";
      });
  });
  return reason;
}

export function generateAlgorand(m: PivotModule): AlgorandProject {
  const moduleName = ident(m.name);
  const fields = new Map<string, Field>();
  const notes: string[] = [];
  for (const s of m.state) {
    try {
      if (s.layout !== "value") throw new Untranslatable(s.layout === "map" ? "table : le générateur n'écrit pas encore les boîtes" : "enregistrement : pas encore écrit en TEAL");
      const type = small(s.value, "variable");
      if (Buffer.byteLength(s.name, "utf8") > 64) throw new Untranslatable("nom de plus de 64 octets : pas une clé globale");
      if (fields.size >= MAX_GLOBALS) throw new Untranslatable(`plus de ${MAX_GLOBALS} variables : une application n'a pas plus de clés globales`);
      fields.set(s.name, { key: bytesOf(s.name), type });
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      notes.push(`état ${s.name} : ${e.message}`);
    }
  }
  const errors = allocErrors(m);
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  let labels = 0;
  const nextLabel = (p: string) => `${p}_${++labels}`;
  const fail = (code: number, out: string[]): void => {
    out.push(`pushint ${code} // ${ascii(BUILTIN[code] ?? [...errors].find(([, c]) => c === code)?.[0] ?? "")}`, "err");
  };
  /** Le sommet de la pile doit être vrai, sinon l'appel échoue avec `code`. */
  const must = (code: number, out: string[]): void => {
    const ok = nextLabel("ok");
    out.push(`bnz ${ok}`);
    fail(code, out);
    out.push(`${ok}:`);
  };
  const errCode = (name: string): number => {
    const c = errors.get(name);
    if (c === undefined) throw new Untranslatable(`erreur ${name} sans numéro`);
    return c;
  };

  // ── un point d'entrée : portées (paramètres, puis un bloc par if / while), cases de travail
  let scopes: Map<string, Local>[] = [];
  let slots = 0;
  const lookup = (name: string): Local => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      const l = scopes[i]!.get(name);
      if (l) return l;
    }
    throw new Untranslatable(`variable ${name} inconnue`);
  };
  const declare = (name: string, type: Small): Local => {
    if (slots >= MAX_SLOTS) throw new Untranslatable(`plus de ${MAX_SLOTS} variables locales : l'AVM n'a pas plus de cases de travail`);
    const l = { slot: slots++, type };
    scopes[scopes.length - 1]!.set(name, l);
    return l;
  };
  const typeOf = (e: Expr): Type | undefined => {
    const locals: Locals = new Map();
    for (const s of scopes) for (const [k, v] of s) locals.set(k, v.type);
    return typeOfExpr(m, locals, e);
  };

  /** Empile un uint. Un littéral passe si sa VALEUR tient sur 64 bits, quelle que soit la largeur de son type. */
  function uintExpr(e: Expr, out: string[]): void {
    if (e.k === "lit") {
      if (e.type.k !== "uint" && e.type.k !== "int") throw new Untranslatable(`littéral ${e.type.k} là où un entier est attendu`);
      let v: bigint;
      try {
        v = BigInt(e.value);
      } catch {
        throw new Untranslatable(`littéral ${e.value} : pas un entier`);
      }
      if (v < 0n) throw new Untranslatable(`littéral ${e.value} : entier négatif, pas encore écrit en TEAL`);
      if (v > maxOf(64)) throw new Untranslatable(`littéral ${e.value} : l'AVM calcule sur 64 bits`);
      out.push(`int ${v}`);
      return;
    }
    const t = small(typeOf(e), e.k);
    if (t.k !== "uint") throw new Untranslatable(`${e.k} : entier attendu, booléen trouvé`);
    expr(e, out);
  }
  function boolExpr(e: Expr, out: string[]): void {
    const t = typeOf(e);
    if (t?.k !== "bool") throw new Untranslatable(`${e.k} : booléen attendu, type ${t?.k ?? "inconnu"}`);
    expr(e, out);
  }
  /** Empile une valeur destinée à un emplacement de type `t`. */
  function valueOf(e: Expr, t: Small, out: string[]): void {
    if (t.k === "bool") boolExpr(e, out);
    else uintExpr(e, out);
  }
  /** Le sommet de la pile doit tenir dans `bits` bits. */
  function inWidth(bits: number, code: number, out: string[]): void {
    if (bits >= 64) return;
    out.push("dup", `int ${maxOf(bits)}`, "<=");
    must(code, out);
  }

  function expr(e: Expr, out: string[]): void {
    switch (e.k) {
      case "lit":
        if (e.type.k === "bool") {
          if (e.value !== "true" && e.value !== "false") throw new Untranslatable(`littéral booléen ${e.value}`);
          out.push(e.value === "true" ? "int 1" : "int 0");
        } else uintExpr(e, out);
        return;
      case "var":
        out.push(`load ${lookup(e.name).slot}`);
        return;
      case "const": {
        const c = m.consts.find((x) => x.name === e.name);
        if (!c) throw new Untranslatable(`constante ${e.name} inconnue`);
        if (c.value.k !== "lit") throw new Untranslatable(`constante ${e.name} : pas un littéral`);
        valueOf(c.value, small(c.type, `constante ${e.name}`), out);
        return;
      }
      case "stateVal": {
        const f = fields.get(e.state);
        if (!f) throw new Untranslatable(`état ${e.state} non écrit en TEAL`);
        out.push(f.key, "app_global_get");
        return;
      }
      case "un":
        if (e.op !== "!") throw new Untranslatable(e.op === "-" ? "négation : entier signé, pas encore écrit en TEAL" : `opérateur unaire ${e.op} : pas encore écrit en TEAL`);
        boolExpr(e.e, out);
        out.push("!");
        return;
      case "cast": {
        const to = small(e.to, "conversion");
        if (to.k !== "uint") throw new Untranslatable("conversion vers un booléen : pas encore écrite en TEAL");
        uintExpr(e.e, out);
        // repli en complément à deux : on ne garde que les bits de la largeur d'arrivée
        if (to.bits < 64) out.push(`int ${maxOf(to.bits)}`, "&");
        return;
      }
      case "cond": {
        const t = small(typeOf(e), "choix");
        const no = nextLabel("celse");
        const end = nextLabel("cend");
        boolExpr(e.c, out);
        out.push(`bz ${no}`);
        valueOf(e.t, t, out);
        out.push(`b ${end}`, `${no}:`);
        valueOf(e.f, t, out);
        out.push(`${end}:`);
        return;
      }
      case "bin":
        bin(e, out);
        return;
      case "caller":
      case "self":
      case "keyAddr":
        throw new Untranslatable("adresse : pas encore écrite en TEAL");
      case "mapGet":
        throw new Untranslatable("table : le générateur n'écrit pas encore les boîtes");
      case "record":
      case "exists":
        throw new Untranslatable("enregistrement : pas encore écrit en TEAL");
      case "value":
        throw new Untranslatable("montant natif joint : pas encore écrit en TEAL");
      case "now":
        throw new Untranslatable("heure du bloc : pas encore écrite en TEAL");
      case "call":
        throw new Untranslatable(`fonction ${e.fn} : pas encore écrite en TEAL`);
      case "xcall":
        throw new Untranslatable("appel à une autre application : pas encore écrit en TEAL");
      case "icall":
        throw new Untranslatable("sous-programme : pas encore écrit en TEAL");
      case "signed":
        throw new Untranslatable("cosignataires : pas encore écrit en TEAL");
      default:
        throw new Untranslatable(`${e.k} : pas encore écrit en TEAL`);
    }
  }

  function bin(e: Extract<Expr, { k: "bin" }>, out: string[]): void {
    switch (e.op) {
      case "&&":
      case "||": {
        // le côté droit n'est calculé que s'il décide : `b != 0 && a / b > 1` ne divise pas par zéro
        const end = nextLabel(e.op === "&&" ? "and" : "or");
        boolExpr(e.l, out);
        out.push("dup", `${e.op === "&&" ? "bz" : "bnz"} ${end}`, "pop");
        boolExpr(e.r, out);
        out.push(`${end}:`);
        return;
      }
      case "==":
      case "!=": {
        if (typeOf(e.l)?.k === "bool" || typeOf(e.r)?.k === "bool") {
          boolExpr(e.l, out);
          boolExpr(e.r, out);
        } else {
          uintExpr(e.l, out);
          uintExpr(e.r, out);
        }
        out.push(e.op);
        return;
      }
      case "<":
      case "<=":
      case ">":
      case ">=":
        uintExpr(e.l, out);
        uintExpr(e.r, out);
        out.push(e.op);
        return;
      case "&":
      case "|":
      case "^": {
        const t = small(typeOf(e), `opérateur ${e.op}`);
        valueOf(e.l, t, out);
        valueOf(e.r, t, out);
        out.push(e.op); // sur 0/1 comme sur des entiers ; la machine de référence ne borne pas ces opérateurs non plus
        return;
      }
      case "+":
      case "-":
      case "*":
      case "/":
      case "%": {
        // le type du calcul est celui de la machine de référence : c'est lui qui borne le résultat
        const t = small(typeOf(e), `opérateur ${e.op}`);
        if (t.k !== "uint") throw new Untranslatable(`opérateur ${e.op} sur un booléen`);
        uintExpr(e.l, out);
        uintExpr(e.r, out);
        if (e.op === "+" || e.op === "*") {
          out.push(e.op === "+" ? "addw" : "mulw", "swap", "!"); // mot de poids fort nul, sinon 64 bits sont dépassés
          must(OVERFLOW, out);
        } else if (e.op === "-") {
          out.push("dup2", ">=");
          must(OVERFLOW, out);
          out.push("-");
        } else {
          out.push("dup");
          must(DIV_ZERO, out);
          out.push(e.op);
        }
        inWidth(t.bits, OVERFLOW, out);
        return;
      }
      default:
        throw new Untranslatable(`opérateur ${e.op} : pas encore écrit en TEAL`);
    }
  }

  function block(list: Stmt[], out: string[], ep: Entrypoint): void {
    scopes.push(new Map());
    try {
      for (const s of list) stmt(s, out, ep);
    } finally {
      scopes.pop();
    }
  }

  function stmt(s: Stmt, out: string[], ep: Entrypoint): void {
    switch (s.k) {
      case "note":
        return;
      case "let": {
        const type = small(s.type ?? typeOf(s.init), `variable ${s.name}`);
        valueOf(s.init, type, out);
        out.push(`store ${declare(s.name, type).slot}`); // déclarée après le calcul : `let x = x + 1` lit l'ancienne
        return;
      }
      case "assign": {
        if (s.checked?.error) throw new Untranslatable("affectation dont le débordement a sa propre erreur : pas encore écrite en TEAL");
        const value: Expr = s.op ? { k: "bin", op: s.op, l: s.target, r: s.value } : s.value;
        if (s.target.k === "var") {
          const l = lookup(s.target.name);
          valueOf(value, l.type, out);
          out.push(`store ${l.slot}`);
          return;
        }
        if (s.target.k === "stateVal") {
          const f = fields.get(s.target.state);
          if (!f) throw new Untranslatable(`état ${s.target.state} non écrit en TEAL`);
          // rien n'est revérifié au rangement : la machine de référence ne le fait pas non plus, c'est le calcul qui déborde
          out.push(f.key);
          valueOf(value, f.type, out);
          out.push("app_global_put");
          return;
        }
        throw new Untranslatable(s.target.k === "mapGet" ? "table : le générateur n'écrit pas encore les boîtes" : `affectation à ${s.target.k} : pas encore écrite en TEAL`);
      }
      case "require":
        boolExpr(s.cond, out);
        must(errCode(s.error), out);
        return;
      case "revert":
        fail(errCode(s.error), out);
        return;
      case "if": {
        const no = nextLabel("else");
        const end = nextLabel("endif");
        boolExpr(s.cond, out);
        out.push(`bz ${no}`);
        block(s.then, out, ep);
        out.push(`b ${end}`, `${no}:`);
        block(s.else ?? [], out, ep);
        out.push(`${end}:`);
        return;
      }
      case "while": {
        const top = nextLabel("while");
        const end = nextLabel("wend");
        out.push(`${top}:`);
        boolExpr(s.cond, out);
        out.push(`bz ${end}`);
        block(s.body, out, ep);
        out.push(`b ${top}`, `${end}:`);
        return;
      }
      case "return":
        if (s.value) {
          if (!ep.returns) throw new Untranslatable("valeur renvoyée par un point d'entrée qui n'en déclare pas");
          valueOf(s.value, small(ep.returns, "valeur renvoyée"), out);
          out.push("itob", "log");
        }
        out.push("b success"); // `return` quitte le point d'entrée : rien de ce qui suit n'est exécuté
        return;
      case "opaque":
        throw new Untranslatable(s.reason ?? "élément opaque");
      case "transfer":
        throw new Untranslatable("transfert : pas encore écrit en TEAL");
      case "create":
      case "delete":
        throw new Untranslatable("enregistrement : pas encore écrit en TEAL");
      case "emit":
        throw new Untranslatable("événement : pas encore écrit en TEAL");
      case "icall":
        throw new Untranslatable("sous-programme : pas encore écrit en TEAL");
    }
  }

  const head: string[] = [];
  head.push("#pragma version 8");
  head.push(`// ${moduleName} — porté vers Algorand (TEAL) depuis ${ascii(m.source.chain)}${m.source.framework ? ` / ${ascii(m.source.framework)}` : ""}.`);
  head.push(`// Généré depuis le format pivot ${m.pivot}. Licence d'origine : ${ascii(m.source.license ?? "inconnue")}.`);
  head.push("// NON AUDITÉ. Ce que le générateur ne sait pas écrire échoue toujours (erreur 1), raison au-dessus de l'étiquette.");
  head.push("// Appel : ApplicationArgs[0] = nom du point d'entrée, puis un argument de 8 octets gros-boutistes par paramètre.");
  head.push("// Valeur renvoyée : dernier journal de la transaction (8 octets). Seul un appel NoOp est accepté.");
  head.push("// Un échec exécute `pushint <numéro>` puis `err` ; algod recopie ces opcodes dans son message.");
  head.push(`// Erreurs : ${[...Object.entries(BUILTIN).map(([c, n]) => `${c} ${n}`), ...[...errors].filter(([n]) => !Object.values(BUILTIN).includes(n)).map(([n, c]) => `${c} ${ascii(n)}`)].join(", ")}.`);
  head.push(`// Schéma global : ${fields.size} entier(s), 0 chaîne d'octets.`);
  for (const n of notes) head.push(`// ${ascii(n)}`);

  const body: string[] = [];
  body.push("txn ApplicationID", "bz create");
  body.push("txn OnCompletion", "int NoOp", "==");
  must(NOT_NOOP, body);
  body.push("txn NumAppArgs");
  must(UNKNOWN, body);
  m.entrypoints.forEach((ep, i) => body.push("txna ApplicationArgs 0", bytesOf(ep.name), "==", `bnz ep_${i}`));
  fail(UNKNOWN, body);

  m.entrypoints.forEach((ep, i) => {
    body.push(`ep_${i}: // ${ascii(ep.name)}`);
    const blocked = (why: string): void => {
      blockedNames.push(ep.name);
      reasons[ep.name] = [one(why)];
      body.push(`// TODO(port): ${ascii(why)}`);
      fail(NOT_PORTED, body);
    };
    if (countOpaque(ep) > 0) return blocked(firstOpaque(ep) ?? "élément opaque");
    if (ep.payable) return blocked("montant natif joint : pas encore écrit en TEAL (ce serait un paiement groupé avec l'appel)");
    scopes = [new Map()];
    slots = 0;
    const saved = labels;
    try {
      const code: string[] = [];
      code.push("txn NumAppArgs", `int ${ep.params.length + 1}`, "==");
      must(BAD_ARGS, code);
      ep.params.forEach((p, k) => {
        const type = small(p.type, `paramètre ${p.name}`);
        code.push(`txna ApplicationArgs ${k + 1}`, "dup", "len", "int 8", "==");
        must(BAD_ARGS, code);
        code.push("btoi");
        // un argument plus large que son type pivot n'existe pas dans la machine de référence : refusé
        if (type.k === "bool") inWidth(1, BAD_ARGS, code);
        else inWidth(type.bits, BAD_ARGS, code);
        code.push(`store ${declare(p.name, type).slot}`);
      });
      if (ep.returns) small(ep.returns, "valeur renvoyée");
      block(ep.body, code, ep);
      code.push("b success");
      body.push(...code);
      translatedNames.push(ep.name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      labels = saved;
      blocked(e.message);
    }
  });
  body.push("create:", "int 1", "return", "success:", "int 1", "return");

  const selectors = Object.fromEntries(m.entrypoints.map((ep) => [ep.name, hex(ep.name)]));
  const stateKeys = Object.fromEntries([...fields].map(([name]) => [name, hex(name)]));
  const codes: Record<number, string> = { ...BUILTIN };
  for (const [n, c] of errors) codes[c] = n;
  return {
    files: {
      [`${moduleName}.teal`]: `${[...head, ...body].join("\n")}\n`,
      [`${moduleName}.clear.teal`]: "#pragma version 8\n// Désinscription forcée : toujours acceptée (le protocole la laisse passer de toute façon).\nint 1\n",
    },
    moduleName,
    errors: codes,
    selectors,
    stateKeys,
    schema: { globalInts: fields.size, globalBytes: 0 },
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
  };
}
