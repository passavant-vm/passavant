// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Stacks (Clarity).
//
// Petit générateur : il écrit peu de choses, mais ce qu'il écrit suit la machine de référence
// (src/vm.ts). Tout le reste bloque le point d'entrée, avec la raison (`stats.reasons`) : la
// fonction est écrite quand même pour que le fichier compile, et elle échoue toujours (err u999).
//
// Ce qui est écrit :
// - uint / int jusqu'à 128 bits → le seul entier Clarity (128 bits). Chaque calcul (+ - * / % **,
//   négation) est revérifié À L'OPÉRATION, à la largeur que la machine de référence lui donne
//   (`typeOfExpr`, src/gen-typing.ts) : un uint8 déborde à 255 (err u998). Rien n'est revérifié au
//   rangement, comme dans la machine de référence. À 128 bits c'est Clarity qui arrête l'appel ;
// - address → principal ; caller → `contract-caller` (celui qui appelle CE contrat : dans un appel
//   entre contrats c'est le contrat appelant, comme dans le pivot ; `tx-sender` serait l'origine) ;
// - variable → define-data-var, partie de zéro (le pivot ne porte pas la valeur initiale) ;
// - map → define-map. Une clé absente vaut la valeur nulle (`default-to`), comme le pivot ;
// - variable locale réaffectée → nouveau `let` (Clarity n'a pas d'affectation) ;
// - `return` au milieu d'un corps : la suite est écrite dans chaque branche, rien ne s'exécute après ;
// - transfert natif : seulement depuis le contrat (`as-contract` + `stx-transfer?`). Le destinataire
//   et le montant sont calculés AVANT `as-contract` (dedans, l'appelant serait le contrat).
//
// Ce qui bloque : boucle (Clarity n'en a pas), entier de plus de 128 bits, montant joint (pas de
// msg.value), transfert depuis l'appelant, enregistrements, événements, heure, hash, jetons,
// sous-programmes, appels externes, cosignataires, conversion entre uint et int, décalage signé.
//
// Erreurs : chaque nom d'erreur du pivot a son propre numéro (`ClarityProject.errors`, recopié en
// tête du fichier produit). Quatre numéros sont réservés : u999 NotPorted, u998 ArithmeticOverflow
// (largeur de moins de 128 bits), u997 BadArguments (argument hors de la largeur de son type),
// u996 InsufficientBalance. Deux échecs viennent de la machine Clarity elle-même, sans numéro :
// débordement à 128 bits (ArithmeticOverflow / ArithmeticUnderflow → ArithmeticOverflow du pivot)
// et division par zéro (DivisionByZero).
//
// Comportement : src/run-clarity-gen.ts rejoue un scénario dans `clarinet console` (simnet local) ;
// test/gen-clarity.externe-test.ts compare la trace à celle de la machine de référence (PIVOT_CLARINET=1).
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "./ir.ts";
import { bounds, isInt, typeOfExpr, type IntType, type Locals } from "./gen-typing.ts";

export interface ClarityOptions {
  generator?: string;
  /** binaire clarinet, pour les appelants qui compilent eux-mêmes. Le générateur n'écrit que les sources. */
  clarinet?: string;
}

export interface ClarityProject {
  files: Record<string, string>;
  contractName: string;
  /** point d'entrée pivot → nom de la fonction Clarity */
  functions: Record<string, string>;
  /** état pivot → nom Clarity (variable ou map) */
  state: Record<string, string>;
  /** numéro d'erreur (`u12`) → nom de l'erreur pivot */
  errors: Record<string, string>;
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
}

// Clarity a un seul espace de noms, fonctions natives comprises : `pow`, `xor`, `mod`… ne peuvent pas être redéfinis.
const RESERVED = new Set(
  (
    "let if and or not ok err some none true false mod pow xor begin list map filter fold len append concat as-max-len? asserts! unwrap! unwrap-err! unwrap-panic unwrap-err-panic try! match default-to " +
    "is-eq is-ok is-err is-some is-none tx-sender contract-caller tx-sponsor? block-height burn-block-height stacks-block-height tenure-height stx-liquid-supply is-in-regtest is-in-mainnet chain-id " +
    "var-get var-set map-get? map-set map-insert map-delete define-constant define-data-var define-map define-public define-private define-read-only define-fungible-token define-non-fungible-token define-trait impl-trait use-trait " +
    "contract-call? as-contract contract-of principal-of? at-block get-block-info? get-burn-block-info? get-stacks-block-info? get-tenure-info? get tuple merge print to-int to-uint int uint bool principal buff string-ascii string-utf8 optional response " +
    "sha256 sha512 sha512/256 keccak256 hash160 secp256k1-recover? secp256k1-verify stx-get-balance stx-transfer? stx-transfer-memo? stx-burn? stx-account ft-mint? ft-transfer? ft-burn? ft-get-balance ft-get-supply nft-mint? nft-transfer? nft-burn? nft-get-owner? " +
    "sqrti log2 bit-and bit-or bit-xor bit-not bit-shift-left bit-shift-right buff-to-int-be buff-to-int-le buff-to-uint-be buff-to-uint-le int-to-ascii int-to-utf8 string-to-int? string-to-uint? is-standard principal-construct? principal-destruct? " +
    "element-at element-at? index-of index-of? slice? replace-at? to-consensus-buff? from-consensus-buff? default_to"
  ).split(" "),
);
const NOT_PORTED = 999;
const ARITH = 998;
const BAD_ARGS = 997;
const INSUFFICIENT = 996;
const BUILTIN_ERRORS: Record<number, string> = { [NOT_PORTED]: "NotPorted", [ARITH]: "ArithmeticOverflow", [BAD_ARGS]: "BadArguments", [INSUFFICIENT]: "InsufficientBalance" };

class Untranslatable extends Error {}

function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}
/** Les commentaires Clarity n'acceptent pas autre chose que l'ASCII. Les raisons gardent leurs accents dans `stats`. */
function asciiComment(s: string): string {
  return s.normalize("NFD").replace(/\p{M}/gu, "").replace(/[^\x00-\x7F]/g, "-");
}
function ident(s: string): string {
  const x = s.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "") || "f";
  // `u128_to_x` se lit comme un littéral uint, `7x` comme un entier
  const name = /^[0-9]/.test(x) ? `f_${x}` : /^u[0-9]/.test(x) ? `v_${x}` : x;
  return RESERVED.has(name) ? `${name}_` : name;
}

/**
 * Clarity a un seul espace de noms : constante, variable, map, fonction, et même
 * un paramètre ne peuvent pas porter un nom déjà pris. On garde le nom du pivot
 * pour l'état, et on suffixe le suivant (`count` → `count_`).
 */
function claim(taken: Set<string>, preferred: string): string {
  const base = ident(preferred);
  if (!taken.has(base)) {
    taken.add(base);
    return base;
  }
  const once = `${base}_`;
  if (!taken.has(once) && !RESERVED.has(once)) {
    taken.add(once);
    return once;
  }
  let i = 2;
  while (taken.has(`${base}_${i}`)) i++;
  const name = `${base}_${i}`;
  taken.add(name);
  return name;
}

function firstOpaque(ep: Entrypoint): string | undefined {
  let reason: string | undefined;
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") reason = s.reason ?? "élément opaque";
    for (const e of stmtExprs(s))
      walkExpr(e, (x) => {
        if (x.k === "opaque") reason = x.reason ?? "élément opaque";
      });
  });
  return reason;
}

/** Ce qui ne s'écrit pas en Clarity. `undefined` : on essaie d'écrire le corps. */
function blockReason(ep: Entrypoint): string | undefined {
  const opaque = countOpaque(ep) > 0 ? firstOpaque(ep) ?? "élément opaque" : undefined;
  if (opaque) return opaque;
  if (ep.payable) return "montant natif joint : Clarity n'a pas de msg.value";
  let why: string | undefined;
  let writes = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "while") why = "boucle : Clarity n'a ni boucle ni récursion";
    if (s.k === "icall") why = "sous-programme : pas encore écrit en Clarity";
    if (s.k === "emit") why = "événement : pas encore écrit en Clarity";
    if (s.k === "create" || s.k === "delete") why = "enregistrements à existence : pas encore écrits en Clarity";
    if (s.k === "transfer" && s.asset.kind !== "native") why = "jeton tiers : pas encore écrit en Clarity";
    if (s.k === "transfer" && s.from.k !== "contract") why = "transfert natif depuis l'appelant : dans le pivot il passe par le montant joint, Clarity n'a pas de msg.value";
    if (s.k === "transfer" || (s.k === "assign" && s.target.k !== "var")) writes = true;
    for (const e of stmtExprs(s))
      walkExpr(e, (x) => {
        if (x.k === "xcall") why = "appel à un autre contrat : pas encore écrit en Clarity";
        else if (x.k === "signed") why = "cosignataires : pas encore écrit en Clarity";
        else if (x.k === "icall") why = "sous-programme : pas encore écrit en Clarity";
        else if (x.k === "value") why = "montant natif joint : Clarity n'a pas de msg.value";
        else if (x.k === "now") why = "heure du bloc : pas encore écrite en Clarity";
        else if (x.k === "record" || x.k === "exists") why = "enregistrements à existence : pas encore écrits en Clarity";
        else if (x.k === "call" && (x.fn === "hash" || x.fn === "ots_verify")) why = `fonction ${x.fn} : pas encore écrite en Clarity`;
      });
  });
  if (!why && ep.view && writes) why = "vue qui écrit l'état : une fonction define-read-only ne le peut pas";
  return why;
}

interface Local {
  clar: string;
  type: Type | undefined;
}

interface Ctx {
  m: PivotModule;
  badState: Set<string>;
  tmp: number;
  /** noms déjà publiés dans le contrat (constantes, état, fonctions) */
  globals: Set<string>;
  /** noms pris dans la fonction en cours, y compris ceux du contrat */
  taken: Set<string>;
  constName: Map<string, string>;
  stateName: Map<string, string>;
  fnName: Map<string, string>;
  /** portées du pivot (paramètres, puis un bloc par `if`) : nom pivot → nom Clarity et type */
  scopes: Map<string, Local>[];
  /** nom d'erreur → numéro */
  errors: Map<string, number>;
}

function allocErrors(m: PivotModule): Map<string, number> {
  const names: string[] = m.errors.map((e) => e.name);
  for (const ep of m.entrypoints)
    walkStmts(ep.body, (s) => {
      if (s.k === "require" || s.k === "revert") names.push(s.error);
    });
  const out = new Map<string, number>();
  const used = new Set<number>(Object.keys(BUILTIN_ERRORS).map(Number));
  // une erreur qui porte le nom d'un échec de la machine garde le numéro de cet échec
  for (const [code, name] of Object.entries(BUILTIN_ERRORS)) if (names.includes(name)) out.set(name, Number(code));
  // d'abord les numéros donnés par le module (le premier qui prend un numéro le garde), puis les autres
  for (const e of m.errors) {
    if (out.has(e.name) || e.code === undefined || !Number.isInteger(e.code) || e.code < 0 || used.has(e.code)) continue;
    out.set(e.name, e.code);
    used.add(e.code);
  }
  let next = 1;
  for (const name of names) {
    if (out.has(name)) continue;
    while (used.has(next)) next++;
    out.set(name, next);
    used.add(next);
  }
  return out;
}

export function generateClarity(m: PivotModule, opts: ClarityOptions = {}): ClarityProject {
  const contractName = ident(m.name);
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const badState = new Set<string>();
  const notes: string[] = [];
  const lines: string[] = [];
  const errors = allocErrors(m);
  lines.push(`;; ${contractName} — porté vers Stacks (Clarity) depuis ${m.source.chain}${m.source.framework ? ` / ${m.source.framework}` : ""}.`);
  lines.push(`;; Généré depuis le format pivot ${m.pivot}${opts.generator ? ` par ${opts.generator}` : ""}. Licence d'origine : ${m.source.license ?? "inconnue"}.`);
  lines.push(";; NON AUDITÉ. Ce que le générateur ne sait pas écrire (boucle, appel externe, montant joint, enregistrement...) devient un échec permanent (err u999), raison au-dessus.");
  lines.push(";; Un uint ou un int de moins de 128 bits est un entier Clarity ; chaque calcul est revérifié à la largeur d'origine (err u998).");
  lines.push(";; L'appelant du pivot est contract-caller. Un argument hors de la largeur de son type est refusé (err u997).");
  lines.push(`;; Erreurs : ${[...Object.entries(BUILTIN_ERRORS).map(([c, n]) => `u${c} ${n}`), ...[...errors].filter(([n]) => !Object.values(BUILTIN_ERRORS).includes(n)).map(([n, c]) => `u${c} ${one(n)}`)].join(", ")}.`);
  lines.push(";; Sans numéro, arrêt par la machine Clarity : débordement à 128 bits (ArithmeticOverflow), division par zéro (DivisionByZero).");
  lines.push("");

  const globals = new Set<string>();
  const ctx: Ctx = { m, badState, tmp: 0, globals, taken: globals, constName: new Map(), stateName: new Map(), fnName: new Map(), scopes: [new Map()], errors };
  for (const c of m.consts) {
    try {
      cType(c.type);
      const value = typed(ctx, c.value, c.type);
      const name = claim(ctx.globals, c.name);
      ctx.constName.set(c.name, name);
      lines.push(`(define-constant ${name} ${value})`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      notes.push(`constante ${c.name} : ${e.message}`);
    }
  }
  for (const s of m.state) {
    try {
      if (s.layout === "records") throw new Untranslatable("enregistrements à existence : pas encore écrits en Clarity");
      const t = cType(s.value);
      const z = zero(s.value);
      const key = s.layout === "map" ? cType(s.key ?? { k: "opaque", text: "clé absente" }) : "";
      const name = claim(ctx.globals, s.name);
      ctx.stateName.set(s.name, name);
      if (s.layout === "value") lines.push(`(define-data-var ${name} ${t} ${z})`);
      else lines.push(`(define-map ${name} ${key} ${t})`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      badState.add(s.name);
      notes.push(`état ${s.name} : ${e.message}`);
    }
  }
  for (const ep of m.entrypoints) ctx.fnName.set(ep.name, claim(ctx.globals, ep.name));
  if (m.consts.length || m.state.length) lines.push("");

  for (const ep of m.entrypoints) {
    ctx.scopes = [new Map()];
    ctx.taken = new Set(ctx.globals);
    ctx.tmp = 0;
    const why = blockReason(ep);
    let body = "";
    let blocked = why;
    let params = "";
    try {
      params = paramList(ctx, ep);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      blocked = blocked ?? e.message;
      params = "";
    }
    if (!blocked) {
      try {
        const checks = paramChecks(ctx, ep); // avant le corps : une réaffectation renomme le paramètre
        body = emitSeq(ctx, ep, ep.body, () => {
          if (ep.returns) throw new Untranslatable("chemin sans valeur de retour");
          return "(ok true)";
        });
        // une fonction dont tous les chemins échouent : Clarity veut voir le type de la réussite
        if (!body.includes("(ok ")) body = `(if false (ok true) ${body})`;
        if (checks.length) body = `(begin ${checks.join(" ")} ${body})`;
      } catch (e) {
        if (!(e instanceof Untranslatable)) throw e;
        blocked = e.message;
      }
    }
    const kind = ep.view ? "define-read-only" : "define-public";
    const fn = ctx.fnName.get(ep.name)!;
    if (blocked) {
      blockedNames.push(ep.name);
      reasons[ep.name] = [one(blocked)];
      lines.push(`(${kind} (${fn}${params})`);
      lines.push(`  (begin`);
      lines.push(`    ;; TODO(port): ${one(blocked)}`);
      lines.push(`    (asserts! false (err u${NOT_PORTED}))`);
      lines.push(`    (ok true)))`, "");
    } else {
      translatedNames.push(ep.name);
      lines.push(`(${kind} (${fn}${params})`);
      lines.push(`  ${body})`, "");
    }
  }
  if (notes.length) lines.push(";;", ...notes.map((n) => `;; ${one(n)}`));

  const clar = `${lines.map((l) => (l.includes(";;") ? asciiComment(l) : l)).join("\n").replace(/\n{3,}/g, "\n\n")}\n`;
  const toml = `[project]
name = "${contractName}"
description = ""
authors = []
telemetry = false
cache_dir = "./.cache"

[contracts.${contractName}]
path = "contracts/${contractName}.clar"
clarity_version = 3
epoch = "latest"

[repl.analysis]
passes = ["check_checker"]
check_checker = { trusted_sender = false, trusted_caller = false, callee_filter = false }
`;
  // Compte public du scaffold Clarinet (même mnémonique dans chaque projet créé par l'outil). Sert au typecheck, pas à un déploiement.
  const devnet = `[network]
name = "devnet"
deployment_fee_rate = 10

[accounts.deployer]
mnemonic = "twice kind fence tip hidden tilt action fragile skin nothing glory cousin green tomorrow spring wrist shed math olympic multiply hip blue scout claw"
balance = 100_000_000_000_000
`;
  const codes: Record<string, string> = {};
  for (const [c, n] of Object.entries(BUILTIN_ERRORS)) codes[`u${c}`] = n;
  for (const [n, c] of errors) codes[`u${c}`] = n;
  return {
    contractName,
    files: {
      "Clarinet.toml": toml,
      [`contracts/${contractName}.clar`]: clar,
      "settings/Devnet.toml": devnet,
    },
    functions: Object.fromEntries(ctx.fnName),
    state: Object.fromEntries(ctx.stateName),
    errors: codes,
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
  };
}

function paramList(ctx: Ctx, ep: Entrypoint): string {
  const parts: string[] = [];
  for (const p of ep.params) {
    const ty = cType(p.type);
    const name = claim(ctx.taken, p.name);
    ctx.scopes[0]!.set(p.name, { clar: name, type: p.type });
    parts.push(`(${name} ${ty})`);
  }
  return parts.length ? ` ${parts.join(" ")}` : "";
}

/** Un argument plus large que son type pivot n'existe pas dans la machine de référence : il est refusé à l'entrée. */
function paramChecks(ctx: Ctx, ep: Entrypoint): string[] {
  const out: string[] = [];
  for (const p of ep.params) {
    if (!isInt(p.type) || p.type.bits >= 128) continue;
    const name = ctx.scopes[0]!.get(p.name)!.clar;
    out.push(`(asserts! ${inBounds(name, p.type)} (err u${BAD_ARGS}))`);
  }
  return out;
}

function inBounds(name: string, t: IntType): string {
  const [lo, hi] = bounds(t);
  return t.k === "uint" ? `(<= ${name} u${hi})` : `(and (>= ${name} ${lo}) (<= ${name} ${hi}))`;
}

function lookup(ctx: Ctx, name: string): Local {
  for (let i = ctx.scopes.length - 1; i >= 0; i--) {
    const l = ctx.scopes[i]!.get(name);
    if (l) return l;
  }
  throw new Untranslatable(`variable ${name} inconnue`);
}

function localsOf(ctx: Ctx): Locals {
  const out: Locals = new Map();
  for (const s of ctx.scopes) for (const [k, v] of s) out.set(k, v.type);
  return out;
}

const typeOf = (ctx: Ctx, e: Expr): Type | undefined => typeOfExpr(ctx.m, localsOf(ctx), e);

function emitSeq(ctx: Ctx, ep: Entrypoint, stmts: Stmt[], tail: () => string): string {
  if (!stmts.length) return tail();
  const [s, ...rest] = stmts;
  const cont = () => emitSeq(ctx, ep, rest, tail);
  switch (s!.k) {
    case "let": {
      const type = s!.type ?? typeOf(ctx, s!.init);
      if (!type) throw new Untranslatable(`variable ${s!.name} : type inconnu`);
      cType(type);
      const init = typed(ctx, s!.init, type);
      const name = claim(ctx.taken, s!.name);
      ctx.scopes[ctx.scopes.length - 1]!.set(s!.name, { clar: name, type });
      return `(let ((${name} ${init})) ${cont()})`;
    }
    case "assign": {
      if (s!.checked?.error) throw new Untranslatable("affectation dont le débordement a sa propre erreur : pas encore écrite en Clarity");
      const value: Expr = s!.op ? { k: "bin", op: s!.op, l: s!.target, r: s!.value } : s!.value;
      if (s!.target.k === "var") {
        // Clarity n'a pas d'affectation : la suite lit un nouveau `let`, rangé dans la portée où la variable est née
        const local = lookup(ctx, s!.target.name);
        const init = typed(ctx, value, local.type);
        local.clar = claim(ctx.taken, s!.target.name);
        return `(let ((${local.clar} ${init})) ${cont()})`;
      }
      return `(begin ${assign(ctx, s!.target, value)} ${cont()})`;
    }
    case "require":
      return `(begin (asserts! ${expr(ctx, s!.cond)} (err ${errLit(ctx, s!.error)})) ${cont()})`;
    case "if": {
      // La suite est écrite dans chaque branche (un `return` de la branche ne l'exécute pas). Chaque branche a sa
      // copie des portées : un `let` de la branche disparaît à sa fin, une réaffectation d'une variable d'avant reste.
      const cond = expr(ctx, s!.cond);
      const scopes = ctx.scopes;
      const taken = ctx.taken;
      const branch = (stmts: Stmt[]) => {
        ctx.scopes = [...scopes.map((x) => new Map([...x].map(([k, v]) => [k, { ...v }]))), new Map()];
        ctx.taken = new Set(taken);
        return emitSeq(ctx, ep, stmts, () => {
          ctx.scopes = ctx.scopes.slice(0, scopes.length);
          return cont();
        });
      };
      const thenS = branch(s!.then);
      const elseS = branch(s!.else ?? []);
      ctx.scopes = scopes;
      ctx.taken = taken;
      return `(if ${cond} ${thenS} ${elseS})`;
    }
    case "return": {
      if (!s!.value) {
        if (ep.returns) throw new Untranslatable("retour sans valeur dans une fonction qui en renvoie une");
        return "(ok true)";
      }
      if (!ep.returns) throw new Untranslatable("valeur renvoyée par une fonction qui n'en déclare pas");
      return `(ok ${typed(ctx, s!.value, ep.returns)})`;
    }
    case "revert":
      return `(err ${errLit(ctx, s!.error)})`;
    case "transfer":
      return `(begin ${stx(ctx, s!)} ${cont()})`;
    case "note":
      return cont();
    default:
      throw new Untranslatable(`instruction ${s!.k} : pas encore écrite en Clarity`);
  }
}

function stateOf(ctx: Ctx, state: string, layout: "value" | "map"): { name: string; value: Type; key?: Type } {
  const declared = ctx.m.state.find((x) => x.name === state);
  const name = ctx.stateName.get(state);
  if (!declared || !name || ctx.badState.has(state)) throw new Untranslatable(`état ${state} non représentable en Clarity`);
  if (declared.layout !== layout) throw new Untranslatable(`état ${state} : pas ${layout === "map" ? "une map" : "une variable"}`);
  return { name, value: declared.value, ...(declared.key ? { key: declared.key } : {}) };
}

function assign(ctx: Ctx, target: Expr, value: Expr): string {
  // Rien n'est revérifié au rangement : la machine de référence ne le fait pas non plus, c'est le calcul qui déborde.
  if (target.k === "stateVal") {
    const st = stateOf(ctx, target.state, "value");
    return `(var-set ${st.name} ${typed(ctx, value, st.value)})`;
  }
  if (target.k === "mapGet") {
    const st = stateOf(ctx, target.state, "map");
    return `(map-set ${st.name} ${typed(ctx, target.key, st.key)} ${typed(ctx, value, st.value)})`;
  }
  throw new Untranslatable("affectation autre qu'une variable ou une map");
}

function stx(ctx: Ctx, s: Extract<Stmt, { k: "transfer" }>): string {
  if (s.asset.kind !== "native") throw new Untranslatable("jeton tiers : pas encore écrit en Clarity");
  if (s.from.k !== "contract") throw new Untranslatable("transfert natif depuis l'appelant : dans le pivot il passe par le montant joint, Clarity n'a pas de msg.value");
  const amount = intExpr(ctx, s.amount, "uint");
  const self = "(as-contract tx-sender)";
  const lack = `(err u${INSUFFICIENT})`;
  const a = claim(ctx.taken, `amount_${++ctx.tmp}`);
  if (s.to.k === "contract") return `(let ((${a} ${amount})) (asserts! (>= (stx-get-balance ${self}) ${a}) ${lack}))`;
  // Destinataire et montant sont calculés ici, hors de `as-contract`. `stx-transfer?` refuse un montant nul (err u3) et
  // un virement à soi-même (err u2) ; le pivot les accepte, sans effet : seul le solde est alors vérifié.
  const to = claim(ctx.taken, `to_${ctx.tmp}`);
  return `(let ((${a} ${amount}) (${to} ${expr(ctx, s.to.expr)})) (if (or (is-eq ${a} u0) (is-eq ${to} ${self})) (asserts! (>= (stx-get-balance ${self}) ${a}) ${lack}) (unwrap! (as-contract (stx-transfer? ${a} tx-sender ${to})) ${lack})))`;
}

/** Revérifie un calcul à la largeur de son type pivot. À 128 bits, c'est Clarity qui arrête l'appel. */
function bounded(ctx: Ctx, value: string, t: IntType): string {
  if (t.bits >= 128) return value;
  const name = claim(ctx.taken, `bound_${++ctx.tmp}`);
  return `(let ((${name} ${value})) (begin (asserts! ${inBounds(name, t)} (err u${ARITH})) ${name}))`;
}

function errLit(ctx: Ctx, name: string): string {
  const code = ctx.errors.get(name);
  if (code === undefined) throw new Untranslatable(`erreur ${name} sans numéro`);
  return `u${code}`;
}

function cType(t: Type): string {
  if (t.k === "uint") {
    if (t.bits > 128) throw new Untranslatable(`uint${t.bits} : Clarity n'a que des uint de 128 bits`);
    return "uint";
  }
  if (t.k === "int") {
    if (t.bits > 128) throw new Untranslatable(`int${t.bits} : Clarity n'a que des int de 128 bits`);
    return "int";
  }
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "principal";
  if (t.k === "bytes32") return "(buff 32)";
  if (t.k === "fbytes") return `(buff ${t.len})`;
  throw new Untranslatable(`type ${t.k} : pas encore écrit en Clarity`);
}

function zero(t: Type): string {
  if (t.k === "uint") return "u0";
  if (t.k === "int") return "0";
  if (t.k === "bool") return "false";
  if (t.k === "bytes32") return `0x${"00".repeat(32)}`;
  if (t.k === "fbytes") return `0x${"00".repeat(t.len)}`;
  throw new Untranslatable(`type ${t.k} : pas de valeur nulle en Clarity`);
}

function intType(t: Type | undefined, what: string): IntType {
  if (!isInt(t)) throw new Untranslatable(`${what} : type entier inconnu`);
  cType(t);
  return t;
}

/** Une expression rangée dans un emplacement de type `t` (entier : dans le genre uint/int de `t`). */
function typed(ctx: Ctx, e: Expr, t: Type | undefined): string {
  if (isInt(t)) {
    cType(t);
    return intExpr(ctx, e, t.k);
  }
  if (t && isInt(typeOf(ctx, e))) throw new Untranslatable(`entier rangé dans un ${t.k}`);
  return expr(ctx, e);
}

/**
 * Une expression entière du genre voulu. Un littéral prend le genre de son voisin (la machine de
 * référence compare des nombres, Clarity refuse `(+ u1 1)`) ; un uint mêlé à un int sans conversion bloque.
 */
function intExpr(ctx: Ctx, e: Expr, kind: "uint" | "int"): string {
  if (e.k === "lit") {
    if (e.type.k !== "uint" && e.type.k !== "int") throw new Untranslatable(`littéral ${e.type.k} là où un entier est attendu`);
    let v: bigint;
    try {
      v = BigInt(e.value);
    } catch {
      throw new Untranslatable(`littéral ${e.value} : pas un entier`);
    }
    const [lo, hi] = bounds({ k: kind, bits: 128 });
    if (v < lo || v > hi) throw new Untranslatable(`littéral ${e.value} : hors d'un ${kind} de 128 bits`);
    return kind === "uint" ? `u${v}` : `${v}`;
  }
  const t = typeOf(ctx, e);
  if (!isInt(t)) throw new Untranslatable(`${e.k} : entier attendu, type ${t?.k ?? "inconnu"}`);
  cType(t);
  if (t.k !== kind) throw new Untranslatable("uint et int mêlés sans conversion : pas encore écrit en Clarity");
  return expr(ctx, e);
}

function expr(ctx: Ctx, e: Expr): string {
  switch (e.k) {
    case "lit":
      if (e.type.k === "uint" || e.type.k === "int") return intExpr(ctx, e, e.type.k);
      if (e.type.k === "bool") {
        if (e.value !== "true" && e.value !== "false") throw new Untranslatable(`littéral booléen ${e.value}`);
        return e.value;
      }
      if (e.type.k === "address") {
        const v = e.value.replace(/^'/, "");
        if (!/^S[0-9A-Z]{20,60}(\.[A-Za-z][A-Za-z0-9_-]*)?$/.test(v)) throw new Untranslatable(`adresse littérale ${e.value} : pas un principal Stacks`);
        return `'${v}`;
      }
      if (e.type.k === "bytes32" || e.type.k === "fbytes" || e.type.k === "bytes") {
        const v = e.value.replace(/^0x/, "");
        if (!/^([0-9a-fA-F]{2})*$/.test(v)) throw new Untranslatable("littéral d'octets : pas de l'hexadécimal");
        return `0x${v}`;
      }
      throw new Untranslatable(`littéral ${e.type.k} : pas encore écrit en Clarity`);
    case "var":
      return lookup(ctx, e.name).clar;
    case "const": {
      const name = ctx.constName.get(e.name);
      if (!name) throw new Untranslatable(`constante ${e.name} non écrite en Clarity`);
      return name;
    }
    case "caller":
      return "contract-caller";
    case "self":
      return "(as-contract tx-sender)";
    case "stateVal":
      return `(var-get ${stateOf(ctx, e.state, "value").name})`;
    case "mapGet": {
      const st = stateOf(ctx, e.state, "map");
      return `(default-to ${zero(st.value)} (map-get? ${st.name} ${typed(ctx, e.key, st.key)}))`;
    }
    case "bin":
      return bin(ctx, e);
    case "un": {
      if (e.op === "!") return `(not ${expr(ctx, e.e)})`;
      if (e.op === "-") {
        const t = intType(typeOf(ctx, e.e), "négation");
        const x = intExpr(ctx, e.e, t.k);
        // uint : 0 - x, qui déborde sauf pour zéro, comme dans la machine de référence
        return t.k === "uint" ? `(- u0 ${x})` : bounded(ctx, `(- ${x})`, t);
      }
      throw new Untranslatable(`opérateur unaire ${e.op} : pas encore écrit en Clarity`);
    }
    case "cast": {
      const from = typeOf(ctx, e.e);
      if (!isInt(from) || !isInt(e.to)) throw new Untranslatable("conversion autre qu'entre entiers : pas encore écrite en Clarity");
      cType(e.to);
      const x = intExpr(ctx, e.e, from.k);
      if (from.k === "uint" && e.to.k === "uint") return e.to.bits < from.bits && e.to.bits < 128 ? `(mod ${x} u${1n << BigInt(e.to.bits)})` : x;
      if (from.k === "int" && e.to.k === "int" && e.to.bits >= from.bits) return x;
      throw new Untranslatable(`conversion ${from.k}${from.bits} → ${e.to.k}${e.to.bits} : pas encore écrite en Clarity`);
    }
    case "cond": {
      const t = typeOf(ctx, e);
      return `(if ${expr(ctx, e.c)} ${typed(ctx, e.t, t)} ${typed(ctx, e.f, t)})`;
    }
    case "call":
      if (e.fn === "balance" && e.asset?.kind === "native" && e.args.length === 1) return `(stx-get-balance ${expr(ctx, e.args[0]!)})`;
      throw new Untranslatable(`fonction ${e.fn} : pas encore écrite en Clarity`);
    default:
      throw new Untranslatable(`${e.k} : pas encore écrit en Clarity`);
  }
}

/** Genre (uint/int) commun aux deux côtés d'une comparaison ; `undefined` si aucun n'est entier. */
function sharedKind(ctx: Ctx, l: Expr, r: Expr): "uint" | "int" | undefined {
  const tl = typeOf(ctx, l);
  const tr = typeOf(ctx, r);
  const pick = l.k === "lit" && r.k !== "lit" ? tr : tl;
  if (isInt(pick)) return pick.k;
  const other = pick === tl ? tr : tl;
  return isInt(other) ? other.k : undefined;
}

function bin(ctx: Ctx, e: Extract<Expr, { k: "bin" }>): string {
  switch (e.op) {
    case "&&":
      return `(and ${expr(ctx, e.l)} ${expr(ctx, e.r)})`; // `and` et `or` s'arrêtent au premier résultat, comme le pivot
    case "||":
      return `(or ${expr(ctx, e.l)} ${expr(ctx, e.r)})`;
    case "==":
    case "!=":
    case "<":
    case "<=":
    case ">":
    case ">=": {
      const kind = sharedKind(ctx, e.l, e.r);
      let l: string;
      let r: string;
      if (kind) {
        l = intExpr(ctx, e.l, kind);
        r = intExpr(ctx, e.r, kind);
      } else {
        if (e.op !== "==" && e.op !== "!=") throw new Untranslatable(`comparaison ${e.op} : entiers attendus`);
        const tl = typeOf(ctx, e.l);
        const tr = typeOf(ctx, e.r);
        if (!tl || !tr || tl.k !== tr.k) throw new Untranslatable("égalité entre deux types différents ou inconnus");
        cType(tl);
        l = expr(ctx, e.l);
        r = expr(ctx, e.r);
      }
      if (e.op === "==") return `(is-eq ${l} ${r})`;
      if (e.op === "!=") return `(not (is-eq ${l} ${r}))`;
      return `(${e.op} ${l} ${r})`;
    }
    case "&":
    case "|":
    case "^": {
      const t = typeOf(ctx, e);
      if (t?.k === "bool") {
        const l = expr(ctx, e.l);
        const r = expr(ctx, e.r);
        return e.op === "&" ? `(and ${l} ${r})` : e.op === "|" ? `(or ${l} ${r})` : `(not (is-eq ${l} ${r}))`;
      }
      const it = intType(t, `opérateur ${e.op}`);
      const op = e.op === "&" ? "bit-and" : e.op === "|" ? "bit-or" : "bit-xor";
      return `(${op} ${intExpr(ctx, e.l, it.k)} ${intExpr(ctx, e.r, it.k)})`;
    }
    case "<<":
    case ">>": {
      const t = intType(typeOf(ctx, e.l), `décalage ${e.op}`);
      if (t.k !== "uint") throw new Untranslatable("décalage d'un entier signé : pas encore écrit en Clarity");
      const l = intExpr(ctx, e.l, "uint");
      const r = intExpr(ctx, e.r, "uint");
      const s = claim(ctx.taken, `shift_${++ctx.tmp}`);
      // Clarity décale de (n mod 128) ; le pivot, lui, vide le mot au-delà de sa largeur
      if (e.op === ">>") return `(let ((${s} ${r})) (if (>= ${s} u128) u0 (bit-shift-right ${l} ${s})))`;
      const shifted = `(bit-shift-left ${l} ${s})`;
      return `(let ((${s} ${r})) (if (>= ${s} u128) u0 ${t.bits < 128 ? `(mod ${shifted} u${1n << BigInt(t.bits)})` : shifted}))`;
    }
    default: {
      // + - * / % ** : le type du calcul est celui de la machine de référence, c'est lui qui borne le résultat
      const t = intType(typeOf(ctx, e), `opérateur ${e.op}`);
      const l = intExpr(ctx, e.l, t.k);
      const r = intExpr(ctx, e.r, t.k);
      if (e.op === "**") {
        if (t.k !== "uint") throw new Untranslatable("puissance d'un entier signé : pas encore écrite en Clarity");
        const b = claim(ctx.taken, `base_${++ctx.tmp}`);
        const x = claim(ctx.taken, `exp_${ctx.tmp}`);
        // 0 et 1 à une puissance non nulle : pas de `pow`, qui refuse un exposant de plus de 32 bits
        return bounded(ctx, `(let ((${b} ${l}) (${x} ${r})) (if (and (<= ${b} u1) (> ${x} u0)) ${b} (pow ${b} ${x})))`, t);
      }
      const op = e.op === "%" ? "mod" : e.op;
      return bounded(ctx, `(${op} ${l} ${r})`, t);
    }
  }
}
