// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Cardano (langage Aiken, Plutus V3).
//
// Même contrat que les autres générateurs : tout élément `opaque` (ou non traduisible
// ici) devient un TODO et le point d'entrée concerné échoue avec `NotPorted`. Rien
// n'est deviné.
//
// Cardano n'a pas de « contrat avec mémoire » : un validateur dit seulement si une
// transaction a le droit de dépenser une sortie (modèle eUTXO). Choix de modèle
// (documentés dans PORTING_NOTES.md généré) :
// - état     → UNE sortie (UTXO) à l'adresse du script, dont le datum contient tout
//              l'état ; elle est repérée par un jeton unique (« jeton d'état ») émis
//              une seule fois par le même script ;
// - appel    → une transaction qui dépense cette sortie et la recrée ; le validateur
//              recalcule l'état attendu et exige que le nouveau datum lui soit égal ;
// - records / map → listes de paires dans le datum (simple, mais taille limitée) ;
// - appelant → une clé (28 octets) donnée dans le redeemer et qui doit signer ;
// - natif    → ADA en lovelace ; jetons → actifs natifs (policy ++ nom) ;
// - temps    → borne basse de l'intervalle de validité, intervalle borné ;
// - entiers  → `Int` sans limite : les bornes d'origine sont revérifiées à chaque calcul ;
// - lectures (view) → pas de transaction : l'état se lit hors chaîne dans le datum ;
// - sous-programme (`icall`) → une fonction `sub_<nom>(st, env, fx, arguments) -> (State, Fx[, valeur])` ;
// - boucle (`while`) → Aiken n'en a pas : une fonction récursive `loop_…`, avec un compteur de tours
//              (`fuel`) au plafond de la machine de référence (`OutOfGas` au-delà) ;
// - `signed(x)` → x est l'appelant ou figure parmi les signataires de la transaction (`extra_signatories`).
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Asset, type Entrypoint, type Expr, type FunctionDef, type Party, type PivotModule, type Stmt, type Type } from "./ir.ts";

export interface AikenOptions {
  /** nom du projet Aiken, forme `organisation/nom` (défaut : `pivot/<nom>`) */
  projectName?: string;
  generator?: string;
  /** version de la bibliothèque standard Aiken (défaut : v2.2.0) */
  stdlibVersion?: string;
  /** largeur maximale de l'intervalle de validité, en millisecondes (défaut : 600000) */
  maxValidityMs?: number;
  /** plafond de tours d'une boucle (défaut : celui de la machine de référence, 100000) */
  maxLoopTurns?: number;
}

/** Plafond de tours d'une boucle : celui de la machine de référence (src/vm.ts, MAX_LOOP_TURNS). */
const MAX_LOOP_TURNS = 100_000;
/** Longueur maximale d'un texte produit par `concat` (src/vm.ts, MAX_TEXT_LENGTH). */
const MAX_TEXT_LENGTH = 1024;

export interface AikenProject {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  validatorName: string;
  /** points d'entrée générés / bloqués par `NotPorted` ; `offchain` = lectures faites hors chaîne */
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; offchain: string[] };
}

const KEYWORDS = new Set([
  "if", "else", "when", "is", "fn", "let", "expect", "use", "pub", "type", "opaque", "const", "validator", "test", "trace", "fail", "todo", "and", "or", "as", "via", "error", "bench", "once",
  // noms réservés par le code généré
  "st", "fx", "env", "action", "self", "now", "require", "chk", "pay", "receive", "dispatch", "fuel", "cosigned",
]);

export function snake(s: string): string {
  if (/^[A-Z0-9_]+$/.test(s)) return s.toLowerCase();
  return s
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .toLowerCase();
}
function pascal(s: string): string {
  return snake(s)
    .split("_")
    .filter(Boolean)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join("");
}
function ident(s: string): string {
  const c = snake(s).replace(/^_+/, "") || "x";
  return KEYWORDS.has(c) || /^[0-9]/.test(c) || /^(tmp|ep|pairs|key|sub|loop|text)_/.test(c) ? `${c}_` : c;
}

class Untranslatable extends Error {}

const isInt = (t: Type | undefined): t is Extract<Type, { k: "uint" | "int" }> => t?.k === "uint" || t?.k === "int";
const isBytes = (t: Type | undefined): boolean => !!t && (t.k === "bytes" || t.k === "bytes32" || t.k === "fbytes" || t.k === "string" || t.k === "address" || (t.k === "array" && t.of.k === "uint" && t.of.bits <= 8));

function hex(bytes: Uint8Array | Buffer): string {
  return `#"${Buffer.from(bytes).toString("hex")}"`;
}

function bounds(t: Extract<Type, { k: "uint" | "int" }>): [bigint, bigint] {
  if (t.k === "uint") return [0n, (1n << BigInt(t.bits)) - 1n];
  return [-(1n << BigInt(t.bits - 1)), (1n << BigInt(t.bits - 1)) - 1n];
}

/** Bornes d'un type entier, sous forme de constantes nommées (déclarées à la demande). */
function range(ctx: Ctx, t: Extract<Type, { k: "uint" | "int" }>): string {
  const [lo, hi] = bounds(t);
  if (t.k === "uint") {
    ctx.limits.set(`max_u${t.bits}`, hi);
    return `0, max_u${t.bits}`;
  }
  ctx.limits.set(`min_i${t.bits}`, lo);
  ctx.limits.set(`max_i${t.bits}`, hi);
  return `min_i${t.bits}, max_i${t.bits}`;
}

interface Ctx {
  m: PivotModule;
  limits: Map<string, bigint>;
  ep?: Entrypoint;
  scope: Map<string, Type | undefined>;
  tmp: number;
  enumVariant: (type: string, variant: string) => string;
  badConsts: Set<string>;
  warnings: Set<string>;
  /** nom de la fonction Aiken en cours d'écriture (sert à nommer ses boucles) */
  owner: string;
  /** lignes par lesquelles la fonction en cours rend la main sur un `return` */
  ret: (value?: string) => string[];
  /** valeur de la fonction en cours quand son corps arrive au bout sans `return` */
  end: string;
  /** lignes à placer avant l'instruction en cours (appels de sous-programmes sortis d'une expression) */
  pre: string[];
  /** expression entière de l'instruction en cours : seul endroit où un sous-programme qui modifie l'état peut être appelé */
  top?: Expr;
  /** > 0 : on écrit une partie d'expression évaluée sous condition (&&, ||, ?:) */
  lazy: number;
  /** partagé par tout le module : sous-programmes, fonctions de boucle produites, compteur */
  shared: Shared;
}

interface SubInfo {
  fn: FunctionDef;
  /** ni écriture d'état ni transfert : l'instant de l'appel ne change rien à ce que lisent les autres */
  pure: boolean;
  /** pourquoi le sous-programme n'a pas pu être écrit (ses appelants sont alors bloqués) */
  blocked?: string;
}
interface Shared {
  subs: Map<string, SubInfo>;
  helpers: string[];
  loops: number;
  /** le module utilise une boucle : la constante du plafond est déclarée */
  usesLoops: boolean;
}

/** Type Aiken d'un type pivot. */
export function aikenType(t: Type): string {
  switch (t.k) {
    case "uint":
    case "int":
      return "Int";
    case "bool":
      return "Bool";
    case "address":
    case "bytes32":
    case "fbytes":
    case "bytes":
    case "string":
      return "ByteArray";
    case "array":
      return t.of.k === "uint" && t.of.bits <= 8 ? "ByteArray" : `List<${aikenType(t.of)}>`;
    case "named":
      return pascal(t.name);
    case "opaque":
      throw new Untranslatable(`type source non traduit : ${t.text}`);
  }
}

/** Nom du constructeur d'un variant d'enum (préfixé par son type s'il est ambigu ou réservé). */
function variantNamer(m: PivotModule): (type: string, variant: string) => string {
  const allVariants = m.types.filter((t) => t.kind === "enum").flatMap((t) => (t.variants ?? []).map((v) => pascal(v)));
  const reserved = new Set([...m.types.map((t) => pascal(t.name)), "State", "Action", "Call", "Env", "Fx", "Some", "None", "True", "False", "Pair", "Finite", "Script", "VerificationKey"]);
  return (type, variant) => {
    const v = pascal(variant);
    return allVariants.filter((x) => x === v).length > 1 || reserved.has(v) ? `${pascal(type)}${v}` : v;
  };
}

/**
 * Noms que le code produit donne aux éléments d'un module : pour qui écrit, hors chaîne ou dans un
 * test, un état (`State { … }`), une action (`DoNom { … }`) ou une clé (`key_nom(…)`).
 */
export function aikenNames(m: PivotModule): { validator: string; type: (name: string) => string; field: (name: string) => string; variant: (type: string, variant: string) => string; action: (entrypoint: string) => string; keyFn: (name: string) => string } {
  return { validator: ident(m.name), type: pascal, field: ident, variant: variantNamer(m), action: (ep) => `Do${pascal(ep)}`, keyFn: (name) => `key_${snake(name)}` };
}

export function generateAiken(m: PivotModule, opts: AikenOptions = {}): AikenProject {
  const validatorName = ident(m.name);
  const warnings = new Set<string>();
  const enumVariant = variantNamer(m);
  const limits = new Map<string, bigint>();
  const shared: Shared = { subs: new Map(), helpers: [], loops: 0, usesLoops: false };
  const base = (): Ctx => ({ m, limits, scope: new Map(), tmp: 0, enumVariant, badConsts: new Set(), warnings, owner: "const", ret: () => ["(st, fx)"], end: "(st, fx)", pre: [], lazy: 0, shared });
  const o: string[] = [];
  const failedTypes = new Map<string, string>();
  const declType = (t: Type, where: string): string => {
    try {
      return aikenType(t);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      failedTypes.set(where, e.message);
      return "Data";
    }
  };

  o.push(`//// ${validatorName} — porté vers Cardano (Aiken) depuis ${m.source.chain}${m.source.framework ? ` / ${m.source.framework}` : ""}.`);
  o.push(`//// Généré depuis le format pivot ${m.pivot}${opts.generator ? ` par ${opts.generator}` : ""}. Licence d'origine : ${m.source.license ?? "inconnue"} (voir PORTING_NOTES.md).`);
  o.push("//// NON AUDITÉ : relire, tester et faire auditer avant tout dépôt de valeur.", "");
  o.push("use aiken/builtin", "use aiken/collection/list", "use aiken/interval.{Finite}", "use cardano/address.{Credential, Script, VerificationKey}", "use cardano/assets.{PolicyId, Value}", "use cardano/transaction.{InlineDatum, Output, OutputReference, Transaction}", "");

  // ── types déclarés
  for (const t of m.types) {
    if (t.doc) o.push(`/// ${one(t.doc)}`);
    if (t.kind === "enum") {
      o.push(`pub type ${pascal(t.name)} {`, ...(t.variants ?? []).map((v) => `  ${enumVariant(t.name, v)}`), "}", "");
    } else {
      const fields = t.fields ?? [];
      if (!fields.length) o.push(`pub type ${pascal(t.name)} {`, `  ${pascal(t.name)}`, "}", "");
      else o.push(`pub type ${pascal(t.name)} {`, ...fields.map((f) => `  ${ident(f.name)}: ${declType(f.type, `${t.name}.${f.name}`)},`), "}", "");
    }
  }

  // ── état
  o.push("/// Tout l'état du contrat : c'est le datum de la sortie d'état.");
  o.push("pub type State {");
  if (!m.state.length) o.push("  State");
  for (const s of m.state) {
    if (s.doc) o.push(`  /// ${one(s.doc)}`);
    const v = declType(s.value, s.name);
    if (s.layout === "value") o.push(`  ${ident(s.name)}: ${v},`);
    else if (s.layout === "map") o.push(`  ${ident(s.name)}: Pairs<${declType(s.key!, s.name)}, ${v}>,`);
    else o.push(`  ${ident(s.name)}: Pairs<ByteArray, ${v}>,`);
  }
  o.push("}", "");
  const zctx = base();
  o.push("/// État à la création du contrat : valeurs nulles, tables vides.", "pub fn initial_state() -> State {");
  if (!m.state.length) o.push("  State");
  else {
    o.push("  State {");
    for (const s of m.state) {
      let z = "[]";
      if (s.layout === "value") {
        try {
          z = zero(zctx, s.value);
        } catch (e) {
          if (!(e instanceof Untranslatable)) throw e;
          failedTypes.set(s.name, e.message);
          z = "fail";
        }
      }
      o.push(`    ${ident(s.name)}: ${z},`);
    }
    o.push("  }");
  }
  o.push("}", "");

  // ── constantes
  const constCtx = base();
  for (const c of m.consts) {
    try {
      o.push(`const ${ident(c.name)}: ${aikenType(c.type)} = ${expr(constCtx, c.value)}`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      constCtx.badConsts.add(c.name);
      warnings.add(`Constante \`${c.name}\` non traduite (${e.message}) : les fonctions qui l'utilisent sont bloquées.`);
    }
  }
  if (m.consts.length) o.push("");
  o.push(`const max_validity_ms: Int = ${opts.maxValidityMs ?? 600000}`, "", `const state_token: ByteArray = ${hex(Buffer.from("state"))}`, "");

  // ── clés
  for (const k of m.keyFns) {
    if (k.doc) o.push(`/// ${one(k.doc)}`);
    o.push("/// Clé d'un enregistrement : blake2b-256 des parties (différente de l'adresse d'origine).");
    o.push(`pub fn key_${snake(k.name)}(${k.params.map((p) => `${ident(p.name)}: ${declType(p.type, k.name)}`).join(", ")}) -> ByteArray {`);
    const parts = k.parts.map((p) => {
      if (p.k === "lit") return hex(Buffer.from(p.value, "utf8"));
      const t = k.params.find((x) => x.name === p.name)?.type;
      return isBytes(t) ? ident(p.name) : `builtin.serialise_data(${ident(p.name)})`;
    });
    o.push(`  builtin.blake2b_256(${parts.reduceRight((acc, p) => (acc ? `builtin.append_bytearray(${p}, ${acc})` : p), "") || '#""'})`, "}", "");
  }

  // ── points d'entrée
  const blockedNames: string[] = [];
  const offchain: string[] = [];
  const variants: string[] = [];
  const arms: string[] = [];
  const fns: string[] = [];
  // ── sous-programmes : des fonctions ordinaires, écrites avant leurs appelants
  for (const f of m.functions ?? []) {
    const info: SubInfo = { fn: f, pure: isPureSub(f, shared.subs) };
    const name = `sub_${snake(f.name)}`;
    const ctx: Ctx = { ...base(), ep: { name: f.name, params: f.params, body: f.body, ...(f.returns ? { returns: f.returns } : {}) }, badConsts: constCtx.badConsts, owner: name };
    // la valeur rendue voyage avec l'état et les effets : le sous-programme voit et modifie le même appel
    ctx.ret = (v) => {
      if (f.returns && v === undefined) throw new Untranslatable(`sous-programme ${f.name} : \`return\` sans valeur`);
      return f.returns ? [`(st, fx, ${v})`] : ["(st, fx)"];
    };
    ctx.end = f.returns ? 'fail @"NoReturnValue"' : "(st, fx)";
    try {
      const opaque = countOpaque(ctx.ep!);
      if (opaque > 0) throw new Untranslatable(firstOpaque(ctx.ep!));
      for (const p of f.params) {
        aikenType(p.type);
        ctx.scope.set(p.name, p.type);
      }
      const body = seq(ctx, f.body, ctx.end);
      const params = f.params.map((p) => `${ident(p.name)}: ${aikenType(p.type)}`);
      if (f.doc) fns.push(`/// ${one(f.doc)}`);
      fns.push(`/// Sous-programme \`${f.name}\` : même appel (appelant, signataires, état) que le point d'entrée qui l'appelle.`);
      fns.push(`fn ${name}(${["st: State", "env: Env", "fx: Fx", ...params].join(", ")}) -> (State, Fx${f.returns ? `, ${aikenType(f.returns)}` : ""}) {`, ...indent(body), "}", "");
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      info.blocked = e.message;
      warnings.add(`Sous-programme \`${f.name}\` non traduit (${e.message}) : les points d'entrée qui l'appellent sont bloqués.`);
    }
    shared.subs.set(f.name, info);
  }
  for (const ep of m.entrypoints) {
    if (ep.view) {
      offchain.push(ep.name);
      continue;
    }
    const ctor = `Do${pascal(ep.name)}`;
    const ctx: Ctx = { ...base(), ep, badConsts: constCtx.badConsts, owner: `ep_${snake(ep.name)}` };
    ctx.ret = (v) => (v === undefined ? ["(st, fx)"] : ["// valeur de retour ignorée : sur Cardano elle se lit hors chaîne", "(st, fx)"]);
    let body: string[] | undefined;
    let why = "";
    try {
      if (countOpaque(ep) > 0) throw new Untranslatable(firstOpaque(ep));
      for (const p of ep.params) {
        aikenType(p.type);
        ctx.scope.set(p.name, p.type);
      }
      body = seq(ctx, ep.body, ctx.end);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      why = e.message;
    }
    if (ep.doc) fns.push(`/// ${one(ep.doc)}`);
    if (!body) {
      blockedNames.push(ep.name);
      warnings.add(`\`${ep.name}\` bloqué : ${why}.`);
      variants.push(`  /// NON PORTÉ : ${one(why)}`, `  ${ctor}`);
      arms.push(`    // TODO(port): ${one(why)}`, `    ${ctor} -> fail @"NotPorted"`);
      continue;
    }
    const params = ep.params.map((p) => `${ident(p.name)}: ${aikenType(p.type)}`);
    variants.push(params.length ? `  ${ctor} { ${params.join(", ")} }` : `  ${ctor}`);
    const args = ["st", "env", "fx", ...ep.params.map((p) => ident(p.name))].join(", ");
    const nativeIn = hasNativeDeposit(m, ep.body);
    const settle = nativeIn ? "settle_exact" : ep.payable ? "settle_payable" : "settle_none";
    arms.push(`    ${ctor}${params.length ? ` { ${ep.params.map((p) => ident(p.name)).join(", ")} }` : ""} -> ${settle}(env, ep_${snake(ep.name)}(${args}))`);
    for (const n of ep.notes ?? []) fns.push(`/// ${one(n)}`);
    fns.push(`fn ep_${snake(ep.name)}(${["st: State", "env: Env", "fx: Fx", ...params].join(", ")}) -> (State, Fx) {`, ...indent(body), "}", "");
  }
  o.push("/// Une action = un point d'entrée du contrat d'origine, avec ses arguments.", "pub type Action {");
  o.push(...(variants.length ? variants : ["  DoNothing"]), "}", "");
  o.push("/// Redeemer : qui appelle (clé qui doit signer), combien d'ADA (lovelace) il joint, et l'action.");
  o.push("pub type Call {", "  caller: ByteArray,", "  attached: Int,", "  action: Action,", "}", "");
  o.push(RUNTIME, "");
  const limitsAt = o.length;
  if (shared.usesLoops) o.push("// plafond de tours d'une boucle (celui de la machine de référence)", "", `const max_loop_turns: Int = ${opts.maxLoopTurns ?? MAX_LOOP_TURNS}`, "");
  o.push(...fns);
  if (shared.helpers.length) o.push("// ── boucles : une fonction récursive par `while` du contrat d'origine", "", ...shared.helpers);
  o.push("fn dispatch(st: State, env: Env, action: Action) -> (State, Fx) {");
  o.push('  let fx = Fx { delta: [Pair(#"", env.attached)], pays: [], claimed: 0 }');
  o.push("  when action is {", ...(arms.length ? arms : ['    DoNothing -> fail @"NotPorted"']), "  }", "}", "");
  o.push(validator(validatorName));
  const lim = [...limits].sort(([a], [b]) => a.localeCompare(b, undefined, { numeric: true })).flatMap(([n, v]) => [`const ${n}: Int = ${v}`, ""]);
  if (lim.length) o.splice(limitsAt, 0, "// bornes des types entiers d'origine", "", ...lim);

  for (const [where, msg] of failedTypes) warnings.add(`Type de \`${where}\` non traduit (${msg}) : remplacé par \`Data\`.`);
  if (m.events.length) warnings.add("Cardano n'a pas d'événements : les `emit` sont remplacés par un commentaire. Les changements se lisent dans les datums successifs.");
  const total = m.entrypoints.length;
  return {
    files: {
      "aiken.toml": aikenToml(opts.projectName ?? `pivot/${validatorName}`, opts.stdlibVersion ?? "v2.2.0", m),
      [`validators/${validatorName}.ak`]: o.join("\n"),
      "PORTING_NOTES.md": notes(m, validatorName, blockedNames, offchain, [...warnings]),
      ".gitignore": "build/\nplutus.json\n",
    },
    validatorName,
    stats: { entrypoints: total, blocked: blockedNames.length, blockedNames, offchain },
  };
}

// ───────────────────────────── code fixe du validateur

const RUNTIME = `// ───────────────────────────── exécution (code commun, généré tel quel)

/// Contexte d'un appel.
pub type Env {
  caller: ByteArray,
  own: ByteArray,
  attached: Int,
  held: Value,
  tx: Transaction,
}

/// Effets sur les actifs, accumulés pendant l'appel puis vérifiés sur la transaction.
/// - delta : variation attendue de ce que détient le contrat, par actif (policy ++ nom ; #"" = ADA) ;
/// - pays : paiements exigés (destinataire, actif, montant) ;
/// - claimed : ADA joint réclamé par des transferts « appelant → contrat ».
pub type Fx {
  delta: Pairs<ByteArray, Int>,
  pays: List<(ByteArray, ByteArray, Int)>,
  claimed: Int,
}

fn require(cond: Bool, msg: String) -> Bool {
  if cond {
    True
  } else {
    trace msg
    False
  }
}

/// Vérifie qu'un entier reste dans les bornes de son type d'origine (sinon l'appel échoue).
fn chk(v: Int, lo: Int, hi: Int) -> Int {
  expect require(v >= lo && v <= hi, @"ArithmeticOverflow")
  v
}

fn pow(b: Int, e: Int) -> Int {
  expect require(e >= 0, @"ArithmeticOverflow")
  if e == 0 {
    1
  } else {
    b * pow(b, e - 1)
  }
}

fn min(a: Int, b: Int) -> Int {
  if a <= b {
    a
  } else {
    b
  }
}

fn max(a: Int, b: Int) -> Int {
  if a >= b {
    a
  } else {
    b
  }
}

fn at(xs: List<a>, i: Int) -> a {
  when xs is {
    [] -> fail @"IndexOutOfBounds"
    [x, ..rest] ->
      if i == 0 {
        x
      } else {
        at(rest, i - 1)
      }
  }
}

fn pairs_find(xs: Pairs<a, b>, key: a) -> Option<b> {
  when xs is {
    [] -> None
    [Pair(k, v), ..rest] ->
      if k == key {
        Some(v)
      } else {
        pairs_find(rest, key)
      }
  }
}

fn pairs_has(xs: Pairs<a, b>, key: a) -> Bool {
  pairs_find(xs, key) != None
}

/// Enregistrement existant, sinon l'appel échoue.
fn pairs_get(xs: Pairs<a, b>, key: a) -> b {
  when pairs_find(xs, key) is {
    Some(v) -> v
    None -> fail @"RecordMissing"
  }
}

/// Élément de table, ou la valeur nulle s'il n'a jamais été écrit.
fn pairs_get_or(xs: Pairs<a, b>, key: a, default: b) -> b {
  when pairs_find(xs, key) is {
    Some(v) -> v
    None -> default
  }
}

fn pairs_put(xs: Pairs<a, b>, key: a, value: b) -> Pairs<a, b> {
  when xs is {
    [] -> [Pair(key, value)]
    [Pair(k, v), ..rest] ->
      if k == key {
        [Pair(key, value), ..rest]
      } else {
        [Pair(k, v), ..pairs_put(rest, key, value)]
      }
  }
}

fn pairs_del(xs: Pairs<a, b>, key: a) -> Pairs<a, b> {
  when xs is {
    [] -> []
    [Pair(k, v), ..rest] ->
      if k == key {
        rest
      } else {
        [Pair(k, v), ..pairs_del(rest, key)]
      }
  }
}

/// Heure de l'appel, en secondes. Cardano ne donne qu'un intervalle de validité :
/// on prend sa borne basse et on exige un intervalle court (max_validity_ms).
fn now(env: Env) -> Int {
  let range = env.tx.validity_range
  expect Finite(lo) = range.lower_bound.bound_type
  expect Finite(hi) = range.upper_bound.bound_type
  expect require(hi - lo <= max_validity_ms, @"ValidityRangeTooWide")
  lo / 1000
}

fn delta_of(delta: Pairs<ByteArray, Int>, unit: ByteArray) -> Int {
  pairs_get_or(delta, unit, 0)
}

/// Quantité d'un actif (policy ++ nom) dans une valeur.
fn qty(v: Value, unit: ByteArray) -> Int {
  let n = builtin.length_of_bytearray(unit)
  if n == 0 {
    assets.lovelace_of(v)
  } else {
    expect require(n >= 28, @"BadAssetId")
    assets.quantity_of(
      v,
      builtin.slice_bytearray(0, 28, unit),
      builtin.slice_bytearray(28, n - 28, unit),
    )
  }
}

/// Ce que le contrat détient à ce stade de l'appel.
fn balance(env: Env, fx: Fx, unit: ByteArray) -> Int {
  qty(env.held, unit) + delta_of(fx.delta, unit)
}

fn signed_by(env: Env, who: ByteArray) -> Bool {
  list.has(env.tx.extra_signatories, who)
}

/// \`who\` a-t-il autorisé l'appel ? L'appelant, ou une clé qui a signé la transaction (cosignataire).
fn cosigned(env: Env, who: ByteArray) -> Bool {
  who == env.caller || list.has(env.tx.extra_signatories, who)
}

/// Écriture décimale d'un entier non signé, en octets.
fn text_of_int(n: Int) -> ByteArray {
  expect require(n >= 0, @"ArithmeticOverflow")
  if n < 10 {
    builtin.cons_bytearray(48 + n, #"")
  } else {
    builtin.append_bytearray(text_of_int(n / 10), builtin.cons_bytearray(48 + n % 10, #""))
  }
}

/// Textes mis bout à bout ; même plafond de longueur que la machine de référence.
fn text_concat(parts: List<ByteArray>) -> ByteArray {
  let out = list.foldr(parts, #"", fn(p, acc) { builtin.append_bytearray(p, acc) })
  expect require(builtin.length_of_bytearray(out) <= ${MAX_TEXT_LENGTH}, @"TextTooLong")
  out
}

/// Mot de 32 octets, poids fort d'abord (même disposition que \`hash\` de la machine de référence).
fn word32(n: Int) -> ByteArray {
  expect require(n >= 0, @"ArithmeticOverflow")
  builtin.integer_to_bytearray(True, 32, n)
}

fn word_ba(b: ByteArray) -> ByteArray {
  let n = builtin.length_of_bytearray(b)
  expect require(n <= 32, @"BadArguments")
  builtin.append_bytearray(builtin.replicate_byte(32 - n, 0), b)
}

/// Un bytes32 lu comme un entier non signé, poids fort d'abord.
fn word_int(b: ByteArray) -> Int {
  expect require(builtin.length_of_bytearray(b) == 32, @"BadArguments")
  builtin.bytearray_to_integer(True, b)
}

/// SHA-256 de mots de 32 octets mis bout à bout.
fn hash_words(words: List<ByteArray>) -> ByteArray {
  builtin.sha2_256(list.foldr(words, #"", fn(w, acc) { builtin.append_bytearray(w, acc) }))
}

/// Octet à l'index \`i\` ; hors bornes, l'appel échoue.
fn byte_at(raw: ByteArray, i: Int) -> Int {
  expect require(i >= 0 && i < builtin.length_of_bytearray(raw), @"IndexOutOfBounds")
  builtin.index_bytearray(raw, i)
}

/// Et, ou, ou exclusif, bit à bit, sur des entiers non signés (Aiken n'a pas l'opérateur).
fn band(a: Int, b: Int) -> Int {
  if a == 0 || b == 0 {
    0
  } else {
    (a % 2) * (b % 2) + 2 * band(a / 2, b / 2)
  }
}

fn bor(a: Int, b: Int) -> Int {
  if a == 0 && b == 0 {
    0
  } else {
    (a % 2) + (b % 2) - (a % 2) * (b % 2) + 2 * bor(a / 2, b / 2)
  }
}

fn bxor(a: Int, b: Int) -> Int {
  if a == 0 && b == 0 {
    0
  } else {
    (if (a % 2) == (b % 2) {
        0
      } else {
        1
      }) + 2 * bxor(a / 2, b / 2)
  }
}

/// Le contrat paie \`amount\` de l'actif \`unit\` à \`to\`.
fn pay(env: Env, fx: Fx, unit: ByteArray, to: ByteArray, amount: Int) -> Fx {
  expect require(amount >= 0, @"NegativeAmount")
  expect require(balance(env, fx, unit) >= amount, @"InsufficientBalance")
  Fx {
    ..fx,
    delta: pairs_put(fx.delta, unit, delta_of(fx.delta, unit) - amount),
    pays: [(to, unit, amount), ..fx.pays],
  }
}

/// \`from\` (qui doit signer) verse \`amount\` de l'actif \`unit\` au contrat.
fn receive(env: Env, fx: Fx, unit: ByteArray, from: ByteArray, amount: Int) -> Fx {
  expect require(amount >= 0, @"NegativeAmount")
  expect require(signed_by(env, from), @"MissingSignature")
  Fx { ..fx, delta: pairs_put(fx.delta, unit, delta_of(fx.delta, unit) + amount) }
}

/// L'appelant verse de l'ADA au contrat : pris sur le montant joint à l'appel.
fn receive_attached(fx: Fx, amount: Int) -> Fx {
  expect require(amount >= 0, @"NegativeAmount")
  Fx { ..fx, claimed: fx.claimed + amount }
}

/// \`from\` (qui doit signer) paie directement \`to\`, sans passer par le contrat.
fn pay_from(env: Env, fx: Fx, unit: ByteArray, from: ByteArray, to: ByteArray, amount: Int) -> Fx {
  expect require(amount >= 0, @"NegativeAmount")
  expect require(signed_by(env, from), @"MissingSignature")
  Fx { ..fx, pays: [(to, unit, amount), ..fx.pays] }
}

/// Le montant joint doit être exactement celui que les transferts ont réclamé.
fn settle_exact(env: Env, r: (State, Fx)) -> (State, Fx) {
  expect require(r.2nd.claimed == env.attached, @"IncorrectNativeAmount")
  r
}

fn settle_payable(_env: Env, r: (State, Fx)) -> (State, Fx) {
  r
}

/// Point d'entrée non payable : aucun ADA ne doit être joint.
fn settle_none(env: Env, r: (State, Fx)) -> (State, Fx) {
  expect require(env.attached == 0, @"IncorrectNativeAmount")
  r
}

fn cred_hash(c: Credential) -> ByteArray {
  when c is {
    VerificationKey(h) -> h
    Script(h) -> h
  }
}

fn sent_to(outputs: List<Output>, to: ByteArray, unit: ByteArray) -> Int {
  list.foldl(
    outputs,
    0,
    fn(o, acc) {
      if cred_hash(o.address.payment_credential) == to {
        acc + qty(o.value, unit)
      } else {
        acc
      }
    },
  )
}

fn owed_to(pays: List<(ByteArray, ByteArray, Int)>, to: ByteArray, unit: ByteArray) -> Int {
  list.foldl(
    pays,
    0,
    fn(p, acc) {
      if p.1st == to && p.2nd == unit {
        acc + p.3rd
      } else {
        acc
      }
    },
  )
}

/// Chaque destinataire reçoit au moins le total qui lui est dû, par actif.
fn pays_ok(outputs: List<Output>, pays: List<(ByteArray, ByteArray, Int)>) -> Bool {
  list.all(
    pays,
    fn(p) { sent_to(outputs, p.1st, p.2nd) >= owed_to(pays, p.1st, p.2nd) },
  )
}

/// La nouvelle sortie d'état contient au moins : l'ancienne valeur + la variation attendue.
/// (Tout actif non concerné, dont le jeton d'état, doit donc y rester.)
fn value_ok(before: Value, after: Value, delta: Pairs<ByteArray, Int>) -> Bool {
  let kept =
    list.all(
      assets.flatten(before),
      fn(a) {
        let unit = builtin.append_bytearray(a.1st, a.2nd)
        assets.quantity_of(after, a.1st, a.2nd) >= a.3rd + delta_of(delta, unit)
      },
    )
  let added =
    list.all(
      delta,
      fn(d) {
        let Pair(unit, amount) = d
        qty(after, unit) >= qty(before, unit) + amount
      },
    )
  kept && added
}`;

function validator(name: string): string {
  return `// ───────────────────────────── validateur

validator ${name}(seed: OutputReference) {
  /// Création du contrat : émet LE jeton d'état, une seule fois (la sortie \`seed\`
  /// est consommée), et le place à l'adresse du script avec l'état initial.
  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    expect list.any(self.inputs, fn(i) { i.output_reference == seed })
    expect [(_, name, 1)] =
      list.filter(assets.flatten(self.mint), fn(a) { a.1st == policy_id })
    expect name == state_token
    expect [out] =
      list.filter(
        self.outputs,
        fn(o) { o.address.payment_credential == Script(policy_id) },
      )
    expect assets.quantity_of(out.value, policy_id, state_token) == 1
    expect InlineDatum(raw) = out.datum
    expect st: State = raw
    st == initial_state()
  }

  /// Un appel : dépense la sortie d'état et la recrée avec le nouvel état.
  spend(datum: Option<State>, call: Call, own_ref: OutputReference, self: Transaction) {
    expect Some(st) = datum
    expect Some(own_input) =
      list.find(self.inputs, fn(i) { i.output_reference == own_ref })
    let own_address = own_input.output.address
    expect Script(own_hash) = own_address.payment_credential
    // c'est bien LA sortie d'état (elle porte le jeton d'état)
    expect assets.quantity_of(own_input.output.value, own_hash, state_token) == 1
    // une seule entrée de ce script par transaction
    expect [_] =
      list.filter(
        self.inputs,
        fn(i) { i.output.address.payment_credential == Script(own_hash) },
      )
    // une seule sortie de continuation, à la même adresse
    expect [out] = list.filter(self.outputs, fn(o) { o.address == own_address })
    expect require(list.has(self.extra_signatories, call.caller), @"MissingSignature")
    expect require(call.attached >= 0, @"NegativeAmount")
    let env =
      Env {
        caller: call.caller,
        own: own_hash,
        attached: call.attached,
        held: own_input.output.value,
        tx: self,
      }
    let (new_st, fx) = dispatch(st, env, call.action)
    expect InlineDatum(raw) = out.datum
    expect out_st: State = raw
    and {
      require(out_st == new_st, @"WrongNewState"),
      require(value_ok(own_input.output.value, out.value, fx.delta), @"WrongContractValue"),
      require(pays_ok(self.outputs, fx.pays), @"MissingPayment"),
    }
  }

  else(_) {
    fail
  }
}
`;
}

function aikenToml(project: string, stdlib: string, m: PivotModule): string {
  return [`name = "${project}"`, 'version = "0.0.0"', 'plutus = "v3"', `description = "Portage Cardano (Aiken) de ${m.name}, généré depuis le format pivot ${m.pivot}"`, "", "[[dependencies]]", 'name = "aiken-lang/stdlib"', `version = "${stdlib}"`, 'source = "github"', ""].join("\n");
}

function notes(m: PivotModule, name: string, blocked: string[], offchain: string[], warnings: string[]): string {
  const total = m.entrypoints.length;
  const l: string[] = [];
  l.push(`# Notes de portage — ${name} (Cardano / Aiken)`, "");
  l.push(`Source : ${m.source.chain}${m.source.framework ? ` / ${m.source.framework}` : ""}, module \`${m.name}\`. Généré depuis le format pivot ${m.pivot}.`, "");
  l.push("## Licence", "");
  l.push(`Licence du programme d'origine : **${m.source.license ?? "inconnue"}**. Un portage est une œuvre dérivée : vérifiez que cette licence autorise la réutilisation (attention aux licences BUSL, propriétaires ou absentes) avant de publier ou de déployer.`, "");
  l.push("## État", "");
  l.push(`- Points d'entrée traduits en actions du validateur : **${total - blocked.length - offchain.length}/${total}**.`);
  if (offchain.length) l.push(`- Lectures (\`view\`), sans transaction sur Cardano — à lire hors chaîne dans le datum : ${offchain.map((b) => `\`${b}\``).join(", ")}.`);
  if (blocked.length) l.push(`- Bloqués (\`NotPorted\`, TODO à compléter dans le code) : ${blocked.map((b) => `\`${b}\``).join(", ")}.`);
  l.push("", "## Différences de modèle à relire", "");
  l.push("Cardano fonctionne très différemment des chaînes à comptes. Ce portage reproduit la logique, pas l'architecture qu'un développeur Cardano choisirait.", "");
  l.push("- **Une seule sortie d'état** : tout l'état est dans le datum d'une sortie (UTXO) à l'adresse du script, repérée par un jeton unique. Chaque appel la dépense et la recrée. Conséquence : **un seul appel par bloc** peut réussir ; les autres doivent être reconstruits. Un contrat très utilisé doit être redécoupé (une sortie par enregistrement).");
  l.push("- **Taille** : les tables (`records`, `map`) sont des listes dans le datum. Une transaction Cardano est limitée (environ 16 ko) : le contrat cesse de fonctionner si l'état grossit trop.");
  l.push("- **Création** : le contrat est créé par une transaction qui émet le jeton d'état (paramètre `seed` = une sortie à consommer) avec l'état initial (valeurs nulles). Le point d'entrée d'initialisation d'origine, s'il existe, s'appelle ensuite.");
  l.push("- **Code hors chaîne à écrire** : sur Cardano c'est l'application qui construit la transaction, avec le nouvel état déjà calculé ; le validateur vérifie seulement. Ce code (TypeScript, par exemple) n'est pas généré.");
  l.push("- **Appelant** : une clé publique hachée (28 octets), donnée dans le redeemer, qui doit signer. Les adresses d'origine ne sont pas converties.");
  l.push("- **ADA** : montants en lovelace (6 décimales), non convertis depuis les lamports, drops ou wei. La sortie d'état doit toujours garder le minimum d'ADA exigé par le protocole.");
  l.push("- **Jetons** : actifs natifs Cardano. Une « adresse de jeton » d'origine devient un identifiant d'actif (policy de 28 octets suivie du nom). Pas d'`approve` : celui qui verse doit signer la transaction.");
  l.push("- **Paiements** : le validateur exige que la transaction contienne des sorties vers le destinataire pour le total dû. Si une même transaction dépense aussi un autre script qui exige un paiement au même destinataire, un seul paiement peut satisfaire les deux (« double satisfaction ») : à traiter avant tout usage réel.");
  l.push("- **Temps** : `now` est la borne basse de l'intervalle de validité, en secondes. L'intervalle doit être borné et court (`max_validity_ms`) ; la précision est donc de cet ordre.");
  l.push("- **Entiers** : `Int` n'a pas de limite sur Cardano ; les bornes des types d'origine sont revérifiées après chaque addition, soustraction et multiplication.");
  l.push("- **Clés d'enregistrements** : blake2b-256 des parties. Elles ne correspondent pas aux adresses d'origine.");
  l.push("- **Équivalence non prouvée** : compiler n'est pas prouver. Écrivez des tests métier (`aiken check`) et faites auditer avant tout dépôt de valeur.");
  const all = [...m.warnings, ...warnings];
  if (all.length) l.push("", "## Avertissements", "", ...all.map((w) => `- ${w}`));
  if (m.notes.length) l.push("", "## Notes du lecteur", "", ...m.notes.map((w) => `- ${w}`));
  l.push("");
  return l.join("\n");
}

// ───────────────────────────── instructions

function indent(lines: string[]): string[] {
  return lines.map((x) => (x ? `  ${x}` : x));
}
function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

function firstOpaque(ep: Entrypoint): string {
  let r = "";
  const visit = (body: Stmt[]) => {
    for (const s of body) {
      if (r) return;
      if (s.k === "opaque") r = s.reason ?? one(s.text).slice(0, 80);
      if (s.k === "if") {
        visit(s.then);
        if (s.else) visit(s.else);
      }
      if (s.k === "while") visit(s.body);
    }
  };
  visit(ep.body);
  return `élément non traduit par le lecteur${r ? ` (${r})` : ""}`;
}

/** Sous-programmes appelés par une instruction (comme instruction ou dans une expression). */
function callsOf(s: Stmt): string[] {
  const out: string[] = s.k === "icall" ? [s.fn] : [];
  for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "icall" && out.push(x.fn));
  return out;
}

/** L'appelant verse-t-il de l'ADA au contrat, ici ou dans un sous-programme appelé ? */
function hasNativeDeposit(m: PivotModule, body: Stmt[], seen: Set<string> = new Set()): boolean {
  let found = false;
  walkStmts(body, (s) => {
    if (s.k === "transfer" && s.asset.kind === "native" && isContract(s.to) && s.from.k === "address" && s.from.expr.k === "caller") found = true;
    for (const c of callsOf(s)) {
      const f = (m.functions ?? []).find((x) => x.name === c);
      if (f && !seen.has(c)) {
        seen.add(c);
        if (hasNativeDeposit(m, f.body, seen)) found = true;
      }
    }
  });
  return found;
}

function isPureSub(f: FunctionDef, subs: Map<string, SubInfo>): boolean {
  let pure = true;
  walkStmts(f.body, (s) => {
    if (s.k === "create" || s.k === "delete" || s.k === "transfer") pure = false;
    if (s.k === "assign" && root(s.target).k !== "var") pure = false;
    for (const c of callsOf(s)) if (!subs.get(c)?.pure) pure = false;
  });
  return pure;
}

/** Sur Cardano, ce qu'un enregistrement « détient » est détenu par la sortie d'état du contrat. */
function isContract(p: Party): boolean {
  return p.k === "contract" || p.expr.k === "self" || p.expr.k === "keyAddr";
}

function containsReturn(body: Stmt[]): boolean {
  return body.some((s) => s.k === "return" || (s.k === "if" && (containsReturn(s.then) || containsReturn(s.else ?? []))) || (s.k === "while" && containsReturn(s.body)));
}
function terminates(body: Stmt[]): boolean {
  return body.some((s) => s.k === "return" || s.k === "revert" || (s.k === "if" && !!s.else && terminates(s.then) && terminates(s.else)));
}

function root(e: Expr): Expr {
  return e.k === "field" || e.k === "index" ? root(e.of) : e;
}

/** Variables (dont `st` et `fx`) déjà visibles avant `body` et modifiées par lui. */
function written(ctx: Ctx, body: Stmt[]): string[] {
  const w = new Set<string>();
  const local = new Set<string>();
  const visit = (b: Stmt[]) => {
    for (const s of b) {
      if (s.k === "let") local.add(s.name);
      else if (s.k === "assign") {
        const r = root(s.target);
        if (r.k === "var") {
          if (!local.has(r.name) && ctx.scope.has(r.name)) w.add(ident(r.name));
        } else w.add("st");
      } else if (s.k === "create" || s.k === "delete") w.add("st");
      else if (s.k === "transfer") w.add("fx");
      else if (s.k === "if") {
        visit(s.then);
        visit(s.else ?? []);
      } else if (s.k === "while") visit(s.body);
      // un sous-programme rend l'état et les effets, modifiés ou non
      if (callsOf(s).length) w.add("st").add("fx");
    }
  };
  visit(body);
  return [...w].sort((a, b) => (a === "st" ? -1 : b === "st" ? 1 : a === "fx" ? -1 : b === "fx" ? 1 : a.localeCompare(b)));
}

function tuple(vars: string[]): string {
  return vars.length === 0 ? "True" : vars.length === 1 ? vars[0] : `(${vars.join(", ")})`;
}

/** Écrit l'expression entière d'une instruction ; rend aussi les lignes à placer avant (sous-programmes appelés). */
function whole(ctx: Ctx, e: Expr): { pre: string[]; code: string } {
  const saved = { pre: ctx.pre, top: ctx.top };
  ctx.pre = [];
  ctx.top = e;
  try {
    const code = expr(ctx, e);
    return { pre: ctx.pre, code };
  } finally {
    ctx.pre = saved.pre;
    ctx.top = saved.top;
  }
}

/** Suite d'instructions → lignes Aiken ; la dernière ligne est la valeur `tail`. */
function seq(ctx: Ctx, body: Stmt[], tail: string): string[] {
  const out: string[] = [];
  const saved = new Map(ctx.scope);
  const done = (lines: string[]) => {
    ctx.scope = saved;
    return lines;
  };
  for (let i = 0; i < body.length; i++) {
    const s = body[i];
    if (s.k === "return") {
      const v = s.value ? whole(ctx, s.value) : undefined;
      out.push(...(v?.pre ?? []), ...ctx.ret(v?.code));
      return done(out);
    }
    if (s.k === "revert") {
      out.push(`fail @"${s.error}"`);
      return done(out);
    }
    if (s.k === "if" && containsReturn([s])) {
      // pas de retour anticipé en Aiken : la suite de la fonction passe dans les branches
      if (containsLoopReturn([s])) throw new Untranslatable("`return` dans une boucle (pas de sortie anticipée d'une fonction récursive)");
      const rest = body.slice(i + 1);
      const thenB = terminates(s.then) ? s.then : [...s.then, ...rest];
      const elseB = s.else && terminates(s.else) ? s.else : [...(s.else ?? []), ...rest];
      const c = whole(ctx, s.cond);
      // les branches contiennent toute la suite : arrivées au bout, elles rendent la valeur de fin de la fonction
      out.push(...c.pre, `if ${c.code} {`, ...indent(seq(ctx, thenB, ctx.end)), "} else {", ...indent(seq(ctx, elseB, ctx.end)), "}");
      return done(out);
    }
    // les lignes préalables d'une instruction sont émises juste avant elle (les blocs imbriqués gèrent les leurs)
    const outer = ctx.pre;
    ctx.pre = [];
    ctx.top = undefined;
    try {
      const lines = stmt(ctx, s);
      out.push(...ctx.pre, ...lines);
    } finally {
      ctx.pre = outer;
    }
  }
  out.push(tail);
  return done(out);
}

function containsLoopReturn(body: Stmt[]): boolean {
  return body.some((s) => (s.k === "while" && containsReturn(s.body)) || (s.k === "if" && (containsLoopReturn(s.then) || containsLoopReturn(s.else ?? []))));
}

/** Variables visibles avant l'instruction et citées dans son corps (dans l'ordre de leur déclaration). */
function usedOuter(ctx: Ctx, s: Extract<Stmt, { k: "while" }>): string[] {
  const used = new Set<string>();
  const see = (e: Expr) => walkExpr(e, (x) => x.k === "var" && used.add(x.name));
  see(s.cond);
  walkStmts(s.body, (x) => stmtExprs(x).forEach(see));
  return [...ctx.scope.keys()].filter((n) => used.has(n));
}

/**
 * Boucle → fonction récursive. Elle reçoit l'état, les effets et les variables de l'appelant que la
 * boucle cite, et rend celles qu'elle modifie. `fuel` compte les tours restants : la machine de
 * référence refuse le tour de trop par `OutOfGas`, cette fonction aussi.
 */
function loop(ctx: Ctx, s: Extract<Stmt, { k: "while" }>): string[] {
  if (containsReturn(s.body)) throw new Untranslatable("`return` dans une boucle (pas de sortie anticipée d'une fonction récursive)");
  const vars = usedOuter(ctx, s);
  // une variable du corps qui porterait le nom d'une variable transmise serait transmise à sa place au tour suivant
  for (const x of s.body) if (x.k === "let" && vars.includes(x.name)) throw new Untranslatable(`boucle : la variable locale ${x.name} masque une variable extérieure`);
  const w = written(ctx, [s]);
  const name = `loop_${ctx.owner.replace(/^(ep|sub)_/, "")}_${ctx.shared.loops++}`;
  ctx.shared.usesLoops = true;
  const args = ["st", "env", "fx", ...vars.map(ident)];
  const params = ["st: State", "env: Env", "fx: Fx", ...vars.map((n) => {
    const t = ctx.scope.get(n);
    return t ? `${ident(n)}: ${aikenType(t)}` : ident(n);
  }), "fuel: Int"];
  const outer = ctx.pre;
  const c = whole(ctx, s.cond);
  ctx.pre = [];
  let body: string[];
  try {
    body = seq(ctx, s.body, `${name}(${[...args, "fuel - 1"].join(", ")})`);
  } finally {
    ctx.pre = outer;
  }
  // Aiken n'évalue pas une liaison dont rien n'est lu ensuite : la boucle rend en plus un témoin (`True`)
  // que l'appelant exige, pour qu'elle soit exécutée (et puisse échouer) même si ses résultats ne servent pas.
  ctx.shared.helpers.push(`fn ${name}(${params.join(", ")}) {`, ...indent([...c.pre, `if ${c.code} {`, ...indent(['expect require(fuel > 0, @"OutOfGas")', ...body]), "} else {", ...indent([tuple([...w, "True"])]), "}"]), "}", "");
  const done = `tmp_${ctx.tmp++}`;
  return [`let ${tuple([...w, done])} = ${name}(${[...args, "max_loop_turns"].join(", ")})`, `expect ${done}`];
}

/** L'évaluation de l'expression peut-elle faire échouer l'appel (calcul borné, indexation, enregistrement absent…) ? */
function canFail(e: Expr): boolean {
  let risky = false;
  walkExpr(e, (x) => {
    if (x.k === "bin" && !CMP.includes(x.op) && x.op !== "&&" && x.op !== "||") risky = true;
    if (x.k === "un" && x.op !== "!") risky = true;
    if (x.k === "cast" || x.k === "index" || x.k === "record" || x.k === "now" || x.k === "icall" || x.k === "xcall" || x.k === "opaque") risky = true;
    if (x.k === "call" && x.fn !== "len") risky = true;
  });
  return risky;
}

/** La variable est-elle lue quelque part dans la fonction en cours (ailleurs que comme cible d'une affectation) ? */
function isRead(ctx: Ctx, name: string): boolean {
  let read = false;
  const see = (e: Expr) => walkExpr(e, (x) => x.k === "var" && x.name === name && (read = true));
  walkStmts(ctx.ep?.body ?? [], (s) => {
    if (s.k === "assign") {
      see(s.value);
      // la cible elle-même n'est pas une lecture, sauf avec un opérateur (x += …) ou comme base d'un champ, d'un indice, d'une clé
      if (s.target.k !== "var" || s.op) see(s.target);
    } else stmtExprs(s).forEach(see);
  });
  return read;
}

/**
 * Aiken n'évalue pas une liaison (`let`) dont rien n'est lu ensuite, alors que la machine de référence
 * évalue toujours l'expression — et échoue si elle échoue. Pour une variable jamais lue dont la valeur
 * peut échouer, on force l'évaluation.
 */
function forced(ctx: Ctx, name: string, value: Expr): string[] {
  return canFail(value) && !isRead(ctx, name) ? [`expect ${ident(name)} == ${ident(name)}`] : [];
}

/** Sous-programme appelable, ou la raison pour laquelle il ne l'est pas. */
function sub(ctx: Ctx, name: string): SubInfo {
  const info = ctx.shared.subs.get(name);
  if (!info) throw new Untranslatable(`sous-programme ${name} inconnu (ou déclaré après son appelant)`);
  if (info.blocked) throw new Untranslatable(`sous-programme ${name} : ${info.blocked}`);
  return info;
}

function stmt(ctx: Ctx, s: Stmt): string[] {
  switch (s.k) {
    case "note":
      return [`// ${one(s.text)}`];
    case "opaque":
      throw new Untranslatable(`élément non traduit par le lecteur${s.reason ? ` (${s.reason})` : ""}`);
    case "let": {
      const t = s.type ?? typeOf(ctx, s.init);
      ctx.top = s.init;
      const v = expr(ctx, s.init);
      ctx.scope.set(s.name, t);
      return [`let ${ident(s.name)} = ${v}`, ...forced(ctx, s.name, s.init)];
    }
    case "require":
      ctx.top = s.cond;
      return [`expect require(${expr(ctx, s.cond)}, @"${s.error}")`];
    case "icall": {
      const info = sub(ctx, s.fn);
      if (info.fn.params.length !== s.args.length) throw new Untranslatable(`sous-programme ${s.fn} : ${s.args.length} argument(s) au lieu de ${info.fn.params.length}`);
      const args = s.args.map((a) => expr(ctx, a));
      // la valeur éventuelle est ignorée, comme dans le pivot
      return [`let (st, fx${info.fn.returns ? ", _" : ""}) = sub_${snake(s.fn)}(${["st", "env", "fx", ...args].join(", ")})`];
    }
    case "while":
      return loop(ctx, s);
    case "emit":
      return [`// événement ${s.event} : pas d'événements sur Cardano`];
    case "create": {
      const st = stateOf(ctx, s.state, "records");
      if (st.value.k !== "named") throw new Untranslatable(`enregistrement ${s.state} sans type structuré`);
      const key = expr(ctx, s.key);
      const f = ident(s.state);
      return [`expect require(!pairs_has(st.${f}, ${key}), @"${s.error ?? "AlreadyExists"}")`, `let st = State { ..st, ${f}: pairs_put(st.${f}, ${key}, ${structLit(ctx, st.value.name, s.init ?? [])}) }`];
    }
    case "delete": {
      const f = ident(stateOf(ctx, s.state, "records").name);
      return [`let st = State { ..st, ${f}: pairs_del(st.${f}, ${expr(ctx, s.key)}) }`];
    }
    case "assign":
      return assign(ctx, s);
    case "transfer":
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "if": {
      const w = [...new Set([...written(ctx, s.then), ...written(ctx, s.else ?? [])])].sort((a, b) => (a === "st" ? -1 : b === "st" ? 1 : a === "fx" ? -1 : b === "fx" ? 1 : a.localeCompare(b)));
      const c = whole(ctx, s.cond);
      const lines = [`if ${c.code} {`, ...indent(seq(ctx, s.then, tuple(w))), "} else {", ...indent(seq(ctx, s.else ?? [], tuple(w))), "}"];
      if (w.length === 0) {
        // rien n'est modifié, mais les vérifications des branches doivent s'exécuter
        const t = `tmp_${ctx.tmp++}`;
        return [...c.pre, `let ${t} =`, ...indent(lines), `expect ${t}`];
      }
      return [...c.pre, `let ${tuple(w)} =`, ...indent(lines)];
    }
    case "return":
    case "revert":
      throw new Error("traité par seq");
  }
}

function stateOf(ctx: Ctx, name: string, layout: "value" | "map" | "records") {
  const st = ctx.m.state.find((x) => x.name === name);
  if (!st || st.layout !== layout) throw new Untranslatable(`état ${name} utilisé comme ${layout}`);
  return st;
}

/** Lignes qui écrivent `value` dans `target` (en reconstruisant l'état, immuable en Aiken). */
function store(ctx: Ctx, target: Expr, value: string): string[] {
  switch (target.k) {
    case "var":
      if (!ctx.scope.has(target.name)) throw new Untranslatable(`affectation à ${target.name}, inconnu`);
      return [`let ${ident(target.name)} = ${value}`];
    case "stateVal": {
      const f = ident(stateOf(ctx, target.state, "value").name);
      return [`let st = State { ..st, ${f}: ${value} }`];
    }
    case "mapGet": {
      const f = ident(stateOf(ctx, target.state, "map").name);
      return [`let st = State { ..st, ${f}: pairs_put(st.${f}, ${expr(ctx, target.key)}, ${value}) }`];
    }
    case "record": {
      const f = ident(stateOf(ctx, target.state, "records").name);
      return [`let st = State { ..st, ${f}: pairs_put(st.${f}, ${expr(ctx, target.key)}, ${value}) }`];
    }
    case "field": {
      const t = typeOf(ctx, target.of);
      if (t?.k !== "named") throw new Untranslatable(`champ ${target.name} d'une valeur de type inconnu`);
      const tmp = `tmp_${ctx.tmp++}`;
      return [`let ${tmp} = ${expr(ctx, target.of)}`, ...store(ctx, target.of, `${pascal(t.name)} { ..${tmp}, ${ident(target.name)}: ${value} }`)];
    }
    default:
      throw new Untranslatable("affectation à un élément de tableau ou à une expression");
  }
}

function assign(ctx: Ctx, s: Extract<Stmt, { k: "assign" }>): string[] {
  // la machine de référence évalue la valeur avant la cible
  ctx.top = s.value;
  if (!s.op) return store(ctx, s.target, expr(ctx, s.value));
  const t = typeOf(ctx, s.target);
  if (!isInt(t)) throw new Untranslatable(`opération ${s.op}= sur une valeur non entière`);
  const pre: string[] = [];
  const val = expr(ctx, s.value);
  const cur = expr(ctx, s.target);
  if (s.checked?.error && s.op === "-" && t.k === "uint") pre.push(`expect require(${cur} >= ${val}, @"${s.checked.error}")`);
  return [...pre, ...store(ctx, s.target, arith(ctx, s.op, cur, val, t))];
}

function arith(ctx: Ctx, op: string, l: string, r: string, t: Type | undefined): string {
  if (op === "/" || op === "%") {
    if (t?.k === "int") return `builtin.${op === "/" ? "quotient" : "remainder"}_integer(${l}, ${r})`;
    return `${l} ${op} ${r}`;
  }
  if (!isInt(t)) {
    ctx.warnings.add(`\`${ctx.ep?.name ?? "constante"}\` : calcul sur un type inconnu, bornes non vérifiées.`);
    return `${l} ${op} ${r}`;
  }
  return `chk(${l} ${op} ${r}, ${range(ctx, t)})`;
}

function unit(ctx: Ctx, a: Asset): string {
  return a.kind === "native" ? '#""' : expr(ctx, a.token);
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): string[] {
  const amt = expr(ctx, amount);
  const u = unit(ctx, asset);
  const fromC = isContract(from);
  const toC = isContract(to);
  if ((from.k === "address" && from.expr.k === "keyAddr") || (to.k === "address" && to.expr.k === "keyAddr")) {
    ctx.warnings.add(`\`${ctx.ep?.name}\` : un transfert vers ou depuis l'adresse d'un enregistrement est traité comme un transfert vers ou depuis le contrat (les fonds restent dans la sortie d'état).`);
  }
  if (fromC && toC) return ["// transfert interne au contrat : rien à faire, les fonds restent dans la sortie d'état"];
  if (fromC && to.k === "address") return [`let fx = pay(env, fx, ${u}, ${expr(ctx, to.expr)}, ${amt})`];
  if (from.k !== "address") throw new Untranslatable("transfert sans origine");
  if (toC) {
    if (asset.kind === "native") {
      if (from.expr.k === "caller") return [`let fx = receive_attached(fx, ${amt})`];
      throw new Untranslatable("transfert natif depuis un tiers vers le contrat (seul l'appelant joint de l'ADA à l'appel)");
    }
    return [`let fx = receive(env, fx, ${u}, ${expr(ctx, from.expr)}, ${amt})`];
  }
  if (to.k !== "address") throw new Untranslatable("transfert sans destinataire");
  return [`let fx = pay_from(env, fx, ${u}, ${expr(ctx, from.expr)}, ${expr(ctx, to.expr)}, ${amt})`];
}

// ───────────────────────────── expressions

function zero(ctx: Ctx, t: Type): string {
  switch (t.k) {
    case "uint":
    case "int":
      return "0";
    case "bool":
      return "False";
    case "address":
    case "bytes32":
    case "fbytes":
    case "bytes":
    case "string":
      return '#""';
    case "array":
      return t.of.k === "uint" && t.of.bits <= 8 ? '#""' : "[]";
    case "named": {
      const d = ctx.m.types.find((x) => x.name === t.name);
      if (!d) throw new Untranslatable(`type ${t.name} inconnu`);
      if (d.kind === "enum") {
        if (!d.variants?.length) throw new Untranslatable(`enum ${t.name} vide`);
        return ctx.enumVariant(d.name, d.variants[0]);
      }
      return structLit(ctx, t.name, []);
    }
    case "opaque":
      throw new Untranslatable(`type source non traduit : ${t.text}`);
  }
}

function structLit(ctx: Ctx, name: string, init: { name: string; value: Expr }[]): string {
  const d = ctx.m.types.find((x) => x.name === name && x.kind === "struct");
  if (!d) throw new Untranslatable(`struct ${name} inconnue`);
  const fields = d.fields ?? [];
  for (const i of init) if (!fields.some((f) => f.name === i.name)) throw new Untranslatable(`champ ${i.name} absent de ${name}`);
  if (!fields.length) return pascal(name);
  return `${pascal(name)} { ${fields
    .map((f) => {
      const i = init.find((x) => x.name === f.name);
      return `${ident(f.name)}: ${i ? expr(ctx, i.value) : zero(ctx, f.type)}`;
    })
    .join(", ")} }`;
}

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>): string {
  const bytes = (v: string) => (/^0x([0-9a-fA-F]{2})*$/.test(v) ? `#"${v.slice(2).toLowerCase()}"` : hex(Buffer.from(v, "utf8")));
  switch (e.type.k) {
    case "uint":
    case "int":
      if (!/^-?[0-9]+$/.test(e.value)) throw new Untranslatable(`littéral numérique ${e.value}`);
      return e.value;
    case "bool":
      return e.value === "true" ? "True" : "False";
    case "string":
      return hex(Buffer.from(e.value, "utf8"));
    case "named": {
      const d = ctx.m.types.find((x) => x.name === (e.type as { name: string }).name);
      if (d?.kind !== "enum") throw new Untranslatable(`littéral de type ${e.type.name}`);
      return ctx.enumVariant(d.name, e.value);
    }
    case "bytes32":
    case "fbytes":
    case "bytes":
      return bytes(e.value);
    case "address":
      if (/^(0x)?0*$/.test(e.value)) return '#""';
      // 28 octets : c'est déjà l'empreinte d'une clé ou d'un script Cardano
      if (/^0x[0-9a-fA-F]{56}$/.test(e.value)) return `#"${e.value.slice(2).toLowerCase()}"`;
      throw new Untranslatable(`adresse littérale ${e.value} (à remplacer par une clé ou un script Cardano : une empreinte de 28 octets)`);
    default:
      throw new Untranslatable(`littéral de type ${e.type.k}`);
  }
}

const CMP = ["==", "!=", "<", "<=", ">", ">="];

/** Expression Aiken ; les sous-expressions composées sont groupées par des accolades. */
export function expr(ctx: Ctx, e: Expr): string {
  const g = (x: Expr) => {
    const c = expr(ctx, x);
    return x.k === "bin" || x.k === "un" || x.k === "cond" ? `{ ${c} }` : c;
  };
  switch (e.k) {
    case "lit":
      return lit(ctx, e);
    case "var":
      if (!ctx.scope.has(e.name)) throw new Untranslatable(`variable ${e.name} inconnue`);
      return ident(e.name);
    case "const":
      if (ctx.badConsts.has(e.name)) throw new Untranslatable(`constante ${e.name} non traduite`);
      return ident(e.name);
    case "caller":
      return "env.caller";
    case "signed":
      return `cosigned(env, ${expr(ctx, e.who)})`;
    case "icall": {
      const info = sub(ctx, e.fn);
      if (!info.fn.returns) throw new Untranslatable(`sous-programme ${e.fn} : ne renvoie rien`);
      if (info.fn.params.length !== e.args.length) throw new Untranslatable(`sous-programme ${e.fn} : ${e.args.length} argument(s) au lieu de ${info.fn.params.length}`);
      // une expression Aiken ne modifie rien : l'appel est écrit avant l'instruction, et son résultat nommé.
      // Ce n'est le même comportement que si l'appel avait lieu de toute façon, et au même moment.
      if (!ctx.ep) throw new Untranslatable(`appel du sous-programme ${e.fn} dans une constante`);
      if (ctx.lazy > 0) throw new Untranslatable(`appel du sous-programme ${e.fn} dans une partie d'expression évaluée sous condition (&&, ||, ?:)`);
      if (!info.pure && e !== ctx.top) throw new Untranslatable(`appel du sous-programme ${e.fn}, qui modifie l'état, au milieu d'une expression (l'ordre d'évaluation changerait)`);
      const args = e.args.map((a) => expr(ctx, a));
      const t = `tmp_${ctx.tmp++}`;
      ctx.pre.push(`let (st, fx, ${t}) = sub_${snake(e.fn)}(${["st", "env", "fx", ...args].join(", ")})`);
      return t;
    }
    case "xcall":
      throw new Untranslatable(`appel à un autre contrat (xcall ${e.iface}.${e.fn}) : un validateur Cardano ne peut pas appeler un autre script, et lire son état demanderait une entrée de référence que le pivot ne décrit pas`);
    case "self":
      return "env.own";
    case "now":
      return "now(env)";
    case "value":
      return "env.attached";
    case "stateVal":
      return `st.${ident(stateOf(ctx, e.state, "value").name)}`;
    case "record":
      return `pairs_get(st.${ident(stateOf(ctx, e.state, "records").name)}, ${expr(ctx, e.key)})`;
    case "exists":
      return `pairs_has(st.${ident(stateOf(ctx, e.state, "records").name)}, ${expr(ctx, e.key)})`;
    case "mapGet": {
      const s = stateOf(ctx, e.state, "map");
      return `pairs_get_or(st.${ident(s.name)}, ${expr(ctx, e.key)}, ${zero(ctx, s.value)})`;
    }
    case "field": {
      const t = typeOf(ctx, e.of);
      if (t?.k !== "named") throw new Untranslatable(`champ ${e.name} d'une valeur de type inconnu`);
      const of = expr(ctx, e.of);
      return `${/^[a-z_][a-z0-9_.]*$/.test(of) || of.endsWith(")") ? of : `{ ${of} }`}.${ident(e.name)}`;
    }
    case "index": {
      const t = typeOf(ctx, e.of);
      if (t && (t.k === "bytes" || t.k === "bytes32" || t.k === "fbytes" || (t.k === "array" && t.of.k === "uint" && t.of.bits <= 8))) return `byte_at(${expr(ctx, e.of)}, ${expr(ctx, e.index)})`;
      if (t?.k !== "array") throw new Untranslatable("indexation d'octets ou d'un type inconnu");
      return `at(${expr(ctx, e.of)}, ${expr(ctx, e.index)})`;
    }
    case "key": {
      const k = ctx.m.keyFns.find((x) => x.name === e.fn);
      if (!k) throw new Untranslatable(`fonction de clé ${e.fn} inconnue`);
      return `key_${snake(k.name)}(${e.args.map((a) => expr(ctx, a)).join(", ")})`;
    }
    case "keyAddr":
      // « adresse » d'un enregistrement : 28 octets dérivés de sa clé (personne n'en a la clé privée)
      return `builtin.blake2b_224(${expr(ctx, e.key)})`;
    case "bin": {
      const l = g(e.l);
      // le membre droit de && et || n'est évalué que si le gauche ne décide pas
      const short = e.op === "&&" || e.op === "||";
      if (short) ctx.lazy++;
      let r: string;
      try {
        r = g(e.r);
      } finally {
        if (short) ctx.lazy--;
      }
      if (CMP.includes(e.op) || e.op === "&&" || e.op === "||") return `${l} ${e.op} ${r}`;
      const t = typeOf(ctx, e);
      if (e.op === "+" || e.op === "-" || e.op === "*" || e.op === "/" || e.op === "%") return arith(ctx, e.op, l, r, t);
      if (e.op === "**") {
        if (!isInt(t)) throw new Untranslatable("puissance sur un type inconnu");
        return `chk(pow(${expr(ctx, e.l)}, ${expr(ctx, e.r)}), ${range(ctx, t)})`;
      }
      if (e.op === "<<" || e.op === ">>") {
        if (t?.k !== "uint") throw new Untranslatable(`décalage ${e.op} sur un entier signé ou inconnu`);
        if (e.op === ">>") return `${l} / pow(2, ${expr(ctx, e.r)})`;
        return `{ ${l} * pow(2, ${expr(ctx, e.r)}) } % ${1n << BigInt(t.bits)}`;
      }
      if (e.op === "&" || e.op === "|" || e.op === "^") {
        if (t?.k !== "uint") throw new Untranslatable(`opérateur bit à bit ${e.op} sur un entier signé ou inconnu`);
        const fn = e.op === "&" ? "band" : e.op === "|" ? "bor" : "bxor";
        return `{ ${fn}(${l}, ${r}) } % ${1n << BigInt(t.bits)}`;
      }
      throw new Untranslatable(`opérateur bit à bit ${e.op} (pas d'équivalent direct sur les entiers Aiken)`);
    }
    case "un":
      if (e.op === "!") return `!${g(e.e)}`;
      if (e.op === "-") return `0 - ${g(e.e)}`;
      throw new Untranslatable("opérateur ~ (complément bit à bit)");
    case "cast":
      return cast(ctx, e.to, e.e);
    case "cond": {
      const c = expr(ctx, e.c);
      ctx.lazy++;
      try {
        return `if ${c} { ${expr(ctx, e.t)} } else { ${expr(ctx, e.f)} }`;
      } finally {
        ctx.lazy--;
      }
    }
    case "call":
      return call(ctx, e);
    case "struct":
      return structLit(ctx, e.name, e.fields);
    case "opaque":
      throw new Untranslatable(`élément non traduit par le lecteur${e.reason ? ` (${e.reason})` : ""}`);
  }
}

function cast(ctx: Ctx, to: Type, e: Expr): string {
  const from = typeOf(ctx, e);
  const c = expr(ctx, e);
  if (isInt(to)) {
    if (!from) {
      ctx.warnings.add(`\`${ctx.ep?.name ?? "constante"}\` : conversion depuis un type inconnu, laissée telle quelle.`);
      return c;
    }
    // un bytes32 (une empreinte) se lit comme un entier non signé de 256 bits, poids fort d'abord (comme la référence)
    if (from.k === "bytes32" && to.k === "uint") return to.bits >= 256 ? `word_int(${c})` : `{ word_int(${c}) } % ${1n << BigInt(to.bits)}`;
    if (!isInt(from)) throw new Untranslatable(`conversion de ${from.k} vers un entier`);
    if (from.k === "uint" && to.k === "uint") return to.bits >= from.bits ? c : `{ ${c} } % ${1n << BigInt(to.bits)}`;
    if (from.k === "uint" && to.k === "int" && to.bits > from.bits) return c;
    if (from.k === "int" && to.k === "int" && to.bits >= from.bits) return c;
    // changement de signe ou réduction d'un entier signé : la chaîne d'origine tronquerait en
    // silence ; ici l'appel échoue si la valeur ne tient pas dans le type d'arrivée.
    ctx.warnings.add(`\`${ctx.ep?.name ?? "constante"}\` : conversion ${from.k}${from.bits} → ${to.k}${to.bits} ; l'appel échoue si la valeur ne tient pas (l'origine tronquait).`);
    return `chk(${c}, ${range(ctx, to)})`;
  }
  if (isBytes(to) && isBytes(from)) {
    if ((to.k === "address") !== (from?.k === "address")) throw new Untranslatable("conversion entre adresse et octets (les adresses Cardano font 28 octets)");
    return c;
  }
  if (from && JSON.stringify(from) === JSON.stringify(to)) return c;
  throw new Untranslatable(`conversion vers ${to.k}`);
}

function call(ctx: Ctx, e: Extract<Expr, { k: "call" }>): string {
  if (e.fn === "min" || e.fn === "max") return `${e.fn}(${expr(ctx, e.args[0])}, ${expr(ctx, e.args[1])})`;
  if (e.fn === "len") {
    const t = typeOf(ctx, e.args[0]);
    if (isBytes(t)) return `builtin.length_of_bytearray(${expr(ctx, e.args[0])})`;
    if (t?.k === "array") return `list.length(${expr(ctx, e.args[0])})`;
    throw new Untranslatable("longueur d'une valeur de type inconnu");
  }
  if (e.fn === "balance") {
    if (e.args[0] && e.args[0].k !== "self" && e.args[0].k !== "keyAddr") throw new Untranslatable("solde d'un compte tiers (un validateur Cardano ne voit que sa transaction)");
    return `balance(env, fx, ${unit(ctx, e.asset ?? { kind: "native" })})`;
  }
  if (e.fn === "decimals") {
    if (!e.asset || e.asset.kind === "native") return "6";
    throw new Untranslatable("décimales d'un jeton (information hors chaîne sur Cardano)");
  }
  if (e.fn === "text") {
    const t = typeOf(ctx, e.args[0]);
    if (t?.k !== "uint") throw new Untranslatable("text() d'une valeur qui n'est pas un entier non signé");
    return `text_of_int(${expr(ctx, e.args[0])})`;
  }
  if (e.fn === "concat") {
    for (const a of e.args) if (typeOf(ctx, a)?.k !== "string") throw new Untranslatable("concat d'une valeur qui n'est pas un texte");
    return `text_concat([${e.args.map((a) => expr(ctx, a)).join(", ")}])`;
  }
  if (e.fn === "hash") {
    if (!e.args.length || e.args.length > 16) throw new Untranslatable("hash() : de 1 à 16 arguments");
    const words = e.args.map((a) => {
      const t = typeOf(ctx, a);
      if (t?.k === "bytes32") return `word_ba(${expr(ctx, a)})`;
      if (t?.k === "bool") return `word32(if ${expr(ctx, a)} { 1 } else { 0 })`;
      if (t?.k === "uint") return `word32(${expr(ctx, a)})`;
      throw new Untranslatable("hash() attend des entiers non signés, des booléens ou des bytes32");
    });
    return `hash_words([${words.join(", ")}])`;
  }
  throw new Untranslatable(`fonction ${e.fn} : pas encore traduite pour cette cible`);
}

function wider(a: Type | undefined, b: Type | undefined): Type | undefined {
  if (isInt(a) && isInt(b)) return a.bits >= b.bits ? a : b;
  return a ?? b;
}

export function typeOf(ctx: Ctx, e: Expr): Type | undefined {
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
    case "signed":
      return { k: "bool" };
    case "icall":
      return ctx.shared.subs.get(e.fn)?.fn.returns ?? (m.functions ?? []).find((f) => f.name === e.fn)?.returns;
    case "xcall":
      return e.returns;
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
    case "index": {
      const t = typeOf(ctx, e.of);
      if (t?.k === "bytes" || t?.k === "bytes32" || t?.k === "fbytes" || (t?.k === "array" && t.of.k === "uint" && t.of.bits <= 8)) return { k: "uint", bits: 8 };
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
      if (e.fn === "balance") return { k: "uint", bits: 64 };
      if (e.fn === "decimals") return { k: "uint", bits: 8 };
      if (e.fn === "concat" || e.fn === "text") return { k: "string" };
      if (e.fn === "hash") return { k: "bytes32" };
      if (e.fn === "ots_verify") return { k: "bool" };
      const a = typeOf(ctx, e.args[0]);
      const b = typeOf(ctx, e.args[1]);
      if (e.args[0].k === "lit") return b ?? a;
      if (e.args[1].k === "lit") return a ?? b;
      return wider(a, b);
    }
    case "struct":
      return { k: "named", name: e.name };
    case "opaque":
      return undefined;
  }
}
