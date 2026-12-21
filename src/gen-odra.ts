// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Casper (framework Odra 2.x, Rust).
//
// Même contrat que gen-solidity : tout élément `opaque` (ou non traduisible ici)
// devient un TODO, et le point d'entrée concerné commence par
// `self.env().revert(Error::NotPorted)`. Rien n'est deviné.
//
// Choix de modèle (documentés dans PORTING_NOTES.md généré) :
// - records  → `Mapping<[u8; 32], Option<T>>` (None = supprimé) ; lire ou modifier un
//   enregistrement absent fait échouer l'appel (`RecordMissing`) ;
// - clés     → blake2b des parties sérialisées (`env().hash`) ;
// - natif    → CSPR en motes, type U512 ; `now` → secondes (`get_block_time_secs`) ;
// - jetons   → contrat CEP-18 appelé par référence externe ;
// - entiers  → u8/u32/u64/U128/U256/U512 et i32/i64 (seuls types Casper) : u16 est rangé dans un u32 ; les
//   entiers signés de 65 à 256 bits sont des types produits ici, `I128` et `I256`, qui voyagent et se rangent
//   comme un U128 / U256 en complément à deux. Toute l'arithmétique suit la machine de référence
//   (src/vm.ts) : dépassement → `ArithmeticOverflow`, division par zéro → `DivisionByZero`, division
//   tronquée vers zéro, reste du signe du dividende, conversions explicites repliées en complément à deux ;
// - appels à un autre contrat (`xcall`) → `call_contract` à l'adresse visée ; la profondeur des appels
//   suit l'appel dans un argument de plus, `pivot_depth` (voir XCALL_SUPPORT) ;
// - sous-programmes (`icall`) → méthodes privées ; boucles → `while` avec le plafond de tours de la
//   machine de référence (`OutOfGas`) ; cosignataires (`signed`) → signatures passées dans un argument
//   de plus, vérifiées par `env().verify_signature` (même principe que casper-host/src/pivot_host.rs).
import { hasCall, hoistCalls, isHoisted, type Hoister } from "./gen-solidity.ts";
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Asset, type Entrypoint, type Expr, type FunctionDef, type Party, type PivotModule, type Stmt, type Type } from "./ir.ts";

/** Nombre maximal de tours d'une boucle : celui de la machine de référence (MAX_LOOP_TURNS, src/vm.ts). */
export const ODRA_MAX_LOOP_TURNS = 100_000;
/** Longueur maximale d'un texte, en octets UTF-8 : celle de la machine de référence (MAX_TEXT_LENGTH, src/vm.ts). */
export const ODRA_MAX_TEXT_LENGTH = 1024;
/** Argument de plus des points d'entrée qui consultent les cosignataires. */
export const ODRA_COSIGNATURES_ARG = "cosignatures";

export interface OdraOptions {
  /** nom de la struct du module (défaut : `<Nom>Contract`) */
  moduleName?: string;
  /** nom du crate (défaut : `<nom>_casper`) */
  crateName?: string;
  generator?: string;
  /** version d'Odra (défaut : 2.10.0) */
  odraVersion?: string;
  /** chaîne Rust nightly exigée par Odra (défaut : nightly-2026-01-01) */
  toolchain?: string;
  /**
   * Contrats appelés (`xcall`) : interface → fonction du pivot → nom du point d'entrée Casper et noms de ses
   * arguments. Casper nomme les arguments d'un appel, le pivot ne donne que leurs valeurs : sans cette table,
   * seuls les appels sans argument sont traduits. `odraInterface(module appelé)` la calcule.
   */
  interfaces?: Record<string, OdraInterface>;
}

/** Ce qu'un appelant doit savoir des points d'entrée d'un contrat produit par gen-odra. */
export type OdraInterface = Record<string, { entry: string; args: string[]; /** l'appelé attend l'argument `cosignatures` */ cosigned?: true }>;

export interface OdraProject {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  moduleName: string;
  crateName: string;
  /** points d'entrée générés / bloqués par `NotPorted` */
  stats: { entrypoints: number; blocked: number; blockedNames: string[] };
  /** points d'entrée dont le nom a dû changer (nom pivot → nom de la fonction Odra) ; voir `odraEntryName` */
  renamed: Record<string, string>;
  /** lecture ajoutée pour chaque variable d'état (nom de l'état → nom de la fonction) ; voir `odraStateGetters` */
  getters: Record<string, string>;
  /**
   * Ce que Casper voit de chaque point d'entrée (nom pivot → nom Casper, arguments et valeur renvoyée avec leur
   * type Rust et leur CLType). Un entier signé large y figure avec `signed` : sa largeur, le CLType étant
   * l'entier NON signé de même largeur, en complément à deux. Bloqué ou non, le point d'entrée y est.
   */
  abi: Record<string, OdraAbiEntry>;
}

export interface OdraAbiValue {
  /** type Rust dans le contrat (`I256`, `Vec<I128>`, `Deal`…) */
  rust: string;
  /** type Casper (CLType) : `U256` pour un `I256`, `U128` pour un `I128` */
  cl: string;
  /** largeur de l'entier signé porté en complément à deux par un type non signé (absent sinon) */
  signed?: 128 | 256;
}
export interface OdraAbiEntry {
  entry: string;
  args: ({ name: string } & OdraAbiValue)[];
  returns?: OdraAbiValue;
}

const KEYWORDS = new Set([
  "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen", "env",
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
  const c = snake(s);
  return KEYWORDS.has(c) || /^[0-9]/.test(c) ? `${c}_` : c;
}

/** Noms d'arguments qu'Odra utilise lui-même pour le montant joint à un appel. */
const ODRA_RESERVED_ARGS = new Set(["amount", "attached_value", "cargo_purse"]);
/** Noms d'arguments qu'Odra refuse dans tout point d'entrée (« reserved argument name ») : portés par chaque appel. */
const ODRA_PROTECTED_ARGS = new Set(["gas", "attached_value"]);
/**
 * Noms qu'Odra refuse à un point d'entrée (« reserved entry point name ») : ce sont des fonctions des
 * références qu'il produit pour appeler le contrat (`new`, `address`…). `env` est déjà écarté par `ident`.
 * `init` n'est pas refusé mais détourné : Odra en fait le CONSTRUCTEUR du contrat, exécuté au dépôt et
 * jamais rappelable. Dans le pivot c'est un point d'entrée ordinaire (que le programme protège lui-même
 * contre un second appel) : il est donc renommé lui aussi, et le contrat se dépose sans argument.
 */
const ODRA_RESERVED_FNS = new Set(["new", "address", "new_contract", "upgrade_child_contract", "batch_upgrade_child_contract", "init"]);

/**
 * Nom de la fonction Odra de chaque point d'entrée (nom pivot → nom Rust). Le nom du pivot est gardé
 * sauf s'il est réservé par Odra : il reçoit alors un `_` final (`new` → `new_`), répété tant que le
 * nom est celui d'un autre point d'entrée. Sur Casper le nom de la fonction EST le nom du point
 * d'entrée en chaîne : les appelants doivent employer le nouveau nom (dit dans PORTING_NOTES.md).
 */
export function odraEntryNames(m: PivotModule): Map<string, string> {
  const out = new Map<string, string>();
  const taken = new Set(m.entrypoints.map((e) => ident(e.name)).filter((n) => !ODRA_RESERVED_FNS.has(n)));
  for (const ep of m.entrypoints) {
    let n = ident(ep.name);
    if (ODRA_RESERVED_FNS.has(n)) {
      do n += "_";
      while (taken.has(n));
      taken.add(n);
    }
    out.set(ep.name, n);
  }
  return out;
}
/** Nom de la fonction Odra du point d'entrée `name`. */
export function odraEntryName(m: PivotModule, name: string): string {
  return odraEntryNames(m).get(name) ?? ident(name);
}

/**
 * Nom de la lecture ajoutée pour chaque variable d'état : `get_<nom>`. Si un point d'entrée du
 * programme d'origine porte déjà ce nom, il le garde et la lecture devient `get_<nom>_state`
 * (suivi de `_` tant que le nom est pris).
 */
export function odraStateGetters(m: PivotModule): Map<string, string> {
  const taken = new Set<string>([...odraEntryNames(m).values(), ...m.keyFns.map((k) => `derive_${snake(k.name)}_key`), "pivot_cosign_message"]);
  const out = new Map<string, string>();
  for (const s of m.state) {
    let g = `get_${snake(s.name)}`;
    if (taken.has(g)) g += "_state";
    while (taken.has(g)) g += "_";
    taken.add(g);
    out.set(s.name, g);
  }
  return out;
}

/** Nom du module Rust du contrat (fichier `src/<nom>.rs`) : celui du module pivot, suivi de `_` si c'est un mot réservé de Rust (`loop`). */
export function odraModuleFile(m: PivotModule): string {
  return ident(m.name);
}

class Untranslatable extends Error {}

interface Num {
  /** type Rust qui porte la valeur */
  rs: string;
  /** prim : entier natif de Rust ; uint : U128/U256/U512 de casper-types ; wide : I128/I256 produits ici */
  kind: "prim" | "uint" | "wide";
  /** pas un entier natif (ni littéral suffixé, ni `const`) */
  big: boolean;
  signed: boolean;
  /** largeur du type Rust */
  bits: number;
  /** largeur du type pivot (≤ bits) : c'est elle qui borne les calculs et replie les conversions */
  tb: number;
}

function num(t: Type | undefined): Num | undefined {
  if (!t) return undefined;
  const mk = (rs: string, kind: Num["kind"], signed: boolean, bits: number): Num => ({ rs, kind, big: kind !== "prim", signed, bits, tb: Math.min(t.k === "uint" || t.k === "int" ? t.bits : bits, bits) });
  if (t.k === "uint") {
    if (t.bits <= 8) return mk("u8", "prim", false, 8);
    if (t.bits <= 32) return mk("u32", "prim", false, 32);
    if (t.bits <= 64) return mk("u64", "prim", false, 64);
    if (t.bits <= 128) return mk("U128", "uint", false, 128);
    if (t.bits <= 256) return mk("U256", "uint", false, 256);
    return mk("U512", "uint", false, 512);
  }
  if (t.k === "int") {
    if (t.bits <= 32) return mk("i32", "prim", true, 32);
    if (t.bits <= 64) return mk("i64", "prim", true, 64);
    if (t.bits <= 128) return mk("I128", "wide", true, 128);
    if (t.bits <= 256) return mk("I256", "wide", true, 256);
  }
  return undefined;
}
const zeroOf = (n: Num): string => (n.big ? `${n.rs}::zero()` : `0${n.rs}`);
/** Bornes du type pivot porté par `n`. */
function boundsOf(n: Num): [bigint, bigint] {
  return n.signed ? [-(1n << BigInt(n.tb - 1)), (1n << BigInt(n.tb - 1)) - 1n] : [0n, (1n << BigInt(n.tb)) - 1n];
}
/** Repli en complément à deux à la largeur du type pivot (comme `wrap` dans src/vm.ts). */
function wrapBig(v: bigint, n: Num): bigint {
  const mod = 1n << BigInt(n.tb);
  let r = ((v % mod) + mod) % mod;
  if (n.signed && r >= mod >> 1n) r -= mod;
  return r;
}
const TOO_WIDE = (bits: number): string => `entier signé de ${bits} bits (au-delà de 256 bits : aucun type ne le porte ici)`;

/** Type Rust/Odra d'un type pivot ; lève Untranslatable si Casper n'a pas d'équivalent. */
export function odraType(t: Type): string {
  switch (t.k) {
    case "uint":
      return num(t)!.rs;
    case "int": {
      const n = num(t);
      if (!n) throw new Untranslatable(TOO_WIDE(t.bits));
      return n.rs;
    }
    case "bool":
      return "bool";
    case "address":
      return "Address";
    case "bytes32":
      return "[u8; 32]";
    case "fbytes":
      return `[u8; ${t.len}]`;
    case "bytes":
      return "Bytes"; // Vec<u8> est refusé à l'exécution par casper-types
    case "string":
      return "String";
    case "array":
      if (t.len !== undefined && t.of.k === "uint" && t.of.bits <= 8) return `[u8; ${t.len}]`;
      if (t.of.k === "uint" && t.of.bits <= 8) return "Bytes";
      return `Vec<${odraType(t.of)}>`;
    case "named":
      return pascal(t.name);
    case "opaque":
      throw new Untranslatable(`type source non traduit : ${t.text}`);
  }
}

interface Ctx {
  m: PivotModule;
  ep: Entrypoint;
  scope: Map<string, Type | undefined>;
  needs: Set<string>;
  failed: Set<string>;
  genTodo: number;
  errName: string;
  warnings: Set<string>;
  /** première raison d'un refus (pour le dire aux points d'entrée qui appellent ce sous-programme) */
  firstTodo?: string;
  /** sous-programmes déjà écrits (un sous-programme n'appelle que ceux déclarés avant lui) */
  fns: Map<string, FnInfo>;
  /** le code écrit a `&self` : il ne peut pas écrire l'état */
  view: boolean;
  /** le code consulte les cosignataires de l'appel */
  usesSigned: boolean;
  /** variables locales et paramètres modifiés (déclarés `mut`) */
  assigned: Set<string>;
  /** compteur des variables intermédiaires (appels sortis de leur expression) */
  tmp: { n: number };
  /** contrats appelés : noms Casper de leurs points d'entrée et de leurs arguments (option `interfaces`) */
  ifaces: Record<string, OdraInterface>;
}

/** Ce qu'on sait d'un sous-programme déjà écrit. */
interface FnInfo {
  def: FunctionDef;
  /** nom de la méthode Rust */
  rs: string;
  /** écrit l'état : `&mut self` */
  writes: boolean;
  /** consulte les cosignataires : reçoit leur liste en dernier argument */
  signed: boolean;
  /** fait sortir des actifs (le point d'entrée appelant prend la garde de réentrance) */
  external: boolean;
  /** raison pour laquelle il n'est pas traduit : tout point d'entrée qui l'appelle est bloqué */
  blocked?: string;
}

const BUILTIN_ERRORS = ["NotPorted", "AlreadyExists", "RecordMissing", "IncorrectNativeAmount"] as const;
/** Erreurs ajoutées seulement quand le code produit s'en sert (les codes des précédentes ne bougent pas). */
const OPTIONAL_ERRORS = ["OutOfGas", "IndexOutOfBounds", "BadSignature", "TextTooLong", "ArithmeticOverflow", "DivisionByZero", "UnknownProgram", "CallTooDeep"] as const;

export function generateOdra(m: PivotModule, opts: OdraOptions = {}): OdraProject {
  const moduleName = opts.moduleName ?? `${pascal(m.name)}Contract`;
  const crateName = opts.crateName ?? `${snake(m.name)}_casper`;
  const modFile = odraModuleFile(m);
  const odra = opts.odraVersion ?? "2.10.0";
  const typeNames = new Set([...m.types.map((t) => pascal(t.name)), ...m.events.map((e) => pascal(e.name))]);
  const errName = typeNames.has("Error") ? "PortError" : "Error";
  const needs = new Set<string>();
  const warnings = new Set<string>();
  const known = new Map<string, FnInfo>();
  const mk = (ep: Entrypoint, view: boolean): Ctx => ({ m, ep, scope: new Map(ep.params.map((p) => [p.name, p.type])), needs, failed: new Set(), genTodo: 0, errName, warnings, fns: known, view, usesSigned: false, assigned: assignedIn(ep.body), tmp: { n: 0 }, ifaces: opts.interfaces ?? {} });
  const blank = mk({ name: "_", params: [], body: [] }, true);

  // ── déclarations de types (un type sans équivalent est stocké en octets, et signalé)
  const declType = (t: Type, where: string): string => {
    try {
      if (t.k === "uint" && ![8, 32, 64, 128, 256, 512].includes(t.bits)) warnings.add(`\`${where}\` : uint${t.bits} est élargi à ${num(t)!.rs} (Casper n'a pas ce type) — rangé et transmis sur ${num(t)!.bits} bits ; les calculs restent bornés à ${t.bits} bits (\`ArithmeticOverflow\` au-delà).`);
      if (t.k === "int" && ![32, 64, 128, 256].includes(t.bits) && num(t)) warnings.add(`\`${where}\` : int${t.bits} est élargi à ${num(t)!.rs} — rangé et transmis sur ${num(t)!.bits} bits ; les calculs restent bornés à ${t.bits} bits.`);
      if (t.k === "int" && num(t)?.kind === "wide") warnings.add(`Type \`${num(t)!.rs}\` : entier signé de ${num(t)!.bits} bits, écrit avec le contrat ; pour Casper (arguments, valeurs renvoyées, stockage, événements) c'est un ${num(t)!.rs.replace("I", "U")} en complément à deux (voir « Entiers signés larges »).`);
      return odraType(t);
    } catch (e) {
      warnings.add(`\`${where}\` : ${(e as Error).message} — stocké en octets bruts (Bytes), à reprendre à la main.`);
      return "Bytes";
    }
  };

  const fns: string[] = [];
  const blockedNames: string[] = [];
  const entryNames = odraEntryNames(m);
  const epNames = new Set(entryNames.values());
  const renamed: Record<string, string> = {};
  for (const ep of m.entrypoints) {
    const rs = entryNames.get(ep.name)!;
    if (rs === ident(ep.name)) continue;
    renamed[ep.name] = rs;
    warnings.add(`Point d'entrée \`${ep.name}\` : il s'appelle \`${rs}\` côté Casper — ${ident(ep.name) === "init" ? "sous le nom « init », Odra en ferait le constructeur du contrat (exécuté au dépôt, jamais rappelable) ; ici le contrat se dépose sans argument et ce point d'entrée s'appelle ensuite, comme sur la machine de référence" : `Odra réserve le nom « ${ident(ep.name)} » (fonction des références qu'il produit)`}. Les appelants doivent employer \`${rs}\`.`);
  }
  const getters = odraStateGetters(m);
  // sous-programmes d'abord, dans l'ordre : chacun ne connaît que ceux déclarés avant lui (pas de récursion)
  const subs: string[] = [];
  for (const f of m.functions ?? []) subs.push(subFn(mk, f, known, declType, epNames));
  for (const ep of m.entrypoints) {
    const ctx = mk(ep, !!ep.view);
    const r = fn(ctx, declType, entryNames.get(ep.name)!);
    fns.push(r.text);
    if (r.blocked) blockedNames.push(ep.name);
  }

  const o: string[] = [];
  o.push(`//! ${moduleName} — porté depuis ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""} \`${m.name}\`${m.source.programId ? ` (${m.source.programId})` : ""} via le format pivot.`);
  o.push(`//! ${opts.generator ?? "Généré par pivot-ir (gen-odra)"}. Lire PORTING_NOTES.md avant tout déploiement.`);
  o.push(`//! Licence du programme d'origine : ${(m.source.license ?? "inconnue").replace(/\s*\(.*$/, "")}.`);
  const cosign = needs.has("cosign");
  const xcalls = needs.has("xcall");
  o.push("use odra::casper_types::account::AccountHash;", `use odra::casper_types::bytesrepr::{Bytes, ${cosign || xcalls ? "FromBytes, " : ""}ToBytes};`, `use odra::casper_types::{${cosign ? "PublicKey, " : ""}${xcalls ? "RuntimeArgs, " : ""}U128, U256, U512};`, "use odra::prelude::*;", "use odra::ContractRef;", "");
  // les types I128 / I256 ne sont écrits que si le contrat s'en sert : leur place est gardée ici
  const widePos = o.length;

  // constantes (les grands entiers ne peuvent pas être `const` : ils sont recopiés à l'usage)
  const consts: string[] = [];
  for (const c of m.consts) {
    const n = num(c.type);
    if (n?.big) continue;
    try {
      // une constante entière est calculée ici (un `const` Rust ne peut pas appeler les opérations vérifiées du contrat)
      const folded = n ? foldConst(m, c.value) : undefined;
      if (n && folded === undefined && c.value.k !== "lit") throw new Untranslatable("expression de constante");
      consts.push(`pub const ${c.name.toUpperCase()}: ${c.type.k === "string" ? "&str" : odraType(c.type)} = ${c.type.k === "string" && c.value.k === "lit" ? JSON.stringify(c.value.value) : n && folded !== undefined ? numLit(folded.toString(), n) : coerce(blank, c.value, c.type)};`);
    } catch {
      consts.push(`// TODO(port): constante ${c.name} non traduite`);
    }
  }
  if (consts.length) o.push(...consts, "");

  const recStates = m.state.filter((s) => s.layout === "records");
  for (const t of m.types) {
    if (t.doc) o.push(`/// ${one(t.doc)}`);
    o.push("#[odra::odra_type]");
    if (t.kind === "enum") {
      o.push(`pub enum ${pascal(t.name)} {`, ...(t.variants ?? []).map((v, i) => `    ${pascal(v)} = ${i},`), "}", "");
    } else {
      o.push(`pub struct ${pascal(t.name)} {`);
      for (const f of t.fields ?? []) {
        if (f.doc) o.push(`    /// ${one(f.doc)}`);
        o.push(`    pub ${ident(f.name)}: ${declType(f.type, `${t.name}.${f.name}`)},`);
      }
      o.push("}", "");
    }
  }
  for (const e of m.events) {
    o.push("#[odra::event]", `pub struct ${pascal(e.name)} {`, ...e.fields.map((f) => `    pub ${ident(f.name)}: ${declType(f.type, `${e.name}.${f.name}`)},`), "}", "");
  }

  // erreurs : codes d'origine conservés quand ils sont utilisables
  const used = new Set<number>();
  const errLines: string[] = [];
  let next = 1;
  const code = (want?: number): number => {
    if (want !== undefined && Number.isInteger(want) && want >= 1 && want <= 60000 && !used.has(want)) {
      used.add(want);
      return want;
    }
    while (used.has(next)) next++;
    used.add(next);
    return next;
  };
  for (const e of m.errors) if (e.code !== undefined && e.code >= 1 && e.code <= 60000) next = Math.max(next, 1);
  const declared = new Set<string>();
  for (const e of m.errors) {
    if (declared.has(e.name)) continue;
    declared.add(e.name);
    if (e.message) errLines.push(`    /// ${one(e.message)}`);
    errLines.push(`    ${e.name} = ${code(e.code)},`);
  }
  let builtin = 60001;
  for (const b of BUILTIN_ERRORS) {
    if (declared.has(b)) continue;
    while (used.has(builtin)) builtin++;
    used.add(builtin);
    errLines.push(`    /// Ajouté par le portage.`, `    ${b} = ${builtin},`);
  }
  for (const b of OPTIONAL_ERRORS) {
    if (declared.has(b) || !needs.has(b)) continue;
    while (used.has(builtin)) builtin++;
    used.add(builtin);
    errLines.push(`    /// Ajouté par le portage.`, `    ${b} = ${builtin},`);
  }
  o.push("#[odra::odra_error]", `pub enum ${errName} {`, ...errLines, "}", "");

  if (needs.has("cep18")) {
    o.push("/// Interface minimale d'un jeton CEP-18 (équivalent Casper d'un jeton SPL / ERC-20).", "#[odra::external_contract]", "pub trait Cep18 {", "    fn transfer(&mut self, recipient: &Address, amount: &U256);", "    fn transfer_from(&mut self, owner: &Address, recipient: &Address, amount: &U256);", "    fn balance_of(&self, address: &Address) -> U256;", "    fn decimals(&self) -> u8;", "}", "");
  }

  // module
  o.push(`#[odra::module(${m.events.length ? `events = [${m.events.map((e) => pascal(e.name)).join(", ")}], ` : ""}errors = ${errName})]`);
  o.push(`pub struct ${moduleName} {`);
  for (const s of m.state) {
    if (s.doc) o.push(`    /// ${one(s.doc)}`);
    const v = declType(s.value, s.name);
    if (s.layout === "value") o.push(`    ${ident(s.name)}: Var<${v}>,`);
    else if (s.layout === "map") o.push(`    ${ident(s.name)}: Mapping<${declType(s.key!, s.name)}, ${v}>,`);
    else o.push(`    ${ident(s.name)}: Mapping<[u8; 32], Option<${v}>>,`);
  }
  if (cosign) o.push("    /// Cosignatures déjà utilisées : empreinte de (message signé, signataire).", "    pivot_cosign_used: Mapping<[u8; 32], bool>,");
  o.push("}", "");

  o.push("#[odra::module]", `impl ${moduleName} {`);
  const body: string[] = [];
  for (const k of m.keyFns) {
    if (epNames.has(`derive_${snake(k.name)}_key`)) continue;
    if (k.doc) body.push(`/// ${one(k.doc)}`);
    body.push(`/// Clé d'un enregistrement : blake2b des parties (différente de l'adresse d'origine).`);
    body.push(`pub fn derive_${snake(k.name)}_key(&self, ${k.params.map((p) => `${ident(p.name)}: ${declType(p.type, k.name)}`).join(", ")}) -> [u8; 32] {`);
    body.push("    let mut data: Vec<u8> = Vec::new();");
    for (const p of k.parts) body.push(p.k === "lit" ? `    data.extend_from_slice(${JSON.stringify(p.value)}.as_bytes());` : `    data.extend_from_slice(&${ident(p.name)}.to_bytes().unwrap_or_default());`);
    body.push("    self.env().hash(data)", "}", "");
  }
  for (const s of m.state) {
    const g = getters.get(s.name)!;
    let v: string;
    const lines: string[] = [];
    try {
      v = odraType(s.value);
      if (s.layout === "records") lines.push(`pub fn ${g}(&self, key: [u8; 32]) -> Option<${v}> {`, `    self.${ident(s.name)}.get(&key).flatten()`, "}", "");
      else if (s.layout === "map") lines.push(`pub fn ${g}(&self, key: ${odraType(s.key!)}) -> ${v} {`, `    ${readOr(blank, `self.${ident(s.name)}.get(&key)`, s.value)}`, "}", "");
      else lines.push(`pub fn ${g}(&self) -> ${v} {`, `    ${readOr(blank, `self.${ident(s.name)}.get()`, s.value)}`, "}", "");
    } catch {
      continue; // pas de lecture pour ce type
    }
    if (g !== `get_${snake(s.name)}`) {
      // le nom ordinaire est celui d'un point d'entrée du programme d'origine : c'est la lecture ajoutée qui change de nom
      body.push(`/// Lecture de l'état \`${s.name}\`, nommée \`${g}\` : \`get_${snake(s.name)}\` est un point d'entrée du programme d'origine.`);
      warnings.add(`État \`${s.name}\` : sa lecture s'appelle \`${g}\` (\`get_${snake(s.name)}\` est un point d'entrée du programme d'origine, qui garde son nom).`);
    }
    body.push(...lines);
  }
  if (cosign && !epNames.has("pivot_cosign_message")) body.push(...COSIGN_ENTRY, "");
  body.push(fns.join("\n\n"));
  o.push(...indent(body), "}", "");

  // aides privées
  const h: string[] = [];
  for (const s of recStates) {
    let v: string;
    try {
      v = odraType(s.value);
    } catch {
      continue;
    }
    const n = ident(s.name);
    h.push(`fn ${n}_load(&self, key: &[u8; 32]) -> ${v} {`, `    self.${n}.get(key).flatten().unwrap_or_revert_with(&self.env(), ${errName}::RecordMissing)`, "}", `fn ${n}_exists(&self, key: &[u8; 32]) -> bool {`, `    self.${n}.get(key).flatten().is_some()`, "}");
  }
  if (cosign) h.push(...COSIGN_SUPPORT.map((l) => l.replace(/\bError::/g, `${errName}::`)));
  if (needs.has("IndexOutOfBounds")) h.push("/// Élément d'une liste ; hors bornes : l'appel échoue (`IndexOutOfBounds`), comme sur la machine de référence.", "fn pivot_at_<T: Clone>(&self, xs: &[T], i: u64) -> T {", "    if i >= xs.len() as u64 {", `        self.env().revert(${errName}::IndexOutOfBounds);`, "    }", "    xs[i as usize].clone()", "}");
  if (needs.has("TextTooLong")) h.push(`/// Texte assemblé ; au-delà de ${ODRA_MAX_TEXT_LENGTH} octets l'appel échoue (\`TextTooLong\`), comme sur la machine de référence.`, "fn pivot_text_(&self, s: String) -> String {", `    if s.len() > ${ODRA_MAX_TEXT_LENGTH} {`, `        self.env().revert(${errName}::TextTooLong);`, "    }", "    s", "}");
  if (needs.has("ok")) h.push("/// Résultat d'un calcul vérifié ; hors des bornes du type, l'appel échoue (`ArithmeticOverflow`), comme sur la machine de référence.", "fn pivot_ok_<T>(&self, v: Option<T>) -> T {", "    match v {", "        Some(x) => x,", `        None => self.env().revert(${errName}::ArithmeticOverflow),`, "    }", "}");
  if (needs.has("nz")) h.push("/// Diviseur ; nul, l'appel échoue (`DivisionByZero`), comme sur la machine de référence.", "fn pivot_nz_<T: PartialEq + Default>(&self, d: T) -> T {", "    if d == T::default() {", `        self.env().revert(${errName}::DivisionByZero);`, "    }", "    d", "}");
  if (needs.has("ix")) h.push("/// Position d'un élément à modifier ; hors bornes : l'appel échoue (`IndexOutOfBounds`).", "fn pivot_ix_(&self, len: usize, i: u64) -> usize {", "    if i >= len as u64 {", `        self.env().revert(${errName}::IndexOutOfBounds);`, "    }", "    i as usize", "}");
  if (needs.has("cnt")) h.push("/// Nombre de bits d'un décalage, ou exposant : ramené sur 32 bits sans changer sa parité (au-delà, le résultat est le même).", "fn pivot_cnt_(&self, x: u64) -> u32 {", "    if x > 0xffff_fffe { 0xffff_fffe + (x & 1) as u32 } else { x as u32 }", "}");
  if (xcalls) h.push(...XCALL_SUPPORT.map((l) => l.replace(/\bError::/g, `${errName}::`)));
  if (subs.length) h.push(subs.join("\n\n"));
  if (h.length) o.push(`impl ${moduleName} {`, ...indent(h), "}", "");
  o.push(...freeHelpers(needs));
  if (needs.has("zero_address")) o.push("/// Adresse « zéro » : compte dont le hash est nul (équivalent de `address(0)` / `Pubkey::default()`).", "fn zero_address() -> Address {", "    Address::Account(AccountHash::new([0u8; 32]))", "}", "");
  if (needs.has("key_address")) o.push("/// « Adresse » d'un enregistrement (PDA Solana) : identifiant seulement, ne jamais y envoyer d'actifs.", "fn key_address(key: [u8; 32]) -> Address {", "    Address::Account(AccountHash::new(key))", "}", "");
  for (const n of [...needs].filter((x) => /^[u]\d+_to_u\d+$/.test(x)).sort()) {
    const [, a, b] = n.match(/^u(\d+)_to_u(\d+)$/)!;
    const fb = Number(a) / 8;
    const tb = Number(b) / 8;
    o.push(`/// Conversion U${a} → U${b}${tb < fb ? " (tronque les bits de poids fort, comme un cast Solidity)" : ""}.`, `fn ${n}(x: U${a}) -> U${b} {`, `    let mut b = [0u8; ${fb}];`, "    x.to_little_endian(&mut b);", `    U${b}::from_little_endian(&b[..${Math.min(fb, tb)}])`, "}", "");
  }
  if (needs.has("bytes_n")) o.push("/// Chaîne courte → octets de taille fixe, complétés par des zéros (comme `bytes32(\"…\")`).", "fn bytes_n<const N: usize>(s: &str) -> [u8; N] {", "    let mut out = [0u8; N];", "    let b = s.as_bytes();", "    let n = if b.len() < N { b.len() } else { N };", "    out[..n].copy_from_slice(&b[..n]);", "    out", "}", "");

  // types signés larges : écrits si le contrat s'en sert
  const body_ = o.join("\n");
  const wide: string[] = [];
  if (/\bI128\b/.test(body_)) wide.push(I128_DECL);
  if (/\bI256\b/.test(body_)) wide.push(I256_DECL);
  o.splice(widePos, 0, ...wide);
  const files: Record<string, string> = {};
  files[`src/${modFile}.rs`] = o.join("\n");
  files["src/lib.rs"] = ["#![cfg_attr(not(test), no_std)]", "#![cfg_attr(not(test), no_main)]", "#![allow(unused_imports, unused_variables, unused_mut, unused_parens, unreachable_code, dead_code, clippy::all)]", "extern crate alloc;", "", `pub mod ${modFile};`, ""].join("\n");
  files["Cargo.toml"] = cargoToml(crateName, odra, m);
  files["Odra.toml"] = `[[contracts]]\nfqn = "${modFile}::${moduleName}"\n`;
  files["rust-toolchain.toml"] = `[toolchain]\nchannel = "${opts.toolchain ?? "nightly-2026-01-01"}"\ntargets = ["wasm32-unknown-unknown"]\n`;
  files["build.rs"] = "//! Script de build des contrats Odra.\npub fn main() {\n    odra_build::build();\n}\n";
  files["bin/build_contract.rs"] = ["#![doc = \"Binary for building wasm files from odra contracts.\"]", "#![no_std]", "#![cfg_attr(target_arch = \"wasm32\", no_main)]", "#![allow(unused_imports, clippy::single_component_path_imports)]", `use ${crateName};`, "", "#[cfg(not(target_arch = \"wasm32\"))]", "fn main() {}", ""].join("\n");
  files["bin/build_schema.rs"] = ["#![doc = \"Binary for building schema definitions from odra contracts.\"]", "#![allow(unused_imports, redundant_imports)]", "#![allow(clippy::single_component_path_imports)]", `use ${crateName};`, "", "#[cfg(all(not(odra_module = \"\"), not(target_arch = \"wasm32\")))]", "extern \"Rust\" {", "    fn casper_contract_schema() -> odra::schema::casper_contract_schema::ContractSchema;", "}", "", "#[cfg(all(not(odra_module = \"\"), not(target_arch = \"wasm32\")))]", "fn main() {", "    odra_build::contract_schema(unsafe { crate::casper_contract_schema() });", "}", "", "#[cfg(any(odra_module = \"\", target_arch = \"wasm32\"))]", "fn main() {}", ""].join("\n");
  // ce que Casper voit de chaque point d'entrée (les entiers signés larges y sont marqués `signed`)
  files["pivot-abi.json"] = `${JSON.stringify({ module: m.name, contract: moduleName, note: "signed: entier signé porté en complément à deux par le CLType non signé de même largeur (I128 → U128, I256 → U256)", entrypoints: odraAbi(m) }, null, 2)}\n`;
  files["PORTING_NOTES.md"] = notes(m, moduleName, blockedNames, [...warnings], { wide: wide.length > 0, xcalls });
  return { files, moduleName, crateName, stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames }, renamed, getters: Object.fromEntries(getters), abi: odraAbi(m) };
}

function cargoToml(crate: string, odra: string, m: PivotModule): string {
  return `[package]
name = "${crate}"
version = "0.1.0"
edition = "2021"
description = "Porté depuis ${m.source.chain} \`${m.name}\` via le format pivot (gen-odra)"

[dependencies]
odra = { version = "^${odra}", default-features = false }

[dev-dependencies]
odra-test = { version = "^${odra}", default-features = false }

[build-dependencies]
odra-build = { version = "^${odra}", default-features = false }

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
odra-build = { version = "^${odra}", default-features = false }

[[bin]]
name = "${crate}_build_contract"
path = "bin/build_contract.rs"
test = false

[[bin]]
name = "${crate}_build_schema"
path = "bin/build_schema.rs"
test = false

[profile.release]
codegen-units = 1
lto = true
# Les débordements d'entiers font échouer l'appel (comme Solidity 0.8 et Anchor).
overflow-checks = true

[profile.dev.package."*"]
opt-level = 3
`;
}

// ───────────────────────────── entiers signés larges

const WIDE_SERIAL = (name: string, cl: string, to: string, from: string): string => `impl ToBytes for ${name} {
    fn to_bytes(&self) -> Result<Vec<u8>, odra::casper_types::bytesrepr::Error> {
        ${to}.to_bytes()
    }
    fn serialized_length(&self) -> usize {
        ${to}.serialized_length()
    }
}
impl odra::casper_types::bytesrepr::FromBytes for ${name} {
    fn from_bytes(bytes: &[u8]) -> Result<(Self, &[u8]), odra::casper_types::bytesrepr::Error> {
        let (raw, rest) = <${cl} as odra::casper_types::bytesrepr::FromBytes>::from_bytes(bytes)?;
        Ok((${from}, rest))
    }
}
impl odra::casper_types::CLTyped for ${name} {
    fn cl_type() -> odra::casper_types::CLType {
        odra::casper_types::CLType::${cl}
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl odra::schema::NamedCLTyped for ${name} {
    fn ty() -> odra::schema::casper_contract_schema::NamedCLType {
        odra::schema::casper_contract_schema::NamedCLType::${cl}
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl odra::schema::SchemaCustomTypes for ${name} {}
#[cfg(not(target_arch = "wasm32"))]
impl odra::schema::SchemaCustomElement for ${name} {}
`;

const WIDE_BITS = (name: string, get: (x: string) => string): string =>
  [["Not", "not", "!"], ["BitAnd", "bitand", "&"], ["BitOr", "bitor", "|"], ["BitXor", "bitxor", "^"]]
    .map(([tr, f, op]) => (tr === "Not" ? `impl core::ops::Not for ${name} {\n    type Output = ${name};\n    fn not(self) -> ${name} {\n        ${name}(!${get("self")})\n    }\n}\n` : `impl core::ops::${tr} for ${name} {\n    type Output = ${name};\n    fn ${f}(self, o: ${name}) -> ${name} {\n        ${name}(${get("self")} ${op} ${get("o")})\n    }\n}\n`))
    .join("");

/** `I128` : un i128 de Rust, que Casper voit comme un U128 en complément à deux. */
const I128_DECL = `/// Entier signé de 128 bits. Casper n'en a pas : pour lui (arguments, valeurs renvoyées, stockage, événements)
/// c'est un U128 dont la valeur est l'entier en complément à deux (-1 s'écrit 2^128 - 1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Debug)]
pub struct I128(pub i128);
impl I128 {
    pub fn zero() -> Self {
        I128(0)
    }
    pub fn checked_add(self, o: Self) -> Option<Self> {
        self.0.checked_add(o.0).map(I128)
    }
    pub fn checked_sub(self, o: Self) -> Option<Self> {
        self.0.checked_sub(o.0).map(I128)
    }
    pub fn checked_mul(self, o: Self) -> Option<Self> {
        self.0.checked_mul(o.0).map(I128)
    }
    /// Division tronquée vers zéro ; None si le diviseur est nul ou si le quotient sort du type.
    pub fn checked_div(self, o: Self) -> Option<Self> {
        self.0.checked_div(o.0).map(I128)
    }
    /// Reste du signe du dividende (diviseur non nul) ; le plus petit entier modulo -1 vaut 0.
    pub fn wrapping_rem(self, o: Self) -> Self {
        I128(self.0.wrapping_rem(o.0))
    }
    pub fn checked_pow(self, e: u32) -> Option<Self> {
        self.0.checked_pow(e).map(I128)
    }
    /// Décalage à gauche : les bits qui sortent du type sont perdus.
    pub fn shl_(self, c: u32) -> Self {
        I128(self.0.checked_shl(c).unwrap_or(0))
    }
    /// Décalage à droite arithmétique : le signe est propagé.
    pub fn shr_(self, c: u32) -> Self {
        I128(self.0 >> if c > 127 { 127 } else { c })
    }
    /// Nombre de bits d'un décalage ou exposant : None s'il est négatif ; plafonné, parité gardée.
    pub fn count(self) -> Option<u64> {
        if self.0 < 0 {
            None
        } else if self.0 > 0xffff_fffe {
            Some(0xffff_fffe + (self.0 & 1) as u64)
        } else {
            Some(self.0 as u64)
        }
    }
    pub fn from_dec_str(text: &str) -> Option<Self> {
        text.parse::<i128>().ok().map(I128)
    }
}
${WIDE_BITS("I128", (x) => `${x}.0`)}${WIDE_SERIAL("I128", "U128", "U128::from(self.0 as u128)", "I128(raw.low_u128() as i128)")}`;

/** `I256` : complément à deux dans un U256 (même construction que gen-near). */
const I256_DECL = `/// Entier signé de 256 bits, en complément à deux dans un U256. Casper n'a pas ce type : pour lui (arguments,
/// valeurs renvoyées, stockage, événements) c'est ce U256 (-1 s'écrit 2^256 - 1).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct I256(pub U256);
impl I256 {
    pub fn zero() -> Self {
        I256(U256::zero())
    }
    pub fn one() -> Self {
        I256(U256::one())
    }
    pub fn is_neg(self) -> bool {
        self.0.bit(255)
    }
    pub fn from_i128(x: i128) -> Self {
        if x >= 0 { I256(U256::from(x as u128)) } else { I256(!U256::from(!x as u128)) }
    }
    /// Valeur absolue (2^255 pour le plus petit entier).
    pub fn abs_u(self) -> U256 {
        if self.is_neg() { (!self.0).overflowing_add(U256::one()).0 } else { self.0 }
    }
    /// Signe et valeur absolue vers l'entier, s'il tient sur 256 bits signés.
    pub fn from_sign_mag(neg: bool, mag: U256) -> Option<Self> {
        let limit = U256::one() << 255;
        if neg {
            if mag > limit { None } else { Some(I256((!mag).overflowing_add(U256::one()).0)) }
        } else if mag >= limit {
            None
        } else {
            Some(I256(mag))
        }
    }
    pub fn checked_add(self, o: Self) -> Option<Self> {
        let r = I256(self.0.overflowing_add(o.0).0);
        if self.is_neg() == o.is_neg() && r.is_neg() != self.is_neg() { None } else { Some(r) }
    }
    pub fn checked_sub(self, o: Self) -> Option<Self> {
        let r = I256(self.0.overflowing_sub(o.0).0);
        if self.is_neg() != o.is_neg() && r.is_neg() != self.is_neg() { None } else { Some(r) }
    }
    pub fn checked_mul(self, o: Self) -> Option<Self> {
        Self::from_sign_mag(self.is_neg() != o.is_neg(), self.abs_u().checked_mul(o.abs_u())?)
    }
    /// Division tronquée vers zéro ; None si le diviseur est nul ou si le quotient sort du type.
    pub fn checked_div(self, o: Self) -> Option<Self> {
        if o.0.is_zero() {
            return None;
        }
        Self::from_sign_mag(self.is_neg() != o.is_neg(), self.abs_u() / o.abs_u())
    }
    /// Reste du signe du dividende (diviseur non nul) ; le plus petit entier modulo -1 vaut 0.
    pub fn wrapping_rem(self, o: Self) -> Self {
        let mag = self.abs_u() % o.abs_u();
        if self.is_neg() { I256((!mag).overflowing_add(U256::one()).0) } else { I256(mag) }
    }
    /// Puissance exacte, ou None si elle sort du type.
    pub fn checked_pow(self, e: u32) -> Option<Self> {
        let mut result = I256::one();
        let mut base = self;
        let mut e = e;
        while e > 0 {
            if e & 1 == 1 {
                result = result.checked_mul(base)?;
            }
            e >>= 1;
            if e > 0 {
                base = base.checked_mul(base)?;
            }
        }
        Some(result)
    }
    /// Décalage à gauche : les bits qui sortent du type sont perdus.
    pub fn shl_(self, c: u32) -> Self {
        if c >= 256 { I256::zero() } else { I256(self.0 << (c as usize)) }
    }
    /// Décalage à droite arithmétique : le signe est propagé.
    pub fn shr_(self, c: u32) -> Self {
        if c >= 256 {
            return if self.is_neg() { I256(U256::MAX) } else { I256::zero() };
        }
        if self.is_neg() { I256(!((!self.0) >> (c as usize))) } else { I256(self.0 >> (c as usize)) }
    }
    /// Repli sur les bits de poids faible, le bit le plus haut gardé donnant le signe.
    pub fn sext(self, bits: u32) -> Self {
        if bits >= 256 { self } else { I256(self.0 << ((256 - bits) as usize)).shr_(256 - bits) }
    }
    /// Nombre de bits d'un décalage ou exposant : None s'il est négatif ; plafonné, parité gardée.
    pub fn count(self) -> Option<u64> {
        if self.is_neg() {
            None
        } else if self.0 > U256::from(0xffff_fffeu64) {
            Some(0xffff_fffe + (self.0.low_u64() & 1))
        } else {
            Some(self.0.low_u64())
        }
    }
    /// Écriture décimale, avec un signe « - » éventuel.
    pub fn from_dec_str(text: &str) -> Option<Self> {
        let (neg, digits) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        Self::from_sign_mag(neg, U256::from_dec_str(digits).ok()?)
    }
}
impl PartialOrd for I256 {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for I256 {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        // ordre signé : le bit de signe inversé, comparé en non signé
        let sign = U256::one() << 255;
        (self.0 ^ sign).cmp(&(other.0 ^ sign))
    }
}
${WIDE_BITS("I256", (x) => `${x}.0`)}${WIDE_SERIAL("I256", "U256", "self.0", "I256(raw)")}`;

/** Fonctions libres (sans accès au contrat) dont le code produit se sert. */
function freeHelpers(needs: Set<string>): string[] {
  const o: string[] = [];
  for (const b of [128, 256, 512]) {
    const T = `U${b}`;
    const t = `u${b}`;
    if (needs.has(`${t}_sx`)) o.push(`/// Entier signé → ${T} en complément à deux (le signe est étendu).`, `fn ${t}_sx(x: i128) -> ${T} {`, `    if x >= 0 { ${T}::from(x as u128) } else { !${T}::from(!x as u128) }`, "}", "");
    if (needs.has(`shl_${t}`)) o.push("/// Décalage à gauche : les bits qui sortent du type sont perdus.", `fn pivot_shl_${t}(a: ${T}, c: u32) -> ${T} {`, `    if c >= ${b} { ${T}::zero() } else { a << (c as usize) }`, "}", "");
    if (needs.has(`shr_${t}`)) o.push(`fn pivot_shr_${t}(a: ${T}, c: u32) -> ${T} {`, `    if c >= ${b} { ${T}::zero() } else { a >> (c as usize) }`, "}", "");
    if (needs.has(`cnt_${t}`)) o.push("/// Nombre de bits d'un décalage ou exposant : plafonné, parité gardée.", `fn pivot_cnt_${t}(x: ${T}) -> u64 {`, `    if x > ${T}::from(0xffff_fffeu64) { 0xffff_fffe + (x.low_u64() & 1) } else { x.low_u64() }`, "}", "");
  }
  if (needs.has("u512_from_i256")) o.push("/// I256 → U512 en complément à deux (le signe est étendu).", "fn u512_from_i256(x: I256) -> U512 {", "    let low = u256_to_u512(x.0);", "    if x.is_neg() { low | (U512::MAX << 256) } else { low }", "}", "");
  return o;
}

// ───────────────────────────── appels à d'autres contrats

/**
 * L'appel lui-même. La profondeur des appels entre contrats issus du pivot suit l'appel dans un argument de
 * plus, `pivot_depth`, que le point d'entrée appelé ne déclare pas (Casper transmet les arguments en trop,
 * c'est ainsi qu'Odra passe ses arguments facultatifs) et que l'appelé relit s'il appelle à son tour. Au-delà
 * de 8 appels emboîtés : `CallTooDeep`, comme la machine de référence (MAX_CALL_DEPTH, src/vm.ts).
 */
const XCALL_SUPPORT = [
  "/// Appel d'un autre contrat, sans montant joint. Adresse qui n'est pas un contrat : `UnknownProgram`.",
  "/// La profondeur des appels suit l'appel dans l'argument `pivot_depth` ; au-delà de 8 appels emboîtés : `CallTooDeep`.",
  "fn pivot_xcall_<T: FromBytes>(&self, target: Address, entry: &str, mutable: bool, mut args: RuntimeArgs) -> T {",
  "    if !target.is_contract() {",
  "        self.env().revert(Error::UnknownProgram);",
  "    }",
  '    let depth: u8 = match odra::ExecutionEnv::new(self.env()).get_named_arg::<odra::args::Maybe<u8>>("pivot_depth") {',
  "        odra::args::Maybe::Some(d) => d,",
  "        odra::args::Maybe::None => 0,",
  "    };",
  `    if depth >= ${8}u8 {`,
  "        self.env().revert(Error::CallTooDeep);",
  "    }",
  '    let _ = args.insert("pivot_depth", depth + 1);',
  "    self.env().call_contract(target, odra::CallDef::new(entry, mutable, args))",
  "}",
];

/** Le point d'entrée reçoit-il un montant (même règle que la machine de référence) ? */
function isPayable(ep: Entrypoint): boolean {
  let payable = !!ep.payable;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address" && s.from.expr.k === "caller") payable = true;
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "value" && (payable = true));
  });
  return payable;
}
/** Nom Casper d'un paramètre (voir ODRA_RESERVED_ARGS, ODRA_PROTECTED_ARGS). */
const argName = (name: string, payable: boolean): string => ((payable && ODRA_RESERVED_ARGS.has(ident(name))) || ODRA_PROTECTED_ARGS.has(ident(name)) ? `${ident(name)}_arg` : ident(name));

/** Le corps consulte-t-il les cosignataires, lui-même ou par un sous-programme ? */
function consultsSigners(m: PivotModule, body: Stmt[], seen = new Set<string>()): boolean {
  let r = false;
  const callee = (name: string) => {
    if (seen.has(name)) return;
    seen.add(name);
    const f = (m.functions ?? []).find((x) => x.name === name);
    if (f && consultsSigners(m, f.body, seen)) r = true;
  };
  walkStmts(body, (s) => {
    if (s.k === "icall") callee(s.fn);
    for (const e of stmtExprs(s))
      walkExpr(e, (x) => {
        if (x.k === "signed") r = true;
        else if (x.k === "icall") callee(x.fn);
      });
  });
  return r;
}

/**
 * Ce qu'un AUTRE contrat produit par gen-odra doit savoir pour appeler `m` : le nom Casper de chaque point
 * d'entrée et de ses arguments. À passer dans l'option `interfaces` du contrat appelant, sous le nom
 * d'interface de ses `xcall`.
 */
export function odraInterface(m: PivotModule): OdraInterface {
  const names = odraEntryNames(m);
  return Object.fromEntries(m.entrypoints.map((ep) => [ep.name, { entry: names.get(ep.name)!, args: ep.params.map((p) => argName(p.name, isPayable(ep))), ...(consultsSigners(m, ep.body) ? { cosigned: true as const } : {}) }]));
}

/** Type Rust et CLType d'un type pivot, tels que Casper les voit. */
function abiValue(m: PivotModule, t: Type): OdraAbiValue {
  let signed: 128 | 256 | undefined;
  const cl = (x: Type): string => {
    const n = num(x);
    if (n) {
      if (n.kind === "wide") signed = n.bits as 128 | 256;
      return n.kind === "wide" ? `U${n.bits}` : n.rs.toUpperCase();
    }
    switch (x.k) {
      case "bool":
        return "Bool";
      case "address":
        return "Key";
      case "bytes32":
        return "ByteArray(32)";
      case "fbytes":
        return `ByteArray(${x.len})`;
      case "string":
        return "String";
      case "array":
        return x.of.k === "uint" && x.of.bits <= 8 ? (x.len !== undefined ? `ByteArray(${x.len})` : "List(U8)") : `List(${cl(x.of)})`;
      case "named": {
        // une struct : ses champs à la suite ; un entier signé large s'y trouve sous la même forme
        for (const f of m.types.find((d) => d.name === x.name)?.fields ?? []) cl(f.type);
        return pascal(x.name);
      }
      default:
        return "List(U8)";
    }
  };
  const c = cl(t);
  let rust: string;
  try {
    rust = odraType(t);
  } catch {
    rust = "Bytes";
  }
  return { rust, cl: c, ...(signed ? { signed } : {}) };
}

/** Ce que Casper voit de chaque point d'entrée de `m` (voir `OdraProject.abi`). */
export function odraAbi(m: PivotModule): Record<string, OdraAbiEntry> {
  const names = odraEntryNames(m);
  return Object.fromEntries(
    m.entrypoints.map((ep) => {
      const payable = isPayable(ep);
      const args = ep.params.map((p) => ({ name: argName(p.name, payable), ...abiValue(m, p.type) }));
      if (consultsSigners(m, ep.body)) args.push({ name: ODRA_COSIGNATURES_ARG, rust: "Vec<Bytes>", cl: "List(List(U8))" });
      return [ep.name, { entry: names.get(ep.name)!, args, ...(ep.returns ? { returns: abiValue(m, ep.returns) } : {}) }];
    }),
  );
}

function notes(m: PivotModule, moduleName: string, blocked: string[], warnings: string[], uses: { wide: boolean; xcalls: boolean }): string {
  const total = m.entrypoints.length;
  const l: string[] = [];
  l.push(`# Notes de portage — ${moduleName} (Casper / Odra)`, "");
  l.push(`Source : ${m.source.chain}${m.source.framework ? ` / ${m.source.framework}` : ""}, module \`${m.name}\`. Généré depuis le format pivot ${m.pivot}.`, "");
  l.push("## Licence", "");
  l.push(`Licence du programme d'origine : **${m.source.license ?? "inconnue"}**. Un portage est une œuvre dérivée : vérifiez que cette licence autorise la réutilisation (attention aux licences BUSL, propriétaires ou absentes) avant de publier ou de déployer.`, "");
  l.push("## État", "");
  l.push(`- Points d'entrée entièrement traduits : **${total - blocked.length}/${total}**.`);
  if (blocked.length) l.push(`- Bloqués par \`NotPorted\` (TODO à compléter dans le code) : ${blocked.map((b) => `\`${b}\``).join(", ")}.`);
  l.push("", "## Différences de modèle à relire", "");
  l.push("- **Clés d'enregistrements** : calculées par blake2b sur Casper. Elles ne correspondent pas aux adresses d'origine (PDA Solana, identifiants XRPL).");
  l.push("- **Enregistrement absent** : le lire ou le modifier fait échouer l'appel (`RecordMissing`).");
  l.push("- **Monnaie native** : CSPR en motes (U512, 9 décimales). Les montants d'origine (lamports, drops, wei) ne sont pas convertis.");
  l.push("- **Temps** : `now` est en secondes (`get_block_time_secs`) ; Casper compte nativement en millisecondes.");
  l.push("- **Jetons** : contrats CEP-18. `transfer_from` exige une autorisation préalable (`approve`) du détenteur, comme ERC-20.");
  l.push("- **Signataire** : un seul appelant (`env().caller()`). Les programmes à plusieurs signataires doivent être repensés.");
  l.push("- **Entiers** : Casper n'a ni u16 ni i8/i16/i128 ; ils sont rangés dans le type Casper suivant (voir ci-dessous) et leurs calculs restent bornés à leur largeur d'origine.");
  l.push("- **Calculs** : mêmes règles que la machine de référence du pivot. `+`, `-`, `*`, `**` et la négation hors des bornes du type → `ArithmeticOverflow` ; division ou reste par zéro → `DivisionByZero` ; division tronquée vers zéro, reste du signe du dividende ; `<<` perd les bits qui sortent du type, `>>` propage le signe ; une conversion explicite replie en complément à deux. Une conversion IMPLICITE (valeur rangée dans un type plus étroit, montant signé d'un transfert) qui perdrait de la valeur arrête l'appel par `ArithmeticOverflow` — la machine de référence, elle, ne borne une valeur qu'au calcul suivant. Un nombre de bits de décalage ou un exposant négatif arrête aussi l'appel (`ArithmeticOverflow`).");
  if (uses.wide) {
    l.push("", "## Entiers signés larges", "");
    l.push("Casper n'a pas d'entier signé au-delà de 64 bits. Les types `I128` et `I256`, écrits dans le contrat, les portent :", "");
    l.push("- **ABI** : un `I128` est pour Casper un `U128`, un `I256` un `U256` (CLType et octets identiques), dont la valeur est l'entier signé **en complément à deux** : −1 s'écrit 2^128 − 1 (resp. 2^256 − 1), le plus petit entier 2^127 (resp. 2^255). Cela vaut pour les arguments, les valeurs renvoyées, les champs de struct, les clés et valeurs stockées et les champs d'événements. Un appelant qui lit le schéma voit donc `U128` / `U256` : c'est à lui de coder et décoder le signe.");
    l.push("- **Calculs** : dans le contrat, les opérations sont celles d'un entier signé (ordre, division tronquée vers zéro, reste du signe du dividende, dépassements refusés), à l'identique de la machine de référence.");
    const abi = odraAbi(m);
    const rows = Object.values(abi).flatMap((a) => [...a.args.filter((x) => x.signed).map((x) => `- \`${a.entry}\` : argument \`${x.name}\` — \`${x.rust}\`, transmis comme \`${x.cl}\`.`), ...(a.returns?.signed ? [`- \`${a.entry}\` : valeur renvoyée — \`${a.returns.rust}\`, transmise comme \`${a.returns.cl}\`.`] : [])]);
    if (rows.length) l.push("", "Points d'entrée concernés :", "", ...rows);
  }
  if (uses.xcalls) {
    l.push("", "## Appels à d'autres contrats", "");
    l.push("- L'appel part vers l'adresse visée par `call_contract`, sans montant joint ; l'appelé voit ce contrat comme appelant.");
    l.push("- **Adresse qui n'est pas un contrat** (un compte, l'adresse nulle) → `UnknownProgram`. Une adresse de contrat qui n'existe pas, un point d'entrée absent chez l'appelé (`UnknownEntry` sur la machine de référence) ou un nombre d'arguments différent (`BadArguments`) sont refusés par Casper lui-même : l'appel échoue, mais avec l'erreur de l'hôte, pas avec ces noms — un contrat Casper ne peut pas rattraper l'échec d'un appel.");
    l.push("- **Erreur de l'appelé** : elle arrête toute la transaction avec le CODE de l'appelé. Casper ne transmet qu'un numéro : il se lit dans l'énumération d'erreurs du contrat appelé, pas dans celle-ci.");
    l.push("- **Profondeur** : chaque appel ajoute l'argument `pivot_depth` (u8, absent = 0) que l'appelé relit s'il appelle à son tour ; au-delà de 8 appels emboîtés → `CallTooDeep`. Un contrat étranger qui appelle sans cet argument repart de 0.");
    l.push("- **Noms des arguments** : Casper nomme les arguments d'un appel. Le pivot ne donnant pas les noms des paramètres de l'appelé, ils viennent de l'option `interfaces` du générateur (`odraInterface(module appelé)`) ; sans elle, seuls les appels sans argument sont traduits.");
    l.push("- **Valeur renvoyée** : lue avec le type que l'appel attend. Si l'appelé ne renvoie rien alors qu'une valeur est attendue (la machine de référence rend 0), Casper refuse l'appel.");
    l.push("- **Paiement vers un contrat** : `transfer_tokens` vers une adresse de contrat est refusé par Odra (`TransferToContract`) ; un appelé qui « rend » de la monnaie native au contrat appelant échoue donc.");
  }
  l.push("- **Équivalence non prouvée** : compiler n'est pas prouver. Écrivez des tests métier (`odra-test`) et faites auditer avant tout dépôt de valeur.");
  const all = [...m.warnings, ...warnings];
  if (all.length) l.push("", "## Avertissements", "", ...all.map((w) => `- ${w}`));
  if (m.notes.length) l.push("", "## Notes du lecteur", "", ...m.notes.map((w) => `- ${w}`));
  l.push("");
  return l.join("\n");
}

function indent(lines: string[]): string[] {
  return lines.flatMap((l) => l.split("\n")).map((l) => (l ? "    " + l : l));
}
function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

// ───────────────────────────── fonctions

/** Variables locales et paramètres qu'un corps modifie (à déclarer `mut`). */
function assignedIn(body: Stmt[]): Set<string> {
  const assigned = new Set<string>();
  walkStmts(body, (s) => {
    if (s.k !== "assign") return;
    let r = s.target;
    while (r.k === "field" || r.k === "index") r = r.of;
    if (r.k === "var") assigned.add(r.name);
  });
  return assigned;
}

/** Ce qu'un corps fait, sous-programmes appelés compris (ceux déjà écrits). */
function effects(body: Stmt[], fns: Map<string, FnInfo>): { writes: boolean; signed: boolean; external: boolean } {
  const r = { writes: false, signed: false, external: false };
  const callee = (name: string) => {
    const f = fns.get(name);
    if (!f) return;
    r.writes ||= f.writes;
    r.signed ||= f.signed;
    r.external ||= f.external;
  };
  walkStmts(body, (s) => {
    if (s.k === "create" || s.k === "delete") r.writes = true;
    if (s.k === "transfer" && (s.asset.kind === "fungible" || s.from.k === "contract" || s.to.k !== "contract")) r.external = true;
    if (s.k === "assign") {
      let root = s.target;
      while (root.k === "field" || root.k === "index") root = root.of;
      if (root.k !== "var") r.writes = true;
    }
    if (s.k === "icall") callee(s.fn);
    for (const e of stmtExprs(s))
      walkExpr(e, (x) => {
        if (x.k === "signed") r.signed = true;
        else if (x.k === "icall") callee(x.fn);
      });
  });
  return r;
}

/** Toutes les fins du corps sont-elles un `return` ou un `revert` ? */
function terminates(body: Stmt[]): boolean {
  const last = body[body.length - 1];
  if (!last) return false;
  if (last.k === "return" || last.k === "revert") return true;
  return last.k === "if" && !!last.else && terminates(last.then) && terminates(last.else);
}

function fn(ctx: Ctx, declType: (t: Type, where: string) => string, rsName: string): { text: string; blocked: boolean } {
  const { ep } = ctx;
  let external = !!ep.external;
  let payable = !!ep.payable;
  const assigned = ctx.assigned;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && (s.asset.kind === "fungible" || s.from.k === "contract" || s.to.k !== "contract")) external = true;
    if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address" && s.from.expr.k === "caller") payable = true;
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "value" && (payable = true));
  });
  // un sous-programme appelé (même indirectement) qui fait sortir des actifs compte comme le point d'entrée lui-même
  if (effects(ep.body, ctx.fns).external) external = true;
  const lines: string[] = [];
  if (ep.doc) lines.push(`/// ${one(ep.doc)}`);
  lines.push(`/// Porté depuis \`${ep.origin ?? ep.name}\`.`);
  if (rsName !== ident(ep.name)) lines.push(`/// Point d'entrée \`${ep.name}\` du pivot : « ${ident(ep.name)} » est un nom ${ident(ep.name) === "init" ? "dont Odra ferait le constructeur" : "réservé par Odra"}, la fonction s'appelle \`${rsName}\`.`);
  for (const n of ep.notes ?? []) lines.push(`/// ${one(n)}`);
  const body = stmts(ctx, ep.body);
  if (ep.returns && !terminates(ep.body) && countOpaque(ep) === 0 && ctx.genTodo === 0) {
    // la référence ne renvoie rien quand le corps se termine sans `return` : ici, la valeur nulle du type (comme un sous-programme)
    try {
      body.push(`return ${zero(ctx, ep.returns)};`);
      ctx.warnings.add(`\`${ep.name}\` : le corps peut se terminer sans \`return\` ; la valeur nulle du type est alors renvoyée (la machine de référence ne renvoie rien).`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      ctx.genTodo++;
      body.push(`// TODO(port): ${one(e.message)}`);
    }
  }
  const blocked = countOpaque(ep) > 0 || ctx.genTodo > 0;
  // bloqué : le corps restant n'est pas exécuté, mais Rust le type quand même — une fin sans valeur (`if` dont une
  // branche n'est qu'un TODO) ne doit pas être prise pour la valeur renvoyée
  if (blocked && ep.returns) body.push(`self.env().revert(${ctx.errName}::NotPorted)`);
  const attrs = [payable ? "payable" : "", external && !ep.view ? "non_reentrant" : ""].filter(Boolean);
  // Odra passe le montant joint dans l'argument nommé « amount » : un paramètre du même nom serait écrasé.
  const prelude: string[] = [];
  const params = ep.params.map((p) => {
    const t = declType(p.type, `${ep.name}(${p.name})`);
    if ((payable && ODRA_RESERVED_ARGS.has(ident(p.name))) || ODRA_PROTECTED_ARGS.has(ident(p.name))) {
      prelude.push(`let ${assigned.has(p.name) ? "mut " : ""}${ident(p.name)}: ${t} = ${ident(p.name)}_arg;`);
      ctx.warnings.add(`\`${ep.name}\` : le paramètre \`${p.name}\` s'appelle \`${ident(p.name)}_arg\` côté Casper (${payable && ODRA_RESERVED_ARGS.has(ident(p.name)) ? `Odra réserve « ${ident(p.name)} » au montant joint d'un appel payable` : `« ${ident(p.name)} » est un nom d'argument réservé par Odra`}).`);
      return `${ident(p.name)}_arg: ${t}`;
    }
    return `${assigned.has(p.name) ? "mut " : ""}${ident(p.name)}: ${t}`;
  });
  if (ctx.usesSigned) {
    // les cosignatures arrivent dans un argument de plus : vérifiées une fois, avant le corps
    ctx.needs.add("cosign");
    ctx.needs.add("BadSignature");
    lines.push(`/// Cosignataires : leurs signatures sont passées dans \`${ODRA_COSIGNATURES_ARG}\` (voir \`pivot_cosign_message\`).`);
    ctx.warnings.add(`\`${ep.name}\` : argument de plus \`${ODRA_COSIGNATURES_ARG}\` (Vec<Bytes>) — une cosignature par compte qui autorise l'appel sans en être l'appelant : nonce (32 octets), clé publique, signature du message donné par \`pivot_cosign_message\`. Liste vide : seul l'appelant a signé.`);
    params.push(`${ODRA_COSIGNATURES_ARG}: Vec<Bytes>`);
    prelude.push("let cosigners_owned_: Vec<Address> = {", "    let mut args_: Vec<u8> = Vec::new();", ...ep.params.map((p) => `    args_.extend_from_slice(&${ident(p.name)}.to_bytes().unwrap_or_default());`), `    self.${ep.view ? "pivot_cosigners_view_" : "pivot_cosigners_"}(${JSON.stringify(rsName)}, &args_, &${ODRA_COSIGNATURES_ARG})`, "};", `let ${COSIGNERS}: &[Address] = &cosigners_owned_;`);
  }
  if (attrs.length) lines.push(`#[odra(${attrs.join(", ")})]`);
  body.unshift(...prelude);
  if (blocked) body.unshift(`self.env().revert(${ctx.errName}::NotPorted); // des éléments n'ont pas été traduits (TODO ci-dessous)`);
  const ret = ep.returns ? ` -> ${declType(ep.returns, `${ep.name} (retour)`)}` : "";
  lines.push(`pub fn ${rsName}(${[ep.view ? "&self" : "&mut self", ...params].join(", ")})${ret} {`);
  lines.push(...indent(body), "}");
  return { text: lines.join("\n"), blocked };
}

/** Nom de la liste des cosignataires vérifiés, dans un point d'entrée et dans les sous-programmes qui la reçoivent. */
const COSIGNERS = "cosigners_";

/**
 * Un sous-programme devient une méthode privée : mêmes appelant, montant joint et état que le point
 * d'entrée, variables à lui, `return` en sort. S'il ne peut pas être traduit, il est écrit bloqué et
 * tout point d'entrée qui l'appelle l'est aussi.
 */
function subFn(mk: (ep: Entrypoint, view: boolean) => Ctx, f: FunctionDef, known: Map<string, FnInfo>, declType: (t: Type, where: string) => string, epNames: Set<string>): string {
  const fx = effects(f.body, known);
  const ep: Entrypoint = { name: f.name, params: f.params, body: f.body, ...(f.returns ? { returns: f.returns } : {}) };
  const ctx = mk(ep, !fx.writes);
  let rs = `sub_${snake(f.name)}`;
  while (epNames.has(rs) || [...known.values()].some((x) => x.rs === rs)) rs += "_";
  const params = f.params.map((p) => `${ctx.assigned.has(p.name) ? "mut " : ""}${ident(p.name)}: ${declType(p.type, `${f.name}(${p.name})`)}`);
  if (fx.signed) params.push(`${COSIGNERS}: &[Address]`);
  const body = stmts(ctx, f.body);
  const opaque = countOpaque(ep) > 0;
  let blocked = opaque || ctx.genTodo ? (ctx.firstTodo ?? "élément non traduit par le lecteur") : undefined;
  let ret = "";
  if (f.returns) {
    try {
      ret = ` -> ${odraType(f.returns)}`;
      // la référence ne renvoie rien si le corps se termine sans `return` : ici, la valeur nulle du type
      if (f.body[f.body.length - 1]?.k !== "return") body.push(`return ${zero(ctx, f.returns)};`);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      blocked ??= one(e.message);
      ret = "";
    }
  }
  if (blocked) body.unshift(`self.env().revert(${ctx.errName}::NotPorted); // sous-programme non traduit (TODO ci-dessous)`);
  // même précaution que pour un point d'entrée bloqué : la fin du corps ne doit pas être prise pour la valeur renvoyée
  if (blocked && ret) body.push(`self.env().revert(${ctx.errName}::NotPorted)`);
  known.set(f.name, { def: f, rs, writes: fx.writes, signed: fx.signed, external: fx.external, ...(blocked ? { blocked } : {}) });
  const lines: string[] = [];
  if (f.doc) lines.push(`/// ${one(f.doc)}`);
  lines.push(`/// Sous-programme \`${f.name}\` : code partagé par plusieurs points d'entrée.`);
  lines.push(`fn ${rs}(${[fx.writes ? "&mut self" : "&self", ...params].join(", ")})${ret} {`, ...indent(body), "}");
  return lines.join("\n");
}

/** Appel d'un sous-programme déjà écrit. */
function subCall(ctx: Ctx, name: string, args: Expr[]): string {
  const f = ctx.fns.get(name);
  if (!f) throw new Untranslatable(`sous-programme ${name} inconnu (ou déclaré plus loin)`);
  if (f.blocked) throw new Untranslatable(`sous-programme ${name} : ${f.blocked}`);
  if (f.def.params.length !== args.length) throw new Untranslatable(`sous-programme ${name} : ${args.length} argument(s) au lieu de ${f.def.params.length}`);
  if (ctx.view && f.writes) throw new Untranslatable(`sous-programme ${name} : il modifie l'état, ce code est en lecture seule (view)`);
  const list = args.map((a, i) => coerce(ctx, a, f.def.params[i].type));
  if (f.signed) {
    ctx.usesSigned = true;
    list.push(COSIGNERS);
  }
  return `self.${f.rs}(${list.join(", ")})`;
}

/**
 * `signed(x)` : x est l'appelant, ou a cosigné CET appel. Casper ne montre pas au contrat les autres
 * signataires d'une transaction : chaque cosignature est donc passée en argument (`cosignatures`),
 * sous la forme nonce (32 octets), clé publique, signature. Le message signé lie ce contrat, le point
 * d'entrée, l'appelant, le montant joint, le nonce et les arguments sérialisés (`to_bytes`, dans
 * l'ordre). Une signature ne sert qu'une fois (sauf dans une lecture, qui ne peut rien noter).
 */
const COSIGN_ENTRY = [
  "/// Ce qu'un cosignataire signe pour autoriser un appel : ce contrat, le point d'entrée, l'appelant, le montant joint,",
  "/// un nonce de son choix et les arguments (leurs `to_bytes()` bout à bout, dans l'ordre, sans `cosignatures`).",
  "pub fn pivot_cosign_message(&self, entry: String, caller: Address, attached: U512, nonce: [u8; 32], args: Bytes) -> Bytes {",
  "    Bytes::from(self.pivot_cosign_bytes_(&entry, &caller, &attached, &nonce, args.as_slice()))",
  "}",
];
const COSIGN_SUPPORT = [
  "fn pivot_cosign_bytes_(&self, entry: &str, caller: &Address, attached: &U512, nonce: &[u8], args: &[u8]) -> Vec<u8> {",
  '    let mut m: Vec<u8> = b"PivotCosign".to_vec();',
  "    m.extend_from_slice(&self.env().self_address().to_bytes().unwrap_or_default());",
  "    m.extend_from_slice(&String::from(entry).to_bytes().unwrap_or_default());",
  "    m.extend_from_slice(&caller.to_bytes().unwrap_or_default());",
  "    m.extend_from_slice(&attached.to_bytes().unwrap_or_default());",
  "    m.extend_from_slice(nonce);",
  "    m.extend_from_slice(args);",
  "    m",
  "}",
  "/// Signataires des cosignatures jointes, avec l'empreinte qui note chacune comme utilisée.",
  "fn pivot_recover_(&self, entry: &str, args: &[u8], cosignatures: &[Bytes]) -> Vec<(Address, [u8; 32])> {",
  "    let mut out: Vec<(Address, [u8; 32])> = Vec::new();",
  "    let caller = self.env().caller();",
  "    let attached = self.env().attached_value();",
  "    for rec in cosignatures.iter() {",
  "        let rec: &[u8] = rec.as_slice();",
  "        if rec.len() < 33 {",
  "            self.env().revert(Error::BadSignature);",
  "        }",
  "        let (key, sig) = match PublicKey::from_bytes(&rec[32..]) {",
  "            Ok(x) => x,",
  "            Err(_) => self.env().revert(Error::BadSignature),",
  "        };",
  "        let message = self.pivot_cosign_bytes_(entry, &caller, &attached, &rec[..32], args);",
  "        let signer = Address::from(key.clone());",
  "        let mut once = message.clone();",
  "        once.extend_from_slice(&signer.to_bytes().unwrap_or_default());",
  "        let once: [u8; 32] = self.env().hash(once);",
  "        if self.pivot_cosign_used.get(&once).unwrap_or_default() || !self.env().verify_signature(&Bytes::from(message), &Bytes::from(sig.to_vec()), &key) {",
  "            self.env().revert(Error::BadSignature);",
  "        }",
  "        out.push((signer, once));",
  "    }",
  "    out",
  "}",
  "/// Cosignataires de l'appel en cours ; leurs signatures sont notées comme utilisées.",
  "fn pivot_cosigners_(&mut self, entry: &str, args: &[u8], cosignatures: &[Bytes]) -> Vec<Address> {",
  "    let mut signers: Vec<Address> = Vec::new();",
  "    for (signer, once) in self.pivot_recover_(entry, args, cosignatures) {",
  "        if self.pivot_cosign_used.get(&once).unwrap_or_default() {",
  "            self.env().revert(Error::BadSignature);",
  "        }",
  "        self.pivot_cosign_used.set(&once, true);",
  "        signers.push(signer);",
  "    }",
  "    signers",
  "}",
  "/// Idem dans une lecture : vérifiées, pas notées.",
  "fn pivot_cosigners_view_(&self, entry: &str, args: &[u8], cosignatures: &[Bytes]) -> Vec<Address> {",
  "    self.pivot_recover_(entry, args, cosignatures).into_iter().map(|(signer, _)| signer).collect()",
  "}",
  "fn pivot_signed_(&self, cosigners: &[Address], who: Address) -> bool {",
  "    who == self.env().caller() || cosigners.contains(&who)",
  "}",
];

function hoister(ctx: Ctx): Hoister {
  return {
    typeOf: (e) => typeOf(ctx, e),
    fresh: () => {
      let n: string;
      do n = `call_${ctx.tmp.n++}_`;
      while (ctx.scope.has(n));
      return n;
    },
    declare: (name, t) => void ctx.scope.set(name, t),
    fail: (message) => {
      throw new Untranslatable(message);
    },
  };
}

function stmts(ctx: Ctx, body: Stmt[]): string[] {
  const out: string[] = [];
  for (const s of body) {
    try {
      // chaque appel de sous-programme seul à droite d'un `let` : ordre de la référence, et un seul emprunt de `self` à la fois
      for (const part of hoistCalls(s, hoister(ctx))) out.push(...stmt(ctx, part));
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      if (s.k === "let") ctx.failed.add(s.name);
      ctx.genTodo++;
      ctx.firstTodo ??= one(e.message);
      out.push(`// TODO(port): ${one(e.message)}`);
    }
  }
  return out;
}

function revert(ctx: Ctx, error: string): string {
  return `self.env().revert(${ctx.errName}::${error});`;
}

function stmt(ctx: Ctx, s: Stmt): string[] {
  for (const e of stmtExprs(s))
    walkExpr(e, (x) => {
      if (x.k === "opaque") throw new Untranslatable(`[${x.lang}] ${one(x.text)}${x.reason ? ` (${x.reason})` : ""}`);
    });
  switch (s.k) {
    case "note":
      return [`// ${one(s.text)}`];
    case "opaque":
      return [`// TODO(port) [${s.lang}]${s.reason ? ` (${one(s.reason)})` : ""} :`, ...s.text.split("\n").map((l) => `//   ${l}`)];
    case "let": {
      if (!isHoisted(s) && !usedLater(ctx, s.name) && pure(s.init)) return [];
      if (s.init.k === "icall" && ctx.fns.get(s.init.fn) && !ctx.fns.get(s.init.fn)!.def.returns) throw new Untranslatable(`sous-programme ${s.init.fn} : il ne renvoie rien, sa valeur ne peut pas être lue`);
      const t = s.type ?? typeOf(ctx, s.init);
      const mut = ctx.assigned.has(s.name) ? "mut " : "";
      const line = t ? `let ${mut}${ident(s.name)}: ${odraType(t)} = ${coerce(ctx, s.init, t)};` : `let ${mut}${ident(s.name)} = ${expr(ctx, s.init)};`;
      ctx.scope.set(s.name, t);
      ctx.failed.delete(s.name);
      return [line];
    }
    case "assign":
      return assign(ctx, s);
    case "require":
      return [`if !(${expr(ctx, s.cond)}) {`, `    ${revert(ctx, s.error)}`, "}"];
    case "revert":
      return [revert(ctx, s.error)];
    case "emit": {
      const ev = ctx.m.events.find((e) => e.name === s.event)!;
      return [`self.env().emit_event(${pascal(s.event)} { ${s.args.map((a, i) => `${ident(ev.fields[i].name)}: ${coerce(ctx, a, ev.fields[i].type)}`).join(", ")} });`];
    }
    case "transfer":
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "create": {
      const st = ctx.m.state.find((x) => x.name === s.state)!;
      const name = (st.value as { name: string }).name;
      const key = `&${coerce(ctx, s.key, { k: "bytes32" })}`;
      const value = structLit(ctx, name, s.init ?? []);
      return [`if self.${ident(s.state)}_exists(${key}) {`, `    ${revert(ctx, s.error ?? "AlreadyExists")}`, "}", `self.${ident(s.state)}.set(${key}, Some(${value}));`];
    }
    case "delete":
      return [`self.${ident(s.state)}.set(&${coerce(ctx, s.key, { k: "bytes32" })}, None);`];
    case "if": {
      const out = [`if ${expr(ctx, s.cond)} {`, ...indent(stmts(ctx, s.then))];
      if (s.else?.length) out.push("} else {", ...indent(stmts(ctx, s.else)));
      out.push("}");
      return out;
    }
    case "while": {
      // même plafond de tours et même erreur que la machine de référence (src/vm.ts, MAX_LOOP_TURNS)
      ctx.needs.add("OutOfGas");
      const cond = expr(ctx, s.cond);
      return ["{", "    let mut turns_: u32 = 0;", `    while ${cond} {`, "        turns_ += 1;", `        if turns_ > ${ODRA_MAX_LOOP_TURNS}u32 {`, `            ${revert(ctx, "OutOfGas")}`, "        }", ...indent(indent(stmts(ctx, s.body))), "    }", "}"];
    }
    case "icall":
      return [`${subCall(ctx, s.fn, s.args)};`];
    case "return":
      if (!s.value) return ["return;"];
      return [`return ${ctx.ep.returns ? coerce(ctx, s.value, ctx.ep.returns) : expr(ctx, s.value)};`];
  }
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
    if (x.k === "opaque" || x.k === "call" || x.k === "icall" || x.k === "xcall") ok = false;
  });
  return ok;
}

/** Affectation : la racine (variable, enregistrement, map, valeur d'état) est lue, modifiée, puis réécrite. */
function assign(ctx: Ctx, s: Extract<Stmt, { k: "assign" }>): string[] {
  let root = s.target;
  while (root.k === "field" || root.k === "index") root = root.of;
  const tt = typeOf(ctx, s.target);
  const value = tt ? coerce(ctx, s.value, tt) : expr(ctx, s.value);
  const rhs = (place: string): string => {
    if (!s.op) return value;
    const n = num(tt);
    if (!n) return `${place} ${s.op} ${value}`;
    if (s.checked?.error) {
      // l'erreur nommée par le programme remplace `ArithmeticOverflow` ; la division par zéro garde la sienne
      const f = { "+": "checked_add", "-": "checked_sub", "*": "checked_mul", "/": "checked_div" }[s.op];
      return `${place}.${f}(${s.op === "/" ? nz(ctx, value) : value})${n.tb < n.bits ? `.filter(|v_| ${inRange(n)})` : ""}.unwrap_or_revert_with(&self.env(), ${ctx.errName}::${s.checked.error})`;
    }
    return arith(ctx, s.op, n, place, value);
  };
  // positions des éléments de liste traversés : calculées (et vérifiées) avant l'écriture, dans des variables à part
  const pre: string[] = [];
  const sub = (base: string): string => path(ctx, s.target, root, base, pre);
  switch (root.k) {
    case "var": {
      if (ctx.failed.has(root.name)) throw new Untranslatable(`\`${root.name}\` dépend d'une instruction non traduite`);
      const p = sub(ident(root.name));
      return pre.length ? ["{", ...pre.map((l) => `    ${l}`), `    ${p} = ${rhs(p)};`, "}"] : [`${p} = ${rhs(p)};`];
    }
    case "record": {
      const st = ident(root.state);
      const key = `&${coerce(ctx, root.key, { k: "bytes32" })}`;
      if (s.target === root) return [`self.${st}.set(${key}, Some(${value}));`];
      const p = sub("rec_");
      return ["{", `    let mut rec_ = self.${st}_load(${key});`, ...pre.map((l) => `    ${l}`), `    ${p} = ${rhs(p)};`, `    self.${st}.set(${key}, Some(rec_));`, "}"];
    }
    case "mapGet": {
      const st = ctx.m.state.find((x) => x.name === root.state)!;
      const key = `&${coerce(ctx, root.key, st.key!)}`;
      if (s.target === root && !s.op) return [`self.${ident(root.state)}.set(${key}, ${value});`];
      const p = sub("cur_");
      return ["{", `    let mut cur_: ${odraType(st.value)} = ${readOr(ctx, `self.${ident(root.state)}.get(${key})`, st.value)};`, ...pre.map((l) => `    ${l}`), `    ${p} = ${rhs(p)};`, `    self.${ident(root.state)}.set(${key}, cur_);`, "}"];
    }
    case "stateVal": {
      const st = ctx.m.state.find((x) => x.name === root.state)!;
      if (s.target === root && !s.op) return [`self.${ident(root.state)}.set(${value});`];
      const p = sub("cur_");
      return ["{", `    let mut cur_: ${odraType(st.value)} = ${readOr(ctx, `self.${ident(root.state)}.get()`, st.value)};`, ...pre.map((l) => `    ${l}`), `    ${p} = ${rhs(p)};`, `    self.${ident(root.state)}.set(cur_);`, "}"];
    }
    default:
      throw new Untranslatable("cible d'affectation non prise en charge");
  }
}

/** Chemin `.champ[index]` de `target` à partir de la racine `root`, appliqué à `base`. */
function path(ctx: Ctx, target: Expr, root: Expr, base: string, pre: string[]): string {
  if (target === root) return base;
  if (target.k === "field") {
    const bt = typeOf(ctx, target.of);
    if (bt && bt.k !== "named") throw new Untranslatable(`champ \`${target.name}\` sur une valeur de type ${bt.k} (compte externe sans équivalent Casper)`);
    return `${path(ctx, target.of, root, base, pre)}.${ident(target.name)}`;
  }
  if (target.k === "index") {
    // position vérifiée : hors bornes, l'appel échoue avec `IndexOutOfBounds` (un indice brut ferait paniquer le contrat)
    const of = path(ctx, target.of, root, base, pre);
    ctx.needs.add("ix");
    ctx.needs.add("IndexOutOfBounds");
    const at = `ix${pre.length}_`;
    pre.push(`let ${at}: usize = self.pivot_ix_(${of}.len(), ${indexOf(ctx, target.index)});`);
    return `${of}[${at}]`;
  }
  throw new Untranslatable("chemin d'affectation");
}

function party(ctx: Ctx, p: Party): string {
  return p.k === "contract" ? "self.env().self_address()" : coerce(ctx, p.expr, { k: "address" });
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): string[] {
  if (asset.kind === "native") {
    const amt = coerce(ctx, amount, { k: "uint", bits: 512 });
    const check = [`if self.env().attached_value() != ${amt} {`, `    ${revert(ctx, "IncorrectNativeAmount")}`, "}"];
    const fromCaller = from.k === "address" && from.expr.k === "caller";
    if (to.k === "contract") {
      if (fromCaller) return check;
      throw new Untranslatable("transfert natif depuis un tiers vers le contrat (impossible sans signature du tiers)");
    }
    const send = `self.env().transfer_tokens(&${party(ctx, to)}, &${amt});`;
    if (from.k === "contract") return [send];
    if (fromCaller) return [...check, send];
    throw new Untranslatable("transfert natif entre deux tiers");
  }
  ctx.needs.add("cep18");
  const amt = coerce(ctx, amount, { k: "uint", bits: 256 });
  const tok = `Cep18ContractRef::new(self.env(), ${coerce(ctx, asset.token, { k: "address" })})`;
  if (from.k === "contract") return [`${tok}.transfer(&${party(ctx, to)}, &${amt});`];
  return [`${tok}.transfer_from(&${party(ctx, from)}, &${party(ctx, to)}, &${amt});`];
}

// ───────────────────────────── expressions

function isCopy(ctx: Ctx, t: Type | undefined): boolean {
  if (!t) return false;
  return t.k === "uint" || t.k === "int" || t.k === "bool" || t.k === "address" || t.k === "bytes32" || t.k === "fbytes";
}

function hasDefault(t: Type): boolean {
  return t.k === "uint" || t.k === "int" || t.k === "bool" || t.k === "bytes32" || t.k === "fbytes" || t.k === "bytes" || t.k === "string" || t.k === "array";
}

function zero(ctx: Ctx, t: Type): string {
  const n = num(t);
  if (n) return n.big ? `${n.rs}::zero()` : `0${n.rs}`;
  switch (t.k) {
    case "bool":
      return "false";
    case "address":
      ctx.needs.add("zero_address");
      return "zero_address()";
    case "bytes32":
      return "[0u8; 32]";
    case "fbytes":
      return `[0u8; ${t.len}]`;
    case "bytes":
      return "Bytes::new()";
    case "string":
      return "String::new()";
    case "array":
      return t.len !== undefined && t.of.k === "uint" && t.of.bits <= 8 ? `[0u8; ${t.len}]` : t.of.k === "uint" && t.of.bits <= 8 ? "Bytes::new()" : "Vec::new()";
    case "named": {
      const td = ctx.m.types.find((x) => x.name === t.name);
      if (!td) throw new Untranslatable(`type inconnu ${t.name}`);
      if (td.kind === "enum") return `${pascal(td.name)}::${pascal(td.variants?.[0] ?? "")}`;
      return structLit(ctx, t.name, []);
    }
    default:
      throw new Untranslatable(`valeur par défaut pour ${t.k}`);
  }
}

function structLit(ctx: Ctx, name: string, init: { name: string; value: Expr }[]): string {
  const td = ctx.m.types.find((t) => t.name === name);
  if (!td) throw new Untranslatable(`type inconnu ${name}`);
  const parts = (td.fields ?? []).map((f) => {
    const v = init.find((x) => x.name === f.name);
    return `${ident(f.name)}: ${v ? coerce(ctx, v.value, f.type) : zero(ctx, f.type)}`;
  });
  return `${pascal(name)} { ${parts.join(", ")} }`;
}

/** `Option<T>` lu depuis le stockage → valeur, zéro si absent (sémantique d'une case de mapping). */
function readOr(ctx: Ctx, opt: string, t: Type): string {
  return hasDefault(t) ? `${opt}.unwrap_or_default()` : `${opt}.unwrap_or_else(|| ${zero(ctx, t)})`;
}

function numLit(value: string, n: Num): string {
  let v: bigint;
  try {
    v = BigInt(value.replace(/_/g, ""));
  } catch {
    throw new Untranslatable(`littéral numérique « ${value} »`);
  }
  if (v < 0n && !n.signed) throw new Untranslatable(n.big ? `littéral négatif ${value} pour ${n.rs}` : `littéral négatif ${value} pour un type non signé`);
  const [lo, hi] = n.signed ? [-(1n << BigInt(n.bits - 1)), (1n << BigInt(n.bits - 1)) - 1n] : [0n, (1n << BigInt(n.bits)) - 1n];
  if (v < lo || v > hi) throw new Untranslatable(`littéral ${value} hors des bornes de ${n.rs}`);
  if (n.kind === "prim") return v < 0n ? `(${v}${n.rs})` : `${v}${n.rs}`;
  if (n.kind === "wide") {
    if (n.rs === "I128") return `I128(${v}i128)`;
    if (v === 0n) return "I256::zero()";
    if (v >= -(1n << 127n) && v < 1n << 127n) return `I256::from_i128(${v}i128)`;
    return `I256::from_dec_str("${v}").unwrap_or_default()`;
  }
  if (v <= 0xffffffffffffffffn) return `${n.rs}::from(${v}u64)`;
  return `${n.rs}::from_dec_str("${v}").unwrap_or_default()`;
}

/** Valeur d'une expression de constante entière, calculée ici (sans borne : `numLit` la vérifie) ; `undefined` si elle ne se calcule pas. */
function foldConst(m: PivotModule, e: Expr, depth = 0): bigint | undefined {
  if (depth > 32) return undefined;
  const sub = (x: Expr) => foldConst(m, x, depth + 1);
  switch (e.k) {
    case "lit":
      if (e.type.k !== "uint" && e.type.k !== "int") return undefined;
      try {
        return BigInt(e.value.replace(/_/g, ""));
      } catch {
        return undefined;
      }
    case "const": {
      const c = m.consts.find((x) => x.name === e.name);
      return c ? sub(c.value) : undefined;
    }
    case "un": {
      const v = sub(e.e);
      return v !== undefined && e.op === "-" ? -v : undefined;
    }
    case "cast": {
      const v = sub(e.e);
      const n = num(e.to);
      return v !== undefined && n ? wrapBig(v, n) : undefined;
    }
    case "bin": {
      const l = sub(e.l);
      const r = sub(e.r);
      if (l === undefined || r === undefined) return undefined;
      switch (e.op) {
        case "+":
          return l + r;
        case "-":
          return l - r;
        case "*":
          return l * r;
        case "/":
          return r === 0n ? undefined : l / r;
        case "%":
          return r === 0n ? undefined : l % r;
        case "**":
          return r < 0n || r > 4096n ? undefined : l ** r;
        default:
          return undefined;
      }
    }
    default:
      return undefined;
  }
}

function bytesLit(value: string, len: number, ctx: Ctx): string {
  if (/^0x[0-9a-fA-F]*$/.test(value)) {
    const hex = value.slice(2).padStart(len * 2, "0");
    if (hex.length !== len * 2) throw new Untranslatable(`littéral ${value} trop long pour ${len} octets`);
    return `[${hex.match(/../g)!.map((b) => `0x${b}`).join(", ")}]`;
  }
  ctx.needs.add("bytes_n");
  return `bytes_n::<${len}>(${JSON.stringify(value)})`;
}

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>, want?: Type): string {
  const t = want && (num(want) || want.k === e.type.k) ? want : e.type;
  const n = num(t);
  if (n && (e.type.k === "uint" || e.type.k === "int")) return numLit(e.value, n);
  // octets de longueur variable : écrits en hexadécimal, ou un texte dont on prend les octets UTF-8
  if (e.type.k === "bytes" || (want?.k === "bytes" && e.type.k === "string")) {
    const bytes = e.type.k === "bytes" && /^0x([0-9a-fA-F]{2})*$/.test(e.value) ? Buffer.from(e.value.slice(2), "hex") : Buffer.from(e.value, "utf8");
    return bytes.length ? `Bytes::from(vec![${[...bytes].map((x) => `0x${x.toString(16).padStart(2, "0")}u8`).join(", ")}])` : "Bytes::new()";
  }
  switch (e.type.k) {
    case "bool":
      return e.value;
    case "string":
      return `String::from(${JSON.stringify(e.value)})`;
    case "named":
      return `${pascal(e.type.name)}::${pascal(e.value)}`;
    case "bytes32":
      return bytesLit(e.value, 32, ctx);
    case "fbytes":
      return bytesLit(e.value, e.type.len, ctx);
    case "address":
      if (/^(0x)?0*$/.test(e.value)) return zero(ctx, { k: "address" });
      if (/^0x([0-9a-fA-F]{2}){1,32}$/.test(e.value)) {
        // une adresse écrite dans le programme d'origine est un identifiant fixe : ici, le compte dont le hash a ces
        // octets (complétés à gauche par des zéros). Personne ne le contrôle ; il ne sert qu'à être comparé.
        ctx.warnings.add(`Adresse littérale \`${e.value}\` : écrite comme le compte Casper de hash ${e.value.slice(2).toLowerCase().padStart(64, "0")} (identifiant fixe de la chaîne d'origine, à remplacer s'il doit désigner un compte ou un contrat réel).`);
        return `Address::Account(AccountHash::new(${bytesLit(e.value, 32, ctx)}))`;
      }
      throw new Untranslatable(`adresse littérale ${e.value} (à remplacer par une adresse Casper)`);
    default:
      throw new Untranslatable(`littéral de type ${e.type.k}`);
  }
}

/** Expression « place » (sans clone) : variable, champ, index. */
function place(ctx: Ctx, e: Expr): string {
  switch (e.k) {
    case "var":
      if (ctx.failed.has(e.name)) throw new Untranslatable(`\`${e.name}\` dépend d'une instruction non traduite`);
      if (!ctx.scope.has(e.name)) throw new Untranslatable(`variable \`${e.name}\` non déclarée`);
      return ident(e.name);
    case "field": {
      const bt = typeOf(ctx, e.of);
      if (bt && bt.k !== "named") throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type ${bt.k} (compte externe sans équivalent Casper)`);
      if (!bt) throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type inconnu`);
      return `${place(ctx, e.of)}.${ident(e.name)}`;
    }
    case "index": {
      // lecture vérifiée : hors bornes, l'appel échoue avec `IndexOutOfBounds` (un indice brut ferait paniquer le contrat)
      ctx.needs.add("IndexOutOfBounds");
      return `self.pivot_at_(${place(ctx, e.of)}.as_slice(), ${indexOf(ctx, e.index)})`;
    }
    case "record":
      return `self.${ident(e.state)}_load(&${coerce(ctx, e.key, { k: "bytes32" })})`;
    case "mapGet": {
      const st = ctx.m.state.find((x) => x.name === e.state)!;
      return readOr(ctx, `self.${ident(e.state)}.get(&${coerce(ctx, e.key, st.key!)})`, st.value);
    }
    case "stateVal": {
      const st = ctx.m.state.find((x) => x.name === e.state)!;
      return readOr(ctx, `self.${ident(e.state)}.get()`, st.value);
    }
    default:
      return expr(ctx, e);
  }
}

function checkType(t: Type | undefined): void {
  if (!t) return;
  if (t.k === "opaque") throw new Untranslatable(`type source non traduit : ${t.text}`);
  if (t.k === "int" && !num(t)) throw new Untranslatable(TOO_WIDE(t.bits));
}

export function expr(ctx: Ctx, e: Expr, want?: Type): string {
  switch (e.k) {
    case "lit":
      return lit(ctx, e, want);
    case "var":
    case "field":
    case "index": {
      const t = typeOf(ctx, e);
      checkType(t);
      const p = place(ctx, e);
      // un élément de liste est déjà une copie (pivot_at_)
      return isCopy(ctx, t) || e.k === "index" ? p : `${p}.clone()`;
    }
    case "record":
    case "mapGet":
    case "stateVal":
      checkType(typeOf(ctx, e));
      return place(ctx, e);
    case "const": {
      const c = ctx.m.consts.find((x) => x.name === e.name);
      if (!c) throw new Untranslatable(`constante inconnue ${e.name}`);
      if (num(c.type)?.big) return coerce(ctx, c.value, c.type);
      return c.type.k === "string" ? `String::from(${c.name.toUpperCase()})` : c.name.toUpperCase();
    }
    case "caller":
      return "self.env().caller()";
    case "self":
      return "self.env().self_address()";
    case "now":
      return "self.env().get_block_time_secs()";
    case "value":
      return "self.env().attached_value()";
    case "exists":
      return `self.${ident(e.state)}_exists(&${coerce(ctx, e.key, { k: "bytes32" })})`;
    case "key": {
      const k = ctx.m.keyFns.find((x) => x.name === e.fn)!;
      return `self.derive_${snake(e.fn)}_key(${e.args.map((a, i) => coerce(ctx, a, k.params[i].type)).join(", ")})`;
    }
    case "keyAddr":
      ctx.needs.add("key_address");
      return `key_address(${coerce(ctx, e.key, { k: "bytes32" })})`;
    case "bin":
      return bin(ctx, e);
    case "un": {
      if (e.op === "!") return `(!${expr(ctx, e.e)})`;
      const t = typeOf(ctx, e.e);
      if (e.e.k === "lit" && (e.e.type.k === "uint" || e.e.type.k === "int")) {
        // un littéral : calculé ici, dans le type attendu (`-1` écrit pour un entier signé plus large que le littéral)
        const n = (want && num(want)) || num(t);
        if (!n) throw new Untranslatable(`opérateur ${e.op} sur une valeur non entière`);
        const v = BigInt(e.e.value.replace(/_/g, ""));
        const r = e.op === "-" ? -v : wrapBig(~v, n);
        const [lo, hi] = boundsOf(n);
        if (r < lo || r > hi) throw new Untranslatable(`littéral ${e.op}${e.e.value} hors des bornes du type`);
        return numLit(r.toString(), n);
      }
      const n = num(t);
      if (!n) throw new Untranslatable(`opérateur ${e.op} sur une valeur non entière`);
      const inner = expr(ctx, e.e);
      // complément : seul un type non signé plus étroit que son type Rust doit être replié
      if (e.op === "~") return n.signed ? `(!${inner})` : wrapTo(`(!${inner})`, n);
      return fit(ctx, ok(ctx, `${zeroOf(n)}.checked_sub(${inner})`), n);
    }
    case "cast":
      return cast(ctx, typeOf(ctx, e.e), e.to, e.e);
    case "cond": {
      const t = want ?? typeOf(ctx, e);
      return `(if ${expr(ctx, e.c)} { ${t ? coerce(ctx, e.t, t) : expr(ctx, e.t)} } else { ${t ? coerce(ctx, e.f, t) : expr(ctx, e.f)} })`;
    }
    case "call":
      return call(ctx, e);
    case "struct":
      return structLit(ctx, e.name, e.fields);
    case "icall":
      return subCall(ctx, e.fn, e.args);
    case "signed":
      ctx.usesSigned = true;
      return `self.pivot_signed_(${COSIGNERS}, ${coerce(ctx, e.who, { k: "address" })})`;
    case "xcall":
      return xcall(ctx, e);
    case "opaque":
      throw new Untranslatable(`[${e.lang}] ${e.text}`);
  }
}

function call(ctx: Ctx, e: Extract<Expr, { k: "call" }>): string {
  if (e.fn === "min" || e.fn === "max") {
    const t = typeOf(ctx, e);
    if (!t) throw new Untranslatable(`${e.fn} sur des types inconnus`);
    return `core::cmp::${e.fn}(${coerce(ctx, e.args[0], t)}, ${coerce(ctx, e.args[1], t)})`;
  }
  if (e.fn === "len") return `(${place(ctx, e.args[0])}.len() as u64)`;
  if (e.fn === "text") {
    // entier non signé → son écriture décimale
    const n = num(typeOf(ctx, e.args[0]));
    if (!n || n.signed) throw new Untranslatable("text() attend un entier non signé");
    return `${expr(ctx, e.args[0])}.to_string()`;
  }
  if (e.fn === "concat") {
    // textes mis bout à bout ; même plafond que la machine de référence
    ctx.needs.add("TextTooLong");
    return `self.pivot_text_([${e.args.map((a) => coerce(ctx, a, { k: "string" })).join(", ")}].concat())`;
  }
  if (e.fn === "balance") {
    if (!e.asset || e.asset.kind === "native") {
      if (e.args[0]) throw new Untranslatable("solde natif d'un compte tiers (non lisible depuis un contrat Casper)");
      return "self.env().self_balance()";
    }
    ctx.needs.add("cep18");
    return `Cep18ContractRef::new(self.env(), ${coerce(ctx, e.asset.token, { k: "address" })}).balance_of(&${e.args[0] ? coerce(ctx, e.args[0], { k: "address" }) : "self.env().self_address()"})`;
  }
  if (e.fn === "decimals") {
    if (!e.asset || e.asset.kind === "native") return "9u8";
    ctx.needs.add("cep18");
    return `Cep18ContractRef::new(self.env(), ${coerce(ctx, e.asset.token, { k: "address" })}).decimals()`;
  }
  throw new Untranslatable(`fonction ${e.fn}`);
}

const CMP = ["==", "!=", "<", "<=", ">", ">="];
const isInt = (t: Type | undefined): t is Extract<Type, { k: "uint" | "int" }> => t?.k === "uint" || t?.k === "int";
/** Type d'un calcul entre deux entiers : le plus large (celui de gauche à largeur égale), comme la machine de référence. */
const wider = (a: Type | undefined, b: Type | undefined): Type | undefined => (isInt(a) && isInt(b) ? (a.bits >= b.bits ? a : b) : (a ?? b));

// ── arithmétique : les règles de la machine de référence (src/vm.ts, `arith`, `rawArith`, `wrap`)

/** Résultat d'une opération vérifiée (`Option`) ; `None` arrête l'appel par `ArithmeticOverflow`. */
function ok(ctx: Ctx, s: string): string {
  ctx.needs.add("ok");
  ctx.needs.add("ArithmeticOverflow");
  return `self.pivot_ok_(${s})`;
}
/** Diviseur : nul, il arrête l'appel par `DivisionByZero`. */
function nz(ctx: Ctx, s: string): string {
  ctx.needs.add("nz");
  ctx.needs.add("DivisionByZero");
  return `self.pivot_nz_(${s})`;
}
/** Condition « v_ est dans les bornes du type pivot », pour un type plus étroit que son type Rust. */
function inRange(n: Num): string {
  const [lo, hi] = boundsOf(n);
  return n.signed ? `*v_ >= ${numLit(lo.toString(), n)} && *v_ <= ${numLit(hi.toString(), n)}` : `*v_ <= ${numLit(hi.toString(), n)}`;
}
/** Un type pivot plus étroit que son type Rust (uint16 dans un u32) : le résultat doit rester dans SES bornes. */
function fit(ctx: Ctx, s: string, n: Num): string {
  if (n.tb >= n.bits) return s;
  return ok(ctx, `Some(${s}).filter(|v_| ${inRange(n)})`);
}
/** Repli en complément à deux à la largeur du type pivot, quand elle est plus étroite que celle du type Rust. */
function wrapTo(s: string, n: Num): string {
  if (n.tb >= n.bits) return s;
  if (!n.signed) return `(${s} & ${numLit(((1n << BigInt(n.tb)) - 1n).toString(), n)})`;
  const k = n.bits - n.tb;
  if (n.kind === "prim") return `((${s} << ${k}u32) >> ${k}u32)`;
  return n.rs === "I128" ? `I128((${s}.0 << ${k}u32) >> ${k}u32)` : `${s}.sext(${n.tb}u32)`;
}

function arith(ctx: Ctx, op: string, n: Num, l: string, r: string): string {
  switch (op) {
    case "+":
      return fit(ctx, ok(ctx, `${l}.checked_add(${r})`), n);
    case "-":
      return fit(ctx, ok(ctx, `${l}.checked_sub(${r})`), n);
    case "*":
      return fit(ctx, ok(ctx, `${l}.checked_mul(${r})`), n);
    case "/":
      // tronquée vers zéro ; le plus petit entier divisé par −1 sort du type
      return fit(ctx, ok(ctx, `${l}.checked_div(${nz(ctx, r)})`), n);
    case "%":
      // du signe du dividende ; le plus petit entier modulo −1 vaut 0
      return n.kind === "uint" ? `(${l} % ${nz(ctx, r)})` : `${l}.wrapping_rem(${nz(ctx, r)})`;
  }
  throw new Untranslatable(`opérateur ${op}`);
}

/** Nombre de bits d'un décalage, ou exposant, en u32 : négatif → `ArithmeticOverflow` ; trop grand → plafonné, parité gardée. */
function count(ctx: Ctx, e: Expr): string {
  if (e.k === "lit" && (e.type.k === "uint" || e.type.k === "int")) {
    const v = BigInt(e.value.replace(/_/g, ""));
    if (v < 0n) throw new Untranslatable("décalage ou exposant négatif");
    return `${v > 0xfffffffen ? 0xfffffffen + (v & 1n) : v}u32`;
  }
  const n = num(typeOf(ctx, e));
  if (!n) throw new Untranslatable("décalage ou exposant non entier");
  const s = expr(ctx, e);
  if (n.kind === "prim" && !n.signed && n.bits <= 32) return `(${s} as u32)`;
  ctx.needs.add("cnt");
  if (n.kind === "prim") return n.signed ? `self.pivot_cnt_(${ok(ctx, `u64::try_from(${s}).ok()`)})` : `self.pivot_cnt_(${s})`;
  if (n.kind === "wide") return `self.pivot_cnt_(${ok(ctx, `${s}.count()`)})`;
  ctx.needs.add(`cnt_${n.rs.toLowerCase()}`);
  return `self.pivot_cnt_(pivot_cnt_${n.rs.toLowerCase()}(${s}))`;
}

/** Position dans une liste, en u64 : négative ou trop grande → `u64::MAX` (toujours hors bornes : `IndexOutOfBounds`). */
function indexOf(ctx: Ctx, e: Expr): string {
  if (e.k === "lit" && (e.type.k === "uint" || e.type.k === "int")) {
    const v = BigInt(e.value.replace(/_/g, ""));
    return v < 0n || v > 0xffffffffffffffffn ? "u64::MAX" : `${v}u64`;
  }
  const n = num(typeOf(ctx, e));
  if (!n) throw new Untranslatable("index non entier");
  const s = expr(ctx, e);
  if (n.kind === "prim") return n.signed ? `u64::try_from(${s}).unwrap_or(u64::MAX)` : n.rs === "u64" ? s : `(${s} as u64)`;
  if (n.rs === "I128") return `u64::try_from(${s}.0).unwrap_or(u64::MAX)`;
  if (n.rs === "I256") return `{ let i_ = ${s}; if i_.is_neg() || i_.0 > U256::from(u64::MAX) { u64::MAX } else { i_.0.low_u64() } }`;
  return `{ let i_ = ${s}; if i_ > ${n.rs}::from(u64::MAX) { u64::MAX } else { i_.low_u64() } }`;
}

function bin(ctx: Ctx, e: Extract<Expr, { k: "bin" }>): string {
  if (e.op === "&&" || e.op === "||") return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
  const lt = typeOf(ctx, e.l);
  const rt = typeOf(ctx, e.r);
  const ln = num(lt);
  const rn = num(rt);
  if (e.op === "<<" || e.op === ">>" || e.op === "**") {
    if (!ln) throw new Untranslatable(e.op === "**" ? "puissance sur un type non numérique" : "décalage sur un type non numérique");
    const l = expr(ctx, e.l);
    const c = count(ctx, e.r);
    if (e.op === "**") return fit(ctx, ok(ctx, `${l}.checked_pow(${ln.kind === "uint" ? `${ln.rs}::from(${c})` : c})`), ln);
    if (ln.kind === "uint") {
      const f = `${e.op === "<<" ? "shl" : "shr"}_${ln.rs.toLowerCase()}`;
      ctx.needs.add(f);
      return e.op === "<<" ? wrapTo(`pivot_${f}(${l}, ${c})`, ln) : `pivot_${f}(${l}, ${c})`;
    }
    if (ln.kind === "wide") return e.op === "<<" ? wrapTo(`${l}.shl_(${c})`, ln) : `${l}.shr_(${c})`;
    // `<<` : les bits qui sortent du type sont perdus ; `>>` signé : le signe est propagé
    if (e.op === "<<") return wrapTo(`${l}.checked_shl(${c}).unwrap_or(0)`, ln);
    return ln.signed ? `(${l} >> core::cmp::min(${c}, ${ln.bits - 1}u32))` : `${l}.checked_shr(${c}).unwrap_or(0)`;
  }
  // un entier signé face à un non signé (aucun des deux n'est un littéral)
  if (ln && rn && ln.signed !== rn.signed && e.l.k !== "lit" && e.r.k !== "lit") {
    const [sn, un] = ln.signed ? [ln, rn] : [rn, ln];
    if (un.tb >= sn.tb) {
      // le non signé ne tient pas dans le signé : seule la comparaison se traduit (un négatif est plus petit que tout non signé)
      if (!CMP.includes(e.op)) throw new Untranslatable(`opération ${e.op} entre un entier signé et un non signé`);
      const sv = ln.signed ? "l_" : "r_";
      const conv = castNum(ctx, sv, sn, un);
      const [a, b] = ln.signed ? [conv, "r_"] : ["l_", conv];
      // quand le signé est négatif : il est différent, et plus petit
      const whenNeg = e.op === "==" ? false : e.op === "!=" ? true : (e.op === "<" || e.op === "<=") === ln.signed;
      return `{ let l_ = ${expr(ctx, e.l)}; let r_ = ${expr(ctx, e.r)}; if ${sv} < ${zeroOf(sn)} { ${whenNeg} } else { ${a} ${e.op} ${b} } }`;
    }
  }
  // type commun des deux côtés (même règle que la machine de référence)
  let common: Type | undefined;
  if (e.l.k === "lit" && e.r.k !== "lit") common = rt;
  else if (e.r.k === "lit" && e.l.k !== "lit") common = lt;
  else if (ln && rn) common = ln.signed !== rn.signed ? (ln.signed ? lt : rt) : wider(lt, rt);
  else common = lt ?? rt;
  if (!common) throw new Untranslatable(`opération ${e.op} : ${untyped(ctx, e)}`);
  const cn = num(common);
  const l = coerce(ctx, e.l, common);
  const r = coerce(ctx, e.r, common);
  if (CMP.includes(e.op)) return `(${l} ${e.op} ${r})`;
  if (e.op === "&" || e.op === "|" || e.op === "^") {
    if (!cn && common.k !== "bool") throw new Untranslatable(`opération ${e.op} sur un type ${common.k}`);
    return `(${l} ${e.op} ${r})`;
  }
  if (!cn) throw new Untranslatable(`opération ${e.op} sur un type ${common.k}`);
  return arith(ctx, e.op, cn, l, r);
}

/**
 * Pourquoi une expression n'a pas de type : le plus souvent elle dépend d'une variable dont la déclaration
 * n'a pas été traduite (la vraie raison est alors celle de cette déclaration) ; sinon c'est le module
 * pivot qui ne type pas la valeur, et c'est au lecteur de le faire.
 */
function untyped(ctx: Ctx, e: Expr): string {
  let why: string | undefined;
  walkExpr(e, (x) => {
    if (why || x.k !== "var") return;
    if (ctx.failed.has(x.name)) why = `valeur de type inconnu : \`${x.name}\` dépend d'une instruction non traduite (voir la raison précédente)`;
    else if (!ctx.scope.has(x.name)) why = `valeur de type inconnu : variable \`${x.name}\` non déclarée dans le pivot (à corriger dans le lecteur)`;
    else if (!ctx.scope.get(x.name)) why = `valeur de type inconnu : la variable \`${x.name}\` est déclarée sans type et sa valeur n'en donne pas (à corriger dans le lecteur)`;
  });
  return why ?? "valeur de type inconnu : le pivot ne donne pas de type à cette expression (à corriger dans le lecteur)";
}

function sameRs(a: Type, b: Type): boolean {
  try {
    return odraType(a) === odraType(b);
  } catch {
    return false;
  }
}

/** Expression convertie vers le type attendu. Une conversion implicite d'entier ne perd rien : sinon l'appel s'arrête. */
function coerce(ctx: Ctx, e: Expr, to: Type): string {
  checkType(to);
  if (e.k === "lit") return lit(ctx, e, to);
  if (e.k === "un" && e.op !== "!" && e.e.k === "lit" && num(to)) return expr(ctx, e, to);
  if (e.k === "cond") {
    const t = typeOf(ctx, e);
    if (!t || sameRs(t, to)) return expr(ctx, e, to);
  }
  const from = typeOf(ctx, e);
  if (!from) return expr(ctx, e);
  const f = num(from);
  const t = num(to);
  if (f && t) return widen(ctx, expr(ctx, e), f, t);
  if (sameRs(from, to)) return expr(ctx, e);
  return cast(ctx, from, to, e);
}

/** La valeur d'un type `f` tient-elle toujours dans `t` ? */
const lossless = (f: Num, t: Num): boolean => (f.signed === t.signed && f.tb <= t.tb) || (!f.signed && t.signed && f.tb < t.tb);

/** Conversion d'entier exacte (implicite) : sans perte, ou arrêt de l'appel (`ArithmeticOverflow`). */
function widen(ctx: Ctx, s: string, f: Num, t: Num): string {
  if (lossless(f, t)) return carrier(ctx, s, f, t);
  // la valeur tient dans le type d'arrivée si, repliée puis ramenée, elle est inchangée (et de même signe)
  const sign = f.signed === t.signed ? "" : f.signed ? ` || x_ < ${zeroOf(f)}` : ` || y_ < ${zeroOf(t)}`;
  return ok(ctx, `{ let x_ = ${s}; let y_ = ${castNum(ctx, "x_", f, t)}; if ${castNum(ctx, "y_", t, f)} != x_${sign} { None } else { Some(y_) } }`);
}

/** Changement de type Rust d'un entier, en complément à deux (extension du signe, bits de poids fort perdus). */
function carrier(ctx: Ctx, s: string, f: Num, t: Num): string {
  if (f.rs === t.rs) return s;
  const low = (x: string) => x.toLowerCase();
  const sx = (x: string): string => {
    ctx.needs.add(`${low(t.rs)}_sx`);
    return `${low(t.rs)}_sx(${x})`;
  };
  const u2u = (x: string, a: Num, b: string): string => {
    if (a.rs === b) return x;
    const h = `${low(a.rs)}_to_${low(b)}`;
    ctx.needs.add(h);
    return `${h}(${x})`;
  };
  if (f.kind === "prim") {
    if (t.kind === "prim") return `(${s} as ${t.rs})`;
    if (t.kind === "uint") return f.signed ? sx(`${s} as i128`) : `${t.rs}::from(${s})`;
    return t.rs === "I128" ? `I128(${s} as i128)` : `I256::from_i128(${s} as i128)`;
  }
  if (f.kind === "uint") {
    if (t.kind === "prim") return t.rs === "u64" ? `${s}.low_u64()` : `(${s}.low_u64() as ${t.rs})`;
    if (t.kind === "uint") return u2u(s, f, t.rs);
    return t.rs === "I128" ? `I128(${s}.low_u128() as i128)` : `I256(${u2u(s, f, "U256")})`;
  }
  if (f.rs === "I128") {
    if (t.kind === "prim") return `(${s}.0 as ${t.rs})`;
    if (t.kind === "uint") return sx(`${s}.0`);
    return `I256::from_i128(${s}.0)`;
  }
  // I256
  if (t.kind === "prim") return `(${s}.0.low_u64() as ${t.rs})`;
  if (t.rs === "I128") return `I128(${s}.0.low_u128() as i128)`;
  if (t.rs === "U256") return `${s}.0`;
  if (t.rs === "U128") {
    ctx.needs.add("u256_to_u128");
    return `u256_to_u128(${s}.0)`;
  }
  ctx.needs.add("u256_to_u512");
  ctx.needs.add("u512_from_i256");
  return `u512_from_i256(${s})`;
}

/** Conversion explicite d'entier : repli en complément à deux à la largeur du type pivot d'arrivée (`wrap`, src/vm.ts). */
function castNum(ctx: Ctx, s: string, f: Num, t: Num): string {
  const out = carrier(ctx, s, f, t);
  return lossless(f, t) ? out : wrapTo(out, t);
}

const U256_NUM = num({ k: "uint", bits: 256 })!;

/** Conversion explicite (`cast`) : repli en complément à deux, comme `as` en Rust. */
function cast(ctx: Ctx, from: Type | undefined, to: Type, e: Expr): string {
  checkType(to);
  const t = num(to);
  // un littéral converti : replié ici
  if (e.k === "lit" && t && (e.type.k === "uint" || e.type.k === "int")) return numLit(wrapBig(BigInt(e.value.replace(/_/g, "")), t).toString(), t);
  const s = expr(ctx, e);
  if (!from) throw new Untranslatable(`conversion vers ${to.k} d'une valeur de type inconnu`);
  const f = num(from);
  if (f && t) return castNum(ctx, s, f, t);
  if (sameRs(from, to)) return s;
  // une empreinte (bytes32) se lit comme un entier non signé de 256 bits, poids fort d'abord
  if (from.k === "bytes32" && t) return castNum(ctx, `U256::from_big_endian(&${s})`, U256_NUM, t);
  if (f && to.k === "bytes32") {
    if (f.signed) throw new Untranslatable("conversion d'un entier signé vers bytes32");
    return `{ let mut b_ = [0u8; 32]; ${carrier(ctx, s, f, U256_NUM)}.to_big_endian(&mut b_); b_ }`;
  }
  if (from.k === "address" && to.k === "bytes32") return `${s}.value()`;
  if (from.k === "bytes32" && to.k === "address") {
    ctx.needs.add("key_address");
    return `key_address(${s})`;
  }
  throw new Untranslatable(`conversion ${from.k} → ${to.k}`);
}

// ───────────────────────────── appels à d'autres contrats

/** Nom Casper d'un point d'entrée appelé dont on ne connaît que le nom pivot (même règle que `odraEntryNames`, sans les homonymes). */
const guessEntry = (fn: string): string => (ODRA_RESERVED_FNS.has(ident(fn)) ? `${ident(fn)}_` : ident(fn));

/**
 * `xcall` : appel du point d'entrée `fn` du contrat à l'adresse visée, sans montant joint (voir XCALL_SUPPORT).
 * Les types des arguments sont ceux de l'appel ; leurs NOMS, que Casper exige, viennent de l'option
 * `interfaces` (le pivot ne décrit pas l'interface de l'appelé). Sans valeur renvoyée, l'appel vaut 0.
 */
function xcall(ctx: Ctx, e: Extract<Expr, { k: "xcall" }>): string {
  const info = ctx.ifaces[e.iface]?.[e.fn];
  if (!info && e.args.length) throw new Untranslatable(`appel à un autre contrat (${e.iface}.${e.fn}) : Casper nomme les arguments d'un appel et le pivot ne donne pas les noms des paramètres de l'appelé — les fournir au générateur (option \`interfaces\`)`);
  if (info && info.args.length !== e.args.length) throw new Untranslatable(`appel à un autre contrat (${e.iface}.${e.fn}) : ${e.args.length} argument(s), l'appelé en attend ${info.args.length}`);
  const sets = e.args.map((a, i) => {
    const t = typeOf(ctx, a);
    if (!t || t.k === "opaque") throw new Untranslatable(`appel ${e.iface}.${e.fn} : type d'un argument inconnu`);
    checkType(t);
    return `let _ = args_.insert(${JSON.stringify(info!.args[i])}, ${expr(ctx, a)});`;
  });
  // l'appelé consulte des cosignataires : un programme appelant n'en apporte aucun
  if (info?.cosigned) sets.push(`let _ = args_.insert(${JSON.stringify(ODRA_COSIGNATURES_ARG)}, Vec::<Bytes>::new());`);
  for (const n of ["xcall", "UnknownProgram", "CallTooDeep"]) ctx.needs.add(n);
  const call = (ret: string) => `self.pivot_xcall_::<${ret}>(target_, ${JSON.stringify(info?.entry ?? guessEntry(e.fn))}, ${!ctx.view}, args_)`;
  const head = `let target_ = ${coerce(ctx, e.target, { k: "address" })}; let mut args_ = RuntimeArgs::new(); ${sets.join(" ")}`;
  return e.returns ? `{ ${head} ${call(odraType(e.returns))} }` : `{ ${head} ${call("()")}; U256::zero() }`;
}

// ───────────────────────────── inférence de types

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
    case "now":
      return { k: "uint", bits: 64 };
    case "value":
      return { k: "uint", bits: 512 };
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
      if (t?.k === "array") return t.of;
      return t?.k === "bytes" || t?.k === "bytes32" || t?.k === "fbytes" ? { k: "uint", bits: 8 } : undefined;
    }
    case "key":
      return { k: "bytes32" };
    case "bin": {
      if ([...CMP, "&&", "||"].includes(e.op)) return { k: "bool" };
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
      if (e.fn === "balance") return { k: "uint", bits: !e.asset || e.asset.kind === "native" ? 512 : 256 };
      if (e.fn === "decimals") return { k: "uint", bits: 8 };
      if (e.fn === "concat" || e.fn === "text") return { k: "string" };
      if (e.fn === "hash") return { k: "bytes32" };
      if (e.fn === "ots_verify") return { k: "bool" };
      if (e.args.length < 2) return typeOf(ctx, e.args[0]);
      const a = typeOf(ctx, e.args[0]);
      const b = typeOf(ctx, e.args[1]);
      if (e.args[0].k === "lit") return b ?? a;
      if (e.args[1].k === "lit") return a ?? b;
      return wider(a, b);
    }
    case "struct":
      return { k: "named", name: e.name };
    case "signed":
      return { k: "bool" };
    case "icall":
      return (m.functions ?? []).find((x) => x.name === e.fn)?.returns;
    case "xcall":
      return e.returns ?? { k: "uint", bits: 256 };
    case "opaque":
      return undefined;
  }
}
