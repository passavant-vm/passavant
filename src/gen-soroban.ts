// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Stellar (Soroban, soroban-sdk 30, Rust).
//
// Même contrat que gen-solidity et gen-odra : tout élément `opaque` (ou non traduisible ici)
// devient un TODO, et le point d'entrée concerné commence par
// `panic_with_error!(&env, Error::NotPorted)`. Rien n'est deviné.
//
// Choix de modèle (repris dans PORTING_NOTES.md généré) :
// - appelant → Soroban n'a pas d'appelant implicite : un point d'entrée qui s'en sert reçoit un
//   premier argument `caller: Address`, et commence par `caller.require_auth()` ;
// - natif    → Soroban n'a pas de montant joint : la monnaie native est un contrat de jeton (le
//   contrat d'actif Stellar du XLM), dont l'adresse est donnée au constructeur. Un point d'entrée
//   payable reçoit un argument `attached: i128`, prélevé chez l'appelant avant le corps ;
// - jetons   → `token::Client` (interface SEP-41) ; les montants y sont des i128 : un montant qui
//   dépasse i128 fait échouer l'appel (`AmountTooLarge`), il n'est jamais tronqué ;
// - entiers  → u32/u64/u128/i32/i64/i128 natifs ; au-delà de 128 bits : `U256` et `I256` (types de
//   l'hôte). Une largeur sans type Rust/Soroban (uint8, uint16, uint160…) est rangée dans le type
//   au-dessus, et chaque opération vérifie la borne d'origine ;
// - sous-programmes → dépliés dans chaque point d'entrée (`inlineSubprograms`, gen-anchor.ts) ; un
//   appel qui ne se déplie pas sans changer l'ordre d'évaluation bloque le point d'entrée ;
// - cosignataires → même mécanisme que l'interpréteur pivot de cette chaîne (soroban-host) : un
//   point d'entrée qui demande « cette adresse a-t-elle signé ? » reçoit `cosigners: Vec<Address>`
//   et exige l'autorisation de chacun (`require_auth`, l'autorisation native de Soroban : elle porte
//   sur ce contrat, cette fonction et ces arguments, et son nonce ne sert qu'une fois) ;
// - arithmétique → toujours vérifiée (`checked_*`) : débordement → `ArithmeticOverflow`, division
//   par zéro → `DivisionByZero`, comme la machine de référence ;
// - value    → `env.storage().instance()` ; map et records → `env.storage().persistent()`, clés
//   `#[contracttype] enum DataKey` ; records : absent → `RecordMissing` ;
// - clés     → SHA-256 des parties (littéral, puis XDR de chaque paramètre) ;
// - events   → `env.events().publish((Symbol(nom),), (champs…))`.
import { inlineSubprograms } from "./gen-anchor.ts";
import { vmPayable } from "./gen-cosmwasm.ts";
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Asset, type Entrypoint, type Expr, type FieldDef, type Party, type PivotModule, type Stmt, type Type } from "./ir.ts";

export interface SorobanOptions {
  /** nom de la struct du contrat (défaut : `<Nom>Contract`) */
  contractName?: string;
  /** nom du crate (défaut : `<nom>_soroban`) */
  crateName?: string;
  generator?: string;
  /** version de soroban-sdk (défaut : 30) */
  sdkVersion?: string;
}

/** Ce qu'un client doit savoir pour appeler un point d'entrée généré. */
export interface SorobanAbiEntry {
  /** nom pivot */
  name: string;
  /** nom de la fonction du contrat ; absent si elle n'a pas pu être écrite du tout */
  rust?: string;
  /** premier argument `caller: Address` */
  caller: boolean;
  /** argument `attached: i128` (montant natif joint), après `caller` */
  attached: boolean;
  /** argument `cosigners: Vec<Address>` (comptes qui autorisent l'appel en plus de l'appelant), après `caller` et `attached` */
  cosigners?: boolean;
  blocked: boolean;
  params: FieldDef[];
  returns?: Type;
}

export interface SorobanProject {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  contractName: string;
  crateName: string;
  /** points d'entrée générés / bloqués par `NotPorted`, avec les raisons */
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
  abi: {
    /** arguments du constructeur : `["native"]` si le contrat se sert de la monnaie native */
    constructor: string[];
    entries: SorobanAbiEntry[];
    /** code d'erreur du contrat → nom pivot */
    errors: Record<number, string>;
    /** fonction de clé pivot → fonction du contrat */
    keyFns: Record<string, string>;
    /** état pivot → fonction de lecture du contrat */
    getters: Record<string, string>;
    /** compte qui tient lieu d'adresse nulle */
    zeroAddress: string;
  };
}

/** Compte Stellar dont la clé publique est nulle (personne n'en a la clé privée) : tient lieu d'adresse nulle. */
export const SOROBAN_ZERO_ADDRESS = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

const KEYWORDS = new Set([
  "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen",
  // noms que le code généré utilise lui-même
  "env", "caller", "attached", "cosigners", "cur_", "rec_",
]);

function snake(s: string): string {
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
  return KEYWORDS.has(c) || /^[0-9]/.test(c) || /^pay_\d+$/.test(c) ? `${c}_` : c;
}

class Untranslatable extends Error {}

interface Num {
  rs: string;
  /** U256, I256 : types de l'hôte, opérations par méthodes */
  host: boolean;
  signed: boolean;
  /** largeur du type Rust */
  bits: number;
  /** largeur pivot (≤ bits) */
  pbits: number;
}

function num(t: Type | undefined): Num | undefined {
  if (!t) return undefined;
  if (t.k === "uint") {
    if (t.bits <= 32) return { rs: "u32", host: false, signed: false, bits: 32, pbits: t.bits };
    if (t.bits <= 64) return { rs: "u64", host: false, signed: false, bits: 64, pbits: t.bits };
    if (t.bits <= 128) return { rs: "u128", host: false, signed: false, bits: 128, pbits: t.bits };
    if (t.bits <= 256) return { rs: "U256", host: true, signed: false, bits: 256, pbits: t.bits };
  }
  if (t.k === "int") {
    if (t.bits <= 32) return { rs: "i32", host: false, signed: true, bits: 32, pbits: t.bits };
    if (t.bits <= 64) return { rs: "i64", host: false, signed: true, bits: 64, pbits: t.bits };
    if (t.bits <= 128) return { rs: "i128", host: false, signed: true, bits: 128, pbits: t.bits };
    if (t.bits <= 256) return { rs: "I256", host: true, signed: true, bits: 256, pbits: t.bits };
  }
  return undefined;
}

/** Type Rust/Soroban d'un type pivot ; lève Untranslatable si Soroban n'a pas d'équivalent. */
export function sorobanType(t: Type): string {
  switch (t.k) {
    case "uint":
    case "int": {
      const n = num(t);
      if (!n) throw new Untranslatable(`entier ${t.k === "int" ? "signé " : ""}de ${t.bits} bits (non traduit : au-delà de ${t.k === "int" ? "I256" : "U256"})`);
      return n.rs;
    }
    case "bool":
      return "bool";
    case "address":
      return "Address";
    case "bytes32":
      return "BytesN<32>";
    case "fbytes":
      return `BytesN<${t.len}>`;
    case "bytes":
      return "Bytes";
    case "string":
      return "String";
    case "array":
      if (t.len !== undefined && t.of.k === "uint" && t.of.bits <= 8) return `BytesN<${t.len}>`;
      if (t.of.k === "uint" && t.of.bits <= 8) return "Bytes";
      return `Vec<${sorobanType(t.of)}>`;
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
  assigned: Set<string>;
  genTodo: number;
  reasons: string[];
  errName: string;
  keyName: string;
  warnings: Set<string>;
  /** l'entrée a un argument `caller` / `attached` */
  hasCaller: boolean;
  hasAttached: boolean;
  pay: number;
  /** appels de sous-programmes que le dépliage a refusés → raison */
  why: WeakMap<object, string>;
  /** payable selon la règle de la machine de référence, décidé sur le point d'entrée d'origine */
  payable: boolean;
  /** l'entrée a un argument `cosigners` */
  cosign: boolean;
  /** nom de la fonction du contrat */
  rust: string;
  tmp: { n: number };
}

/** Méthodes que `#[contractimpl]` ajoute au client généré : une fonction du contrat ne peut pas porter ces noms. */
const CLIENT_METHODS = ["new", "set_auths", "mock_auths", "mock_all_auths", "mock_all_auths_allowing_non_root_auth"];

const usesExpr = (ep: Entrypoint, k: string): boolean => {
  let found = false;
  walkStmts(ep.body, (s) => stmtExprs(s).forEach((e) => walkExpr(e, (x) => void (x.k === k && (found = true)))));
  return found;
};

const BUILTIN_ERRORS = ["NotPorted", "AlreadyExists", "RecordMissing", "IncorrectNativeAmount", "ArithmeticOverflow", "DivisionByZero", "MissingAuthorization", "InsufficientBalance", "IndexOutOfBounds", "AmountTooLarge", "OutOfGas"] as const;

/** Ligne placée en tête du fichier généré : les conventions que le lecteur Soroban (13-soroban-reader) sait défaire. */
export const SOROBAN_CONVENTIONS = "pivot-conventions: attached=attached native=native_token";

export function generateSoroban(m0: PivotModule, opts: SorobanOptions = {}): SorobanProject {
  // sous-programmes : dépliés ; ce qui ne se déplie pas reste en place, avec la raison du refus
  const inlined = inlineSubprograms(m0);
  const m = inlined.m;
  const payableOf = new Map(m0.entrypoints.map((e) => [e.name, vmPayable(e)]));
  const contractName = opts.contractName ?? `${pascal(m.name)}Contract`;
  const crateName = opts.crateName ?? `${snake(m.name)}_soroban`;
  const sdk = opts.sdkVersion ?? "30";
  const typeNames = new Set([...m.types.map((t) => pascal(t.name)), contractName]);
  const errName = typeNames.has("Error") ? "PortError" : "Error";
  const keyName = typeNames.has("DataKey") ? "PortDataKey" : "DataKey";
  const needs = new Set<string>();
  const warnings = new Set<string>();
  // noms des fonctions du contrat : ni ceux du client généré, ni deux fois le même, ni le préfixe réservé `__`
  const rustNames = new Map<string, string>();
  const takenFns = new Set<string>(CLIENT_METHODS);
  for (const ep of m.entrypoints) {
    let name = ident(ep.name.replace(/^_+(?=[A-Za-z0-9])/, ""));
    // le client généré a aussi une méthode `try_<nom>` par fonction
    while (takenFns.has(name) || takenFns.has(`try_${name}`)) name += "_";
    takenFns.add(name).add(`try_${name}`);
    rustNames.set(ep.name, name);
    if (name !== ident(ep.name)) warnings.add(`\`${ep.name}\` : écrit \`${name}\` (${ep.name.startsWith("__") ? "le préfixe `__` est réservé par Soroban ; c'est une fonction ordinaire, pas le constructeur du contrat" : "le nom d'origine est déjà pris, par le client généré ou par une autre fonction"}).`);
  }
  const mk = (ep: Entrypoint): Ctx => ({ m, ep, scope: new Map(ep.params.map((p) => [p.name, p.type])), needs, failed: new Set(), assigned: new Set(), genTodo: 0, reasons: [], errName, keyName, warnings, hasCaller: false, hasAttached: false, pay: 0, why: inlined.why, payable: payableOf.get(ep.name) ?? vmPayable(ep), cosign: usesExpr(ep, "signed"), rust: rustNames.get(ep.name) ?? ident(ep.name), tmp: { n: 0 } });
  const blank = mk({ name: "_", params: [], body: [] });

  // ── déclarations de types (un type sans équivalent est stocké en octets, et signalé)
  const declType = (t: Type, where: string): string => {
    try {
      const n = num(t);
      if (n && n.pbits !== n.bits) warnings.add(`\`${where}\` : ${t.k}${n.pbits} est rangé dans un ${n.rs} (Soroban n'a pas ce type) ; chaque opération vérifie la borne de ${n.pbits} bits.`);
      return sorobanType(t);
    } catch (e) {
      warnings.add(`\`${where}\` : ${(e as Error).message} — stocké en octets bruts (Bytes), à reprendre à la main.`);
      return "Bytes";
    }
  };

  const fns: string[] = [];
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const reasons: Record<string, string[]> = {};
  const entries: SorobanAbiEntry[] = [];
  const epNames = new Set([...rustNames.values(), ...m.entrypoints.map((e) => ident(e.name))]);
  for (const ep of m.entrypoints) {
    const ctx = mk(ep);
    const r = fn(ctx, declType);
    fns.push(r.text);
    if (r.blocked) {
      blockedNames.push(ep.name);
      reasons[ep.name] = [...new Set(ctx.reasons)];
    } else translatedNames.push(ep.name);
    entries.push({ name: ep.name, ...(r.rust ? { rust: r.rust } : {}), caller: ctx.hasCaller, attached: ctx.hasAttached, ...(r.rust && ctx.cosign ? { cosigners: true } : {}), blocked: r.blocked, params: ep.params, ...(ep.returns ? { returns: ep.returns } : {}) });
  }

  // erreurs : codes d'origine conservés quand ils sont utilisables
  const used = new Set<number>();
  const errLines: string[] = [];
  const errCodes: Record<number, string> = {};
  let next = 1;
  const reserved = new Set(m.errors.map((e) => e.code).filter((c): c is number => c !== undefined && Number.isInteger(c) && c >= 1 && c <= 60000));
  const code = (want?: number): number => {
    if (want !== undefined && Number.isInteger(want) && want >= 1 && want <= 60000 && !used.has(want)) {
      used.add(want);
      return want;
    }
    while (used.has(next) || reserved.has(next)) next++;
    used.add(next);
    return next;
  };
  const declared = new Set<string>();
  for (const e of m.errors) {
    if (declared.has(e.name)) continue;
    declared.add(e.name);
    const c = code(e.code);
    errCodes[c] = e.name;
    if (e.message) errLines.push(`    /// ${one(e.message)}`);
    errLines.push(`    ${e.name} = ${c},`);
  }
  let builtin = 60001;
  for (const b of BUILTIN_ERRORS) {
    if (declared.has(b)) continue;
    while (used.has(builtin)) builtin++;
    used.add(builtin);
    errCodes[builtin] = b;
    errLines.push(`    /// Ajouté par le portage.`, `    ${b} = ${builtin},`);
  }

  const usesNative = needs.has("native");
  const nativeVariant = m.state.some((s) => pascal(s.name) === "NativeToken") ? "PivotNativeToken" : "NativeToken";

  const o: string[] = [];
  o.push(`//! ${contractName} — porté depuis ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""} \`${m.name}\`${m.source.programId ? ` (${m.source.programId})` : ""} via le format pivot.`);
  o.push(`//! ${opts.generator ?? "Généré par pivot-ir (gen-soroban)"}. Lire PORTING_NOTES.md avant tout déploiement.`);
  o.push(`//! Licence du programme d'origine : ${(m.source.license ?? "inconnue").replace(/\s*\(.*$/, "")}.`);
  // seulement si le contrat s'en sert : le lecteur vérifie que le code a bien cette forme
  if (usesNative) o.push(`//! ${SOROBAN_CONVENTIONS}`);
  o.push("#![no_std]", "#![allow(unused_imports, unused_variables, unused_mut, unused_parens, unused_braces, unreachable_code, dead_code, deprecated, clippy::all)]");
  if (needs.has("key_address") || needs.has("literal_address")) o.push("use soroban_sdk::address_payload::AddressPayload;");
  if (needs.has("key_address")) {
    warnings.add("« Adresse » d'un enregistrement (`key_address`) : construite à partir de la clé par `Address::from_payload`, que le SDK range derrière l'option `hazmat-address` (activée dans Cargo.toml). Ce n'est qu'un identifiant : personne ne peut autoriser en son nom, ne jamais y envoyer d'actifs.");
  }
  o.push("use soroban_sdk::xdr::ToXdr;", "use soroban_sdk::{contract, contracterror, contractimpl, contracttype, panic_with_error, token, Address, Bytes, BytesN, Env, String, Symbol, Vec, I256, U256};", "");

  for (const t of m.types) {
    if (t.doc) o.push(`/// ${one(t.doc)}`);
    o.push("#[contracttype]");
    if (t.kind === "enum") {
      o.push("#[derive(Copy, Clone, Debug, Eq, PartialEq)]", "#[repr(u32)]", `pub enum ${pascal(t.name)} {`, ...(t.variants ?? []).map((v, i) => `    ${pascal(v)} = ${i},`), "}", "");
    } else {
      o.push("#[derive(Clone, Debug, Eq, PartialEq)]", `pub struct ${pascal(t.name)} {`);
      for (const f of t.fields ?? []) {
        if (f.doc) o.push(`    /// ${one(f.doc)}`);
        o.push(`    pub ${ident(f.name)}: ${declType(f.type, `${t.name}.${f.name}`)},`);
      }
      o.push("}", "");
    }
  }

  // clés de stockage
  o.push("/// Clés de stockage du contrat.", "#[contracttype]", "#[derive(Clone, Debug, Eq, PartialEq)]", `pub enum ${keyName} {`);
  if (usesNative) o.push("    /// Adresse du jeton qui tient lieu de monnaie native (fixée par le constructeur).", `    ${nativeVariant},`);
  for (const s of m.state) {
    if (s.doc) o.push(`    /// ${one(s.doc)}`);
    if (s.layout === "value") o.push(`    ${pascal(s.name)},`);
    else if (s.layout === "map") o.push(`    ${pascal(s.name)}(${declType(s.key!, s.name)}),`);
    else o.push(`    ${pascal(s.name)}(BytesN<32>),`);
  }
  if (!usesNative && !m.state.length) o.push("    /// Ce contrat n'a pas d'état.", "    Unused,");
  o.push("}", "");

  o.push("#[contracterror]", "#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]", "#[repr(u32)]", `pub enum ${errName} {`, ...errLines, "}", "");

  o.push("#[contract]", `pub struct ${contractName};`, "", "#[contractimpl]", `impl ${contractName} {`);
  const body: string[] = [];
  if (usesNative) {
    body.push("/// `native` : adresse du jeton qui tient lieu de monnaie native (le contrat d'actif Stellar du XLM).");
    body.push("pub fn __constructor(env: Env, native: Address) {", `    env.storage().instance().set(&${keyName}::${nativeVariant}, &native);`, "}", "");
  }
  const keyFns: Record<string, string> = {};
  for (const k of m.keyFns) {
    const name = `derive_${snake(k.name)}_key`;
    if (epNames.has(name) || name.length > 32) continue;
    let params: string[];
    try {
      params = k.params.map((p) => `${ident(p.name)}: ${sorobanType(p.type)}`);
    } catch {
      continue;
    }
    keyFns[k.name] = name;
    if (k.doc) body.push(`/// ${one(k.doc)}`);
    body.push(`/// Clé d'un enregistrement : SHA-256 des parties (différente de l'adresse d'origine).`);
    body.push(`pub fn ${name}(${["env: Env", ...params].join(", ")}) -> BytesN<32> {`);
    body.push("    let mut data = Bytes::new(&env);");
    for (const p of k.parts) body.push(p.k === "lit" ? `    data.append(&Bytes::from_slice(&env, ${JSON.stringify(p.value)}.as_bytes()));` : `    data.append(&${ident(p.name)}.to_xdr(&env));`);
    body.push("    env.crypto().sha256(&data).into()", "}", "");
  }
  const getters: Record<string, string> = {};
  for (const s of m.state) {
    // un point d'entrée porte parfois déjà ce nom (`get_counter`) : la lecture de l'état en prend un autre
    let g = `get_${snake(s.name)}`;
    if (epNames.has(g)) g = `state_${snake(s.name)}`;
    while (epNames.has(g)) g += "_";
    if (g.length > 32) continue;
    epNames.add(g);
    try {
      const v = sorobanType(s.value);
      const key = `${keyName}::${pascal(s.name)}`;
      if (s.layout === "records") body.push(`pub fn ${g}(env: Env, key: BytesN<32>) -> Option<${v}> {`, `    env.storage().persistent().get(&${key}(key))`, "}", "");
      else if (s.layout === "map") body.push(`pub fn ${g}(env: Env, key: ${sorobanType(s.key!)}) -> ${v} {`, `    env.storage().persistent().get(&${key}(key)).unwrap_or(${zero(blank, s.value)})`, "}", "");
      else body.push(`pub fn ${g}(env: Env) -> ${v} {`, `    env.storage().instance().get(&${key}).unwrap_or(${zero(blank, s.value)})`, "}", "");
      getters[s.name] = g;
    } catch {
      /* pas de lecteur pour ce type */
    }
  }
  body.push(fns.join("\n\n"));
  o.push(...indent(body), "}", "");

  // aides privées
  for (const s of m.state.filter((x) => x.layout === "records")) {
    let v: string;
    try {
      v = sorobanType(s.value);
    } catch {
      continue;
    }
    o.push(`/// Enregistrement \`${s.name}\` ; absent : l'appel échoue (RecordMissing).`, `fn ${ident(s.name)}_load(env: &Env, key: &BytesN<32>) -> ${v} {`, `    env.storage().persistent().get::<_, ${v}>(&${keyName}::${pascal(s.name)}(key.clone())).unwrap_or_else(|| panic_with_error!(env, ${errName}::RecordMissing))`, "}", "");
  }
  if (usesNative) o.push("/// Jeton qui tient lieu de monnaie native (voir le constructeur).", "fn native_token(env: &Env) -> Address {", `    env.storage().instance().get(&${keyName}::${nativeVariant}).unwrap()`, "}", "");
  if (needs.has("zero_address")) o.push("/// Adresse « nulle » : le compte dont la clé publique est nulle (équivalent de `address(0)` / `Pubkey::default()`).", "fn zero_address(env: &Env) -> Address {", `    Address::from_str(env, "${SOROBAN_ZERO_ADDRESS}")`, "}", "");
  if (needs.has("key_address")) o.push("/// « Adresse » d'un enregistrement (PDA Solana) : adresse de contrat dont le hash est la clé. Identifiant seulement, ne jamais y envoyer d'actifs.", "fn key_address(env: &Env, key: &BytesN<32>) -> Address {", "    Address::from_payload(env, AddressPayload::ContractIdHash(key.clone()))", "}", "");
  if (needs.has("u256_to_i128")) o.push("/// Montant de 256 bits → i128 de l'interface des jetons ; trop grand : l'appel échoue, rien n'est tronqué.", "fn u256_to_i128(env: &Env, x: &U256) -> i128 {", `    if *x > U256::from_u128(env, i128::MAX as u128) {`, `        panic_with_error!(env, ${errName}::AmountTooLarge);`, "    }", "    x.to_u128().unwrap() as i128", "}", "");
  if (needs.has("u128_to_i128")) o.push("/// Montant u128 → i128 de l'interface des jetons ; trop grand : l'appel échoue.", "fn u128_to_i128(env: &Env, x: u128) -> i128 {", "    if x > i128::MAX as u128 {", `        panic_with_error!(env, ${errName}::AmountTooLarge);`, "    }", "    x as i128", "}", "");
  if (needs.has("i256_to_i128")) o.push("/// Montant signé de 256 bits → i128 de l'interface des jetons ; négatif ou trop grand : l'appel échoue, rien n'est tronqué.", "fn i256_to_i128(env: &Env, x: &I256) -> i128 {", "    match x.to_i128() {", "        Some(v) => v,", "        None => {", "            if *x < I256::from_i32(env, 0) {", `                panic_with_error!(env, ${errName}::ArithmeticOverflow);`, "            }", `            panic_with_error!(env, ${errName}::AmountTooLarge)`, "        }", "    }", "}", "");
  if (needs.has("i256_rem")) o.push("/// Reste d'une division tronquée vers zéro : il a le signe du dividende (le diviseur n'est pas nul).", "fn i256_rem(env: &Env, l: &I256, r: &I256) -> I256 {", "    if *r == I256::from_i32(env, -1) {", "        return I256::from_i32(env, 0);", "    }", "    l.sub(&l.div(r).mul(r))", "}", "");
  if (needs.has("i256_low_u128")) o.push("/// Les 128 bits de poids faible, en complément à deux (conversion qui replie).", "fn i256_low_u128(x: &I256) -> u128 {", "    let mut a = [0u8; 16];", "    x.to_be_bytes().slice(16..32).copy_into_slice(&mut a);", "    u128::from_be_bytes(a)", "}", "");
  if (needs.has("bits256")) o.push("/// Opération bit à bit sur deux mots de 256 bits (complément à deux).", "fn bits256(env: &Env, a: &Bytes, b: &Bytes, op: u8) -> Bytes {", "    let (mut x, mut y) = ([0u8; 32], [0u8; 32]);", "    a.copy_into_slice(&mut x);", "    b.copy_into_slice(&mut y);", "    for i in 0..32 {", "        x[i] = match op {", "            b'&' => x[i] & y[i],", "            b'|' => x[i] | y[i],", "            _ => x[i] ^ y[i],", "        };", "    }", "    Bytes::from_array(env, &x)", "}", "");
  if (needs.has("literal_address")) o.push("/// Adresse fixe de la chaîne d'origine : l'adresse de contrat dont le hash a ces octets. Identifiant seulement.", "fn literal_address(env: &Env, hash: [u8; 32]) -> Address {", "    Address::from_payload(env, AddressPayload::ContractIdHash(BytesN::from_array(env, &hash)))", "}", "");
  if (needs.has("u256_low_u128")) o.push("/// Les 128 bits de poids faible (conversion qui replie, comme un cast Solidity).", "fn u256_low_u128(x: &U256) -> u128 {", "    let mut a = [0u8; 16];", "    x.to_be_bytes().slice(16..32).copy_into_slice(&mut a);", "    u128::from_be_bytes(a)", "}", "");

  const files: Record<string, string> = {};
  files["src/lib.rs"] = o.join("\n");
  files["Cargo.toml"] = cargoToml(crateName, sdk, m, needs.has("key_address") || needs.has("literal_address") ? ["hazmat-address"] : []);
  files[".gitignore"] = "target\n";
  files["PORTING_NOTES.md"] = notes(m, contractName, blockedNames, reasons, [...warnings], usesNative);
  return {
    files,
    contractName,
    crateName,
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
    abi: { constructor: usesNative ? ["native"] : [], entries, errors: errCodes, keyFns, getters, zeroAddress: SOROBAN_ZERO_ADDRESS },
  };
}

function cargoToml(crate: string, sdk: string, m: PivotModule, features: string[]): string {
  const f = (extra: string[]) => ([...features, ...extra].length ? `, features = [${[...features, ...extra].map((x) => `"${x}"`).join(", ")}]` : "");
  return `[package]
name = "${crate}"
version = "0.1.0"
edition = "2021"
publish = false
description = "Porté depuis ${m.source.chain} \`${m.name}\` via le format pivot (gen-soroban)"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
soroban-sdk = { version = "${sdk}"${f([])} }

[dev-dependencies]
soroban-sdk = { version = "${sdk}"${f(["testutils"])} }

[profile.release]
opt-level = "z"
# Les débordements d'entiers font échouer l'appel.
overflow-checks = true
debug = 0
strip = "symbols"
debug-assertions = false
panic = "abort"
codegen-units = 1
lto = true

[profile.dev.package."*"]
opt-level = 3
`;
}

function notes(m: PivotModule, contractName: string, blocked: string[], reasons: Record<string, string[]>, warnings: string[], usesNative: boolean): string {
  const total = m.entrypoints.length;
  const l: string[] = [];
  l.push(`# Notes de portage — ${contractName} (Stellar / Soroban)`, "");
  l.push(`Source : ${m.source.chain}${m.source.framework ? ` / ${m.source.framework}` : ""}, module \`${m.name}\`. Généré depuis le format pivot ${m.pivot}.`, "");
  l.push("## Licence", "");
  l.push(`Licence du programme d'origine : **${m.source.license ?? "inconnue"}**. Un portage est une œuvre dérivée : vérifiez que cette licence autorise la réutilisation (attention aux licences BUSL, propriétaires ou absentes) avant de publier ou de déployer.`, "");
  l.push("## État", "");
  l.push(`- Points d'entrée entièrement traduits : **${total - blocked.length}/${total}**.`);
  for (const b of blocked) l.push(`- \`${b}\` bloqué par \`NotPorted\` : ${(reasons[b] ?? []).join(" ; ") || "élément non traduit"}.`);
  l.push("", "## Différences de modèle à relire", "");
  l.push("- **Appelant** : Soroban n'a pas d'appelant implicite. Un point d'entrée qui s'en sert reçoit un premier argument `caller: Address` et exige son autorisation (`caller.require_auth()`).");
  l.push(`- **Monnaie native** : pas de montant joint sur Soroban.${usesNative ? " Le constructeur reçoit l'adresse du jeton qui tient lieu de monnaie native (le contrat d'actif Stellar du XLM, 7 décimales) ; un point d'entrée payable reçoit `attached: i128`, prélevé chez l'appelant avant le corps." : " Ce contrat ne s'en sert pas."} Les montants d'origine (lamports, drops, wei) ne sont pas convertis.`);
  l.push("- **Jetons** : interface SEP-41 (`token::Client`). Le débit de l'appelant passe par son autorisation de l'appel (pas d'`approve` préalable). Les montants sont des i128 : au-delà, l'appel échoue (`AmountTooLarge`).");
  l.push("- **Entiers** : u32/u64/u128/i32/i64/i128, `U256` et `I256` (types de l'hôte). Les autres largeurs sont rangées dans le type au-dessus, borne d'origine vérifiée à chaque opération. Division signée tronquée vers zéro, reste du signe du dividende ; une conversion explicite replie en complément à deux.");
  l.push("- **Sous-programmes** : dépliés dans chaque point d'entrée qui les appelle (arguments évalués une fois, dans l'ordre).");
  l.push("- **Cosignataires** : un point d'entrée qui demande « cette adresse a-t-elle signé ? » reçoit `cosigners: Vec<Address>` et exige l'autorisation de chacun (`require_auth`). C'est l'autorisation native de Soroban : elle porte sur ce contrat, cette fonction et ces arguments, et ne se rejoue pas (nonce consommé par le réseau). Même convention que l'interpréteur pivot de cette chaîne (soroban-host).");
  l.push("- **Boucles** : 100 000 tours au plus par boucle, comme la machine de référence (`OutOfGas` au-delà) ; le budget de l'appel Soroban peut arrêter l'appel bien avant.");
  l.push("- **Adresse nulle** : Soroban n'en a pas ; le compte de clé publique nulle en tient lieu (`zero_address`).");
  l.push("- **Clés d'enregistrements** : SHA-256 des parties. Elles ne correspondent pas aux adresses d'origine (PDA Solana, identifiants XRPL).");
  l.push("- **Durée de vie du stockage** : les entrées `persistent` et l'instance expirent si leur TTL n'est pas prolongé ; ce code ne prolonge rien (`extend_ttl` à ajouter selon l'usage).");
  l.push("- **Temps** : `now` est `env.ledger().timestamp()`, en secondes.");
  l.push("- **Wasm** : le SDK ne compile un contrat en Wasm que par `stellar contract build` (stellar-cli).");
  l.push("- **Équivalence non prouvée** : compiler n'est pas prouver. Écrivez des tests métier et faites auditer avant tout dépôt de valeur.");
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

function fn(ctx: Ctx, declType: (t: Type, where: string) => string): { text: string; blocked: boolean; rust?: string } {
  const { ep } = ctx;
  // payable : la règle de la machine de référence, sur le point d'entrée d'origine (avant dépliage)
  const payable = ctx.payable;
  let caller = ctx.cosign;
  let mentionsAttached = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && s.from.k === "address") caller = true;
    if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address") mentionsAttached = true;
    for (const e of stmtExprs(s)) walkExpr(e, (x) => (x.k === "value" && (mentionsAttached = true), x.k === "caller" && (caller = true)));
    if (s.k === "assign") {
      let r = s.target;
      while (r.k === "field" || r.k === "index") r = r.of;
      if (r.k === "var") ctx.assigned.add(r.name);
    }
  });
  ctx.hasAttached = payable;
  ctx.hasCaller = caller || payable;
  const name = ctx.rust;
  const lines: string[] = [];
  if (ep.doc) lines.push(`/// ${one(ep.doc)}`);
  lines.push(`/// Porté depuis \`${ep.origin ?? ep.name}\`.`);
  for (const n of ep.notes ?? []) lines.push(`/// ${one(n)}`);
  if (name.length > 32 || name.startsWith("__")) {
    // un nom de fonction Soroban tient en 32 caractères, et `__…` est réservé
    ctx.cosign = false;
    ctx.reasons.push(`nom de fonction \`${name}\` refusé par Soroban (32 caractères au plus, pas de préfixe \`__\`)`);
    return { text: [...lines, `// TODO(port): point d'entrée \`${ep.name}\` non écrit : ${ctx.reasons[0]}.`].join("\n"), blocked: true };
  }
  const body = stmts(ctx, ep.body);
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") ctx.reasons.push(`[${s.lang}] ${one(s.text)}${s.reason ? ` (${one(s.reason)})` : ""}`);
  });
  const blocked = countOpaque(ep) > 0 || ctx.genTodo > 0;
  if (blocked && !ctx.reasons.length) ctx.reasons.push("élément opaque");
  const pre: string[] = [];
  const params = ep.params.map((p) => {
    if (ctx.assigned.has(p.name)) pre.push(`let mut ${ident(p.name)} = ${ident(p.name)};`);
    return `${ident(p.name)}: ${declType(p.type, `${ep.name}(${p.name})`)}`;
  });
  const head: string[] = [];
  if (blocked) head.push(`panic_with_error!(&env, ${ctx.errName}::NotPorted); // des éléments n'ont pas été traduits (TODO ci-dessous)`);
  if (ctx.hasCaller) head.push("caller.require_auth();");
  if (ctx.cosign) head.push("// cosignataires : chacun autorise cet appel (autorisation native, à usage unique)", "let mut cosigned_: Vec<Address> = Vec::new(&env);", "for c_ in cosigners.iter() {", "    if c_ != caller && !cosigned_.contains(&c_) {", "        c_.require_auth();", "        cosigned_.push_back(c_);", "    }", "}");
  // rien n'est joint à un point d'entrée non payable : le montant cité par le corps vaut zéro
  if (!ctx.hasAttached && mentionsAttached) head.push("let attached: i128 = 0;");
  if (ctx.hasAttached) {
    ctx.needs.add("native");
    head.push(
      "// montant natif joint : prélevé chez l'appelant avant le corps",
      "if attached < 0 {",
      `    panic_with_error!(&env, ${ctx.errName}::ArithmeticOverflow);`,
      "}",
      "if attached > 0 {",
      "    if token::Client::new(&env, &native_token(&env)).balance(&caller) < attached {",
      `        panic_with_error!(&env, ${ctx.errName}::InsufficientBalance);`,
      "    }",
      "    token::Client::new(&env, &native_token(&env)).transfer(&caller, &env.current_contract_address(), &attached);",
      "}",
    );
  }
  let ret = "";
  if (ep.returns) {
    try {
      ret = ` -> ${sorobanType(ep.returns)}`;
    } catch (e) {
      ret = " -> Bytes";
      ctx.warnings.add(`\`${ep.name}\` (retour) : ${(e as Error).message}.`);
    }
  }
  lines.push(`pub fn ${name}(${["env: Env", ...(ctx.hasCaller ? ["caller: Address"] : []), ...(ctx.hasAttached ? ["attached: i128"] : []), ...(ctx.cosign ? ["cosigners: Vec<Address>"] : []), ...params].join(", ")})${ret} {`);
  lines.push(...indent([...head, ...pre, ...body]), "}");
  return { text: lines.join("\n"), blocked, rust: name };
}

function stmts(ctx: Ctx, body: Stmt[]): string[] {
  const out: string[] = [];
  for (const s of body) {
    try {
      out.push(...stmt(ctx, s));
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      if (s.k === "let") ctx.failed.add(s.name);
      ctx.genTodo++;
      ctx.reasons.push(one(e.message));
      out.push(`// TODO(port): ${one(e.message)}`);
    }
  }
  return out;
}

function revert(ctx: Ctx, error: string): string {
  return `panic_with_error!(&env, ${ctx.errName}::${error});`;
}
/** Expression qui fait échouer l'appel (dans un `unwrap_or_else`). */
function fail(ctx: Ctx, error: string): string {
  return `unwrap_or_else(|| panic_with_error!(&env, ${ctx.errName}::${error}))`;
}

function stateKey(ctx: Ctx, state: string, key?: string): string {
  return `&${ctx.keyName}::${pascal(state)}${key !== undefined ? `(${key})` : ""}`;
}

function stmt(ctx: Ctx, s: Stmt): string[] {
  for (const e of stmtExprs(s))
    walkExpr(e, (x) => {
      if (x.k === "opaque") throw new Untranslatable(`[${x.lang}] ${one(x.text)}${x.reason ? ` (${x.reason})` : ""}`);
      // ce que la cible ne sait pas écrire, dit d'emblée (plutôt qu'un « type inconnu » plus loin)
      if (x.k === "icall") throw new Untranslatable(ctx.why.get(x) ?? `appel du sous-programme \`${x.fn}\` non déplié`);
      if (x.k === "xcall") throw new Untranslatable("pas encore traduit pour cette cible : appel à un autre contrat (xcall)");
    });
  switch (s.k) {
    case "note":
      return [`// ${one(s.text)}`];
    case "opaque":
      return [`// TODO(port) [${s.lang}]${s.reason ? ` (${one(s.reason)})` : ""} :`, ...s.text.split("\n").map((l) => `//   ${l}`)];
    case "let": {
      const t = s.type ?? typeOf(ctx, s.init);
      const mut = ctx.assigned.has(s.name) ? "mut " : "";
      const line = t ? `let ${mut}${ident(s.name)}: ${sorobanType(t)} = ${coerce(ctx, s.init, t)};` : `let ${mut}${ident(s.name)} = ${expr(ctx, s.init)};`;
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
      if (!/^[A-Za-z0-9_]{1,32}$/.test(s.event)) throw new Untranslatable(`nom d'event \`${s.event}\` : un Symbol Soroban tient en 32 caractères [A-Za-z0-9_]`);
      if (s.args.length > 12) throw new Untranslatable(`event \`${s.event}\` : plus de 12 champs`);
      const args = s.args.map((a, i) => coerce(ctx, a, ev.fields[i].type));
      return [`env.events().publish((Symbol::new(&env, ${JSON.stringify(s.event)}),), (${args.join(", ")}${args.length === 1 ? "," : ""}));`];
    }
    case "transfer":
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "create": {
      const st = ctx.m.state.find((x) => x.name === s.state)!;
      const name = (st.value as { name: string }).name;
      const key = coerce(ctx, s.key, { k: "bytes32" });
      const value = structLit(ctx, name, s.init ?? []);
      return [`if env.storage().persistent().has(${stateKey(ctx, s.state, key)}) {`, `    ${revert(ctx, s.error ?? "AlreadyExists")}`, "}", `env.storage().persistent().set(${stateKey(ctx, s.state, key)}, &${value});`];
    }
    case "delete":
      return [`env.storage().persistent().remove(${stateKey(ctx, s.state, coerce(ctx, s.key, { k: "bytes32" }))});`];
    case "if": {
      const out = [`if ${expr(ctx, s.cond)} {`, ...indent(stmts(ctx, s.then))];
      if (s.else?.length) out.push("} else {", ...indent(stmts(ctx, s.else)));
      out.push("}");
      return out;
    }
    case "while": {
      // même plafond que la machine de référence : 100 000 tours par boucle, le suivant arrête l'appel
      const turns = `turns_${++ctx.tmp.n}`;
      return [`let mut ${turns}: u32 = 0;`, `while ${expr(ctx, s.cond)} {`, `    ${turns} += 1;`, `    if ${turns} > 100_000 {`, `        ${revert(ctx, "OutOfGas")}`, "    }", ...indent(stmts(ctx, s.body)), "}"];
    }
    case "return":
      if (!s.value) return ["return;"];
      return [`return ${ctx.ep.returns ? coerce(ctx, s.value, ctx.ep.returns) : expr(ctx, s.value)};`];
    case "icall":
      // seuls restent les appels que le dépliage a refusés : la raison est celle du refus
      throw new Untranslatable(ctx.why.get(s) ?? `appel du sous-programme \`${s.fn}\` non déplié`);
  }
}

/** Zéro d'un type de l'hôte. */
const hostZero = (n: Num): string => (n.signed ? "I256::from_i32(&env, 0)" : "U256::from_u32(&env, 0)");

/** Opération arithmétique vérifiée sur deux expressions Rust de type `t`. */
function arith(ctx: Ctx, op: string, l: string, r: string, t: Type, error = "ArithmeticOverflow"): string {
  const n = num(t);
  if (!n) throw new Untranslatable(`opération ${op} sur un type ${t.k}`);
  const ref = n.host ? "&" : "";
  let code: string;
  switch (op) {
    case "+":
    case "-":
    case "*":
      code = `${l}.${{ "+": "checked_add", "-": "checked_sub", "*": "checked_mul" }[op]}(${ref}${r}).${fail(ctx, error)}`;
      break;
    case "/":
    case "%": {
      const z = n.host ? hostZero(n) : `0${n.rs}`;
      const zeroDiv = `if ${r} == ${z} { panic_with_error!(&env, ${ctx.errName}::DivisionByZero) }`;
      if (op === "%" && n.signed) {
        // reste du signe du dividende ; MIN % -1 vaut 0 (comme la machine de référence)
        if (n.host) {
          ctx.needs.add("i256_rem");
          code = `(${zeroDiv} else { i256_rem(&env, &${l}, &${r}) })`;
        } else code = `(${zeroDiv} else { ${l}.checked_rem(${r}).unwrap_or(0${n.rs}) })`;
        break;
      }
      const f = op === "/" ? "checked_div" : n.host ? "checked_rem_euclid" : "checked_rem";
      code = `(${zeroDiv} else { ${l}.${f}(${ref}${r}).${fail(ctx, error)} })`;
      break;
    }
    default:
      throw new Untranslatable(`opération ${op}`);
  }
  return fit(ctx, code, t, error);
}

/** Vérifie la borne d'origine quand le type pivot est plus étroit que le type Rust qui le porte. */
function fit(ctx: Ctx, code: string, t: Type, error = "ArithmeticOverflow"): string {
  const n = num(t);
  if (!n || n.pbits === n.bits) return code;
  const max = n.signed ? (1n << BigInt(n.pbits - 1)) - 1n : (1n << BigInt(n.pbits)) - 1n;
  const out = n.signed ? `fit_ < ${numLit((-max - 1n).toString(), n)} || fit_ > ${numLit(max.toString(), n)}` : `fit_ > ${numLit(max.toString(), n)}`;
  return `{ let fit_ = ${code}; if ${out} { panic_with_error!(&env, ${ctx.errName}::${error}) }; fit_ }`;
}

/** Affectation : la racine (variable, enregistrement, map, valeur d'état) est lue, modifiée, puis réécrite. */
function assign(ctx: Ctx, s: Extract<Stmt, { k: "assign" }>): string[] {
  let root = s.target;
  while (root.k === "field" || root.k === "index") root = root.of;
  const tt = typeOf(ctx, s.target);
  if (s.op && !tt) throw new Untranslatable(`affectation ${s.op}= sur une valeur de type inconnu`);
  const value = tt ? coerce(ctx, s.value, tt) : expr(ctx, s.value);
  const rhs = (place: string): string => (s.op ? arith(ctx, s.op, isCopy(ctx, tt) ? place : `${place}.clone()`, value, tt!, s.checked?.error) : value);
  const sub = (base: string): string => path(ctx, s.target, root, base);
  switch (root.k) {
    case "var": {
      if (ctx.failed.has(root.name)) throw new Untranslatable(`\`${root.name}\` dépend d'une instruction non traduite`);
      if (!ctx.scope.has(root.name)) throw new Untranslatable(`variable \`${root.name}\` non déclarée`);
      const p = sub(ident(root.name));
      return [`${p} = ${rhs(p)};`];
    }
    case "record": {
      const st = ctx.m.state.find((x) => x.name === root.state)!;
      const key = coerce(ctx, root.key, { k: "bytes32" });
      const p = sub("rec_");
      return ["{", `    let mut rec_: ${sorobanType(st.value)} = ${ident(root.state)}_load(&env, &${key});`, `    ${p} = ${rhs(p)};`, `    env.storage().persistent().set(${stateKey(ctx, root.state, key)}, &rec_);`, "}"];
    }
    case "mapGet": {
      const st = ctx.m.state.find((x) => x.name === root.state)!;
      const k = stateKey(ctx, root.state, coerce(ctx, root.key, st.key!));
      if (s.target === root && !s.op) return [`env.storage().persistent().set(${k}, &${value});`];
      const p = sub("cur_");
      return ["{", `    let mut cur_: ${sorobanType(st.value)} = env.storage().persistent().get(${k}).unwrap_or(${zero(ctx, st.value)});`, `    ${p} = ${rhs(p)};`, `    env.storage().persistent().set(${k}, &cur_);`, "}"];
    }
    case "stateVal": {
      const st = ctx.m.state.find((x) => x.name === root.state)!;
      const k = stateKey(ctx, root.state);
      if (s.target === root && !s.op) return [`env.storage().instance().set(${k}, &${value});`];
      const p = sub("cur_");
      return ["{", `    let mut cur_: ${sorobanType(st.value)} = env.storage().instance().get(${k}).unwrap_or(${zero(ctx, st.value)});`, `    ${p} = ${rhs(p)};`, `    env.storage().instance().set(${k}, &cur_);`, "}"];
    }
    default:
      throw new Untranslatable("cible d'affectation non prise en charge");
  }
}

/** Chemin `.champ` de `target` à partir de la racine `root`, appliqué à `base`. */
function path(ctx: Ctx, target: Expr, root: Expr, base: string): string {
  if (target === root) return base;
  if (target.k === "field") {
    const bt = typeOf(ctx, target.of);
    if (bt && bt.k !== "named") throw new Untranslatable(`champ \`${target.name}\` sur une valeur de type ${bt.k} (compte externe sans équivalent Soroban)`);
    return `${path(ctx, target.of, root, base)}.${ident(target.name)}`;
  }
  if (target.k === "index") throw new Untranslatable("affectation à un élément de liste (non traduite pour Soroban)");
  throw new Untranslatable("chemin d'affectation");
}

/** `&valeur` du type attendu ; une variable est empruntée telle quelle, sans clone. */
function refTo(ctx: Ctx, e: Expr, to: Type): string {
  if (e.k === "var" && ctx.scope.has(e.name) && !ctx.failed.has(e.name)) {
    const t = ctx.scope.get(e.name);
    if (t && sameRs(t, to)) return `&${ident(e.name)}`;
  }
  if (e.k === "caller") return "&caller";
  return `&${coerce(ctx, e, to)}`;
}
function partyRef(ctx: Ctx, p: Party): string {
  return p.k === "contract" ? "&env.current_contract_address()" : refTo(ctx, p.expr, { k: "address" });
}

function party(ctx: Ctx, p: Party): string {
  return p.k === "contract" ? "env.current_contract_address()" : coerce(ctx, p.expr, { k: "address" });
}

/** Montant → i128 (interface des jetons) ; jamais tronqué. */
function amountI128(ctx: Ctx, amount: Expr): string {
  if (amount.k === "value") return "attached";
  const t = typeOf(ctx, amount);
  const n = num(t);
  if (amount.k === "lit" && (amount.type.k === "uint" || amount.type.k === "int")) return numLit(amount.value, num({ k: "int", bits: 128 })!);
  if (!n) throw new Untranslatable("montant de type inconnu");
  const s = expr(ctx, amount);
  if (n.host) {
    const f = n.signed ? "i256_to_i128" : "u256_to_i128";
    ctx.needs.add(f);
    return `${f}(&env, ${refTo(ctx, amount, t!)})`;
  }
  if (n.rs === "i128") return s;
  if (n.rs === "u128") {
    ctx.needs.add("u128_to_i128");
    return `u128_to_i128(&env, ${s})`;
  }
  return `(${s} as i128)`;
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): string[] {
  const amt = `pay_${++ctx.pay}`;
  const out = [`let ${amt}: i128 = ${amountI128(ctx, amount)};`, `if ${amt} < 0 {`, `    ${revert(ctx, "ArithmeticOverflow")}`, "}"];
  const self = "env.current_contract_address()";
  const selfRef = `&${self}`;
  let tok: string;
  if (asset.kind === "native") {
    ctx.needs.add("native");
    tok = "native_token(&env)";
  } else tok = coerce(ctx, asset.token, { k: "address" });
  const pay = (src: string, dst: string): string[] => [`if token::Client::new(&env, &${tok}).balance(${src}) < ${amt} {`, `    ${revert(ctx, "InsufficientBalance")}`, "}", `token::Client::new(&env, &${tok}).transfer(${src}, ${dst}, &${amt});`];
  const dst = partyRef(ctx, to);
  if (from.k === "contract") return [...out, ...pay(selfRef, dst)];
  const fromCaller = from.expr.k === "caller";
  if (asset.kind === "native") {
    // l'appelant ne paie en natif que par le montant joint, déjà versé au contrat
    const attachedPath = [`if attached != ${amt} {`, `    ${revert(ctx, "IncorrectNativeAmount")}`, "}", ...(to.k === "contract" ? [] : pay(selfRef, dst))];
    if (fromCaller) return [...out, ...attachedPath];
    const src = `src_${ctx.pay}`;
    return [...out, `let ${src}: Address = ${party(ctx, from)};`, `if ${src} == ${self} {`, ...indent(pay(selfRef, dst)), `} else if ${src} == caller {`, ...indent(ctx.hasAttached ? attachedPath : [revert(ctx, "IncorrectNativeAmount")]), "} else {", `    ${revert(ctx, "MissingAuthorization")}`, "}"];
  }
  if (fromCaller) return [...out, ...pay("&caller", dst)];
  // seuls le contrat et l'appelant paient
  const src = `src_${ctx.pay}`;
  return [...out, `let ${src}: Address = ${party(ctx, from)};`, `if ${src} != ${self} && ${src} != caller {`, `    ${revert(ctx, "MissingAuthorization")}`, "}", ...pay(`&${src}`, dst)];
}

// ───────────────────────────── expressions

function isEnum(ctx: Ctx, t: Type | undefined): boolean {
  return t?.k === "named" && ctx.m.types.find((x) => x.name === t.name)?.kind === "enum";
}

function isCopy(ctx: Ctx, t: Type | undefined): boolean {
  if (!t) return false;
  const n = num(t);
  return (!!n && !n.host) || t.k === "bool" || isEnum(ctx, t);
}

function zero(ctx: Ctx, t: Type): string {
  const n = num(t);
  if (n) return n.host ? hostZero(n) : `0${n.rs}`;
  switch (t.k) {
    case "bool":
      return "false";
    case "address":
      ctx.needs.add("zero_address");
      return "zero_address(&env)";
    case "bytes32":
      return "BytesN::from_array(&env, &[0u8; 32])";
    case "fbytes":
      return `BytesN::from_array(&env, &[0u8; ${t.len}])`;
    case "bytes":
      return "Bytes::new(&env)";
    case "string":
      return 'String::from_str(&env, "")';
    case "array":
      if (t.len !== undefined && t.of.k === "uint" && t.of.bits <= 8) return `BytesN::from_array(&env, &[0u8; ${t.len}])`;
      if (t.of.k === "uint" && t.of.bits <= 8) return "Bytes::new(&env)";
      if (t.len !== undefined) throw new Untranslatable("valeur par défaut d'une liste de taille fixe");
      sorobanType(t);
      return "Vec::new(&env)";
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

function numLit(value: string, n: Num): string {
  let v: bigint;
  try {
    v = BigInt(value.replace(/_/g, ""));
  } catch {
    throw new Untranslatable(`littéral numérique « ${value} »`);
  }
  const lo = n.signed ? -(1n << BigInt(n.bits - 1)) : 0n;
  const hi = n.signed ? (1n << BigInt(n.bits - 1)) - 1n : (1n << BigInt(n.bits)) - 1n;
  if (v < lo || v > hi) throw new Untranslatable(`littéral ${value} hors des bornes de ${n.rs}`);
  if (!n.host) return v < 0n ? `(${v}${n.rs})` : `${v}${n.rs}`;
  if (n.signed) {
    if (v >= -(1n << 31n) && v < 1n << 31n) return `I256::from_i32(&env, ${v})`;
    if (v >= -(1n << 127n) && v < 1n << 127n) return `I256::from_i128(&env, ${v}i128)`;
    // au-delà de i128 : les quatre mots du complément à deux
    const u = BigInt.asUintN(256, v);
    const part = (i: bigint) => `${(u >> (64n * i)) & 0xffffffffffffffffn}u64`;
    return `I256::from_parts(&env, ${BigInt.asIntN(64, u >> 192n)}i64, ${part(2n)}, ${part(1n)}, ${part(0n)})`;
  }
  if (v <= 0xffffffffn) return `U256::from_u32(&env, ${v})`;
  if (v < 1n << 128n) return `U256::from_u128(&env, ${v}u128)`;
  const w = (i: bigint) => `${(v >> (64n * i)) & 0xffffffffffffffffn}u64`;
  return `U256::from_parts(&env, ${w(3n)}, ${w(2n)}, ${w(1n)}, ${w(0n)})`;
}

function bytesLit(value: string, len: number | undefined): string {
  let bytes: number[];
  if (/^0x([0-9a-fA-F]{2})*$/.test(value)) bytes = (value.slice(2).match(/../g) ?? []).map((b) => Number.parseInt(b, 16));
  else bytes = [...Buffer.from(value, "utf8")];
  if (len === undefined) return `Bytes::from_slice(&env, &[${bytes.join(", ")}])`;
  if (bytes.length > len) throw new Untranslatable(`littéral ${value} trop long pour ${len} octets`);
  // hex : complété à gauche (un nombre) ; texte : complété à droite (comme `bytes32("…")`)
  const pad = Array.from({ length: len - bytes.length }, () => 0);
  const all = value.startsWith("0x") ? [...pad, ...bytes] : [...bytes, ...pad];
  return `BytesN::from_array(&env, &[${all.join(", ")}])`;
}

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>, want?: Type): string {
  const t = want && (num(want) || want.k === e.type.k) ? want : e.type;
  if (e.type.k === "uint" || e.type.k === "int") {
    const n = num(t);
    if (!n) throw new Untranslatable(`littéral entier de type ${t.k}${"bits" in t ? t.bits : ""}`);
    return numLit(e.value, n);
  }
  if (want && want.k !== e.type.k && !num(want)) {
    const octets = (x: Type): boolean => x.k === "bytes" || x.k === "bytes32" || x.k === "fbytes";
    // un texte ou des octets littéraux là où d'autres octets sont attendus : les mêmes octets, au type attendu
    if ((e.type.k === "string" || octets(e.type)) && octets(want)) return bytesLit(e.value, want.k === "bytes" ? undefined : want.k === "bytes32" ? 32 : (want as { len: number }).len);
    if (want.k !== "array" && want.k !== "opaque") throw new Untranslatable(`littéral de type ${e.type.k} là où ${want.k} est attendu`);
  }
  switch (e.type.k) {
    case "bool":
      return e.value;
    case "string":
      return `String::from_str(&env, ${JSON.stringify(e.value)})`;
    case "named":
      return `${pascal(e.type.name)}::${pascal(e.value)}`;
    case "bytes32":
      return bytesLit(e.value, 32);
    case "fbytes":
      return bytesLit(e.value, e.type.len);
    case "bytes":
      return bytesLit(e.value, undefined);
    case "address":
      if (/^(0x)?0*$/.test(e.value)) return zero(ctx, { k: "address" });
      {
        // une adresse fixe de la chaîne d'origine : l'adresse de contrat dont le hash a ces octets (32 au plus)
        const hex = /^0x((?:[0-9a-fA-F]{2}){1,32})$/.exec(e.value)?.[1];
        if (!hex) throw new Untranslatable(`adresse littérale ${e.value} (à remplacer par une adresse Stellar)`);
        ctx.needs.add("literal_address");
        ctx.warnings.add(`Adresse littérale \`${e.value}\` : écrite comme l'adresse de contrat Soroban dont le hash a ces octets (\`Address::from_payload\`, option \`hazmat-address\`) — identifiant fixe de la chaîne d'origine, à remplacer s'il doit désigner un compte ou un contrat réel.`);
        return `literal_address(&env, [${hex.toLowerCase().padStart(64, "0").match(/../g)!.map((b) => `0x${b}`).join(", ")}])`;
      }
    default:
      throw new Untranslatable(`littéral de type ${e.type.k}`);
  }
}

/** Expression « place » (sans clone) : variable, champ. */
function place(ctx: Ctx, e: Expr): string {
  switch (e.k) {
    case "var":
      if (ctx.failed.has(e.name)) throw new Untranslatable(`\`${e.name}\` dépend d'une instruction non traduite`);
      if (!ctx.scope.has(e.name)) throw new Untranslatable(`variable \`${e.name}\` non déclarée`);
      return ident(e.name);
    case "field": {
      const bt = typeOf(ctx, e.of);
      if (bt && bt.k !== "named") throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type ${bt.k} (compte externe sans équivalent Soroban)`);
      if (!bt) throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type inconnu`);
      return `${place(ctx, e.of)}.${ident(e.name)}`;
    }
    case "record":
      return `${ident(e.state)}_load(&env, ${refTo(ctx, e.key, { k: "bytes32" })})`;
    case "mapGet": {
      const st = ctx.m.state.find((x) => x.name === e.state)!;
      return `env.storage().persistent().get::<_, ${sorobanType(st.value)}>(${stateKey(ctx, e.state, coerce(ctx, e.key, st.key!))}).unwrap_or(${zero(ctx, st.value)})`;
    }
    case "stateVal": {
      const st = ctx.m.state.find((x) => x.name === e.state)!;
      return `env.storage().instance().get::<_, ${sorobanType(st.value)}>(${stateKey(ctx, e.state)}).unwrap_or(${zero(ctx, st.value)})`;
    }
    default:
      return expr(ctx, e);
  }
}

function checkType(t: Type | undefined): void {
  if (t) sorobanType(t);
}

function expr(ctx: Ctx, e: Expr, want?: Type): string {
  switch (e.k) {
    case "lit":
      return lit(ctx, e, want);
    case "var":
    case "field": {
      const t = typeOf(ctx, e);
      checkType(t);
      const p = place(ctx, e);
      return isCopy(ctx, t) ? p : `${p}.clone()`;
    }
    case "index": {
      const bt = typeOf(ctx, e.of);
      const it = typeOf(ctx, e.index);
      const itn = num(it);
      if (!itn) throw new Untranslatable("index de type non pris en charge");
      const i = itn.host ? `${expr(ctx, e.index)}.${itn.signed ? "to_i128" : "to_u128"}().and_then(|i_| u32::try_from(i_).ok()).unwrap_or(u32::MAX)` : `u32::try_from(${expr(ctx, e.index)}).unwrap_or(u32::MAX)`;
      const get = `${place(ctx, e.of)}.get(${i}).${fail(ctx, "IndexOutOfBounds")}`;
      if (bt?.k === "bytes" || bt?.k === "bytes32" || bt?.k === "fbytes" || (bt?.k === "array" && bt.of.k === "uint" && bt.of.bits <= 8)) return `(${get} as u32)`;
      if (bt?.k === "array") {
        checkType(bt);
        return get;
      }
      throw new Untranslatable("indexation d'une valeur non indexable");
    }
    case "record":
    case "mapGet":
    case "stateVal":
      checkType(typeOf(ctx, e));
      return place(ctx, e);
    case "const": {
      const c = ctx.m.consts.find((x) => x.name === e.name);
      if (!c) throw new Untranslatable(`constante inconnue ${e.name}`);
      return coerce(ctx, c.value, c.type);
    }
    case "caller":
      return "caller.clone()";
    case "self":
      return "env.current_contract_address()";
    case "now":
      return "env.ledger().timestamp()";
    case "value":
      return "(attached as u128)";
    case "exists":
      return `env.storage().persistent().has(${stateKey(ctx, e.state, coerce(ctx, e.key, { k: "bytes32" }))})`;
    case "key": {
      const k = ctx.m.keyFns.find((x) => x.name === e.fn)!;
      const name = `derive_${snake(e.fn)}_key`;
      if (name.length > 32 || ctx.m.entrypoints.some((x) => ident(x.name) === name)) throw new Untranslatable(`fonction de clé \`${e.fn}\` : nom non disponible sur Soroban`);
      return `Self::${name}(env.clone(), ${e.args.map((a, i) => coerce(ctx, a, k.params[i].type)).join(", ")})`;
    }
    case "keyAddr":
      ctx.needs.add("key_address");
      return `key_address(&env, ${refTo(ctx, e.key, { k: "bytes32" })})`;
    case "bin":
      return bin(ctx, e);
    case "un": {
      const t = typeOf(ctx, e.e);
      const n = num(t);
      if (e.op === "!") return `(!${expr(ctx, e.e)})`;
      if (e.op === "-") {
        if (!n?.signed) throw new Untranslatable("négation d'un entier non signé");
        if (n.host) return fit(ctx, `${hostZero(n)}.checked_sub(&${expr(ctx, e.e, want)}).${fail(ctx, "ArithmeticOverflow")}`, t!);
        return fit(ctx, `${expr(ctx, e.e, want)}.checked_neg().${fail(ctx, "ArithmeticOverflow")}`, t!);
      }
      if (!n || n.pbits !== n.bits) throw new Untranslatable("complément bit à bit sur ce type");
      // types de l'hôte : ~x vaut -1 - x (signé), MAX - x (non signé) ; jamais de débordement
      if (n.host) return n.signed ? `I256::from_i32(&env, -1).sub(&${expr(ctx, e.e, want)})` : `${numLit(((1n << 256n) - 1n).toString(), n)}.sub(&${expr(ctx, e.e, want)})`;
      return `(!${expr(ctx, e.e, want)})`;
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
    case "opaque":
      throw new Untranslatable(`[${e.lang}] ${e.text}`);
    case "signed": {
      // l'appelant, ou un cosignataire dont l'autorisation a été exigée à l'entrée
      if (!ctx.cosign) throw new Untranslatable("cosignataires : point d'entrée sans argument `cosigners`");
      const w = `who_${++ctx.tmp.n}`;
      return `({ let ${w}: Address = ${coerce(ctx, e.who, { k: "address" })}; ${w} == caller || cosigners.contains(&${w}) })`;
    }
    case "xcall":
      throw new Untranslatable("pas encore traduit pour cette cible : appel à un autre contrat (xcall)");
    case "icall":
      throw new Untranslatable(ctx.why.get(e) ?? `appel du sous-programme \`${e.fn}\` non déplié`);
  }
}

function call(ctx: Ctx, e: Extract<Expr, { k: "call" }>): string {
  if (e.fn === "min" || e.fn === "max") {
    const t = typeOf(ctx, e);
    if (!t || !num(t)) throw new Untranslatable(`${e.fn} sur des types inconnus`);
    return `core::cmp::${e.fn}(${coerce(ctx, e.args[0], t)}, ${coerce(ctx, e.args[1], t)})`;
  }
  if (e.fn === "len") {
    const t = typeOf(ctx, e.args[0]);
    if (!t || !["bytes", "bytes32", "fbytes", "string", "array"].includes(t.k)) throw new Untranslatable("longueur d'une valeur de type inconnu");
    return `(${place(ctx, e.args[0])}.len() as u64)`;
  }
  if (e.fn === "balance" || e.fn === "decimals") {
    let tok: string;
    if (!e.asset || e.asset.kind === "native") {
      if (e.fn === "decimals") return "7u32"; // le XLM compte en stroops
      ctx.needs.add("native");
      tok = "native_token(&env)";
    } else tok = coerce(ctx, e.asset.token, { k: "address" });
    if (e.fn === "decimals") return `token::Client::new(&env, &${tok}).decimals()`;
    // un solde de jeton n'est jamais négatif
    return `(token::Client::new(&env, &${tok}).balance(&${e.args[0] ? coerce(ctx, e.args[0], { k: "address" }) : "env.current_contract_address()"}) as u128)`;
  }
  throw new Untranslatable(`pas encore traduit pour cette cible : fonction ${e.fn}`);
}

const CMP = ["==", "!=", "<", "<=", ">", ">="];

function bin(ctx: Ctx, e: Extract<Expr, { k: "bin" }>): string {
  if (e.op === "&&" || e.op === "||") return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
  const lt = typeOf(ctx, e.l);
  const rt = typeOf(ctx, e.r);
  const ln = num(lt);
  const rn = num(rt);
  if (e.op === "<<" || e.op === ">>") {
    if (!ln || ln.pbits !== ln.bits) throw new Untranslatable(`décalage sur ce type (largeur sans type Rust : le repli ne serait pas le même)`);
    let sh: string;
    if (e.r.k === "lit" && /^[0-9]+$/.test(e.r.value) && BigInt(e.r.value) < 1n << 32n) sh = `${BigInt(e.r.value)}u32`;
    else if (rn && !rn.signed) sh = rn.host ? `${expr(ctx, e.r)}.to_u128().and_then(|s_| u32::try_from(s_).ok()).unwrap_or(u32::MAX)` : `u32::try_from(${expr(ctx, e.r)}).unwrap_or(u32::MAX)`;
    else throw new Untranslatable("décalage d'un nombre de bits de type non pris en charge");
    // la machine de référence replie à la largeur du type : au-delà, il ne reste rien (ou le signe, à droite)
    const z = ln.host ? hostZero(ln) : `0${ln.rs}`;
    const beyond = e.op === ">>" && ln.signed ? `if sh_l_ < ${z} { ${ln.host ? "I256::from_i32(&env, -1)" : `-1${ln.rs}`} } else { ${z} }` : z;
    const shift = ln.host ? `sh_l_.${e.op === "<<" ? "shl" : "shr"}(sh_)` : `sh_l_ ${e.op} sh_`;
    return `({ let sh_l_ = ${expr(ctx, e.l)}; let sh_: u32 = ${sh}; if sh_ >= ${ln.bits} { ${beyond} } else { ${shift} } })`;
  }
  if (e.op === "**") {
    if (!ln) throw new Untranslatable("puissance sur un type non numérique");
    if (!rn || rn.host || rn.signed) throw new Untranslatable("exposant de type non pris en charge");
    return fit(ctx, `u32::try_from(${expr(ctx, e.r)}).ok().and_then(|p_| ${expr(ctx, e.l)}.checked_pow(p_)).${fail(ctx, "ArithmeticOverflow")}`, lt!);
  }
  // type commun des deux côtés
  let common: Type | undefined;
  if (e.l.k === "lit" && e.r.k !== "lit") common = rt;
  else if (e.r.k === "lit" && e.l.k !== "lit") common = lt;
  else if (ln && rn) common = ln.pbits >= rn.pbits ? lt : rt;
  else common = lt ?? rt;
  if (!common) throw new Untranslatable(`opération ${e.op} sur des types inconnus`);
  if (ln && rn && ln.signed !== rn.signed && e.l.k !== "lit" && e.r.k !== "lit") throw new Untranslatable(`opération ${e.op} entre un entier signé et un non signé`);
  const l = coerce(ctx, e.l, common);
  const r = coerce(ctx, e.r, common);
  if (CMP.includes(e.op)) return `(${l} ${e.op} ${r})`;
  if (e.op === "&" || e.op === "|" || e.op === "^") {
    if (common.k === "bool") return `(${l} ${e.op} ${r})`;
    const n = num(common);
    if (!n) throw new Untranslatable(`opération ${e.op} sur ce type`);
    if (n.host) {
      // types de l'hôte : pas d'opérateurs bit à bit, on passe par les octets
      ctx.needs.add("bits256");
      return `${n.rs}::from_be_bytes(&env, &bits256(&env, &${l}.to_be_bytes(), &${r}.to_be_bytes(), b'${e.op}'))`;
    }
    return `(${l} ${e.op} ${r})`;
  }
  return arith(ctx, e.op, l, r, common);
}

function sameRs(a: Type, b: Type): boolean {
  try {
    return sorobanType(a) === sorobanType(b);
  } catch {
    return false;
  }
}

/** Expression convertie vers le type attendu. */
function coerce(ctx: Ctx, e: Expr, to: Type): string {
  checkType(to);
  if (e.k === "lit") return lit(ctx, e, to);
  if (e.k === "cond" || e.k === "un") {
    const t = typeOf(ctx, e);
    if (!t || sameRs(t, to)) return expr(ctx, e, to);
  }
  const from = typeOf(ctx, e);
  if (!from) return expr(ctx, e);
  if (sameRs(from, to)) return expr(ctx, e);
  return cast(ctx, from, to, e);
}

function cast(ctx: Ctx, from: Type | undefined, to: Type, e: Expr): string {
  checkType(to);
  const t = num(to);
  if (e.k === "lit" && t && (e.type.k === "uint" || e.type.k === "int")) {
    // un littéral hors bornes replie, comme tout cast
    const mod = 1n << BigInt(t.pbits);
    let v = ((BigInt(e.value) % mod) + mod) % mod;
    if (t.signed && v >= mod >> 1n) v -= mod;
    return numLit(v.toString(), t);
  }
  const s = expr(ctx, e);
  if (!from) throw new Untranslatable(`conversion vers ${to.k} d'une valeur de type inconnu`);
  const f = num(from);
  if (sameRs(from, to) && (!f || !t || t.pbits >= f.pbits)) return s;
  if (f && t) {
    // repli à la largeur pivot quand elle n'est pas celle du type Rust
    if (!f.host && !t.host) return narrowTo(t, `(${s} as ${t.rs})`);
    if (!f.host && t.rs === "U256" && !f.signed) return `U256::from_u128(&env, ${f.rs === "u128" ? s : `${s} as u128`})`; // élargissement : la valeur tient toujours
    if (!f.host && t.rs === "I256" && t.pbits === 256 && (f.signed || f.bits < 128)) return `I256::from_i128(&env, ${f.rs === "i128" ? s : `${s} as i128`})`;
    if (f.host && !t.host) {
      const low = f.signed ? "i256_low_u128" : "u256_low_u128";
      ctx.needs.add(low);
      return narrowTo(t, `(${low}(&${s}) as ${t.rs})`);
    }
    if (f.rs === t.rs && t.pbits >= f.pbits) return s;
    // cas général : par le mot de 256 bits en complément à deux
    const word = f.rs === "U256" ? s : f.rs === "I256" ? `U256::from_be_bytes(&env, &${s}.to_be_bytes())` : f.signed ? `U256::from_be_bytes(&env, &I256::from_i128(&env, ${s} as i128).to_be_bytes())` : `U256::from_u128(&env, ${s} as u128)`;
    return fromWord(ctx, word, t, to);
  }
  // un bytes32 (une empreinte) se lit comme un entier non signé de 256 bits, puis se replie
  if (from.k === "bytes32" && t) return fromWord(ctx, `U256::from_be_bytes(&env, &Bytes::from(${s}))`, t, to);
  if (f && !f.signed && to.k === "bytes32") return `BytesN::<32>::try_from(${f.rs === "U256" ? s : `U256::from_u128(&env, ${s} as u128)`}.to_be_bytes()).unwrap()`;
  if (from.k === "address" && to.k === "bytes32") {
    // la machine de référence garde l'adresse telle quelle ; ici, son empreinte : une clé par adresse
    ctx.warnings.add("Adresse convertie en `bytes32` : c'est le SHA-256 de l'adresse (XDR), pas l'adresse elle-même ; la conversion inverse n'existe pas.");
    return `BytesN::<32>::from(env.crypto().sha256(&${s}.to_xdr(&env)))`;
  }
  if (from.k === "bytes32" && to.k === "address") {
    ctx.needs.add("key_address");
    return `key_address(&env, &${s})`;
  }
  throw new Untranslatable(`conversion ${from.k} → ${to.k}`);
}

/** Repli à la largeur pivot quand elle n'est pas celle du type Rust (types natifs). */
function narrowTo(t: Num, code: string): string {
  if (t.pbits === t.bits) return code;
  if (t.pbits === 8 || t.pbits === 16) return `((${code}) as ${t.signed ? "i" : "u"}${t.pbits} as ${t.rs})`;
  if (!t.signed) return `((${code}) & ${(1n << BigInt(t.pbits)) - 1n}${t.rs})`;
  // signé : décaler à gauche puis à droite étend le signe
  return `(((${code}) << ${t.bits - t.pbits}) >> ${t.bits - t.pbits})`;
}

/** Mot de 256 bits (un `U256`, complément à deux) → type d'arrivée, replié à sa largeur pivot. */
function fromWord(ctx: Ctx, w: string, t: Num, to: Type): string {
  if (t.rs === "U256") return t.pbits === 256 ? w : `${w}.rem_euclid(&${numLit((1n << BigInt(t.pbits)).toString(), t)})`;
  if (t.rs === "I256") {
    if (t.pbits !== 256) throw new Untranslatable(`conversion vers ${to.k}${t.pbits} (largeur sans type Soroban : le repli ne serait pas le même)`);
    return `I256::from_be_bytes(&env, &${w}.to_be_bytes())`;
  }
  ctx.needs.add("u256_low_u128");
  return narrowTo(t, `(u256_low_u128(&${w}) as ${t.rs})`);
}

// ───────────────────────────── inférence de types

function typeOf(ctx: Ctx, e: Expr): Type | undefined {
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
      return { k: "uint", bits: 128 };
    case "record":
    case "stateVal":
    case "mapGet":
      return m.state.find((s) => s.name === e.state)?.value;
    case "exists":
    case "signed":
      return { k: "bool" };
    case "field": {
      const t = typeOf(ctx, e.of);
      if (t?.k !== "named") return undefined;
      return m.types.find((x) => x.name === t.name)?.fields?.find((f) => f.name === e.name)?.type;
    }
    case "index": {
      const t = typeOf(ctx, e.of);
      if (t?.k === "array") return t.of.k === "uint" && t.of.bits <= 8 ? { k: "uint", bits: 8 } : t.of;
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
      const ln = num(l);
      const rn = num(r);
      if (ln && rn) return ln.pbits >= rn.pbits ? l : r;
      return l ?? r;
    }
    case "un":
      return typeOf(ctx, e.e);
    case "cast":
      return e.to;
    case "cond":
      return typeOf(ctx, e.t.k === "lit" ? e.f : e.t);
    case "call": {
      if (e.fn === "len") return { k: "uint", bits: 64 };
      if (e.fn === "balance") return { k: "uint", bits: 128 };
      if (e.fn === "decimals") return { k: "uint", bits: 32 };
      if (e.fn !== "min" && e.fn !== "max") return undefined;
      const a = typeOf(ctx, e.args[0]);
      const b = typeOf(ctx, e.args[1]);
      if (e.args[0].k === "lit") return b ?? a;
      if (e.args[1].k === "lit") return a ?? b;
      const an = num(a);
      const bn = num(b);
      if (an && bn) return an.pbits >= bn.pbits ? a : b;
      return a ?? b;
    }
    case "struct":
      return { k: "named", name: e.name };
    case "xcall":
      return e.returns;
    case "icall":
    case "opaque":
      return undefined;
  }
}
