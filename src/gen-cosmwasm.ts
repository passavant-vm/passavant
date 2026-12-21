// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → CosmWasm (chaînes Cosmos, Rust, cosmwasm-std 2.x).
//
// Même contrat que gen-solidity et gen-odra : tout élément `opaque` (ou non traduisible ici)
// devient un TODO, et le point d'entrée concerné commence par
// `return Err(ContractError::NotPorted)`. Rien n'est deviné.
//
// Le code produit suit le style courant des contrats CosmWasm (c'est aussi celui que relit le
// lecteur `11-cosmwasm-reader`) :
// - messages   → `InstantiateMsg { denom }`, `ExecuteMsg` (un variant par point d'entrée),
//   `QueryMsg` (lectures `view`, une lecture `get_<état>` par état, `derive_<clé>_key` par clé) ;
// - état       → cw-storage-plus : `value` → `Item<T>`, `map` → `Map<K, V>`,
//   `records` → `Map<&[u8], T>` (présent = existe ; absent, lu ou modifié → `RecordMissing`) ;
// - clés       → SHA-256 des parties, chacune précédée de sa longueur ;
// - erreurs    → enum `ContractError` (thiserror) ; le texte affiché est le nom pivot de l'erreur ;
// - événements → `Event::new("Nom")` et un attribut par champ (valeurs en texte) ;
// - natif      → pièces du dénom donné à l'instanciation, lues dans `info.funds`, envoyées par `BankMsg::Send` ;
// - jetons     → contrat CW20 appelé par message (`Transfer` / `TransferFrom`) ;
// - entiers    → u8…u64, Uint128, Uint256 (i8…i64, Int128, Int256) ; toute l'arithmétique est vérifiée,
//   signée comprise (division tronquée vers zéro, reste du signe du dividende, conversions explicites
//   repliées en complément à deux à la largeur pivot : mêmes règles que la machine de référence) ;
// - sous-programmes (`icall`) → dépliés dans le corps des points d'entrée (`inlineSubprograms`, partagé
//   avec gen-anchor) ; ce qui changerait l'ordre ou le nombre des appels reste bloqué, avec la raison ;
// - cosignataires (`signed`) → même convention que l'interpréteur cosmwasm-host/ : le message porte des
//   cosignatures `nonce (32) ‖ clé secp256k1 compressée (33) ‖ signature (64)`, chacune sur le SHA-256
//   d'un message qui cite la chaîne, le contrat, l'appelant, le montant joint, le nonce et l'appel
//   lui-même ; une cosignature ne sert qu'une fois (`BadSignature` sinon).
// Les boucles sont traduites (`while`, avec le plafond de 100 000 tours de la machine de référence :
// `OutOfGas` au-delà). Appels entre programmes (`xcall`), `hash` et `ots_verify` bloquent le point d'entrée.
import { inlineSubprograms } from "./gen-anchor.ts";
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Asset, type Entrypoint, type Expr, type Party, type PivotModule, type Stmt, type Type } from "./ir.ts";

export interface CosmwasmOptions {
  /** nom du crate (défaut : `<nom>_cosmwasm`) */
  crateName?: string;
  generator?: string;
  /** version de cosmwasm-std (défaut : 2.2, résolue en 2.3.x) */
  cosmwasmVersion?: string;
}

export interface CosmwasmProject {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  crateName: string;
  /** points d'entrée générés / bloqués par `NotPorted`, avec les raisons de chaque blocage */
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; reasons: Record<string, string[]> };
  warnings: string[];
  /** cosignataires : point d'entrée → champ du message qui porte les cosignatures ; `digest` : requête qui rend l'empreinte à signer */
  cosign: { fields: Record<string, string>; digest?: string };
  /** état pivot → requête qui le lit (`get_<état>`, ou `state_<état>` quand un point d'entrée porte déjà ce nom) */
  getters: Record<string, string>;
}

const KEYWORDS = new Set([
  "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen",
  // noms que le code produit emploie lui-même
  "deps", "env", "info", "msg", "resp", "cosigners_", "value_", "denom_",
]);

/** Noms de types que le code produit déclare lui-même. */
const RESERVED_TYPES = new Set(["InstantiateMsg", "ExecuteMsg", "QueryMsg", "ContractError", "Cw20ExecuteMsg", "Cw20QueryMsg", "Cw20BalanceResponse", "Cw20TokenInfoResponse", "Response", "Event", "Addr", "Coin", "Binary", "HexBinary", "Uint128", "Uint256", "Int128", "Int256", "Item", "Map", "Deps", "DepsMut", "Env", "MessageInfo", "BankMsg", "WasmMsg", "StdError", "StdResult", "String", "Vec", "Option", "Api", "Storage", "CanonicalAddr", "DivisionError", "Sha256", "Ripemd160", "Digest"]);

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
function tyName(s: string): string {
  const p = pascal(s);
  return RESERVED_TYPES.has(p) ? `${p}Type` : p;
}
/** Nom JSON que serde donne à un variant `PascalCase` sous `rename_all = "snake_case"`. */
function serdeSnake(variant: string): string {
  let out = "";
  for (let i = 0; i < variant.length; i++) {
    const c = variant[i];
    if (c >= "A" && c <= "Z") out += (i > 0 ? "_" : "") + c.toLowerCase();
    else out += c;
  }
  return out;
}
const rustStr = (s: string): string => JSON.stringify(s).replace(/[\u2028\u2029]/g, " ");
/** Texte d'un `#[error("…")]` : les accolades y sont des emplacements de format. */
const errStr = (s: string): string => rustStr(s.replace(/\{/g, "{{").replace(/\}/g, "}}"));

class Untranslatable extends Error {}

interface Num {
  rs: string;
  big: boolean;
  signed: boolean;
  /** largeur du type Rust */
  bits: number;
  /** largeur pivot (≤ bits) */
  pbits: number;
}

function num(t: Type | undefined): Num | undefined {
  if (!t) return undefined;
  if (t.k === "uint") {
    if (t.bits <= 8) return { rs: "u8", big: false, signed: false, bits: 8, pbits: t.bits };
    if (t.bits <= 16) return { rs: "u16", big: false, signed: false, bits: 16, pbits: t.bits };
    if (t.bits <= 32) return { rs: "u32", big: false, signed: false, bits: 32, pbits: t.bits };
    if (t.bits <= 64) return { rs: "u64", big: false, signed: false, bits: 64, pbits: t.bits };
    if (t.bits <= 128) return { rs: "Uint128", big: true, signed: false, bits: 128, pbits: t.bits };
    return { rs: "Uint256", big: true, signed: false, bits: 256, pbits: t.bits };
  }
  if (t.k === "int") {
    if (t.bits <= 8) return { rs: "i8", big: false, signed: true, bits: 8, pbits: t.bits };
    if (t.bits <= 16) return { rs: "i16", big: false, signed: true, bits: 16, pbits: t.bits };
    if (t.bits <= 32) return { rs: "i32", big: false, signed: true, bits: 32, pbits: t.bits };
    if (t.bits <= 64) return { rs: "i64", big: false, signed: true, bits: 64, pbits: t.bits };
    if (t.bits <= 128) return { rs: "Int128", big: true, signed: true, bits: 128, pbits: t.bits };
    return { rs: "Int256", big: true, signed: true, bits: 256, pbits: t.bits };
  }
  return undefined;
}

const U32: Num = { rs: "u32", big: false, signed: false, bits: 32, pbits: 32 };

const isBytes = (t: Type | undefined): boolean => !!t && (t.k === "bytes" || t.k === "bytes32" || t.k === "fbytes" || (t.k === "array" && t.of.k === "uint" && t.of.bits <= 8));
const fixedLen = (t: Type): number | undefined => (t.k === "bytes32" ? 32 : t.k === "fbytes" ? t.len : t.k === "array" && t.len !== undefined && t.of.k === "uint" && t.of.bits <= 8 ? t.len : undefined);

/** Type Rust d'une valeur gardée par le contrat ; lève Untranslatable si CosmWasm n'a pas d'équivalent. */
export function cwType(t: Type): string {
  switch (t.k) {
    case "uint":
    case "int":
      return num(t)!.rs;
    case "bool":
      return "bool";
    case "address":
      return "Addr";
    case "bytes32":
    case "fbytes":
    case "bytes":
      return "HexBinary";
    case "string":
      return "String";
    case "array":
      return isBytes(t) ? "HexBinary" : `Vec<${cwType(t.of)}>`;
    case "named":
      return tyName(t.name);
    case "opaque":
      throw new Untranslatable(`type source non traduit : ${t.text}`);
  }
}

/** Type d'un champ de message : une adresse arrive en texte et est validée par le contrat. */
function msgType(t: Type): string {
  if (t.k === "address") return "String";
  if (t.k === "array" && !isBytes(t)) return `Vec<${msgType(t.of)}>`;
  return cwType(t);
}

interface Ctx {
  m: PivotModule;
  ep: Entrypoint;
  view: boolean;
  scope: Map<string, Type | undefined>;
  assigned: Set<string>;
  needs: Set<string>;
  failed: Set<string>;
  genTodo: number;
  reasons: string[];
  warnings: Set<string>;
  /** numéro des variables temporaires du point d'entrée */
  tmp: { n: number };
  /** un message de transfert a déjà été ajouté à la réponse (il ne partira qu'après le retour) */
  sent: boolean;
  err: Map<string, string>;
  /** variant de ContractError qui enveloppe StdError */
  std: string;
  stateConst: Map<string, string>;
  badStates: Map<string, string>;
  badKeys: Map<string, string>;
  /** pourquoi un appel de sous-programme n'a pas été déplié (voir inlineSubprograms) */
  why: WeakMap<object, string>;
  /** le point d'entrée accepte un montant joint (règle de la machine de référence, sur le corps d'origine) */
  payable: boolean;
  /** le point d'entrée demande « qui a signé » : il reçoit les cosignataires vérifiés (`cosigners_`) */
  cosign: boolean;
}

const BUILTIN_ERRORS = ["NotPorted", "NotPayable", "AlreadyExists", "RecordMissing", "IncorrectNativeAmount", "MissingAuthorization", "ArithmeticOverflow", "DivisionByZero", "IndexOutOfBounds", "BadArguments", "TextTooLong", "BadSignature", "OutOfGas"] as const;

const usesNative = (ep: Entrypoint): boolean => {
  let n = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && s.asset.kind === "native") n = true;
    for (const e of stmtExprs(s)) walkExpr(e, (x) => (x.k === "value" || (x.k === "call" && x.fn === "balance" && (!x.asset || x.asset.kind === "native"))) && (n = true));
  });
  return n;
};

/**
 * Même règle que la machine de référence (`payable` de vm.ts), appliquée au corps D'ORIGINE (avant
 * dépliage des sous-programmes) : déclaré payable, ou un transfert natif « appelant → … » hors
 * boucle, ou le montant joint cité quelque part dans le corps.
 */
export const vmPayable = (ep: Entrypoint): boolean => {
  if (ep.payable) return true;
  let p = false;
  const visit = (b: Stmt[]): void => {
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
};

/** Le corps (déplié) se sert-il du montant joint ? */
const usesValue = (ep: Entrypoint): boolean => {
  let p = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address") p = true;
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "value" && (p = true));
  });
  return p;
};

const usesSigned = (ep: Entrypoint): boolean => {
  let p = false;
  walkStmts(ep.body, (s) => {
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "signed" && (p = true));
  });
  return p;
};

export function generateCosmwasm(m0: PivotModule, opts: CosmwasmOptions = {}): CosmwasmProject {
  // sous-programmes : dépliés dans les points d'entrée ; `why` garde la raison de chaque appel laissé en place
  const inlined = inlineSubprograms(m0);
  const m = inlined.m;
  const payableOf = new Map(m0.entrypoints.map((e) => [e.name, vmPayable(e)]));
  const crateName = opts.crateName ?? `${snake(m.name)}_cosmwasm`;
  const cw = opts.cosmwasmVersion ?? "2.2";
  const needs = new Set<string>();
  const warnings = new Set<string>();
  const epNames = new Set(m.entrypoints.map((e) => e.name));

  // ── erreurs : nom pivot → variant Rust
  const err = new Map<string, string>();
  const usedVariants = new Set<string>();
  const variantOf = (name: string): string => {
    let v = /^[A-Z][A-Za-z0-9]*$/.test(name) ? name : pascal(name) || "Error";
    while (usedVariants.has(v)) v += "_";
    usedVariants.add(v);
    return v;
  };
  const errLines: string[] = [];
  for (const e of m.errors) {
    if (err.has(e.name)) continue;
    err.set(e.name, variantOf(e.name));
    if (e.message) errLines.push(`    /// ${one(e.message)}`);
    if (e.code !== undefined) errLines.push(`    /// Code d'origine : ${e.code}.`);
    errLines.push(`    #[error(${errStr(e.name)})]`, `    ${err.get(e.name)},`);
  }
  for (const b of BUILTIN_ERRORS) {
    if (err.has(b)) continue;
    err.set(b, variantOf(b));
    errLines.push("    /// Ajouté par le portage.", `    #[error(${rustStr(b)})]`, `    ${err.get(b)},`);
  }
  const wrap = { std: variantOf("Std"), overflow: variantOf("MathOverflow"), div: variantOf("MathDivideByZero"), conv: variantOf("MathConversion") };

  // ── état : nom pivot → constante Rust ; états et clés non représentables
  const stateConst = new Map<string, string>();
  const takenConsts = new Set<string>(["NATIVE_DENOM", "COSIGN_USED", ...m.consts.map((c) => c.name.toUpperCase())]);
  const badStates = new Map<string, string>();
  const badKeys = new Map<string, string>();
  for (const s of m.state) {
    let c = snake(s.name).toUpperCase();
    while (takenConsts.has(c)) c += "_STATE";
    takenConsts.add(c);
    stateConst.set(s.name, c);
  }

  const mk = (ep: Entrypoint): Ctx => ({ m, ep, view: !!ep.view, scope: new Map(ep.params.map((p) => [p.name, p.type])), assigned: new Set(), needs, failed: new Set(), genTodo: 0, reasons: [], warnings, tmp: { n: 0 }, sent: false, err, std: wrap.std, stateConst, badStates, badKeys, why: inlined.why, payable: payableOf.get(ep.name) ?? vmPayable(ep), cosign: !ep.view && usesSigned(ep) });
  const blank = mk({ name: "_", params: [], body: [] });

  /** Type déclaré d'un champ ; un type sans équivalent est gardé en octets bruts, et signalé. */
  const declType = (t: Type, where: string, f: (t: Type) => string = cwType): string => {
    try {
      if (t.k === "uint" && ![8, 16, 32, 64, 128, 256].includes(t.bits)) warnings.add(`\`${where}\` : uint${t.bits} est élargi à ${num(t)!.rs} — les débordements ne se produisent plus à ${t.bits} bits.`);
      if (t.k === "int" && ![8, 16, 32, 64, 128, 256].includes(t.bits)) warnings.add(`\`${where}\` : int${t.bits} est élargi à ${num(t)!.rs}.`);
      if (t.k === "array" && t.len !== undefined && !isBytes(t)) warnings.add(`\`${where}\` : tableau de taille fixe ${t.len} gardé en \`Vec\` (la taille n'est pas imposée par le type).`);
      return f(t);
    } catch (e) {
      warnings.add(`\`${where}\` : ${(e as Error).message} — gardé en octets bruts (Binary), à reprendre à la main.`);
      return "Binary";
    }
  };

  // ── state.rs
  const st: string[] = [];
  st.push("//! État du contrat (cw-storage-plus).", "use cosmwasm_schema::cw_serde;", "#[allow(unused_imports)]", "use cosmwasm_std::{Addr, Binary, HexBinary, Int128, Int256, Uint128, Uint256};", "use cw_storage_plus::{Item, Map};", "");
  for (const t of m.types) {
    if (t.doc) st.push(`/// ${one(t.doc)}`);
    st.push("#[cw_serde]");
    if (t.kind === "enum") {
      st.push(`pub enum ${tyName(t.name)} {`);
      for (const v of t.variants ?? []) st.push(`    #[serde(rename = ${rustStr(v)})]`, `    ${pascal(v)},`);
      st.push("}", "");
    } else {
      st.push(`pub struct ${tyName(t.name)} {`);
      for (const f of t.fields ?? []) {
        if (f.doc) st.push(`    /// ${one(f.doc)}`);
        if (ident(f.name) !== f.name) st.push(`    #[serde(rename = ${rustStr(f.name)})]`);
        st.push(`    pub ${ident(f.name)}: ${declType(f.type, `${t.name}.${f.name}`)},`);
      }
      st.push("}", "");
    }
  }
  st.push("/// Dénom de la monnaie native acceptée et versée par le contrat (donné à l'instanciation).", 'pub const NATIVE_DENOM: Item<String> = Item::new("native_denom");');
  for (const s of m.state) {
    const c = stateConst.get(s.name)!;
    let v: string;
    try {
      v = cwType(s.value);
    } catch (e) {
      badStates.set(s.name, (e as Error).message);
      st.push(`// TODO(port): état ${s.name} non traduit (${one((e as Error).message)})`);
      continue;
    }
    if (s.doc) st.push(`/// ${one(s.doc)}`);
    if (s.layout === "value") st.push(`pub const ${c}: Item<${v}> = Item::new(${rustStr(s.name)});`);
    else if (s.layout === "records") st.push(`/// Enregistrements : présent = existe.`, `pub const ${c}: Map<&[u8], ${v}> = Map::new(${rustStr(s.name)});`);
    else {
      const k = mapKeyDecl(s.key!);
      if (!k) {
        badStates.set(s.name, `clé de table de type ${s.key!.k} sans équivalent cw-storage-plus`);
        st.push(`// TODO(port): table ${s.name} non traduite (clé de type ${s.key!.k})`);
        continue;
      }
      st.push(`pub const ${c}: Map<${k}, ${v}> = Map::new(${rustStr(s.name)});`);
    }
  }
  const COSIGN_AT = "\u0002cosign-used\u0002";
  st.push(COSIGN_AT, "");

  // ── points d'entrée
  const handlers: string[] = [];
  const blockedNames: string[] = [];
  const reasons: Record<string, string[]> = {};
  const execArms: string[] = [];
  const queryArms: string[] = [];
  const execVariants: string[] = [];
  const queryVariants: string[] = [];
  const variant = (name: string, params: { name: string; type: string }[], cosign?: string): string[] => {
    const v = pascal(name) || "Call";
    const out: string[] = [];
    if (serdeSnake(v) !== name) out.push(`    #[serde(rename = ${rustStr(name)})]`);
    if (!params.length && !cosign) return [...out, `    ${v} {},`];
    out.push(`    ${v} {`);
    for (const p of params) {
      if (ident(p.name) !== p.name) out.push(`        #[serde(rename = ${rustStr(p.name)})]`);
      out.push(`        ${ident(p.name)}: ${p.type},`);
    }
    if (cosign) out.push("        /// Cosignatures : nonce (32 octets), clé secp256k1 compressée (33), signature (64) de l'empreinte `cosign_digest`.", "        #[serde(default)]", `        ${cosign}: Vec<HexBinary>,`);
    out.push("    },");
    return out;
  };
  const pattern = (enumName: string, name: string, params: string[], rest = false): string => `${enumName}::${pascal(name) || "Call"} {${params.length || rest ? ` ${[...params.map(ident), ...(rest ? [".."] : [])].join(", ")} ` : ""}}`;
  const usedVariantNames = new Set<string>();
  /** point d'entrée → champ du message qui porte ses cosignatures */
  const cosignFields: Record<string, string> = {};
  for (const ep of m.entrypoints) {
    const ctx = mk(ep);
    if (ctx.cosign) {
      let f = "cosignatures";
      while (ep.params.some((p) => ident(p.name) === f || p.name === f)) f += "_";
      cosignFields[ep.name] = f;
    }
    const r = handler(ctx, declType);
    handlers.push(r.text);
    if (r.blocked) {
      blockedNames.push(ep.name);
      reasons[ep.name] = [...new Set(r.reasons)];
    }
    const v = pascal(ep.name) || "Call";
    if (usedVariantNames.has(`${ep.view ? "q" : "e"}:${v}`)) throw new Error(`gen-cosmwasm : deux points d'entrée donnent le même variant ${v}`);
    usedVariantNames.add(`${ep.view ? "q" : "e"}:${v}`);
    const ps = ep.params.map((p) => ({ name: p.name, type: declType(p.type, `${ep.name}(${p.name})`, msgType) }));
    if (ep.view) {
      const ret = ep.returns ? declType(ep.returns, `${ep.name} (retour)`) : "()";
      if (ep.doc) queryVariants.push(`    /// ${one(ep.doc)}`);
      queryVariants.push(`    #[returns(${ret})]`, ...variant(ep.name, ps));
      queryArms.push(`${pattern("QueryMsg", ep.name, ep.params.map((p) => p.name))} => Ok(to_json_binary(&query_${snake(ep.name)}(${["deps", "env", ...ep.params.map((p) => ident(p.name))].join(", ")})?)?),`);
    } else {
      if (ep.doc) execVariants.push(`    /// ${one(ep.doc)}`);
      execVariants.push(...variant(ep.name, ps, cosignFields[ep.name]));
      execArms.push(`${pattern("ExecuteMsg", ep.name, ep.params.map((p) => p.name), ctx.cosign)} => execute_${snake(ep.name)}(${["deps", "env", "info", ...(ctx.cosign ? ["cosigners_"] : []), ...ep.params.map((p) => ident(p.name))].join(", ")}),`);
    }
  }

  // ── lectures ajoutées : dénom, clés dérivées, états
  const extra: string[] = [];
  if (!epNames.has("native_denom")) {
    queryVariants.push("    /// Dénom de la monnaie native du contrat.", "    #[returns(String)]", "    NativeDenom {},");
    queryArms.push("QueryMsg::NativeDenom {} => Ok(to_json_binary(&NATIVE_DENOM.load(deps.storage)?)?),");
  }
  const cosigned = Object.keys(cosignFields).length > 0;
  let digestQuery: string | undefined;
  if (cosigned) {
    digestQuery = "cosign_digest";
    while (epNames.has(digestQuery) || m.state.some((s) => `get_${snake(s.name)}` === digestQuery) || m.keyFns.some((k) => `derive_${snake(k.name)}_key` === digestQuery)) digestQuery = `pivot_${digestQuery}`;
    needs.add("cosign");
    queryVariants.push("    /// Empreinte (SHA-256) qu'un cosignataire signe pour approuver l'appel `call` envoyé par `caller` avec `attached` joint.", "    #[returns(HexBinary)]", ...variant(digestQuery, [{ name: "caller", type: "String" }, { name: "attached", type: "Uint128" }, { name: "nonce", type: "HexBinary" }, { name: "call", type: "ExecuteMsg" }]));
    queryArms.push(`${pattern("QueryMsg", digestQuery, ["caller", "attached", "nonce", "call"])} => {`, "    let caller = deps.api.addr_validate(&caller)?;", "    if nonce.len() != 32 {", `        return Err(${E(blank, "BadArguments")});`, "    }", "    Ok(to_json_binary(&HexBinary::from(cosign_digest(&env, &caller, attached, nonce.as_slice(), &call)?.to_vec()))?)", "}");
  }
  for (const k of m.keyFns) {
    const fn = `derive_${snake(k.name)}_key`;
    const parts: string[] = [];
    let bad: string | undefined;
    for (const p of k.parts) {
      if (p.k === "lit") {
        parts.push(`    key_part(&mut data, ${rustStr(p.value)}.as_bytes());`);
        continue;
      }
      const prm = k.params.find((x) => x.name === p.name)!;
      const n = num(prm.type);
      const id = ident(prm.name);
      if (n) parts.push(`    key_part(&mut data, &${id}.to_be_bytes());`);
      else if (prm.type.k === "bool") parts.push(`    key_part(&mut data, &[${id} as u8]);`);
      else if (prm.type.k === "address" || prm.type.k === "string") parts.push(`    key_part(&mut data, ${id}.as_bytes());`);
      else if (isBytes(prm.type)) parts.push(`    key_part(&mut data, ${id}.as_slice());`);
      else bad = `partie \`${prm.name}\` de type ${prm.type.k}`;
    }
    if (bad) {
      badKeys.set(k.name, bad);
      extra.push(`// TODO(port): dérivation de clé ${k.name} non traduite (${bad})`, "");
      continue;
    }
    needs.add("key_part");
    const refTy = (t: Type): string => (num(t) || t.k === "bool" ? cwType(t) : t.k === "string" ? "&str" : `&${cwType(t)}`);
    if (k.doc) extra.push(`/// ${one(k.doc)}`);
    extra.push("/// Clé d'un enregistrement : SHA-256 des parties, chacune précédée de sa longueur (différente de la clé d'origine).");
    extra.push(`pub fn ${fn}(${k.params.map((p) => `${ident(p.name)}: ${refTy(p.type)}`).join(", ")}) -> HexBinary {`, "    let mut data: Vec<u8> = Vec::new();", ...parts, "    HexBinary::from(Sha256::digest(&data).to_vec())", "}", "");
    if (!epNames.has(fn)) {
      const call = k.params.map((p) => (p.type.k === "address" ? `&address_arg(deps.api, &${ident(p.name)})?` : num(p.type) || p.type.k === "bool" ? ident(p.name) : `&${ident(p.name)}`));
      queryVariants.push(`    /// Clé \`${k.name}\` d'un enregistrement.`, "    #[returns(HexBinary)]", ...variant(fn, k.params.map((p) => ({ name: p.name, type: msgType(p.type) }))));
      queryArms.push(`${pattern("QueryMsg", fn, k.params.map((p) => p.name))} => Ok(to_json_binary(&${fn}(${call.join(", ")}))?),`);
    }
  }
  const getters: Record<string, string> = {};
  for (const s of m.state) {
    if (badStates.has(s.name)) continue;
    // un point d'entrée porte parfois déjà ce nom (`get_count`) : la lecture de l'état en prend un autre
    let g = `get_${snake(s.name)}`;
    if (epNames.has(g)) g = `state_${snake(s.name)}`;
    while (epNames.has(g) || g === digestQuery) g += "_";
    getters[s.name] = g;
    const c = stateConst.get(s.name)!;
    const v = cwType(s.value);
    const doc = `    /// État \`${s.name}\`${s.layout === "records" ? " (null si l'enregistrement n'existe pas)" : ""}.`;
    try {
      if (s.layout === "value") {
        const arm = `${pattern("QueryMsg", g, [])} => Ok(to_json_binary(&${readOr(blank, `${c}.may_load(deps.storage)?`, s.value)})?),`;
        queryVariants.push(doc, `    #[returns(${v})]`, ...variant(g, []));
        queryArms.push(arm);
      } else if (s.layout === "records") {
        queryVariants.push(doc, `    #[returns(Option<${v}>)]`, ...variant(g, [{ name: "key", type: "HexBinary" }]));
        queryArms.push(`${pattern("QueryMsg", g, ["key"])} => Ok(to_json_binary(&${c}.may_load(deps.storage, key.as_slice())?)?),`);
      } else {
        const kc: Ctx = { ...blank, scope: new Map([["key", s.key!]]) };
        const pre = s.key!.k === "address" ? "{ let key = address_arg(deps.api, &key)?; " : "{ ";
        const arm = `${pattern("QueryMsg", g, ["key"])} => ${pre}Ok(to_json_binary(&${readOr(blank, `${c}.may_load(deps.storage, ${mapKey(kc, { k: "var", name: "key" }, s.key!)})?`, s.value)})?) }`;
        queryVariants.push(doc, `    #[returns(${v})]`, ...variant(g, [{ name: "key", type: msgType(s.key!) }]));
        queryArms.push(arm);
      }
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
    }
  }

  let cosignStore = "pivot_cosign_used";
  while (m.state.some((s) => s.name === cosignStore)) cosignStore += "_";
  const stText = st.join("\n").replace(`${COSIGN_AT}\n`, cosigned ? `/// Cosignatures déjà utilisées : empreinte de (message signé, signataire). Une cosignature ne sert qu'une fois.\npub const COSIGN_USED: Map<&[u8], bool> = Map::new(${rustStr(cosignStore)});\n` : "");

  // ── msg.rs
  const msg: string[] = [];
  msg.push("//! Messages du contrat.", "use cosmwasm_schema::{cw_serde, QueryResponses};", "#[allow(unused_imports)]", "use cosmwasm_std::{Addr, Binary, HexBinary, Int128, Int256, Uint128, Uint256};", "", "#[allow(unused_imports)]", "use crate::state::*;", "");
  msg.push("#[cw_serde]", "pub struct InstantiateMsg {", "    /// Dénom de la monnaie native que le contrat accepte et verse (ex. « uatom »).", "    pub denom: String,", "}", "");
  msg.push("#[cw_serde]", "pub enum ExecuteMsg {", ...execVariants, "}", "");
  msg.push("#[cw_serde]", "#[derive(QueryResponses)]", "pub enum QueryMsg {", ...queryVariants, "}", "");
  if (needs.has("cw20")) {
    msg.push("/// Messages d'un jeton CW20 (les seuls que ce contrat envoie).", "#[cw_serde]", "pub enum Cw20ExecuteMsg {", "    Transfer { recipient: String, amount: Uint128 },", "    TransferFrom { owner: String, recipient: String, amount: Uint128 },", "}", "");
    msg.push("#[cw_serde]", "pub enum Cw20QueryMsg {", "    Balance { address: String },", "    TokenInfo {},", "}", "", "#[cw_serde]", "pub struct Cw20BalanceResponse {", "    pub balance: Uint128,", "}", "", "#[cw_serde]", "pub struct Cw20TokenInfoResponse {", "    pub name: String,", "    pub symbol: String,", "    pub decimals: u8,", "    pub total_supply: Uint128,", "}", "");
  }

  // ── error.rs
  const er: string[] = [];
  er.push("//! Erreurs du contrat. Le texte affiché est le nom de l'erreur dans le format pivot.", "use cosmwasm_std::{ConversionOverflowError, DivideByZeroError, OverflowError, StdError};", "use thiserror::Error;", "");
  er.push("#[derive(Error, Debug, PartialEq)]", "pub enum ContractError {", '    #[error("{0}")]', `    ${wrap.std}(#[from] StdError),`, ...errLines);
  er.push("    /// Débordement d'un grand entier (Uint128, Uint256).", '    #[error("ArithmeticOverflow")]', `    ${wrap.overflow}(#[from] OverflowError),`, '    #[error("DivisionByZero")]', `    ${wrap.div}(#[from] DivideByZeroError),`, "    /// Valeur trop grande pour le type de destination.", '    #[error("ArithmeticOverflow")]', `    ${wrap.conv}(#[from] ConversionOverflowError),`, "}", "");

  // ── contract.rs
  const o: string[] = [];
  o.push(`//! ${pascal(m.name)} — porté depuis ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""} \`${m.name}\`${m.source.programId ? ` (${m.source.programId})` : ""} via le format pivot.`);
  o.push(`//! ${opts.generator ?? "Généré par pivot-ir (gen-cosmwasm)"}. Lire PORTING_NOTES.md avant tout déploiement.`);
  o.push(`//! Licence du programme d'origine : ${(m.source.license ?? "inconnue").replace(/\s*\(.*$/, "")}.`);
  o.push("#![allow(unused_imports, unused_variables, unused_mut, unused_parens, unused_braces, unused_assignments, unreachable_code, unreachable_patterns, dead_code, clippy::all)]");
  o.push("use cosmwasm_std::{entry_point, to_json_binary, to_json_string, to_json_vec, Addr, Api, BankMsg, Binary, CanonicalAddr, Coin, Deps, DepsMut, DivisionError, Env, Event, HexBinary, Int128, Int256, MessageInfo, Response, StdError, StdResult, Storage, Uint128, Uint256, WasmMsg};");
  const sha = needs.has("key_part") || needs.has("cosign") || needs.has("sha");
  if (needs.has("cosign")) o.push("use ripemd::Ripemd160;");
  if (sha) o.push("use sha2::{Digest, Sha256};");
  o.push("", "use crate::error::ContractError;", "use crate::msg::*;", "use crate::state::*;", "");
  const consts: string[] = [];
  for (const c of m.consts) {
    const n = num(c.type);
    if (c.value.k !== "lit" || n?.big || !(n || c.type.k === "bool" || c.type.k === "string")) continue; // recopiée à chaque usage
    try {
      consts.push(`pub const ${c.name.toUpperCase()}: ${c.type.k === "string" ? "&str" : cwType(c.type)} = ${c.type.k === "string" ? rustStr(c.value.value) : coerce(blank, c.value, c.type)};`);
    } catch {
      consts.push(`// TODO(port): constante ${c.name} non traduite`);
    }
  }
  if (consts.length) o.push(...consts, "");
  o.push("#[cfg_attr(not(feature = \"library\"), entry_point)]", "pub fn instantiate(deps: DepsMut, _env: Env, _info: MessageInfo, msg: InstantiateMsg) -> Result<Response, ContractError> {", "    NATIVE_DENOM.save(deps.storage, &msg.denom)?;", '    Ok(Response::new().add_attribute("action", "instantiate"))', "}", "");
  o.push(
    "#[cfg_attr(not(feature = \"library\"), entry_point)]",
    `pub fn execute(${cosigned ? "mut " : ""}deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {`,
    ...(cosigned ? ["    // cosignatures : vérifiées, et consommées, avant le corps du point d'entrée", "    let cosigners_: Vec<Addr> = cosigners(deps.storage, deps.api, &env, &info, &msg)?;"] : []),
    "    match msg {",
    ...indent(indent(execArms)),
    "    }",
    "}",
    "",
  );
  o.push("#[cfg_attr(not(feature = \"library\"), entry_point)]", "pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> Result<Binary, ContractError> {", "    match msg {", ...indent(indent(queryArms)), "    }", "}", "");
  o.push(handlers.join("\n\n"), "");
  o.push(...extra);
  if (cosigned) {
    const fields = Object.entries(cosignFields).map(([ep, f]) => ({ v: pascal(ep) || "Call", f }));
    const bad = E(blank, "BadSignature");
    o.push(
      "/// Ce qu'un cosignataire signe pour approuver un appel : le SHA-256 de",
      "/// `\"PivotCosign\" ‖ SHA-256(chaîne ‖ 0 ‖ contrat) ‖ SHA-256(appelant) ‖ montant joint (32 octets) ‖ nonce (32) ‖ message JSON`,",
      "/// le message étant l'appel lui-même, sans ses cosignatures. Même construction que l'interpréteur pivot de",
      "/// cette chaîne : la signature ne vaut que pour cette chaîne, ce contrat, cet appelant, ce montant et ces arguments.",
      "pub fn cosign_digest(env: &Env, caller: &Addr, attached: Uint128, nonce: &[u8], msg: &ExecuteMsg) -> Result<[u8; 32], ContractError> {",
      "    let mut bare = msg.clone();",
      "    match &mut bare {",
      ...fields.map((x) => `        ExecuteMsg::${x.v} { ${x.f}, .. } => ${x.f}.clear(),`),
      "        _ => {}",
      "    }",
      "    let mut host = Sha256::new();",
      "    host.update(env.block.chain_id.as_bytes());",
      "    host.update([0u8]);",
      "    host.update(env.contract.address.as_bytes());",
      "    let mut data: Vec<u8> = b\"PivotCosign\".to_vec();",
      "    data.extend_from_slice(&host.finalize());",
      "    data.extend_from_slice(&Sha256::digest(caller.as_bytes()));",
      "    data.extend_from_slice(&Uint256::from(attached).to_be_bytes());",
      "    data.extend_from_slice(nonce);",
      "    data.extend_from_slice(&to_json_vec(&bare)?);",
      "    Ok(Sha256::digest(&data).into())",
      "}",
      "",
      "/// Comptes qui ont cosigné cet appel. Chaque cosignature est une signature secp256k1 de `cosign_digest` ;",
      "/// le signataire est le compte Cosmos ordinaire de la clé (RIPEMD-160 du SHA-256 de la clé compressée).",
      "/// Une cosignature ne sert qu'une fois : la rejouer, ou la présenter pour un autre appel, échoue (`BadSignature`).",
      "fn cosigners(storage: &mut dyn Storage, api: &dyn Api, env: &Env, info: &MessageInfo, msg: &ExecuteMsg) -> Result<Vec<Addr>, ContractError> {",
      "    let records: &Vec<HexBinary> = match msg {",
      ...fields.map((x) => `        ExecuteMsg::${x.v} { ${x.f}, .. } => ${x.f},`),
      "        _ => return Ok(Vec::new()),",
      "    };",
      "    if records.is_empty() {",
      "        return Ok(Vec::new());",
      "    }",
      "    let denom = NATIVE_DENOM.load(storage)?;",
      "    let attached: Uint128 = info.funds.iter().find(|c| c.denom == denom).map(|c| c.amount).unwrap_or_default();",
      "    let mut out: Vec<Addr> = Vec::new();",
      "    for record in records.iter() {",
      "        let record = record.as_slice();",
      "        if record.len() != 32 + 33 + 64 {",
      `            return Err(${bad});`,
      "        }",
      "        let (nonce, key, signature) = (&record[..32], &record[32..65], &record[65..]);",
      "        let digest = cosign_digest(env, &info.sender, attached, nonce, msg)?;",
      `        let signer = api.addr_humanize(&CanonicalAddr::from(Ripemd160::digest(Sha256::digest(key)).to_vec())).map_err(|_| ${bad})?;`,
      "        let mut once = Sha256::new();",
      "        once.update(digest);",
      "        once.update(signer.as_bytes());",
      "        let once = once.finalize();",
      "        if COSIGN_USED.has(storage, &once[..]) || !matches!(api.secp256k1_verify(&digest, signature, key), Ok(true)) {",
      `            return Err(${bad});`,
      "        }",
      "        COSIGN_USED.save(storage, &once[..], &true)?;",
      "        out.push(signer);",
      "    }",
      "    Ok(out)",
      "}",
      "",
    );
  }
  o.push("/// Adresse reçue en argument : validée ; le texte vide est l'adresse « nulle » (la valeur d'une adresse jamais écrite).", "fn address_arg(api: &dyn Api, text: &str) -> StdResult<Addr> {", "    if text.is_empty() {", '        return Ok(Addr::unchecked(""));', "    }", "    api.addr_validate(text)", "}", "");
  if (needs.has("wrap_bits"))
    o.push(
      "/// Replie un mot de 256 bits (complément à deux) à `bits` bits, puis étend le signe (ou des zéros) : conversion explicite du format pivot.",
      "fn wrap_bits(mut w: [u8; 32], bits: usize, signed: bool) -> [u8; 32] {",
      "    let fill: u8 = if signed && (w[31 - (bits - 1) / 8] >> ((bits - 1) % 8)) & 1 == 1 { 1 } else { 0 };",
      "    for i in bits..256 {",
      "        let (byte, bit) = (31 - i / 8, i % 8);",
      "        w[byte] = (w[byte] & !(1u8 << bit)) | (fill << bit);",
      "    }",
      "    w",
      "}",
      "",
    );
  if (needs.has("low_word")) o.push("/// Les 128 bits de poids faible d'un mot de 256 bits.", "fn low_word(w: [u8; 32]) -> u128 {", "    let mut low = [0u8; 16];", "    low.copy_from_slice(&w[16..]);", "    u128::from_be_bytes(low)", "}", "");
  if (needs.has("bit_op"))
    o.push("/// Opération bit à bit sur deux mots de 256 bits (complément à deux).", "fn bit_op(a: [u8; 32], b: [u8; 32], op: u8) -> [u8; 32] {", "    let mut out = [0u8; 32];", "    for i in 0..32 {", "        out[i] = match op {", "            b'&' => a[i] & b[i],", "            b'|' => a[i] | b[i],", "            _ => a[i] ^ b[i],", "        };", "    }", "    out", "}", "");
  if (needs.has("key_part")) o.push("/// Ajoute une partie à l'empreinte d'une clé, précédée de sa longueur.", "fn key_part(data: &mut Vec<u8>, part: &[u8]) {", "    data.extend_from_slice(&(part.len() as u32).to_be_bytes());", "    data.extend_from_slice(part);", "}", "");
  if (needs.has("low_u128")) o.push("/// Les 128 bits de poids faible (conversion par repli, comme `as` en Rust).", "fn low_u128(x: Uint256) -> u128 {", "    let b = x.to_le_bytes();", "    let mut low = [0u8; 16];", "    low.copy_from_slice(&b[..16]);", "    u128::from_le_bytes(low)", "}", "");
  if (needs.has("key_address")) o.push("/// « Adresse » d'un enregistrement (PDA Solana) : un identifiant seulement. Ce n'est pas une adresse", "/// bech32 valide : aucun actif ne peut y être envoyé.", "fn key_address(key: &HexBinary) -> Addr {", '    Addr::unchecked(format!("record:{}", key.to_hex()))', "}", "");

  const files: Record<string, string> = {};
  files["Cargo.toml"] = cargoToml(crateName, cw, m, sha, needs.has("cosign"));
  files["src/lib.rs"] = ["//! Contrat CosmWasm porté via le format pivot.", "pub mod contract;", "pub mod error;", "pub mod msg;", "pub mod state;", ""].join("\n");
  files["src/contract.rs"] = o.join("\n");
  files["src/msg.rs"] = msg.join("\n");
  files["src/state.rs"] = stText;
  files["src/error.rs"] = er.join("\n");
  files["PORTING_NOTES.md"] = notes(m, blockedNames, reasons, [...warnings]);
  return { files, crateName, stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, reasons }, warnings: [...warnings], cosign: { fields: cosignFields, ...(digestQuery ? { digest: digestQuery } : {}) }, getters };
}

function cargoToml(crate: string, cw: string, m: PivotModule, sha: boolean, ripemd: boolean): string {
  return `[package]
name = "${crate}"
version = "0.1.0"
edition = "2021"
description = "Porté depuis ${m.source.chain} \`${m.name}\` via le format pivot (gen-cosmwasm)"

[lib]
crate-type = ["cdylib", "rlib"]

[features]
# sans les points d'entrée wasm : pour dépendre de ce contrat depuis un autre
library = []

[dependencies]
cosmwasm-std = "${cw}"
cosmwasm-schema = "${cw}"
cw-storage-plus = "2"
thiserror = "1"
${sha ? 'sha2 = { version = "0.10", default-features = false }\n' : ""}${ripemd ? 'ripemd = { version = "0.1", default-features = false }\n' : ""}
[dev-dependencies]
cw-multi-test = "2"
serde_json = "1"

[profile.release]
opt-level = "z"
codegen-units = 1
lto = true
panic = "abort"
strip = true
# Les débordements d'entiers font échouer l'appel (comme Solidity 0.8 et Anchor).
overflow-checks = true

[profile.dev.package."*"]
opt-level = 3
`;
}

function notes(m: PivotModule, blocked: string[], reasons: Record<string, string[]>, warnings: string[]): string {
  const total = m.entrypoints.length;
  const l: string[] = [];
  l.push(`# Notes de portage — ${pascal(m.name)} (CosmWasm)`, "");
  l.push(`Source : ${m.source.chain}${m.source.framework ? ` / ${m.source.framework}` : ""}, module \`${m.name}\`. Généré depuis le format pivot ${m.pivot}.`, "");
  l.push("## Licence", "");
  l.push(`Licence du programme d'origine : **${m.source.license ?? "inconnue"}**. Un portage est une œuvre dérivée : vérifiez que cette licence autorise la réutilisation (attention aux licences BUSL, propriétaires ou absentes) avant de publier ou de déployer.`, "");
  l.push("## État", "");
  l.push(`- Points d'entrée entièrement traduits : **${total - blocked.length}/${total}**.`);
  for (const b of blocked) l.push(`- Bloqué par \`NotPorted\` : \`${b}\` — ${(reasons[b] ?? []).join(" ; ") || "élément non traduit"}.`);
  l.push("", "## Différences de modèle à relire", "");
  l.push("- **Instanciation** : `InstantiateMsg { denom }` fixe le dénom de la monnaie native. Le format pivot n'a pas de constructeur : l'état part de zéro.");
  l.push("- **Monnaie native** : seules les pièces du dénom choisi comptent comme montant joint ; un point d'entrée non payable refuse toute pièce (`NotPayable`). Des pièces d'un autre dénom jointes à un appel payable restent au contrat.");
  l.push("- **Transferts** : `BankMsg::Send` et les messages CW20 partent APRÈS le retour du point d'entrée. Un transfert qui échoue annule tout l'appel, mais l'erreur est alors celle de la banque ou du jeton, et un solde lu après un transfert dans le même appel ne le verrait pas (ce cas est bloqué). Un transfert de montant nul n'est pas envoyé.");
  l.push("- **Jetons** : contrats CW20. `TransferFrom` exige une autorisation préalable (`IncreaseAllowance`) du détenteur ; le contrat ne prélève que chez l'appelant (`MissingAuthorization` sinon).");
  l.push("- **Clés d'enregistrements** : SHA-256 des parties, chacune précédée de sa longueur. Elles ne correspondent pas aux clés d'origine (PDA Solana, identifiants XRPL).");
  l.push("- **Enregistrement absent** : le lire ou le modifier fait échouer l'appel (`RecordMissing`).");
  l.push("- **Adresses** : validées à l'entrée (`addr_validate`). Il n'y a pas d'adresse nulle sur Cosmos : la valeur par défaut d'une adresse jamais écrite est l'adresse vide `\"\"` ; un argument vide la désigne (comme l'adresse nulle des autres chaînes), toute autre adresse doit être valide.");
  l.push("- **Entiers** : toute l'arithmétique est vérifiée (`ArithmeticOverflow`, `DivisionByZero`), signée comprise (`Int128`, `Int256` : division tronquée vers zéro, reste du signe du dividende). Une valeur rangée dans un type plus étroit sans conversion explicite fait échouer l'appel si elle n'y tient pas ; une conversion explicite replie en complément à deux, à la largeur d'origine.");
  l.push("- **Temps** : `now` est `env.block.time.seconds()`.");
  l.push("- **Sous-programmes** : dépliés dans chaque point d'entrée qui les appelle (arguments évalués une fois, dans l'ordre).");
  l.push("- **Signataires** : l'appelant est `info.sender`. Un point d'entrée qui demande « cette adresse a-t-elle signé ? » accepte des cosignatures dans son message (champ `cosignatures`) : `nonce (32 octets) ‖ clé secp256k1 compressée (33) ‖ signature (64)`, la signature portant sur l'empreinte rendue par la requête `cosign_digest` (chaîne, contrat, appelant, montant joint, nonce, appel). Le signataire est le compte Cosmos ordinaire de la clé. Une cosignature ne sert qu'une fois (`BadSignature` sinon) ; un cosignataire approuve l'appel, il ne paie rien. C'est la convention de l'interpréteur pivot de cette chaîne (cosmwasm-host).");
  l.push("- **Équivalence** : compiler n'est pas prouver. Rejouez vos scénarios (cw-multi-test) et faites auditer avant tout dépôt de valeur.");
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

function E(ctx: Ctx, name: string): string {
  return `ContractError::${ctx.err.get(name) ?? name}`;
}

function handler(ctx: Ctx, declType: (t: Type, where: string, f?: (t: Type) => string) => string): { text: string; blocked: boolean; reasons: string[] } {
  const { ep } = ctx;
  walkStmts(ep.body, (s) => {
    if (s.k === "assign") {
      let r = s.target;
      while (r.k === "field" || r.k === "index") r = r.of;
      if (r.k === "var") ctx.assigned.add(r.name);
    }
    if (s.k === "opaque") ctx.reasons.push(`[${s.lang}] ${one(s.reason ?? s.text)}`);
  });
  const payable = ctx.payable;
  const lines: string[] = [];
  if (ep.doc) lines.push(`/// ${one(ep.doc)}`);
  lines.push(`/// Porté depuis \`${ep.origin ?? ep.name}\`.`);
  for (const n of ep.notes ?? []) lines.push(`/// ${one(n)}`);

  const pre: string[] = [];
  if (!ctx.view) pre.push("let mut resp: Response = Response::new();");
  if (usesNative(ep) || (payable && !ctx.view)) pre.push("let denom_: String = NATIVE_DENOM.load(deps.storage)?;");
  if (!ctx.view) {
    if (payable) pre.push("let value_: Uint128 = info.funds.iter().find(|c| c.denom == denom_).map(|c| c.amount).unwrap_or_default();");
    else {
      pre.push("if !info.funds.is_empty() {", `    return Err(${E(ctx, "NotPayable")});`, "}");
      // rien n'est joint à un point d'entrée non payable : le montant cité par un sous-programme déplié vaut zéro
      if (usesValue(ep)) pre.push("let value_: Uint128 = Uint128::zero();");
    }
  }
  const params: string[] = [];
  for (const p of ep.params) {
    const id = ident(p.name);
    let ok = true;
    try {
      cwType(p.type);
    } catch (e) {
      ok = false;
      ctx.failed.add(p.name);
      ctx.genTodo++;
      ctx.reasons.push(`paramètre \`${p.name}\` : ${(e as Error).message}`);
    }
    params.push(`${id}: ${declType(p.type, `${ep.name}(${p.name})`, msgType)}`);
    if (!ok) continue;
    const mut = ctx.assigned.has(p.name) ? "mut " : "";
    if (p.type.k === "address" || (p.type.k === "array" && p.type.of.k === "address")) ctx.needs.add("address_arg");
    if (p.type.k === "address") pre.push(`let ${mut}${id}: Addr = address_arg(deps.api, &${id})?;`);
    else if (p.type.k === "array" && p.type.of.k === "address") pre.push(`let mut ${id}_checked: Vec<Addr> = Vec::new();`, `for a in ${id}.iter() {`, `    ${id}_checked.push(address_arg(deps.api, a)?);`, "}", `let ${mut}${id}: Vec<Addr> = ${id}_checked;`);
    else if (mut) pre.push(`let mut ${id} = ${id};`);
    const len = fixedLen(p.type);
    if (len !== undefined) pre.push(`if ${id}.len() != ${len} {`, `    return Err(${E(ctx, "BadArguments")});`, "}");
  }
  const body = stmts(ctx, ep.body);
  const blocked = countOpaque(ep) > 0 || ctx.genTodo > 0;
  const last = ep.body[ep.body.length - 1];
  const out: string[] = [];
  if (blocked) out.push(`return Err(${E(ctx, "NotPorted")}); // des éléments n'ont pas été traduits (TODO ci-dessous)`);
  out.push(...pre, ...body);
  let ret: string;
  if (ctx.view) {
    ret = ep.returns ? declType(ep.returns, `${ep.name} (retour)`) : "()";
    if (!ep.returns) out.push("Ok(())");
    else if (last?.k !== "return" || blocked) out.push(`Err(ContractError::${stdVariant(ctx)}(StdError::generic_err("aucune valeur renvoyée")))`);
    lines.push(`pub fn query_${snake(ep.name)}(${["deps: Deps", "env: Env", ...params].join(", ")}) -> Result<${ret}, ContractError> {`);
  } else {
    if (last?.k !== "return") out.push("Ok(resp)");
    else if (blocked) out.push(`Err(${E(ctx, "NotPorted")})`);
    lines.push(`pub fn execute_${snake(ep.name)}(${["deps: DepsMut", "env: Env", "info: MessageInfo", ...(ctx.cosign ? ["cosigners_: Vec<Addr>"] : []), ...params].join(", ")}) -> Result<Response, ContractError> {`);
  }
  lines.push(...indent(out), "}");
  return { text: lines.join("\n"), blocked, reasons: ctx.reasons };
}

function stdVariant(ctx: Ctx): string {
  return ctx.std;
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

const tmp = (ctx: Ctx, base: string): string => `${base}_${++ctx.tmp.n}`;

function noView(ctx: Ctx, what: string): void {
  if (ctx.view) throw new Untranslatable(`${what} dans une lecture (\`query\` ne peut rien modifier)`);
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
      const line = t ? `let ${mut}${ident(s.name)}: ${cwType(t)} = ${coerce(ctx, s.init, t)};` : `let ${mut}${ident(s.name)} = ${expr(ctx, s.init)};`;
      ctx.scope.set(s.name, t);
      ctx.failed.delete(s.name);
      return [line];
    }
    case "assign":
      return assign(ctx, s);
    case "require":
      return [`if !(${expr(ctx, s.cond)}) {`, `    return Err(${E(ctx, s.error)});`, "}"];
    case "revert":
      return [`return Err(${E(ctx, s.error)});`];
    case "emit": {
      noView(ctx, "événement");
      const ev = ctx.m.events.find((e) => e.name === s.event)!;
      const attrs = s.args.map((a, i) => `.add_attribute(${rustStr(ev.fields[i].name)}, ${attr(ctx, a, ev.fields[i].type)})`);
      return [`resp = resp.add_event(Event::new(${rustStr(s.event)})${attrs.join("")});`];
    }
    case "transfer":
      noView(ctx, "transfert");
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "create": {
      noView(ctx, "création d'enregistrement");
      const st = state(ctx, s.state);
      const name = (st.value as { name: string }).name;
      const lines: string[] = [];
      const key = keyTemp(ctx, s.key, lines);
      const value = structLit(ctx, name, s.init ?? []);
      const c = ctx.stateConst.get(s.state)!;
      const r = tmp(ctx, "rec");
      // la valeur est calculée avant l'écriture : elle peut lire l'état
      return [...lines, `if ${c}.has(deps.storage, ${key}) {`, `    return Err(${E(ctx, s.error ?? "AlreadyExists")});`, "}", `let ${r}: ${tyName(name)} = ${value};`, `${c}.save(deps.storage, ${key}, &${r})?;`];
    }
    case "delete": {
      noView(ctx, "suppression d'enregistrement");
      state(ctx, s.state);
      const lines: string[] = [];
      const key = keyTemp(ctx, s.key, lines);
      return [...lines, `${ctx.stateConst.get(s.state)!}.remove(deps.storage, ${key});`];
    }
    case "if": {
      const out = [`if ${expr(ctx, s.cond)} {`, ...indent(stmts(ctx, s.then))];
      if (s.else?.length) out.push("} else {", ...indent(stmts(ctx, s.else)));
      out.push("}");
      return out;
    }
    case "while": {
      // même plafond que la machine de référence : 100 000 tours par boucle, le suivant arrête l'appel
      const turns = tmp(ctx, "turns");
      return [`let mut ${turns}: u32 = 0;`, `while ${expr(ctx, s.cond)} {`, `    ${turns} += 1;`, `    if ${turns} > 100_000 {`, `        return Err(${E(ctx, "OutOfGas")});`, "    }", ...indent(stmts(ctx, s.body)), "}"];
    }
    case "return": {
      if (ctx.view) {
        if (!s.value) return ctx.ep.returns ? [`return Err(ContractError::${stdVariant(ctx)}(StdError::generic_err("aucune valeur renvoyée")));`] : ["return Ok(());"];
        if (!ctx.ep.returns) throw new Untranslatable("valeur renvoyée sans type déclaré");
        return [`return Ok(${coerce(ctx, s.value, ctx.ep.returns)});`];
      }
      if (!s.value) return ["return Ok(resp);"];
      return [`return Ok(resp.set_data(to_json_binary(&${ctx.ep.returns ? coerce(ctx, s.value, ctx.ep.returns) : expr(ctx, s.value)})?));`];
    }
    case "icall":
      // seuls restent les appels que le dépliage a refusés : la raison est celle du refus
      throw new Untranslatable(ctx.why.get(s) ?? `appel du sous-programme \`${s.fn}\` non déplié`);
  }
}

function state(ctx: Ctx, name: string) {
  const st = ctx.m.state.find((x) => x.name === name);
  if (!st) throw new Untranslatable(`état inconnu ${name}`);
  const bad = ctx.badStates.get(name);
  if (bad) throw new Untranslatable(`état \`${name}\` non traduit (${bad})`);
  return st;
}

/** Expression empruntée (sans clone quand c'est une variable ou un champ du bon type). */
function borrowed(ctx: Ctx, e: Expr, t: Type): string {
  if (e.k === "var" || (e.k === "field" && e.of.k === "var")) {
    const from = typeOf(ctx, e);
    if (from && sameRs(from, t)) return place(ctx, e);
  }
  return paren(coerce(ctx, e, t));
}

/** Clé d'un enregistrement, en tranche d'octets. */
function keySlice(ctx: Ctx, key: Expr): string {
  return `${borrowed(ctx, key, { k: "bytes32" })}.as_slice()`;
}

/** Clé calculée AVANT une écriture (elle peut lire l'état) ; une simple variable est prise telle quelle. */
function keyTemp(ctx: Ctx, key: Expr, lines: string[]): string {
  if (key.k === "var") return keySlice(ctx, key);
  const k = tmp(ctx, "key");
  lines.push(`let ${k}: HexBinary = ${coerce(ctx, key, { k: "bytes32" })};`);
  return `${k}.as_slice()`;
}

/** Valeur calculée AVANT une écriture (elle peut lire l'état) ; un littéral ou une variable sont pris tels quels. */
function valTemp(ctx: Ctx, value: string, e: Expr, t: Type | undefined, lines: string[]): string {
  if (e.k === "lit" || e.k === "var") return value;
  const x = tmp(ctx, "val");
  lines.push(t ? `let ${x}: ${cwType(t)} = ${value};` : `let ${x} = ${value};`);
  return x;
}

/** Valeur d'un attribut d'événement : toujours du texte sur CosmWasm. */
function attr(ctx: Ctx, e: Expr, t: Type): string {
  if (t.k === "string") return coerce(ctx, e, t);
  if (num(t) || t.k === "bool" || t.k === "address") return `${borrowed(ctx, e, t)}.to_string()`;
  if (isBytes(t)) return `${borrowed(ctx, e, t)}.to_hex()`;
  return `to_json_string(&${borrowed(ctx, e, t)})?`;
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
    if (!n) throw new Untranslatable(`opération ${s.op}= sur une valeur non entière`);
    return arith(ctx, s.op, place, value, n, s.checked?.error);
  };
  const sub = (base: string): string => path(ctx, s.target, root, base);
  switch (root.k) {
    case "var": {
      if (ctx.failed.has(root.name)) throw new Untranslatable(`\`${root.name}\` dépend d'une instruction non traduite`);
      if (!ctx.scope.has(root.name)) throw new Untranslatable(`variable \`${root.name}\` non déclarée`);
      const p = sub(ident(root.name));
      return [`${p} = ${rhs(p)};`];
    }
    case "record": {
      noView(ctx, "écriture d'état");
      state(ctx, root.state);
      const c = ctx.stateConst.get(root.state)!;
      const k = tmp(ctx, "key");
      const lines = [`let ${k}: HexBinary = ${coerce(ctx, root.key, { k: "bytes32" })};`];
      if (s.target === root) {
        const x = valTemp(ctx, value, s.value, tt, lines);
        return [...lines, `if !${c}.has(deps.storage, ${k}.as_slice()) {`, `    return Err(${E(ctx, "RecordMissing")});`, "}", `${c}.save(deps.storage, ${k}.as_slice(), &${x})?;`];
      }
      const r = tmp(ctx, "rec");
      const p = sub(r);
      return [...lines, `let mut ${r} = ${c}.may_load(deps.storage, ${k}.as_slice())?.ok_or(${E(ctx, "RecordMissing")})?;`, `${p} = ${rhs(p)};`, `${c}.save(deps.storage, ${k}.as_slice(), &${r})?;`];
    }
    case "mapGet": {
      noView(ctx, "écriture d'état");
      const st = state(ctx, root.state);
      const c = ctx.stateConst.get(root.state)!;
      const kt = cwType(st.key!);
      const k = tmp(ctx, "key");
      const lines = [`let ${k}: ${kt} = ${coerce(ctx, root.key, st.key!)};`];
      const kc: Ctx = { ...ctx, scope: new Map([...ctx.scope, [k, st.key!]]) };
      const key = mapKey(kc, { k: "var", name: k }, st.key!);
      if (s.target === root && !s.op) {
        const x = valTemp(ctx, value, s.value, tt, lines);
        return [...lines, `${c}.save(deps.storage, ${key}, &${x})?;`];
      }
      const cur = tmp(ctx, "cur");
      const p = sub(cur);
      return [...lines, `let mut ${cur}: ${cwType(st.value)} = ${readOr(ctx, `${c}.may_load(deps.storage, ${key})?`, st.value)};`, `${p} = ${rhs(p)};`, `${c}.save(deps.storage, ${key}, &${cur})?;`];
    }
    case "stateVal": {
      noView(ctx, "écriture d'état");
      const st = state(ctx, root.state);
      const c = ctx.stateConst.get(root.state)!;
      if (s.target === root && !s.op) {
        const lines: string[] = [];
        const x = valTemp(ctx, value, s.value, tt, lines);
        return [...lines, `${c}.save(deps.storage, &${x})?;`];
      }
      const cur = tmp(ctx, "cur");
      const p = sub(cur);
      return [`let mut ${cur}: ${cwType(st.value)} = ${readOr(ctx, `${c}.may_load(deps.storage)?`, st.value)};`, `${p} = ${rhs(p)};`, `${c}.save(deps.storage, &${cur})?;`];
    }
    default:
      throw new Untranslatable("cible d'affectation non prise en charge");
  }
}

/** Chemin `.champ[index]` de `target` à partir de la racine `root`, appliqué à `base`. */
function path(ctx: Ctx, target: Expr, root: Expr, base: string): string {
  if (target === root) return base;
  if (target.k === "field") {
    const bt = typeOf(ctx, target.of);
    if (bt?.k !== "named") throw new Untranslatable(`champ \`${target.name}\` sur une valeur de type ${bt?.k ?? "inconnu"}`);
    return `${path(ctx, target.of, root, base)}.${ident(target.name)}`;
  }
  if (target.k === "index") {
    const bt = typeOf(ctx, target.of);
    if (bt?.k !== "array" || isBytes(bt)) throw new Untranslatable("écriture d'un élément ailleurs que dans un tableau");
    const i = tmp(ctx, "i");
    // hors bornes : `IndexOutOfBounds`, comme la machine de référence
    return `*{ let ${i} = (${coerce(ctx, target.index, { k: "uint", bits: 64 })}) as usize; ${path(ctx, target.of, root, base)}.get_mut(${i}).ok_or(${E(ctx, "IndexOutOfBounds")})? }`;
  }
  throw new Untranslatable("chemin d'affectation");
}

function party(ctx: Ctx, p: Party): string {
  return p.k === "contract" ? "env.contract.address.clone()" : coerce(ctx, p.expr, { k: "address" });
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): string[] {
  const out: string[] = [];
  const a = tmp(ctx, "amount");
  out.push(`let ${a}: Uint128 = ${coerce(ctx, amount, { k: "uint", bits: 128 })};`);
  const fromCaller = from.k === "address" && from.expr.k === "caller";
  if (asset.kind === "native") {
    const check = [`if value_ != ${a} {`, `    return Err(${E(ctx, "IncorrectNativeAmount")});`, "}"];
    if (to.k === "contract") {
      if (fromCaller) return [...out, ...check];
      throw new Untranslatable(from.k === "contract" ? "transfert natif du contrat vers lui-même" : "transfert natif depuis un tiers vers le contrat (impossible sans signature du tiers)");
    }
    if (from.k !== "contract" && !fromCaller) throw new Untranslatable("transfert natif entre deux tiers");
    const t = tmp(ctx, "to");
    out.push(`let ${t}: Addr = ${party(ctx, to)};`);
    if (fromCaller) out.push(...check);
    out.push(`if !${a}.is_zero() {`, `    resp = resp.add_message(BankMsg::Send { to_address: ${t}.to_string(), amount: vec![Coin { denom: denom_.clone(), amount: ${a} }] });`, "}");
    ctx.sent = true;
    return out;
  }
  ctx.needs.add("cw20");
  const tok = tmp(ctx, "token");
  out.push(`let ${tok}: Addr = ${coerce(ctx, asset.token, { k: "address" })};`);
  const t = tmp(ctx, "to");
  out.push(`let ${t}: Addr = ${party(ctx, to)};`);
  const send = (m: string) => [`if !${a}.is_zero() {`, `    resp = resp.add_message(WasmMsg::Execute { contract_addr: ${tok}.to_string(), msg: to_json_binary(&${m})?, funds: vec![] });`, "}"];
  ctx.sent = true;
  if (from.k === "contract") return [...out, ...send(`Cw20ExecuteMsg::Transfer { recipient: ${t}.to_string(), amount: ${a} }`)];
  const f = tmp(ctx, "from");
  out.push(`let ${f}: Addr = ${party(ctx, from)};`);
  // seul l'appelant paie : même règle que la machine de référence
  if (!fromCaller) out.push(`if ${f} != info.sender {`, `    return Err(${E(ctx, "MissingAuthorization")});`, "}");
  return [...out, ...send(`Cw20ExecuteMsg::TransferFrom { owner: ${f}.to_string(), recipient: ${t}.to_string(), amount: ${a} }`)];
}

// ───────────────────────────── expressions

const SIMPLE = /^(?:[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*|[0-9][0-9_]*[iu](?:8|16|32|64))$/;
const paren = (s: string): string => (SIMPLE.test(s) ? s : `(${s})`);

function isCopy(t: Type | undefined): boolean {
  return !!t && (t.k === "uint" || t.k === "int" || t.k === "bool");
}

function hasDefault(t: Type): boolean {
  return t.k === "uint" || t.k === "int" || t.k === "bool" || t.k === "bytes32" || t.k === "fbytes" || t.k === "bytes" || t.k === "string" || (t.k === "array" && (t.len === undefined || isBytes(t)));
}

function zero(ctx: Ctx, t: Type): string {
  const n = num(t);
  if (n) return n.big ? `${n.rs}::zero()` : `0${n.rs}`;
  switch (t.k) {
    case "bool":
      return "false";
    case "address":
      return 'Addr::unchecked("")';
    case "bytes32":
      return "HexBinary::from(vec![0u8; 32])";
    case "fbytes":
      return `HexBinary::from(vec![0u8; ${t.len}])`;
    case "bytes":
      return "HexBinary::from(Vec::<u8>::new())";
    case "string":
      return "String::new()";
    case "array":
      if (isBytes(t)) return `HexBinary::from(vec![0u8; ${t.len ?? 0}])`;
      return t.len !== undefined ? `vec![${zero(ctx, t.of)}; ${t.len}]` : "Vec::new()";
    case "named": {
      const td = ctx.m.types.find((x) => x.name === t.name);
      if (!td) throw new Untranslatable(`type inconnu ${t.name}`);
      if (td.kind === "enum") return `${tyName(td.name)}::${pascal(td.variants?.[0] ?? "")}`;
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
  return `${tyName(name)} { ${parts.join(", ")} }`;
}

/** `Option<T>` lu depuis le stockage → valeur, zéro si absent (sémantique d'une case jamais écrite). */
function readOr(ctx: Ctx, opt: string, t: Type): string {
  // les octets de taille fixe ont pour zéro N octets nuls, pas une suite vide
  if (hasDefault(t) && fixedLen(t) === undefined) return `${opt}.unwrap_or_default()`;
  return `${opt}.unwrap_or(${zero(ctx, t)})`;
}

/** Type et expression de la clé d'une `Map` cw-storage-plus. */
function mapKeyDecl(t: Type): string | undefined {
  const n = num(t);
  if (n && !n.signed) return n.bits <= 64 ? n.rs : n.bits === 128 ? "u128" : "&[u8]";
  if (n) return "&[u8]"; // signé : les octets du complément à deux
  if (t.k === "address") return "&Addr";
  if (t.k === "string") return "&str";
  if (isBytes(t)) return "&[u8]";
  return undefined;
}
function mapKey(ctx: Ctx, key: Expr, t: Type): string {
  const v = coerce(ctx, key, t);
  const n = num(t);
  if (n && !n.signed) return n.bits <= 64 ? v : n.bits === 128 ? `${paren(v)}.u128()` : `&${paren(v)}.to_be_bytes()`;
  if (n) return `&${paren(v)}.to_be_bytes()`;
  if (t.k === "address") return `&${v}`;
  if (t.k === "string") return `${paren(v)}.as_str()`;
  if (isBytes(t)) return `${paren(v)}.as_slice()`;
  throw new Untranslatable(`clé de table de type ${t.k}`);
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
  if (!n.big) return v < 0n ? `(${v}${n.rs})` : `${v}${n.rs}`;
  if (n.signed) {
    if (v >= -(1n << 127n) && v < 1n << 127n) return n.rs === "Int128" ? `Int128::new(${v}i128)` : `Int256::from(${v}i128)`;
    // au-delà de i128 : les 32 octets du complément à deux
    const hex = BigInt.asUintN(256, v).toString(16).padStart(64, "0");
    return `Int256::from_be_bytes([${hex.match(/../g)!.map((b) => `0x${b}`).join(", ")}])`;
  }
  if (v < 1n << 128n) return n.rs === "Uint128" ? `Uint128::new(${v}u128)` : `Uint256::from(${v}u128)`;
  const hex = v.toString(16).padStart(64, "0");
  return `Uint256::from_be_bytes([${hex.match(/../g)!.map((b) => `0x${b}`).join(", ")}])`;
}

function bytesLit(value: string): string {
  // même lecture que la machine de référence : « 0x… » = octets, sinon le texte en UTF-8 (sans remplissage)
  if (/^0x([0-9a-fA-F]{2})*$/.test(value)) return `HexBinary::from_hex(${rustStr(value.slice(2).toLowerCase())})?`;
  return `HexBinary::from(${rustStr(value)}.as_bytes())`;
}

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>, want?: Type): string {
  const t = want && (num(want) || want.k === e.type.k) ? want : e.type;
  const n = num(t);
  if (n && (e.type.k === "uint" || e.type.k === "int")) return numLit(e.value, n);
  if (want && want.k !== e.type.k && !(isBytes(want) && isBytes(e.type))) {
    // un texte littéral là où des octets sont attendus : ses octets (la machine de référence lit les deux de la même façon)
    if (e.type.k === "string" && want.k === "bytes") return bytesLit(e.value);
    throw new Untranslatable(`littéral de type ${e.type.k} là où ${want.k} est attendu`);
  }
  switch (e.type.k) {
    case "bool":
      return e.value === "true" ? "true" : "false";
    case "string":
      return `String::from(${rustStr(e.value)})`;
    case "named":
      return `${tyName(e.type.name)}::${pascal(e.value)}`;
    case "bytes32":
    case "fbytes":
    case "bytes":
      return bytesLit(e.value);
    case "address":
      if (/^(0x)?0*$/.test(e.value)) return zero(ctx, { k: "address" });
      {
        // une adresse fixe de la chaîne d'origine : le compte Cosmos de mêmes octets (20 ou 32)
        const hex = /^0x((?:[0-9a-fA-F]{40}){1}|(?:[0-9a-fA-F]{64}){1})$/.exec(e.value)?.[1];
        if (!hex) throw new Untranslatable(`adresse littérale ${e.value} (ni 20 ni 32 octets : à remplacer par une adresse de la chaîne Cosmos visée)`);
        ctx.warnings.add(`Adresse littérale \`${e.value}\` : écrite comme le compte Cosmos de mêmes octets (\`addr_humanize\`) — identifiant fixe de la chaîne d'origine, à remplacer s'il doit désigner un compte ou un contrat réel.`);
        return `deps.api.addr_humanize(&CanonicalAddr::from(vec![${hex.match(/../g)!.map((b) => `0x${b.toLowerCase()}u8`).join(", ")}]))?`;
      }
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
      if (!bt) throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type inconnu`);
      if (bt.k !== "named") throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type ${bt.k} (compte externe sans équivalent CosmWasm)`);
      return `${place(ctx, e.of)}.${ident(e.name)}`;
    }
    case "index": {
      const bt = typeOf(ctx, e.of);
      // un index qui ne tient pas dans usize est hors de la liste (IndexOutOfBounds), pas un débordement
      const itn = e.index.k === "lit" ? undefined : num(typeOf(ctx, e.index));
      const out = `.ok_or(${E(ctx, "IndexOutOfBounds")})?`;
      let i: string;
      if (!itn || (!itn.big && !itn.signed && itn.bits <= 64)) i = `(${coerce(ctx, e.index, { k: "uint", bits: 64 })}) as usize`;
      else if (!itn.big) i = `usize::try_from(${expr(ctx, e.index)}).ok()${out}`;
      else if (itn.bits === 128) i = `usize::try_from(${paren(expr(ctx, e.index))}.${itn.signed ? "i128" : "u128"}()).ok()${out}`;
      else i = `${itn.signed ? "Int128" : "Uint128"}::try_from(${expr(ctx, e.index)}).ok().and_then(|i_| usize::try_from(i_.${itn.signed ? "i128" : "u128"}()).ok())${out}`;
      if (bt && isBytes(bt)) return `*${place(ctx, e.of)}.as_slice().get(${i}).ok_or(${E(ctx, "IndexOutOfBounds")})?`;
      if (bt?.k !== "array") throw new Untranslatable("indexation d'une valeur non indexable");
      return `${place(ctx, e.of)}.get(${i}).ok_or(${E(ctx, "IndexOutOfBounds")})?`;
    }
    case "record":
      state(ctx, e.state);
      return `${ctx.stateConst.get(e.state)!}.may_load(deps.storage, ${keySlice(ctx, e.key)})?.ok_or(${E(ctx, "RecordMissing")})?`;
    case "mapGet": {
      const st = state(ctx, e.state);
      return readOr(ctx, `${ctx.stateConst.get(e.state)!}.may_load(deps.storage, ${mapKey(ctx, e.key, st.key!)})?`, st.value);
    }
    case "stateVal": {
      const st = state(ctx, e.state);
      return readOr(ctx, `${ctx.stateConst.get(e.state)!}.may_load(deps.storage)?`, st.value);
    }
    default:
      return expr(ctx, e);
  }
}

function checkType(t: Type | undefined): void {
  if (t?.k === "opaque") throw new Untranslatable(`type source non traduit : ${t.text}`);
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
      if (e.k === "index") return isCopy(t) || isBytes(typeOf(ctx, e.of)) ? (p.startsWith("*") ? p : `*${p}`) : `${p}.clone()`;
      return isCopy(t) ? p : `${p}.clone()`;
    }
    case "record":
    case "mapGet":
    case "stateVal":
      checkType(typeOf(ctx, e));
      return place(ctx, e);
    case "const": {
      const c = ctx.m.consts.find((x) => x.name === e.name);
      if (!c) throw new Untranslatable(`constante inconnue ${e.name}`);
      const n = num(c.type);
      if (c.value.k !== "lit" || n?.big || !(n || c.type.k === "bool" || c.type.k === "string")) return coerce(ctx, c.value, c.type);
      return c.type.k === "string" ? `String::from(${c.name.toUpperCase()})` : c.name.toUpperCase();
    }
    case "caller":
      if (ctx.view) throw new Untranslatable("appelant dans une lecture (`query` n'a pas d'appelant)");
      return "info.sender.clone()";
    case "self":
      return "env.contract.address.clone()";
    case "now":
      return "env.block.time.seconds()";
    case "value":
      if (ctx.view) throw new Untranslatable("montant joint dans une lecture");
      return "value_";
    case "exists":
      state(ctx, e.state);
      return `${ctx.stateConst.get(e.state)!}.has(deps.storage, ${keySlice(ctx, e.key)})`;
    case "key": {
      const k = ctx.m.keyFns.find((x) => x.name === e.fn)!;
      const bad = ctx.badKeys.get(e.fn);
      if (bad) throw new Untranslatable(`dérivation de clé \`${e.fn}\` non traduite (${bad})`);
      const args = e.args.map((a, i) => {
        const t = k.params[i].type;
        const v = coerce(ctx, a, t);
        return num(t) || t.k === "bool" ? v : t.k === "string" ? `${paren(v)}.as_str()` : `&${v}`;
      });
      return `derive_${snake(e.fn)}_key(${args.join(", ")})`;
    }
    case "keyAddr":
      ctx.needs.add("key_address");
      return `key_address(&${coerce(ctx, e.key, { k: "bytes32" })})`;
    case "bin":
      return bin(ctx, e);
    case "un": {
      const t = typeOf(ctx, e.e);
      const n = num(t);
      if (e.op === "!") return `!${paren(expr(ctx, e.e))}`;
      if (!n) throw new Untranslatable(`opérateur ${e.op} sur une valeur non entière`);
      const inner = expr(ctx, e.e, want && sameRs(want, t!) ? want : undefined);
      if (e.op === "~") {
        // complément replié à la largeur pivot
        if (n.pbits === n.bits) return `(!${paren(inner)})`;
        if (!n.big && !n.signed) return `((!${paren(inner)}) & ${(1n << BigInt(n.pbits)) - 1n}${n.rs})`;
        throw new Untranslatable(`opérateur ~ sur ${t!.k}${n.pbits} (largeur sans type Rust)`);
      }
      if (!n.signed) throw new Untranslatable("négation d'un entier non signé");
      if (n.big) return `${n.rs}::zero().checked_sub(${inner})?`;
      return `${paren(inner)}.checked_neg().ok_or(${E(ctx, "ArithmeticOverflow")})?`;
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
    case "signed": {
      // l'appelant, ou un cosignataire dont la signature a été vérifiée à l'entrée (voir `cosigners`)
      if (!ctx.cosign) throw new Untranslatable("cosignataires dans une lecture (`query` n'a ni appelant ni signatures)");
      const w = tmp(ctx, "who");
      return `({ let ${w}: Addr = ${coerce(ctx, e.who, { k: "address" })}; ${w} == info.sender || cosigners_.contains(&${w}) })`;
    }
    case "xcall":
      throw new Untranslatable("pas encore traduit pour cette cible : appel à un autre contrat (xcall)");
    case "icall":
      throw new Untranslatable(ctx.why.get(e) ?? `appel du sous-programme \`${e.fn}\` non déplié`);
    case "opaque":
      throw new Untranslatable(`[${e.lang}] ${e.text}`);
  }
}

function call(ctx: Ctx, e: Extract<Expr, { k: "call" }>): string {
  if (e.fn === "min" || e.fn === "max") {
    const t = typeOf(ctx, e);
    if (!t) throw new Untranslatable(`${e.fn} sur des types inconnus`);
    return `std::cmp::${e.fn}(${coerce(ctx, e.args[0], t)}, ${coerce(ctx, e.args[1], t)})`;
  }
  if (e.fn === "len") {
    const t = typeOf(ctx, e.args[0]);
    if (!t || !(isBytes(t) || t.k === "string" || t.k === "array")) throw new Untranslatable("longueur d'une valeur sans longueur");
    return `(${place(ctx, e.args[0])}.len() as u64)`;
  }
  if (e.fn === "balance") {
    if (ctx.sent) throw new Untranslatable("solde lu après un transfert dans le même appel (sur CosmWasm les transferts partent après le retour)");
    const who = e.args[0] ? coerce(ctx, e.args[0], { k: "address" }) : "env.contract.address.clone()";
    if (!e.asset || e.asset.kind === "native") return `deps.querier.query_balance(${who}.to_string(), denom_.clone())?.amount`;
    ctx.needs.add("cw20");
    return `deps.querier.query_wasm_smart::<Cw20BalanceResponse>(${coerce(ctx, e.asset.token, { k: "address" })}.to_string(), &Cw20QueryMsg::Balance { address: ${who}.to_string() })?.balance`;
  }
  if (e.fn === "decimals") {
    if (!e.asset || e.asset.kind === "native") throw new Untranslatable("décimales de la monnaie native (un contrat CosmWasm ne les connaît pas)");
    ctx.needs.add("cw20");
    return `deps.querier.query_wasm_smart::<Cw20TokenInfoResponse>(${coerce(ctx, e.asset.token, { k: "address" })}.to_string(), &Cw20QueryMsg::TokenInfo {})?.decimals`;
  }
  if (e.fn === "concat") {
    const parts = e.args.map((a) => coerce(ctx, a, { k: "string" }));
    const s = tmp(ctx, "text");
    return `{ let ${s}: String = [${parts.join(", ")}].concat(); if ${s}.len() > 1024 { return Err(${E(ctx, "TextTooLong")}); } ${s} }`;
  }
  if (e.fn === "text") {
    const n = num(typeOf(ctx, e.args[0]));
    if (!n || n.signed) throw new Untranslatable("text() attend un entier non signé");
    return `${paren(expr(ctx, e.args[0]))}.to_string()`;
  }
  throw new Untranslatable(`pas encore traduit pour cette cible : fonction ${e.fn}`);
}

const CMP = ["==", "!=", "<", "<=", ">", ">="];

/** Opération arithmétique vérifiée : hors bornes → `error` (défaut `ArithmeticOverflow`), division par zéro → `DivisionByZero`. */
function arith(ctx: Ctx, op: string, l: string, r: string, n: Num, error?: string): string {
  const f = { "+": "checked_add", "-": "checked_sub", "*": "checked_mul", "/": "checked_div", "%": "checked_rem" }[op];
  if (!f) throw new Untranslatable(`opérateur ${op}`);
  const div = op === "/" || op === "%";
  if (div && n.signed) {
    // signé : division tronquée vers zéro ; MIN / -1 déborde ; MIN % -1 vaut 0 (comme la machine de référence)
    const a = tmp(ctx, "l");
    const b = tmp(ctx, "r");
    const zero = n.big ? `${n.rs}::zero()` : `0${n.rs}`;
    const head = `let (${a}, ${b}): (${n.rs}, ${n.rs}) = (${l}, ${r}); if ${b} == ${zero} { return Err(${E(ctx, "DivisionByZero")}); }`;
    const over = E(ctx, error ?? "ArithmeticOverflow");
    if (op === "/") return `{ ${head} ${a}.checked_div(${b})${n.big ? ".ok()" : ""}.ok_or(${over})? }`;
    return `{ ${head} if ${b} == ${n.big ? `${n.rs}::from(-1i8)` : `-1${n.rs}`} { ${zero} } else { ${n.big ? `${a}.checked_rem(${b})?` : `${a} % ${b}`} } }`;
  }
  if (n.big) {
    if (error && !div) return `${paren(l)}.${f}(${r}).ok().ok_or(${E(ctx, error)})?`;
    return `${paren(l)}.${f}(${r})?`;
  }
  return `${paren(l)}.${f}(${r}).ok_or(${E(ctx, div ? "DivisionByZero" : (error ?? "ArithmeticOverflow"))})?`;
}

function bin(ctx: Ctx, e: Extract<Expr, { k: "bin" }>): string {
  if (e.op === "&&" || e.op === "||") return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
  const lt = typeOf(ctx, e.l);
  const rt = typeOf(ctx, e.r);
  const ln = num(lt);
  const rn = num(rt);
  if (e.op === "<<" || e.op === ">>" || e.op === "**") {
    if (!ln) throw new Untranslatable(`opérateur ${e.op} sur un type non numérique`);
    // exposant ou décalage : un u32, plafonné (au-delà le résultat est le même : débordement ou zéro)
    const l = paren(expr(ctx, e.l));
    let n: string;
    if (e.r.k === "lit") n = numLit(e.r.value, U32);
    else if (rn && !rn.signed) {
      const r = expr(ctx, e.r);
      if (rn.rs === "u32") n = r;
      else if (!rn.big) n = rn.bits <= 32 ? `u32::from(${r})` : `u32::try_from(${r}).unwrap_or(u32::MAX)`;
      else if (rn.rs === "Uint128") n = `u32::try_from(${paren(r)}.u128()).unwrap_or(u32::MAX)`;
      else n = `Uint128::try_from(${r}).ok().and_then(|n_| u32::try_from(n_.u128()).ok()).unwrap_or(u32::MAX)`;
    } else throw new Untranslatable(`opérateur ${e.op} : exposant ou décalage de type ${rn?.rs ?? "inconnu"}`);
    if (e.op === "**") return ln.big ? `${l}.checked_pow(${n})?` : `${l}.checked_pow(${n}).ok_or(${E(ctx, "ArithmeticOverflow")})?`;
    const zero = ln.big ? `${ln.rs}::zero()` : `0${ln.rs}`;
    if (e.op === "<<") {
      // replié à la largeur du type : ce qui sort par le haut est perdu
      if (ln.pbits === ln.bits) return `${l}.checked_shl(${n}).unwrap_or(${zero})`;
      if (!ln.big && !ln.signed) return `(${l}.checked_shl(${n}).unwrap_or(0) & ${(1n << BigInt(ln.pbits)) - 1n}${ln.rs})`;
      throw new Untranslatable(`décalage à gauche sur ${lt!.k}${ln.pbits} (largeur sans type Rust : le repli ne serait pas le même)`);
    }
    if (!ln.signed) return `${l}.checked_shr(${n}).unwrap_or(${zero})`;
    // signé : décalage arithmétique ; au-delà de la largeur il ne reste que le signe
    const x = tmp(ctx, "l");
    return `{ let ${x}: ${ln.rs} = ${l}; ${x}.checked_shr(${n}).unwrap_or(if ${x} < ${zero} { ${ln.big ? `${ln.rs}::from(-1i8)` : `-1${ln.rs}`} } else { ${zero} }) }`;
  }
  // type commun des deux côtés (mêmes règles que la machine de référence)
  let common: Type | undefined;
  if (e.l.k === "lit" && e.r.k !== "lit") common = rt ?? lt;
  else if (e.r.k === "lit" && e.l.k !== "lit") common = lt ?? rt;
  else if (ln && rn) common = ln.bits >= rn.bits ? lt : rt;
  else common = lt ?? rt;
  if (!common) throw new Untranslatable(`opération ${e.op} sur des types inconnus`);
  if (ln && rn && ln.signed !== rn.signed && e.l.k !== "lit" && e.r.k !== "lit") throw new Untranslatable(`opération ${e.op} entre un entier signé et un non signé`);
  const cn = num(common);
  if (CMP.includes(e.op)) {
    if (!cn && e.op !== "==" && e.op !== "!=") throw new Untranslatable(`comparaison ${e.op} sur un type ${common.k}`);
    return `(${coerce(ctx, e.l, common)} ${e.op} ${coerce(ctx, e.r, common)})`;
  }
  if (e.op === "&" || e.op === "|" || e.op === "^") {
    if (common.k === "bool" || (cn && !cn.big)) return `(${coerce(ctx, e.l, common)} ${e.op} ${coerce(ctx, e.r, common)})`;
    if (!cn) throw new Untranslatable(`opérateur ${e.op} sur ${common.k}`);
    // grands entiers : pas d'opérateurs bit à bit dans cosmwasm-std
    const [l, r] = [paren(coerce(ctx, e.l, common)), paren(coerce(ctx, e.r, common))];
    if (cn.bits === 128) return `${cn.rs}::new(${l}.${cn.signed ? "i128" : "u128"}() ${e.op} ${r}.${cn.signed ? "i128" : "u128"}())`;
    ctx.needs.add("bit_op");
    return `${cn.rs}::from_be_bytes(bit_op(${l}.to_be_bytes(), ${r}.to_be_bytes(), b'${e.op}'))`;
  }
  if (!cn) throw new Untranslatable(`opération ${e.op} sur un type ${common.k}`);
  return arith(ctx, e.op, coerce(ctx, e.l, common), coerce(ctx, e.r, common), cn);
}

function sameRs(a: Type, b: Type): boolean {
  try {
    return cwType(a) === cwType(b);
  } catch {
    return false;
  }
}

/**
 * Expression mise au type attendu, sans conversion explicite dans le pivot : sans perte quand
 * c'est possible, sinon vérifiée (l'appel échoue si la valeur ne tient pas).
 */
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
  const f = num(from);
  const t = num(to);
  const s = expr(ctx, e);
  if (f && t) {
    // sans perte quand le type d'arrivée contient celui de départ ; sinon vérifiée (ArithmeticOverflow)
    const over = `.ok().ok_or(${E(ctx, "ArithmeticOverflow")})?`;
    const lossless = (f.signed === t.signed && t.bits > f.bits) || (!f.signed && t.signed && t.bits > f.bits);
    if (!f.big && !t.big) return lossless ? `${t.rs}::from(${s})` : `${t.rs}::try_from(${s})${over}`;
    if (!f.big && t.big) return f.signed && !t.signed ? `${t.rs}::from(u64::try_from(${s})${over})` : `${t.rs}::from(${s})`;
    if (f.big && !t.big) {
      if (f.signed) return `${t.rs}::try_from(${f.bits === 128 ? `${paren(s)}.i128()` : `Int128::try_from(${s})?.i128()`})${over}`;
      return `${t.rs}::try_from(${f.bits === 128 ? `${paren(s)}.u128()` : `Uint128::try_from(${s})?.u128()`})${over}`;
    }
    return lossless ? `${t.rs}::from(${s})` : `${t.rs}::try_from(${s})?`;
  }
  // octets de tailles différentes : même représentation
  if (isBytes(from) && isBytes(to)) return s;
  throw new Untranslatable(`conversion ${from.k} → ${to.k}`);
}

/** Conversion explicite du pivot : repli en complément à deux, comme la machine de référence. */
function cast(ctx: Ctx, from: Type | undefined, to: Type, e: Expr): string {
  checkType(to);
  if (e.k === "lit" && num(to) && (e.type.k === "uint" || e.type.k === "int")) {
    // littéral : replié à la lecture
    const n = num(to)!;
    const mod = 1n << BigInt(to.k === "uint" || to.k === "int" ? to.bits : n.bits);
    let v = ((BigInt(e.value) % mod) + mod) % mod;
    if (n.signed && v >= mod >> 1n) v -= mod;
    return numLit(v.toString(), n);
  }
  const s = expr(ctx, e);
  if (!from) throw new Untranslatable(`conversion vers ${to.k} d'une valeur de type inconnu`);
  const f = num(from);
  const t = num(to);
  /** Mot de 256 bits (complément à deux) → type d'arrivée, replié à sa largeur pivot. */
  const fromWord = (w: string, t: Num): string => {
    if (t.pbits < 256) {
      ctx.needs.add("wrap_bits");
      w = `wrap_bits(${w}, ${t.pbits}, ${t.signed})`;
    }
    if (t.bits === 256) return `${t.rs}::from_be_bytes(${w})`;
    ctx.needs.add("low_word");
    if (t.big) return t.signed ? `Int128::new(low_word(${w}) as i128)` : `Uint128::new(low_word(${w}))`;
    return `(low_word(${w}) as ${t.rs})`;
  };
  if (f && t) {
    // une valeur qui tient déjà dans la largeur d'arrivée n'est pas repliée
    const fits = f.signed === t.signed ? t.pbits >= f.pbits : !f.signed && t.pbits > f.pbits;
    if (fits) {
      if (sameRs(from, to)) return s;
      if (!f.big && !t.big) return `(${s} as ${t.rs})`;
      if (!f.big && t.big) return `${t.rs}::from(${s})`;
      if (f.big && t.big) return `${t.rs}::from(${s})`;
    }
    const exact = t.pbits === t.bits;
    if (exact && !f.signed && !t.signed) {
      // non signé → non signé plus étroit : les bits de poids faible
      if (!f.big && !t.big) return `(${s} as ${t.rs})`;
      if (f.big && !t.big) {
        if (f.bits === 128) return `(${paren(s)}.u128() as ${t.rs})`;
        ctx.needs.add("low_u128");
        return `(low_u128(${s}) as ${t.rs})`;
      }
      if (f.big && t.big) {
        ctx.needs.add("low_u128");
        return `Uint128::new(low_u128(${s}))`;
      }
    }
    if (exact && !f.big && !t.big) return `(${s} as ${t.rs})`;
    // cas général : par le mot de 256 bits en complément à deux
    const word = f.bits === 256 ? `${paren(s)}.to_be_bytes()` : `${f.signed ? "Int256" : "Uint256"}::from(${s}).to_be_bytes()`;
    return fromWord(word, t);
  }
  // un bytes32 (une empreinte) se lit comme un entier non signé de 256 bits, puis se replie
  if (from.k === "bytes32" && t) return fromWord(`${paren(s)}.to_array::<32>()?`, t);
  if (to.k === "bytes32" && f && !f.signed) return `HexBinary::from(${f.rs === "Uint256" ? paren(s) : `Uint256::from(${s})`}.to_be_bytes())`;
  if (to.k === "bytes32" && from.k === "address") {
    // même convention que l'interpréteur de cette chaîne : le mot d'une adresse est le SHA-256 de son texte
    ctx.needs.add("sha");
    ctx.warnings.add("Adresse convertie en `bytes32` : c'est le SHA-256 du texte de l'adresse (convention de l'interpréteur pivot de cette chaîne), pas l'adresse elle-même ; la conversion inverse n'existe pas.");
    return `HexBinary::from(Sha256::digest(${paren(s)}.as_bytes()).to_vec())`;
  }
  if (sameRs(from, to)) return s;
  throw new Untranslatable(`conversion ${from.k} → ${to.k}`);
}

// ───────────────────────────── inférence de types (mêmes règles que la machine de référence)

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
      if (t && isBytes(t)) return { k: "uint", bits: 8 };
      return t?.k === "array" ? t.of : undefined;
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
      if (ln && rn) return ln.bits >= rn.bits ? l : r;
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
      if (e.fn === "decimals") return { k: "uint", bits: 8 };
      if (e.fn === "concat" || e.fn === "text") return { k: "string" };
      if (e.fn === "hash") return { k: "bytes32" };
      if (e.fn === "ots_verify") return { k: "bool" };
      const a = typeOf(ctx, e.args[0]);
      const b = typeOf(ctx, e.args[1]);
      if (e.args[0].k === "lit") return b ?? a;
      if (e.args[1].k === "lit") return a ?? b;
      const an = num(a);
      const bn = num(b);
      if (an && bn) return an.bits >= bn.bits ? a : b;
      return a ?? b;
    }
    case "struct":
      return { k: "named", name: e.name };
    case "xcall":
      return e.returns;
    case "icall":
      return (m.functions ?? []).find((x) => x.name === e.fn)?.returns;
    case "opaque":
      return undefined;
  }
}
