// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Format pivot (« Pivot IR ») : description neutre d'un smart contract, indépendante
// de la chaîne. Chaque chaîne a un LECTEUR (source → pivot) et un GÉNÉRATEUR
// (pivot → source) : N lecteurs + N générateurs couvrent les N×(N-1) directions.
//
// Principes :
// - Tout est sérialisable en JSON (pas de Map, pas de fonctions) : le pivot peut
//   être écrit sur disque, envoyé à un serveur, relu par un autre outil.
// - Ce qu'un lecteur ne sait pas structurer devient `opaque` (texte source + langue) :
//   le générateur en fait un TODO bloquant (`NotPorted`) ou le confie à l'IA. Rien
//   n'est deviné en silence.
// - Les notions propres à une chaîne (PDA, rent, URef, Hooks…) sont traduites par
//   le LECTEUR en notions neutres (enregistrements à clé dérivée, existence,
//   fermeture…). Les écarts de modèle vont dans `notes` / `warnings`.

export const PIVOT_VERSION = "0.1";

export type Chain = "solana" | "casper" | "xrpl" | "evm" | "cardano" | "cosmos" | "near" | "stellar" | "ton" | "stacks" | "aptos" | "sui" | "starknet" | "tezos" | "algorand" | "icp" | "polkadot" | "pivot"; // "pivot" : écrit directement dans ce format

// ───────────────────────────── types de valeurs

export type Type =
  | { k: "uint"; bits: number } // 8..256
  | { k: "int"; bits: number }
  | { k: "bool" }
  | { k: "address" } // compte / clé publique / adresse : la largeur réelle dépend de la chaîne
  | { k: "bytes32" }
  | { k: "fbytes"; len: number } // octets de taille fixe 1..31 (bytes20…) ; 32 → bytes32
  | { k: "bytes" }
  | { k: "string" }
  | { k: "array"; of: Type; len?: number }
  | { k: "named"; name: string } // struct ou enum déclaré dans `types`
  | { k: "opaque"; text: string }; // type source non traduit

export interface FieldDef {
  name: string;
  type: Type;
  doc?: string;
}

export interface TypeDef {
  kind: "struct" | "enum";
  name: string;
  fields?: FieldDef[]; // struct
  variants?: string[]; // enum (variants unitaires)
  doc?: string;
  /** Rôle particulier : `token-account` = solde de jetons détenu par le contrat pour un tiers. */
  role?: "token-account";
}

// ───────────────────────────── état persistant

/**
 * - `value` : une seule valeur (variable d'état).
 * - `map` : table clé → valeur (mapping EVM, Mapping Odra, dictionnaire Casper).
 * - `records` : table d'enregistrements identifiés par une clé `bytes32`, avec une
 *   notion d'EXISTENCE (créé / supprimé). C'est la forme neutre des comptes
 *   Solana, des objets XRPL (Escrow, Check…) et des entrées de dictionnaire.
 */
export interface StateVar {
  name: string;
  layout: "value" | "map" | "records";
  key?: Type; // map
  value: Type; // records : toujours un `named` struct
  doc?: string;
}

/**
 * Fonction de dérivation de clé (PDA Solana, clé de dictionnaire…) :
 * hash(parts…), où chaque partie est une constante (seed b"vault") ou un paramètre.
 */
export interface KeyFn {
  name: string; // ex. "vault"
  params: FieldDef[];
  parts: ({ k: "lit"; value: string } | { k: "param"; name: string })[];
  doc?: string;
}

export interface EventDef {
  name: string;
  fields: FieldDef[];
}

export interface ErrorDef {
  name: string;
  code?: number;
  message?: string;
}

export interface ConstDef {
  name: string;
  type: Type;
  value: Expr;
}

// ───────────────────────────── actifs

/**
 * - `native` : la monnaie de la chaîne (SOL, CSPR, XRP, ETH…).
 * - `fungible` : un jeton (SPL, CEP-18, IOU/MPT XRPL, ERC-20) identifié à l'exécution par `token`.
 */
export type Asset = { kind: "native" } | { kind: "fungible"; token: Expr };

export type Party = { k: "contract" } | { k: "address"; expr: Expr };

// ───────────────────────────── expressions

export type BinOp = "+" | "-" | "*" | "/" | "%" | "**" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||" | "&" | "|" | "^" | "<<" | ">>";

export type Expr =
  | { k: "lit"; type: Type; value: string } // nombres en décimal, bool "true"/"false", chaînes brutes
  | { k: "var"; name: string } // paramètre ou variable locale
  | { k: "const"; name: string }
  | { k: "caller" } // qui signe / appelle
  // cette adresse a-t-elle autorisé l'appel ? L'appelant, ou un cosignataire (plusieurs signataires
  // par appel). Dans un appel entre programmes : seulement le programme appelant.
  | { k: "signed"; who: Expr }
  | { k: "self" } // adresse du contrat
  | { k: "now" } // horodatage du bloc, en SECONDES (uint64)
  | { k: "value" } // montant natif joint à l'appel
  | { k: "record"; state: string; key: Expr } // enregistrement (lvalue/rvalue)
  | { k: "exists"; state: string; key: Expr }
  | { k: "mapGet"; state: string; key: Expr } // élément de map (lvalue/rvalue)
  | { k: "stateVal"; state: string } // variable d'état `value` (lvalue/rvalue)
  | { k: "field"; of: Expr; name: string }
  | { k: "index"; of: Expr; index: Expr }
  | { k: "key"; fn: string; args: Expr[] } // dérivation de clé
  | { k: "keyAddr"; key: Expr } // « adresse » d'un enregistrement (Pubkey d'un PDA)
  | { k: "bin"; op: BinOp; l: Expr; r: Expr }
  | { k: "un"; op: "!" | "-" | "~"; e: Expr }
  | { k: "cast"; to: Type; e: Expr }
  | { k: "cond"; c: Expr; t: Expr; f: Expr }
  | { k: "call"; fn: "min" | "max" | "len" | "balance" | "decimals" | "concat" | "text" | "hash" | "ots_verify"; args: Expr[]; asset?: Asset } // fonctions intégrées (balance/decimals : de l'actif `asset`)
  | { k: "struct"; name: string; fields: { name: string; value: Expr }[] }
  // appel d'un point d'entrée d'un AUTRE programme pivot (hébergé par le même interpréteur), désigné
  // par son adresse ; `iface` nomme l'interface attendue (liée à la compilation), `fn` le point d'entrée.
  // Sans montant joint. Un échec de l'appelé fait échouer tout l'appel.
  | { k: "xcall"; target: Expr; iface: string; fn: string; args: Expr[]; returns?: Type }
  // appel d'un sous-programme du module (voir FunctionDef) qui renvoie une valeur
  | { k: "icall"; fn: string; args: Expr[] }
  | { k: "opaque"; lang: string; text: string; reason?: string };

// ───────────────────────────── instructions

export type Stmt =
  | { k: "let"; name: string; type?: Type; init: Expr }
  | { k: "assign"; target: Expr; op?: "+" | "-" | "*" | "/"; value: Expr; checked?: { error?: string } }
  | { k: "require"; cond: Expr; error: string; doc?: string } // si !cond → revert error
  | { k: "revert"; error: string }
  | { k: "emit"; event: string; args: Expr[] } // dans l'ordre des champs de l'event
  | { k: "transfer"; asset: Asset; from: Party; to: Party; amount: Expr }
  | { k: "create"; state: string; key: Expr; init?: { name: string; value: Expr }[]; error?: string } // revert `error` si existe déjà
  | { k: "delete"; state: string; key: Expr }
  | { k: "if"; cond: Expr; then: Stmt[]; else?: Stmt[] }
  // boucle : exécutée par la machine de référence, les interpréteurs et la cible Solidity ;
  // les autres cibles de traduction bloquent le point d'entrée (voir withoutLoops)
  | { k: "while"; cond: Expr; body: Stmt[] }
  | { k: "return"; value?: Expr }
  | { k: "icall"; fn: string; args: Expr[] } // appel d'un sous-programme, valeur éventuelle ignorée
  | { k: "opaque"; lang: string; text: string; reason?: string }
  | { k: "note"; text: string }; // commentaire sans effet

/**
 * Sous-programme : du code partagé par plusieurs points d'entrée, qu'on ne peut pas appeler de
 * l'extérieur. Il voit le même appel (appelant, signataires, montant joint, état) et a ses propres
 * variables. `return` en sort. Un sous-programme n'appelle que ceux déclarés avant lui : pas de récursion.
 */
export interface FunctionDef {
  name: string;
  params: FieldDef[];
  returns?: Type;
  body: Stmt[];
  doc?: string;
}

export interface Entrypoint {
  name: string; // snake_case neutre
  doc?: string;
  params: FieldDef[];
  /** l'appel transporte un montant natif (payable) */
  payable?: boolean;
  /** lecture seule */
  view?: boolean;
  returns?: Type;
  body: Stmt[];
  /** l'appel fait sortir des actifs ou appelle d'autres contrats */
  external?: boolean;
  notes?: string[];
  /** nom d'origine (instruction Anchor, entry point Casper…) */
  origin?: string;
}

export interface PivotModule {
  pivot: typeof PIVOT_VERSION;
  name: string; // snake_case
  source: {
    chain: Chain;
    framework?: string; // "anchor", "odra", "casper-contract", "xrpl-native", "hooks", "solidity"
    programId?: string;
    files?: string[];
    license?: string;
  };
  types: TypeDef[];
  state: StateVar[];
  keyFns: KeyFn[];
  events: EventDef[];
  errors: ErrorDef[];
  consts: ConstDef[];
  entrypoints: Entrypoint[];
  /** sous-programmes appelés par les points d'entrée (`icall`) */
  functions?: FunctionDef[];
  notes: string[];
  warnings: string[];
}

// ───────────────────────────── utilitaires

export const T = {
  u: (bits: number): Type => ({ k: "uint", bits }),
  i: (bits: number): Type => ({ k: "int", bits }),
  bool: { k: "bool" } as Type,
  address: { k: "address" } as Type,
  bytes32: { k: "bytes32" } as Type,
  bytes: { k: "bytes" } as Type,
  string: { k: "string" } as Type,
  named: (name: string): Type => ({ k: "named", name }),
};

export const E = {
  lit: (value: string | number | boolean, type: Type = T.u(256)): Expr => ({ k: "lit", type, value: String(value) }),
  bool: (b: boolean): Expr => ({ k: "lit", type: T.bool, value: String(b) }),
  v: (name: string): Expr => ({ k: "var", name }),
  bin: (op: BinOp, l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r }),
  not: (e: Expr): Expr => ({ k: "un", op: "!", e }),
  field: (of: Expr, name: string): Expr => ({ k: "field", of, name }),
};

/** Parcourt toutes les instructions (y compris imbriquées). */
export function walkStmts(body: Stmt[], f: (s: Stmt) => void): void {
  for (const s of body) {
    f(s);
    if (s.k === "if") {
      walkStmts(s.then, f);
      if (s.else) walkStmts(s.else, f);
    } else if (s.k === "while") walkStmts(s.body, f);
  }
}

/** Parcourt toutes les expressions d'une instruction. */
export function walkExpr(e: Expr, f: (e: Expr) => void): void {
  f(e);
  switch (e.k) {
    case "record":
    case "exists":
    case "mapGet":
      walkExpr(e.key, f);
      break;
    case "field":
      walkExpr(e.of, f);
      break;
    case "index":
      walkExpr(e.of, f);
      walkExpr(e.index, f);
      break;
    case "key":
    case "call":
      e.args.forEach((a) => walkExpr(a, f));
      break;
    case "keyAddr":
      walkExpr(e.key, f);
      break;
    case "signed":
      walkExpr(e.who, f);
      break;
    case "icall":
      e.args.forEach((a) => walkExpr(a, f));
      break;
    case "bin":
      walkExpr(e.l, f);
      walkExpr(e.r, f);
      break;
    case "un":
    case "cast":
      walkExpr(e.e, f);
      break;
    case "cond":
      walkExpr(e.c, f);
      walkExpr(e.t, f);
      walkExpr(e.f, f);
      break;
    case "struct":
      e.fields.forEach((x) => walkExpr(x.value, f));
      break;
    case "xcall":
      walkExpr(e.target, f);
      e.args.forEach((a) => walkExpr(a, f));
      break;
  }
}

export function stmtExprs(s: Stmt): Expr[] {
  switch (s.k) {
    case "let":
      return [s.init];
    case "assign":
      return [s.target, s.value];
    case "require":
      return [s.cond];
    case "emit":
    case "icall":
      return s.args;
    case "transfer":
      return [s.amount, ...(s.asset.kind === "fungible" ? [s.asset.token] : []), ...[s.from, s.to].flatMap((p) => (p.k === "address" ? [p.expr] : []))];
    case "create":
      return [s.key, ...(s.init ?? []).map((x) => x.value)];
    case "delete":
      return [s.key];
    case "if":
    case "while":
      return [s.cond];
    case "return":
      return s.value ? [s.value] : [];
    default:
      return [];
  }
}

/** Nombre d'éléments non traduits (opaques) d'un point d'entrée. */
export function countOpaque(ep: Entrypoint): number {
  let n = 0;
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") n++;
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "opaque" && n++);
  });
  return n;
}

/** Le point d'entrée contient-il une boucle ? */
export function hasLoop(ep: Entrypoint): boolean {
  let found = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "while") found = true;
  });
  return found;
}

/** Le point d'entrée appelle-t-il un autre programme ? */
export function hasXcall(ep: Entrypoint): boolean {
  let found = false;
  walkStmts(ep.body, (s) => {
    // « a signé » (cosignataires) : propre aux interpréteurs, aucune cible de traduction ne l'écrit encore
    if (s.k === "icall") found = true; // sous-programmes : propres aux interpréteurs, eux aussi
    for (const e of stmtExprs(s)) walkExpr(e, (x) => (x.k === "xcall" || x.k === "signed" || x.k === "icall" || (x.k === "call" && (x.fn === "hash" || x.fn === "ots_verify"))) && (found = true));
  });
  return found;
}

/** Bloque les points d'entrée qui appellent un autre programme (cibles qui ne savent pas l'écrire). */
export function withoutXcalls(m: PivotModule): PivotModule {
  if (!m.entrypoints.some(hasXcall)) return m;
  return { ...m, entrypoints: m.entrypoints.map((ep) => (hasXcall(ep) ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: "xcall", reason: "appel à un autre programme ou cosignataires : pas encore traduit pour cette cible" }] } : ep)) };
}

/**
 * Pour les cibles de traduction qui ne savent pas écrire une boucle : le corps d'un point
 * d'entrée qui en contient devient un élément opaque, donc le point d'entrée est bloqué.
 */
export function withoutLoops(m: PivotModule): PivotModule {
  if (!m.entrypoints.some((ep) => hasLoop(ep) || hasXcall(ep))) return m;
  const why = (ep: Entrypoint) => (hasXcall(ep) ? { text: "xcall", reason: "appel à un autre programme ou cosignataires : pas encore traduit pour cette cible" } : { text: "while", reason: "boucle : pas encore traduite pour cette cible" });
  return { ...m, entrypoints: m.entrypoints.map((ep) => (hasLoop(ep) || hasXcall(ep) ? { ...ep, body: [{ k: "opaque", lang: "pivot", ...why(ep) }] } : ep)) };
}
