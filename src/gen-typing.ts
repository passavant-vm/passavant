// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Type statique d'une expression pivot, pour les petits générateurs (Aptos, Sui, Cairo, Tezos,
// Algorand, Internet Computer, Solana natif, Clarity).
//
// Ce sont les règles de la machine de référence (`PivotVM.typeOf`, src/vm.ts), recopiées ici parce
// qu'elles décident de la LARGEUR à laquelle un calcul déborde : `a + b` échoue
// (`ArithmeticOverflow`) hors des bornes du type rendu par `typeOfExpr`, pas hors de celles du
// type natif de la cible. Un générateur qui ne connaît pas ce type ne peut pas écrire le calcul :
// il bloque le point d'entrée.
import type { Expr, PivotModule, Type } from "./ir.ts";

export type IntType = Extract<Type, { k: "uint" | "int" }>;
/** Variables visibles (paramètres et `let`), avec leur type quand il est connu. */
export type Locals = Map<string, Type | undefined>;

export const isInt = (t: Type | undefined): t is IntType => t?.k === "uint" || t?.k === "int";

/** Bornes incluses d'un type entier. */
export function bounds(t: IntType): [bigint, bigint] {
  return t.k === "uint" ? [0n, (1n << BigInt(t.bits)) - 1n] : [-(1n << BigInt(t.bits - 1)), (1n << BigInt(t.bits - 1)) - 1n];
}

const CMP = ["==", "!=", "<", "<=", ">", ">="];
const wider = (a: Type | undefined, b: Type | undefined): Type | undefined => (isInt(a) && isInt(b) ? (a.bits >= b.bits ? a : b) : (a ?? b));

/** Type d'une expression ; `undefined` si rien ne le donne (variable inconnue, élément opaque…). */
export function typeOfExpr(m: PivotModule, locals: Locals, e: Expr): Type | undefined {
  const go = (x: Expr): Type | undefined => typeOfExpr(m, locals, x);
  switch (e.k) {
    case "lit":
      return e.type;
    case "var":
      return locals.get(e.name);
    case "const":
      return m.consts.find((c) => c.name === e.name)?.type;
    case "signed":
    case "exists":
      return { k: "bool" };
    case "icall":
      return (m.functions ?? []).find((x) => x.name === e.fn)?.returns;
    case "caller":
    case "self":
    case "keyAddr":
      return { k: "address" };
    case "now":
      return { k: "uint", bits: 64 };
    case "value":
      return { k: "uint", bits: 256 };
    case "record":
    case "stateVal":
    case "mapGet":
      return m.state.find((s) => s.name === e.state)?.value;
    case "field": {
      const t = go(e.of);
      if (t?.k !== "named") return undefined;
      return m.types.find((x) => x.name === t.name)?.fields?.find((x) => x.name === e.name)?.type;
    }
    case "index": {
      const t = go(e.of);
      if (t?.k === "array") return t.of;
      return t?.k === "bytes" || t?.k === "bytes32" || t?.k === "fbytes" ? { k: "uint", bits: 8 } : undefined;
    }
    case "key":
      return { k: "bytes32" };
    case "bin": {
      if (CMP.includes(e.op) || e.op === "&&" || e.op === "||") return { k: "bool" };
      const l = go(e.l);
      const r = go(e.r);
      if (e.op === "<<" || e.op === ">>" || e.op === "**") return l;
      if (e.l.k === "lit" && e.r.k !== "lit") return r ?? l;
      if (e.r.k === "lit" && e.l.k !== "lit") return l ?? r;
      return wider(l, r);
    }
    case "un":
      return go(e.e);
    case "cast":
      return e.to;
    case "cond":
      return go(e.t.k === "lit" ? e.f : e.t);
    case "xcall":
      return e.returns;
    case "call": {
      if (e.fn === "len") return { k: "uint", bits: 64 };
      if (e.fn === "balance") return { k: "uint", bits: 256 };
      if (e.fn === "decimals") return { k: "uint", bits: 8 };
      if (e.fn === "concat" || e.fn === "text") return { k: "string" };
      if (e.fn === "hash") return { k: "bytes32" };
      if (e.fn === "ots_verify") return { k: "bool" };
      const a = e.args[0] ? go(e.args[0]) : undefined;
      const b = e.args[1] ? go(e.args[1]) : undefined;
      if (e.args[0]?.k === "lit") return b ?? a;
      if (e.args[1]?.k === "lit") return a ?? b;
      return wider(a, b);
    }
    case "struct":
      return { k: "named", name: e.name };
    case "opaque":
      return undefined;
  }
}
