// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Déplie les sous-programmes d'un module (FunctionDef, appelés par `icall`) dans le corps des
// points d'entrée, pour les cibles de traduction qui n'ont pas de fonctions (un Hook Xahau
// n'exporte que `hook`). Le résultat ne contient plus d'`icall`, sauf ceux qu'on ne sait pas
// déplier — ils restent en place et la cible les signale.
//
// Dépliables : un sous-programme sans `return`, ou dont le seul `return` est sa dernière
// instruction. Un argument de type liste doit être une variable (elle est reprise telle quelle).
import { walkStmts, type Expr, type FunctionDef, type PivotModule, type Stmt } from "./ir.ts";

type Node = Record<string, unknown>;

/** Copie une expression (ou tout sous-arbre sans liste d'instructions) en transformant chaque nœud. */
function mapExpr(e: Expr, f: (e: Expr) => Expr): Expr {
  const walk = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(walk);
    if (x === null || typeof x !== "object") return x;
    const out: Node = {};
    for (const [k, v] of Object.entries(x as Node)) out[k] = walk(v);
    return typeof out.k === "string" ? f(out as unknown as Expr) : out;
  };
  return walk(e) as Expr;
}

const BODIES = new Set(["body", "then", "else"]);

/** Applique `f` à chaque expression d'une instruction (sans descendre dans ses blocs). */
function mapStmtExprs(s: Stmt, f: (e: Expr) => Expr): Stmt {
  const out: Node = {};
  for (const [k, v] of Object.entries(s as unknown as Node)) {
    if (BODIES.has(k) || k === "k" || typeof v !== "object" || v === null) out[k] = v;
    else if (k === "type" || k === "asset" || k === "checked") out[k] = k === "asset" ? mapExpr(v as Expr, f) : v;
    else out[k] = mapExpr(v as Expr, f);
  }
  return out as unknown as Stmt;
}

function simple(fn: FunctionDef): boolean {
  let returns = 0;
  walkStmts(fn.body, (s) => s.k === "return" && returns++);
  const last = fn.body[fn.body.length - 1];
  return returns === 0 || (returns === 1 && last?.k === "return");
}

export function inlineFunctions(m: PivotModule): PivotModule {
  const fns = new Map((m.functions ?? []).map((f) => [f.name, f]));
  if (!fns.size) return m;
  let fresh = 0;

  /** Corps du sous-programme, variables renommées et arguments liés ; rend aussi sa valeur. */
  const expand = (fn: FunctionDef, args: Expr[], depth: number): { stmts: Stmt[]; value?: Expr } | undefined => {
    if (!simple(fn) || depth > 8 || args.length !== fn.params.length) return undefined;
    const id = fresh++;
    const names = new Map<string, string>();
    const head: Stmt[] = [];
    for (const [i, p] of fn.params.entries()) {
      if (p.type.k === "array") {
        const a = args[i];
        if (a.k !== "var") return undefined;
        names.set(p.name, a.name);
      } else {
        names.set(p.name, `${fn.name}_${id}_${p.name}`);
        head.push({ k: "let", name: names.get(p.name)!, type: p.type, init: args[i] });
      }
    }
    walkStmts(fn.body, (s) => s.k === "let" && !names.has(s.name) && names.set(s.name, `${fn.name}_${id}_${s.name}`));
    const rename = (e: Expr): Expr => (e.k === "var" && names.has(e.name) ? { ...e, name: names.get(e.name)! } : e);
    const renamed = (body: Stmt[]): Stmt[] =>
      body.map((s) => {
        let r = mapStmtExprs(s, rename);
        if (r.k === "let") r = { ...r, name: names.get(r.name) ?? r.name };
        if (r.k === "if") r = { ...r, then: renamed(r.then), ...(r.else ? { else: renamed(r.else) } : {}) };
        if (r.k === "while") r = { ...r, body: renamed(r.body) };
        return r;
      });
    const body = renamed(fn.body);
    const last = body[body.length - 1];
    const value = last?.k === "return" ? last.value : undefined;
    const inner = block(last?.k === "return" ? body.slice(0, -1) : body, depth + 1);
    return { stmts: [...head, ...inner], value };
  };

  const block = (body: Stmt[], depth: number): Stmt[] => {
    const out: Stmt[] = [];
    for (const s0 of body) {
      let s = s0;
      if (s.k === "icall") {
        const fn = fns.get(s.fn);
        const x = fn && expand(fn, s.args, depth);
        if (x) {
          out.push({ k: "note", text: `sous-programme ${s.fn}` }, ...x.stmts);
          continue;
        }
      }
      // appels qui rendent une valeur : dépliés avant l'instruction (pas dans une condition de boucle)
      if (s.k !== "while") {
        const before: Stmt[] = [];
        s = mapStmtExprs(s, (e) => {
          if (e.k !== "icall") return e;
          const fn = fns.get(e.fn);
          const x = fn?.returns && expand(fn, e.args, depth);
          if (!x || !x.value) return e;
          const name = `${e.fn}_${fresh++}_result`;
          before.push(...x.stmts, { k: "let", name, type: fn!.returns, init: x.value });
          return { k: "var", name };
        });
        out.push(...before);
      }
      if (s.k === "if") s = { ...s, then: block(s.then, depth), ...(s.else ? { else: block(s.else, depth) } : {}) };
      if (s.k === "while") s = { ...s, body: block(s.body, depth) };
      out.push(s);
    }
    return out;
  };

  return { ...m, entrypoints: m.entrypoints.map((ep) => ({ ...ep, body: block(ep.body, 0) })) };
}
