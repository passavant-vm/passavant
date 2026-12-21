// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Vérification structurelle d'un module pivot : toutes les références (types, état,
// clés, events, erreurs, variables) doivent être résolues. Un lecteur qui produit un
// pivot invalide a un bug ; un générateur peut supposer un pivot valide.
import { PIVOT_VERSION, stmtExprs, walkExpr, type Expr, type PivotModule, type Stmt, type Type } from "./ir.ts";

export interface Issue {
  where: string;
  message: string;
}

export function validate(m: PivotModule): Issue[] {
  const issues: Issue[] = [];
  const err = (where: string, message: string) => issues.push({ where, message });
  if (m.pivot !== PIVOT_VERSION) err("module", `version pivot ${m.pivot} ≠ ${PIVOT_VERSION}`);
  if (!/^[a-z_][a-z0-9_]*$/.test(m.name)) err("module", `nom « ${m.name} » : attendu en snake_case`);

  const types = new Map(m.types.map((t) => [t.name, t]));
  const state = new Map(m.state.map((s) => [s.name, s]));
  const keyFns = new Map(m.keyFns.map((k) => [k.name, k]));
  const events = new Map(m.events.map((e) => [e.name, e]));
  const errors = new Set(m.errors.map((e) => e.name));
  const consts = new Set(m.consts.map((c) => c.name));

  const dup = (kind: string, names: string[]) => {
    const seen = new Set<string>();
    for (const n of names) {
      if (seen.has(n)) err(kind, `doublon « ${n} »`);
      seen.add(n);
    }
  };
  dup("types", m.types.map((t) => t.name));
  dup("state", m.state.map((s) => s.name));
  dup("keyFns", m.keyFns.map((k) => k.name));
  dup("events", m.events.map((e) => e.name));
  dup("errors", m.errors.map((e) => e.name));
  dup("entrypoints", m.entrypoints.map((e) => e.name));

  const checkType = (where: string, t: Type) => {
    if (t.k === "named" && !types.has(t.name)) err(where, `type inconnu « ${t.name} »`);
    if (t.k === "array") checkType(where, t.of);
    if (t.k === "fbytes" && (t.len < 1 || t.len > 31)) err(where, `bytes${t.len} invalide (1..31, sinon bytes32)`);
    if ((t.k === "uint" || t.k === "int") && (t.bits < 8 || t.bits > 256 || t.bits % 8)) err(where, `largeur ${t.bits} invalide`);
  };
  for (const t of m.types) {
    if (t.kind === "struct") for (const f of t.fields ?? []) checkType(`type ${t.name}.${f.name}`, f.type);
    if (t.kind === "enum" && !(t.variants ?? []).length) err(`type ${t.name}`, "enum sans variante");
  }
  for (const s of m.state) {
    checkType(`state ${s.name}`, s.value);
    if (s.layout === "map" && !s.key) err(`state ${s.name}`, "map sans type de clé");
    if (s.layout === "records" && (s.value.k !== "named" || types.get(s.value.name)?.kind !== "struct")) err(`state ${s.name}`, "records : la valeur doit être un struct déclaré");
  }
  for (const e of m.events) for (const f of e.fields) checkType(`event ${e.name}`, f.type);
  for (const k of m.keyFns) {
    for (const p of k.params) checkType(`keyFn ${k.name}`, p.type);
    for (const part of k.parts) if (part.k === "param" && !k.params.some((p) => p.name === part.name)) err(`keyFn ${k.name}`, `paramètre inconnu « ${part.name} »`);
  }

  // sous-programmes : mêmes règles que les points d'entrée ; un sous-programme n'appelle que ceux déclarés avant lui
  const fns = m.functions ?? [];
  dup("functions", fns.map((f) => f.name));
  const callable = new Map<string, number>();
  const units = [...fns.map((f) => ({ ...f, where: `function ${f.name}`, fn: true })), ...m.entrypoints.map((e) => ({ ...e, where: `entrypoint ${e.name}`, fn: false }))];
  for (const ep of units) {
    const where = ep.where;
    if (ep.returns) checkType(where, ep.returns);
    const checkCall = (fn: string, n: number) => {
      if (!callable.has(fn)) err(where, fns.some((f) => f.name === fn) ? `sous-programme « ${fn} » appelé avant sa déclaration` : `sous-programme inconnu « ${fn} »`);
      else if (callable.get(fn) !== n) err(where, `${fn} : ${n} argument(s) au lieu de ${callable.get(fn)}`);
    };
    for (const p of ep.params) checkType(where, p.type);
    const scope = new Set(ep.params.map((p) => p.name));
    const checkExpr = (e: Expr) =>
      walkExpr(e, (x) => {
        switch (x.k) {
          case "var":
            if (!scope.has(x.name)) err(where, `variable inconnue « ${x.name} »`);
            break;
          case "const":
            if (!consts.has(x.name)) err(where, `constante inconnue « ${x.name} »`);
            break;
          case "record":
          case "exists": {
            const s = state.get(x.state);
            if (!s) err(where, `état inconnu « ${x.state} »`);
            else if (s.layout !== "records") err(where, `« ${x.state} » n'est pas un état records`);
            break;
          }
          case "mapGet":
            if (state.get(x.state)?.layout !== "map") err(where, `« ${x.state} » n'est pas une map`);
            break;
          case "stateVal":
            if (state.get(x.state)?.layout !== "value") err(where, `« ${x.state} » n'est pas une valeur d'état`);
            break;
          case "key": {
            const k = keyFns.get(x.fn);
            if (!k) err(where, `dérivation de clé inconnue « ${x.fn} »`);
            else if (k.params.length !== x.args.length) err(where, `clé ${x.fn} : ${x.args.length} argument(s) au lieu de ${k.params.length}`);
            break;
          }
          case "struct":
            if (!types.has(x.name)) err(where, `struct inconnu « ${x.name} »`);
            break;
          case "cast":
            checkType(where, x.to);
            break;
          case "icall":
            checkCall(x.fn, x.args.length);
            break;
        }
      });
    const checkStmts = (body: Stmt[]) => {
      for (const s of body) {
        for (const e of stmtExprs(s)) checkExpr(e);
        switch (s.k) {
          case "let":
            scope.add(s.name);
            if (s.type) checkType(where, s.type);
            break;
          case "require":
          case "revert":
            if (!errors.has(s.error)) err(where, `erreur inconnue « ${s.error} »`);
            break;
          case "emit": {
            const ev = events.get(s.event);
            if (!ev) err(where, `event inconnu « ${s.event} »`);
            else if (ev.fields.length !== s.args.length) err(where, `emit ${s.event} : ${s.args.length} argument(s) au lieu de ${ev.fields.length}`);
            break;
          }
          case "create":
            if (s.error && !errors.has(s.error)) err(where, `erreur inconnue « ${s.error} »`);
          // fallthrough
          case "delete":
            if (state.get(s.state)?.layout !== "records") err(where, `« ${s.state} » n'est pas un état records`);
            break;
          case "assign":
            if (s.checked?.error && !errors.has(s.checked.error)) err(where, `erreur inconnue « ${s.checked.error} »`);
            break;
          case "if":
            checkStmts(s.then);
            if (s.else) checkStmts(s.else);
            break;
          case "while":
            checkStmts(s.body);
            break;
          case "icall":
            checkCall(s.fn, s.args.length);
            break;
        }
      }
    };
    checkStmts(ep.body);
    if (ep.fn) callable.set(ep.name, ep.params.length);
  }
  return issues;
}
