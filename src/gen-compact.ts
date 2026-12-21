// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Compact (Midnight). Sous-ensemble déclaré, comme le lecteur 29-midnight-reader :
//   - état : variables `value` entières (Uint<8..64>) ou booléennes → `ledger`
//   - points d'entrée : corps réduit à let / assign (état ou variable) / require (→ assert) / return,
//     expressions lit / var / stateVal / bin / un / cast (cast ignoré : Compact est typé Uint<64>)
//   - tout le reste (maps, records, transferts, événements, boucles, xcall…) bloque le point d'entrée
//     avec sa raison. Un état non traduisible bloque tout le module.
// Compilé hors ligne par compactc 0.37.0 quand PIVOT_MIDNIGHT=1 (voir test/gen-compact.test.ts).
import type { Entrypoint, Expr, PivotModule, Stmt, Type } from "./ir.ts";

export interface CompactProject {
  files: Record<string, string>;
  contractName: string;
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function compactType(t: Type): string | undefined {
  if (t.k === "uint" && t.bits <= 64 && 64 % t.bits === 0) return `Uint<${t.bits}>`;
  if (t.k === "bool") return "Boolean";
  return undefined;
}

function renderExpr(e: Expr): string | undefined {
  switch (e.k) {
    case "lit": return e.type.k === "bool" ? e.value : e.value;
    case "var": return e.name;
    case "stateVal": return e.state;
    case "bin": {
      const l = renderExpr(e.l), r = renderExpr(e.r);
      if (l === undefined || r === undefined) return undefined;
      return `(${l} ${e.op} ${r})`;
    }
    case "un": {
      const x = renderExpr(e.e);
      return x === undefined ? undefined : `${e.op === "!" ? "!" : e.op}${x}`;
    }
    case "cast": return renderExpr(e.e); // Compact : le type est dans la signature, le cast est implicite
    default: return undefined;
  }
}

/** Ajoute une ligne ; retourne false si l'instruction n'est pas dans le sous-ensemble. */
function renderStmt(s: Stmt, lines: string[]): boolean {
  switch (s.k) {
    case "let": {
      const v = renderExpr(s.init);
      if (v === undefined) return false;
      lines.push(`    let ${s.name} = ${v};`);
      return true;
    }
    case "assign": {
      if (s.op) return false; // assignation composée non traduite ici
      const t = s.target.k === "stateVal" ? s.target.state : s.target.k === "var" ? s.target.name : undefined;
      const v = renderExpr(s.value);
      if (t === undefined || v === undefined) return false;
      lines.push(`    ${t} = ${v};`);
      return true;
    }
    case "require": {
      const c = renderExpr(s.cond);
      if (c === undefined) return false;
      lines.push(`    assert(${c}, "${s.error}");`);
      return true;
    }
    case "return": {
      if (s.value === undefined) { lines.push("    return;"); return true; }
      const v = renderExpr(s.value);
      if (v === undefined) return false;
      lines.push(`    return ${v};`);
      return true;
    }
    case "note": lines.push(`    // ${s.text}`); return true;
    default: return false;
  }
}

function renderEntrypoint(ep: Entrypoint): { code?: string; reason?: string } {
  const params = ep.params.map((p) => ({ t: compactType(p.type), n: p.name }));
  if (params.some((p) => p.t === undefined)) return { reason: `paramètre de type non traduisible en Compact (${ep.params.map((p) => p.type.k).join(", ")})` };
  const ret = ep.returns ? compactType(ep.returns) : "Void";
  if (ep.returns && ret === undefined) return { reason: "type de retour non traduisible en Compact" };
  if (ep.payable || ep.external) return { reason: "transferts et appels externes : pas de traduction Compact dans ce sous-ensemble" };
  const lines: string[] = [];
  for (const s of ep.body) if (!renderStmt(s, lines)) return { reason: `instruction non traduite en Compact : ${s.k}` };
  const sig = `export circuit ${ep.name}(${params.map((p) => `${p.n}: ${p.t}`).join(", ")}): ${ret}`;
  return { code: `  ${sig} {\n${lines.join("\n")}\n  }` };
}

export function generateCompact(m: PivotModule): CompactProject {
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const ledger: string[] = [];
  let stateBlocked: string | undefined;
  for (const v of m.state) {
    if (v.layout !== "value") { stateBlocked = `état ${v.name} en layout ${v.layout} : non traduisible en ledger Compact`; continue; }
    const t = compactType(v.value);
    if (t === undefined) { stateBlocked = `état ${v.name} de type ${v.value.k} : non traduisible en ledger Compact`; continue; }
    ledger.push(`  ledger ${v.name}: ${t};`);
  }
  const circuits: string[] = [];
  if (ledger.length) {
    const initBody = ledger
      .map((l) => {
        const name = /ledger (\w+):/.exec(l)![1]!;
        const isBool = l.includes("Boolean");
        return `    ${name} = ${isBool ? "false" : "0"};`;
      })
      .join("\n");
    const initRet = m.state.filter((v) => v.layout === "value" && compactType(v.value)).map((v) => v.name)[0];
    circuits.push(`  circuit init(): ${initRet ? compactType(m.state.find((v) => v.name === initRet)!.value)! : "Void"} {\n${initBody}\n${initRet ? `    return ${initRet};` : ""}  }`);
  }
  for (const ep of m.entrypoints) {
    if (stateBlocked) { blockedNames.push(ep.name); reasons[ep.name] = [stateBlocked]; continue; }
    const r = renderEntrypoint(ep);
    if (r.code === undefined) { blockedNames.push(ep.name); reasons[ep.name] = [r.reason ?? "non traduit"]; }
    else { translatedNames.push(ep.name); circuits.push(r.code); }
  }
  const name = cap(m.name.replace(/[^a-zA-Z0-9_]/g, "_"));
  const src = [
    `// Contrat Compact généré depuis le format pivot (${m.source.chain}). NON AUDITÉ.`,
    `// Sous-ensemble : ledger Uint<8..64>/Boolean, circuits simples (let/assign/assert/return).`,
    `module ${name} {`,
    ...ledger,
    "",
    ...circuits,
    "}",
    "",
  ].join("\n");
  const notes = [
    `# ${name} — notes de portage vers Compact (Midnight)`,
    "",
    `- Points d'entrée traduits : ${translatedNames.length ? translatedNames.join(", ") : "(aucun)"} ; bloqués : ${blockedNames.length ? blockedNames.join(", ") : "(aucun)"}.`,
    `- Compilé hors ligne par compactc 0.37.0 : \`PIVOT_MIDNIGHT=1 node --test test/gen-compact.test.ts\`.`,
    "",
  ].join("\n");
  return {
    files: { [`${m.name}.compact`]: src, [`${m.name}.compact.md`]: notes },
    contractName: name,
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
  };
}
