// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Solidity 0.8.x (toutes chaînes EVM).
//
// Sous-programmes (`icall`) → fonctions internes ; cosignataires (`signed`) → signatures jointes à
// l'appel, vérifiées par ecrecover (même principe que contracts/PivotHostBase.sol) ; appel d'un autre
// programme (`xcall`) → appel d'interface à l'adresse visée. Voir les sections du même nom plus bas.
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Asset, type Entrypoint, type Expr, type FieldDef, type FunctionDef, type Party, type PivotModule, type Stmt, type Type, type TypeDef } from "./ir.ts";

export interface SolidityOptions {
  contractName?: string;
  /** titre de provenance affiché en en-tête */
  generator?: string;
}

const RESERVED = new Set([
  "value", "address", "balance", "after", "alias", "apply", "auto", "case", "constructor", "copyof", "default", "define", "final", "immutable", "implements", "in", "inline", "let", "macro", "match", "mutable", "null", "of", "override", "partial", "promise", "reference", "relocatable", "sealed", "sizeof", "static", "supports", "switch", "typedef", "typeof", "var", "virtual", "emit", "event", "error", "revert", "storage", "memory", "calldata", "this", "super", "now", "msg", "block", "tx", "gasleft", "payable", "contract", "interface", "library", "struct", "enum", "mapping", "function", "returns", "return", "require", "assert", "new", "delete", "public", "private", "internal", "external", "view", "pure", "constant", "anonymous", "indexed", "abstract", "type", "unchecked", "try", "catch", "assembly", "using", "fallback", "receive", "modifier", "is", "bool", "string", "bytes", "int", "uint", "fixed", "ufixed", "wei", "gwei", "ether", "seconds", "minutes", "hours", "days", "weeks", "years", "true", "false", "if", "else", "for", "while", "do", "break", "continue", "import", "pragma", "solidity", "selfdestruct", "suicide", "sha3", "keccak256", "ecrecover",
]);

export function camel(s: string): string {
  const lead = s.match(/^_*/)![0];
  const rest = s.slice(lead.length);
  if (/^[A-Z0-9_]+$/.test(rest) && /[A-Z]/.test(rest)) return s; // CONSTANTE
  const c = lead + rest.replace(/_+([a-zA-Z0-9])/g, (_, ch: string) => ch.toUpperCase());
  return c;
}
export function pascal(s: string): string {
  const c = camel(s).replace(/^_+/, "");
  return c.charAt(0).toUpperCase() + c.slice(1);
}
function ident(s: string): string {
  const c = camel(s);
  return RESERVED.has(c) ? `${c}_` : c;
}

export function solType(t: Type): string {
  switch (t.k) {
    case "uint":
      return `uint${t.bits}`;
    case "int":
      return `int${t.bits}`;
    case "bool":
      return "bool";
    case "address":
      return "address";
    case "bytes32":
      return "bytes32";
    case "fbytes":
      return `bytes${t.len}`;
    case "bytes":
      return "bytes";
    case "string":
      return "string";
    case "array":
      return `${solType(t.of)}[${t.len ?? ""}]`;
    case "named":
      return pascal(t.name);
    case "opaque":
      return "bytes";
  }
}

function isDynamic(t: Type, m: PivotModule): boolean {
  if (t.k === "bytes" || t.k === "string" || t.k === "array" || t.k === "opaque") return true;
  if (t.k === "named") return m.types.find((x) => x.name === t.name)?.kind === "struct";
  return false;
}

class Untranslatable extends Error {}

interface Ctx {
  m: PivotModule;
  ep: Entrypoint;
  scope: Map<string, Type | undefined>;
  /** pointeurs storage déjà déclarés : "state|keyVar" → nom local */
  ptrs: Map<string, string>;
  usedErrors: Set<string>;
  needs: Set<"erc20" | "erc20meta" | "native" | "toAddr" | "decimal" | "NotPorted" | "AlreadyExists" | "IncorrectNativeAmount" | "NativeTransferFailed" | "cosign" | "UnknownProgram" | "UnknownEntry" | "CallTooDeep" | "toUint" | "toInt" | "RecordMissing" | "cmpMixed">;
  external: boolean;
  /** variables dont la déclaration n'a pas pu être traduite */
  failed: Set<string>;
  /** éléments non traduits découverts à la génération */
  genTodo: number;
  /** première raison d'un refus (pour le dire aux points d'entrée qui appellent ce sous-programme) */
  firstTodo?: string;
  /** sous-programmes déjà écrits (un sous-programme n'appelle que ceux déclarés avant lui) */
  fns: Map<string, FnInfo>;
  /** appels à d'autres contrats rencontrés : interfaces et fonctions d'appel à écrire */
  xcalls: Map<string, Xcall>;
  /** le code écrit ne doit rien modifier (point d'entrée `view`, ou sous-programme sans effet) */
  view: boolean;
  /** le code consulte les cosignataires de l'appel */
  usesSigned: boolean;
  /** compteur des variables intermédiaires (appels sortis de leur expression) */
  tmp: { n: number };
  /** nom Solidity de chaque erreur du module (voir errorNames) */
  errs: Map<string, string>;
  /** enregistrements dont l'existence est acquise à cet endroit du code : "état|clé" (voir « Enregistrement absent ») */
  live: Set<string>;
  /** variables dont la valeur change après leur déclaration : une clé qui en dépend n'est jamais tenue pour acquise */
  unstable: Set<string>;
  /** structs des enregistrements lus ou modifiés sous vérification d'existence (fonctions `_pivotLive…` à écrire) */
  liveFns: Set<string>;
  /** sortes de clés rencontrées par état `records` : "word" (empreinte, adresse) ou "uint" */
  recKinds: Map<string, Set<"word" | "uint">>;
  /** états `records` rangés à la fois sous un entier et sous une empreinte ou une adresse : l'accès par entier est refusé */
  mixedKeys: Set<string>;
}

/** Ce qu'on sait d'un sous-programme déjà écrit. */
interface FnInfo {
  def: FunctionDef;
  /** nom de la fonction Solidity */
  sol: string;
  /** modifie l'état, émet, transfère ou appelle un autre contrat (sinon : fonction `view`) */
  mutates: boolean;
  /** consulte les cosignataires : reçoit leur liste en dernier argument */
  signed: boolean;
  /** fait sortir des actifs (le point d'entrée appelant prend la garde de réentrance) */
  external: boolean;
  /** raison pour laquelle il n'est pas traduit : tout point d'entrée qui l'appelle est bloqué */
  blocked?: string;
}

/** Une fonction d'un autre contrat, appelée par interface. */
interface Xcall {
  iface: string;
  fn: string;
  args: Type[];
  returns?: Type;
  view: boolean;
  /** nom de la fonction interne d'appel */
  wrapper: string;
}

/** Nom de la liste des cosignataires vérifiés, dans un point d'entrée et dans les sous-programmes qui la reçoivent. */
const COSIGNERS = "pivotCosigners_";

export function generateSolidity(m: PivotModule, opts: SolidityOptions = {}): string {
  // Première passe : on relève sous quelles sortes de clés chaque état `records` est adressé. La machine de
  // référence distingue l'entier 5 de l'empreinte 0x…05 ; un `mapping(bytes32 => …)` les confondrait. Un état
  // adressé des deux façons est donc réécrit en refusant l'accès par entier (seconde passe).
  const recKinds: Ctx["recKinds"] = new Map();
  const first = generateOnce(m, opts, recKinds, new Set());
  const mixed = new Set([...recKinds].filter(([, kinds]) => kinds.size > 1).map(([state]) => state));
  return mixed.size ? generateOnce(m, opts, new Map(), mixed) : first;
}

function generateOnce(m0: PivotModule, opts: SolidityOptions, recKinds: Ctx["recKinds"], mixedKeys: Set<string>): string {
  // une variable redéclarée (Move : `let x = 1; let x = x + 10;`) reçoit un nom à elle : Solidity refuse deux déclarations dans un bloc
  const m: PivotModule = { ...m0, entrypoints: m0.entrypoints.map((ep) => ({ ...ep, body: renameRedeclared(ep.params, ep.body).body })), ...(m0.functions ? { functions: m0.functions.map((f) => ({ ...f, body: renameRedeclared(f.params, f.body).body })) } : {}) };
  const name = opts.contractName ?? `${pascal(m.name)}Contract`;
  const needs: Ctx["needs"] = new Set();
  const usedErrors = new Set<string>();
  const fns: string[] = [];
  const known = new Map<string, FnInfo>();
  const xcalls = new Map<string, Xcall>();
  const errs = errorNames(m, opts);
  const liveFns = new Set<string>();
  const errName = (n: string): string => errs.get(n) ?? n;
  const mk = (ep: Entrypoint, view: boolean): Ctx => ({ m, ep, scope: new Map(ep.params.map((p) => [p.name, p.type])), ptrs: new Map(), usedErrors, needs, external: false, failed: new Set(), genTodo: 0, fns: known, xcalls, view, usesSigned: false, tmp: { n: 0 }, errs, live: new Set(), unstable: unstableVars(ep), liveFns, recKinds, mixedKeys });
  // sous-programmes d'abord, dans l'ordre : chacun ne connaît que ceux déclarés avant lui (pas de récursion)
  const subs: string[] = [];
  for (const f of m.functions ?? []) subs.push(subFn(mk, f, known));
  let anyExternal = false;
  for (const ep of m.entrypoints) {
    const ctx = mk(ep, !!ep.view);
    fns.push(fn(ctx));
    if (ctx.external) anyExternal = true;
  }
  const out: string[] = [];
  out.push(`// SPDX-License-Identifier: ${spdx(m.source.license)}`);
  out.push(`pragma solidity ^0.8.24;`, "");
  if (needs.has("erc20")) {
    out.push(`import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";`);
    out.push(`import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";`);
  }
  if (needs.has("erc20meta")) out.push(`import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";`);
  if (anyExternal) out.push(`import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";`);
  out.push("");
  out.push(...xcallInterfaces(m, xcalls));
  out.push(`/// @title ${name}`);
  out.push(`/// @notice Porté depuis ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""} \`${m.name}\`${m.source.programId ? ` (${m.source.programId})` : ""} via le format pivot.`);
  out.push(`/// @dev ${opts.generator ?? "Généré par pivot-ir (gen-solidity)"}. Lire le rapport de portage avant tout déploiement.`);
  out.push(`contract ${name}${anyExternal ? " is ReentrancyGuard" : ""} {`);
  const b: string[] = [];
  if (needs.has("erc20")) b.push("using SafeERC20 for IERC20;", "");

  if (m.consts.length) {
    b.push("// ───── Constantes");
    for (const c of m.consts) {
      try {
        b.push(`${solType(c.type)} public constant ${c.name} = ${expr(blankCtx(m), c.value)};`);
      } catch {
        b.push(`// TODO(port): constante ${c.name} non traduite`);
      }
    }
    b.push("");
  }

  const recordTypes = new Set(m.state.filter((s) => s.layout === "records").map((s) => (s.value as { name: string }).name));
  if (m.types.length) {
    b.push("// ───── Types");
    for (const t of m.types) b.push(...typeDef(t, recordTypes.has(t.name)), "");
  }
  if (m.state.length) {
    b.push("// ───── État");
    for (const s of m.state) {
      if (s.doc) b.push(`/// ${s.doc.replace(/@/g, "(at)")}`);
      if (s.layout === "value") b.push(`${solType(s.value)} internal ${stateVar(s.name)};`);
      else if (s.layout === "map") b.push(`mapping(${solType(s.key!)} => ${solType(s.value)}) internal ${stateVar(s.name)};`);
      else b.push(`mapping(bytes32 => ${solType(s.value)}) internal ${stateVar(s.name)};`);
    }
    b.push("");
  }
  if (m.events.length) {
    b.push("// ───── Events");
    for (const e of m.events) b.push(`event ${pascal(e.name)}(${e.fields.map((f) => `${solType(f.type)} ${ident(f.name)}`).join(", ")});`);
    b.push("");
  }
  b.push("// ───── Erreurs");
  for (const e of m.errors) {
    if (e.message || e.code !== undefined) b.push(`/// @notice ${e.message ?? ""}${e.code !== undefined ? ` (code d'origine ${e.code})` : ""}`);
    // le nom est déjà celui d'une autre déclaration du contrat (un point d'entrée, un type…) : c'est l'erreur qui change de nom
    if (errName(e.name) !== e.name) b.push(`/// @dev Erreur \`${e.name}\` du programme d'origine, nommée \`${errName(e.name)}\` : \`${e.name}\` est déjà un autre nom de ce contrat (ou un mot réservé).`);
    b.push(`error ${errName(e.name)}();`);
  }
  if (needs.has("AlreadyExists") && !m.errors.some((e) => e.name === "AlreadyExists")) b.push("error AlreadyExists();");
  if (needs.has("RecordMissing") && !m.errors.some((e) => e.name === "RecordMissing")) b.push("/// @notice Enregistrement absent, lu ou modifié.", "error RecordMissing();");
  if (needs.has("IncorrectNativeAmount") && !m.errors.some((e) => e.name === "IncorrectNativeAmount")) b.push("error IncorrectNativeAmount();");
  if (needs.has("NativeTransferFailed") && !m.errors.some((e) => e.name === "NativeTransferFailed")) b.push("error NativeTransferFailed();");
  for (const e of ["UnknownProgram", "UnknownEntry", "CallTooDeep"] as const) if (needs.has(e) && !m.errors.some((x) => x.name === e)) b.push(`error ${e}();`);
  b.push("error NotPorted(string entrypoint);", "");
  if (needs.has("cosign")) b.push(...COSIGN_SUPPORT.map((l) => l.replace(/\bBadSignature\b/g, m.errors.some((x) => x.name === "BadSignature") ? "BadCosignature" : "BadSignature")), "");
  if (xcalls.size) b.push("// ───── Appels à d'autres contrats", ...xcallSupport(xcalls), ...[...xcalls.values()].flatMap((x) => xcallWrapper(m, x)), "");
  if (subs.length) b.push("// ───── Sous-programmes", subs.join("\n\n"), "");

  if (needs.has("decimal")) {
    b.push("// ───── Écriture décimale d'un entier");
    b.push("function _decimal(uint256 v) internal pure returns (string memory) {", "    if (v == 0) return \"0\";", "    uint256 n;", "    for (uint256 x = v; x != 0; x /= 10) n++;", "    bytes memory out = new bytes(n);", "    for (; v != 0; v /= 10) out[--n] = bytes1(uint8(48 + (v % 10)));", "    return string(out);", "}", "");
  }
  if (m.keyFns.length || needs.has("toAddr")) {
    b.push("// ───── Dérivation des clés");
    b.push("function _toAddr(bytes32 key) internal pure returns (address) {", "    return address(uint160(uint256(key)));", "}");
    for (const k of m.keyFns) {
      if (k.doc) b.push(`/// ${k.doc.replace(/@/g, "(at)")}`);
      const ps = k.params.map((p) => `${solType(p.type)}${isDynamic(p.type, m) ? " memory" : ""} ${ident(p.name)}`).join(", ");
      const enc = k.parts.map((p) => (p.k === "lit" ? `bytes32(${JSON.stringify(p.value)})` : ident(p.name))).join(", ");
      b.push(`function derive${pascal(k.name)}Key(${ps}) public pure returns (bytes32) {`, `    return keccak256(abi.encode(${enc}));`, "}");
    }
    b.push("");
  }
  if (needs.has("toUint") || needs.has("toInt")) b.push(...CHECKED_CONVERSIONS(needs.has("toUint"), needs.has("toInt")), "");
  if (needs.has("cmpMixed")) b.push(...CMP_MIXED, "");
  if (liveFns.size) {
    b.push("// ───── Enregistrement absent", "/// Lire ou modifier un enregistrement qui n'existe pas arrête l'appel (`RecordMissing`), comme sur la machine de référence.");
    for (const t of liveFns) b.push(`function _pivotLive${pascal(t)}(${pascal(t)} storage r) private view returns (${pascal(t)} storage) {`, `    if (!r._exists) revert ${errName("RecordMissing")}();`, "    return r;", "}");
    b.push("");
  }
  const reads = m.state.filter((s) => s.layout !== "value" || true);
  if (reads.length) {
    b.push("// ───── Lecture");
    const getters = stateGetters(m);
    for (const s of reads) {
      const t = solType(s.value);
      const loc = isDynamic(s.value, m) ? `${t} memory` : t;
      const g = getters.get(s.name)!;
      // le nom ordinaire est pris par un point d'entrée du programme d'origine : c'est la lecture ajoutée qui change de nom
      if (g !== `get${pascal(s.name)}`) b.push(`/// @dev Lecture de l'état \`${s.name}\`, nommée \`${g}\` : \`get${pascal(s.name)}\` est déjà une fonction de ce contrat (point d'entrée du programme d'origine).`);
      if (s.layout === "records") b.push(`function ${g}(bytes32 key) external view returns (${loc}) {`, `    return ${stateVar(s.name)}[key];`, "}");
      else if (s.layout === "map") b.push(`function ${g}(${solType(s.key!)} key) external view returns (${loc}) {`, `    return ${stateVar(s.name)}[key];`, "}");
      else b.push(`function ${g}() external view returns (${loc}) {`, `    return ${stateVar(s.name)};`, "}");
    }
    b.push("");
  }
  b.push("// ───── Points d'entrée");
  b.push(fns.join("\n\n"));
  out.push(...b.map((l) => (l ? l.split("\n").map((x) => (x ? "    " + x : x)).join("\n") : l)));
  out.push("}", "");
  return out.join("\n");
}

/**
 * Nom de la fonction de lecture ajoutée pour chaque variable d'état : `get<Nom>`. Si ce nom est déjà
 * celui d'une autre fonction du contrat (un point d'entrée `get_<nom>` du programme d'origine, une
 * dérivation de clé, une constante), le point d'entrée garde le sien — c'est lui que les appelants
 * connaissent — et la lecture devient `get<Nom>State` (suivi de `_` tant que le nom est pris).
 */
export function stateGetters(m: PivotModule): Map<string, string> {
  const taken = new Set<string>([...m.entrypoints.map((e) => ident(e.name)), ...m.keyFns.map((k) => `derive${pascal(k.name)}Key`), ...m.consts.map((c) => c.name), "pivotCosignDigest", "pivotCosignUsed"]);
  const out = new Map<string, string>();
  for (const s of m.state) {
    const base = `get${pascal(s.name)}`;
    let g = base;
    if (taken.has(g)) g = `${base}State`;
    while (taken.has(g)) g += "_";
    taken.add(g);
    out.set(s.name, g);
  }
  return out;
}

/**
 * Nom Solidity de chaque erreur du module. Une erreur garde son nom, sauf s'il est déjà celui d'une autre
 * déclaration du contrat — un point d'entrée (Vyper : `assert not self.closed, "closed"` à côté de la
 * variable publique `closed`), une lecture ajoutée, une dérivation de clé, une constante, un type, un
 * événement, une interface appelée, un nom propre à ce générateur — ou un mot réservé de Solidity : solc
 * refuserait la seconde déclaration. C'est alors l'erreur qui change de nom (le point d'entrée garde le
 * sien, c'est lui que les appelants connaissent) : `<nom>Error`, suivi de `_` tant que le nom est pris.
 * L'ordre des erreurs du module fixe le résultat. Qui décode une erreur du contrat produit retrouve le nom
 * du pivot en lisant cette table à l'envers.
 */
/** Noms réservés de ce générateur qu'une erreur peut tout de même porter : solc l'accepte, et le code produit ne s'en sert pas. */
const SHADOWABLE = new Set(["value", "balance", "assert"]);

export function errorNames(m: PivotModule, opts: SolidityOptions = {}): Map<string, string> {
  const taken = new Set<string>([
    opts.contractName ?? `${pascal(m.name)}Contract`,
    ...m.entrypoints.map((e) => ident(e.name)),
    ...stateGetters(m).values(),
    ...m.keyFns.map((k) => `derive${pascal(k.name)}Key`),
    ...m.consts.map((c) => c.name),
    ...m.types.map((t) => pascal(t.name)),
    ...m.events.map((e) => pascal(e.name)),
    ...m.state.map((x) => stateVar(x.name)),
    ...(m.functions ?? []).map((f) => `_fn${pascal(f.name)}`),
    ...["NotPorted", "BadCosignature", "PIVOT_COSIGN_MARK", "PIVOT_DEPTH_MARK", "pivotCosignDigest", "pivotCosignUsed", "IERC20", "SafeERC20", "IERC20Metadata", "ReentrancyGuard"],
  ]);
  const scan = (body: Stmt[]) => walkStmts(body, (s) => stmtExprs(s).forEach((e) => walkExpr(e, (x) => x.k === "xcall" && (taken.add(pascal(x.iface)), taken.add(`${pascal(x.iface)}View`)))));
  for (const e of m.entrypoints) scan(e.body);
  for (const f of m.functions ?? []) scan(f.body);
  const declared = new Set(m.errors.map((e) => e.name));
  const out = new Map<string, string>();
  for (const e of m.errors) {
    if (out.has(e.name)) continue;
    let n = e.name;
    if (taken.has(n) || (RESERVED.has(n) && !SHADOWABLE.has(n))) {
      n = `${e.name}Error`;
      // ni un nom pris, ni le nom d'une autre erreur du module
      while (taken.has(n) || (declared.has(n) && n !== e.name)) n += "_";
    }
    taken.add(n);
    out.set(e.name, n);
  }
  return out;
}

/**
 * Variables locales redéclarées. Dans le pivot (comme en Move ou en Rust), `let x` peut redéclarer un `x`
 * déjà visible — un paramètre, une variable du même bloc ou d'un bloc englobant ; la nouvelle variable cache
 * l'ancienne jusqu'à la fin de son bloc, et sa valeur initiale lit encore l'ancienne. Solidity refuse deux
 * déclarations du même nom dans un bloc : chaque redéclaration reçoit donc un nom à elle, `<nom>_2`,
 * `<nom>_3`… (le premier que rien n'emploie dans ce corps), et les lectures qui la visent suivent. Rend le
 * corps réécrit — le même objet s'il n'y a rien à renommer — et la table des renommages, dans l'ordre du texte.
 */
export function renameRedeclared(params: FieldDef[], body: Stmt[]): { body: Stmt[]; renamed: { from: string; to: string }[] } {
  const used = new Set(params.map((p) => p.name));
  let again = false;
  {
    const seen: Set<string>[] = [new Set(used)];
    const scan = (b: Stmt[]) => {
      seen.push(new Set());
      for (const s of b) {
        if (s.k === "let") {
          if (seen.some((x) => x.has(s.name))) again = true;
          seen[seen.length - 1].add(s.name);
          used.add(s.name);
        } else if (s.k === "if") {
          scan(s.then);
          if (s.else) scan(s.else);
        } else if (s.k === "while") scan(s.body);
        for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "var" && used.add(x.name));
      }
      seen.pop();
    };
    scan(body);
  }
  if (!again) return { body, renamed: [] };
  const renamed: { from: string; to: string }[] = [];
  const usedIdents = new Set([...used].map(ident));
  const scopes: Map<string, string>[] = [new Map(params.map((p) => [p.name, p.name]))];
  const lookup = (name: string): string | undefined => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      const hit = scopes[i].get(name);
      if (hit !== undefined) return hit;
    }
    return undefined;
  };
  const ex = (e: Expr): Expr => {
    if (e.k === "var") {
      const to = lookup(e.name);
      return to !== undefined && to !== e.name ? { ...e, name: to } : e;
    }
    const k = kids(e).list;
    return k.length ? withKids(e, k.map(ex)) : e;
  };
  const side = (p: Party): Party => (p.k === "address" ? { ...p, expr: ex(p.expr) } : p);
  const block = (b: Stmt[]): Stmt[] => {
    scopes.push(new Map());
    const out = b.map((s): Stmt => {
      switch (s.k) {
        case "let": {
          const init = ex(s.init); // la valeur initiale lit encore l'ancienne variable
          let to = s.name;
          if (lookup(s.name) !== undefined) {
            // libre aussi une fois écrit en Solidity (`x_2` s'y écrit `x2`)
            let n = 2;
            while (used.has(`${s.name}_${n}`) || usedIdents.has(ident(`${s.name}_${n}`))) n++;
            to = `${s.name}_${n}`;
            used.add(to);
            usedIdents.add(ident(to));
            renamed.push({ from: s.name, to });
          }
          scopes[scopes.length - 1].set(s.name, to);
          return to === s.name ? { ...s, init } : ({ ...s, name: to, init, redeclares: s.name } as Stmt);
        }
        case "assign":
          return { ...s, target: ex(s.target), value: ex(s.value) };
        case "require":
          return { ...s, cond: ex(s.cond) };
        case "emit":
        case "icall":
          return { ...s, args: s.args.map(ex) };
        case "transfer":
          return { ...s, amount: ex(s.amount), asset: s.asset.kind === "fungible" ? { kind: "fungible", token: ex(s.asset.token) } : s.asset, from: side(s.from), to: side(s.to) };
        case "create":
          return { ...s, key: ex(s.key), ...(s.init ? { init: s.init.map((x) => ({ ...x, value: ex(x.value) })) } : {}) };
        case "delete":
          return { ...s, key: ex(s.key) };
        case "if": {
          const cond = ex(s.cond);
          const then = block(s.then);
          return { ...s, cond, then, ...(s.else ? { else: block(s.else) } : {}) };
        }
        case "while": {
          const cond = ex(s.cond);
          return { ...s, cond, body: block(s.body) };
        }
        case "return":
          return s.value ? { ...s, value: ex(s.value) } : s;
        default:
          return s;
      }
    });
    scopes.pop();
    return out;
  };
  return { body: block(body), renamed };
}

/** Variables locales dont la valeur change après leur déclaration (affectées, ou déclarées plusieurs fois), paramètres redéclarés compris. */
function unstableVars(ep: Entrypoint): Set<string> {
  const seen = new Set(ep.params.map((p) => p.name));
  const out = new Set<string>();
  walkStmts(ep.body, (s) => {
    if (s.k === "let") {
      if (seen.has(s.name)) out.add(s.name);
      seen.add(s.name);
    } else if (s.k === "assign") {
      let root = s.target;
      while (root.k === "field" || root.k === "index") root = root.of;
      if (root.k === "var") out.add(root.name);
    }
  });
  return out;
}

/**
 * Comparer un entier signé et un non signé de 256 bits : aucun type de Solidity ne les contient tous les
 * deux. La machine de référence compare des entiers mathématiques (-1 < 2^255) ; cette fonction aussi.
 */
const CMP_MIXED = [
  "// ───── Comparaison signé / non signé",
  "/// Compare `s` et `u` comme des entiers mathématiques : -1 si s < u, 0 si s == u, 1 si s > u.",
  "function _pivotCmp(int256 s, uint256 u) private pure returns (int256) {",
  "    if (s < 0) return -1;",
  "    if (uint256(s) < u) return -1;",
  "    return uint256(s) > u ? int256(1) : int256(0);",
  "}",
];

/**
 * Entier signé ↔ non signé là où le pivot n'a PAS écrit de conversion (montant d'un transfert, valeur
 * rangée dans une case de l'autre signe). La machine de référence ne replie pas ces valeurs : un montant
 * négatif arrête l'appel (`ArithmeticOverflow`). Ici de même : hors des bornes du type d'arrivée, l'appel
 * s'arrête par la panique d'un débordement (Panic 0x11), jamais par une réinterprétation des bits.
 * Une conversion écrite dans le programme d'origine (`cast`) garde son repli en complément à deux.
 */
const CHECKED_CONVERSIONS = (toUint: boolean, toInt: boolean): string[] => [
  "// ───── Conversions vérifiées (signé ↔ non signé)",
  "/// Hors bornes : même arrêt qu'un débordement arithmétique (Panic 0x11).",
  "function _pivotOverflow() private pure {",
  "    assembly {",
  "        mstore(0x00, 0x4e487b7100000000000000000000000000000000000000000000000000000000)",
  "        mstore(0x04, 0x11)",
  "        revert(0x00, 0x24)",
  "    }",
  "}",
  ...(toUint ? ["/// Signé → non signé : une valeur négative, ou plus grande que `max`, arrête l'appel.", "function _pivotToUint(int256 v, uint256 max) private pure returns (uint256) {", "    if (v < 0 || uint256(v) > max) _pivotOverflow();", "    return uint256(v);", "}"] : []),
  ...(toInt ? ["/// Non signé → signé : une valeur plus grande que `max` arrête l'appel.", "function _pivotToInt(uint256 v, int256 max) private pure returns (int256) {", "    if (v > uint256(max)) _pivotOverflow();", "    return int256(v);", "}"] : []),
];

function blankCtx(m: PivotModule): Ctx {
  return { m, ep: { name: "_", params: [], body: [] }, scope: new Map(), ptrs: new Map(), usedErrors: new Set(), needs: new Set(), external: false, failed: new Set(), genTodo: 0, fns: new Map(), xcalls: new Map(), view: true, usesSigned: false, tmp: { n: 0 }, errs: new Map(), live: new Set(), unstable: new Set(), liveFns: new Set(), recKinds: new Map(), mixedKeys: new Set() };
}

function spdx(license?: string): string {
  if (!license) return "UNLICENSED";
  const id = license.split(" ")[0];
  return /^[A-Za-z0-9.\-+]+$/.test(id) && !/inconnue/.test(license) ? id : "UNLICENSED";
}

function stateVar(name: string): string {
  return `_${camel(name)}`;
}

function typeDef(t: TypeDef, isRecord: boolean): string[] {
  if (t.doc) t.doc.split("\n").forEach(() => undefined);
  const head = t.doc ? [`/// ${t.doc.replace(/\n/g, " ").replace(/@/g, "(at)")}`] : [];
  if (t.kind === "enum") return [...head, `enum ${pascal(t.name)} { ${(t.variants ?? []).join(", ")} }`];
  const fields = (t.fields ?? []).map((f) => `    ${solType(f.type)} ${ident(f.name)};${f.doc ? ` // ${f.doc}` : ""}`);
  if (isRecord) fields.push("    bool _exists; // l'enregistrement existe (créé, non supprimé)");
  return [...head, `struct ${pascal(t.name)} {`, ...fields, "}"];
}

// ───────────────────────────── fonctions

function fn(ctx: Ctx): string {
  const { ep, m } = ctx;
  const todo = countOpaque(ep) > 0;
  const params = ep.params.map((p) => `${solType(p.type)}${isDynamic(p.type, m) ? " calldata" : ""} ${ident(p.name)}`).join(", ");
  let external = !!ep.external;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && (s.asset.kind === "fungible" || s.from.k === "contract" || s.to.k !== "contract")) external = true;
  });
  // un sous-programme appelé (même indirectement) qui fait sortir des actifs compte comme le point d'entrée lui-même
  if (effects(ep.body, ctx.fns).external) external = true;
  ctx.external = external && !ep.view;
  let payable = !!ep.payable;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address" && s.from.expr.k === "caller") payable = true;
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "value" && (payable = true));
  });
  const mods = [payable ? "payable" : "", ep.view ? "view" : "", ctx.external ? "nonReentrant" : ""].filter(Boolean).join(" ");
  const ret = ep.returns ? ` returns (${solType(ep.returns)}${isDynamic(ep.returns, m) ? " memory" : ""})` : "";
  const lines: string[] = [];
  // « @ » ouvrirait une balise NatSpec (ex. @inheritdoc d'un contrat absent ici) : neutralisé
  if (ep.doc) lines.push(`/// ${ep.doc.replace(/\n/g, " ").replace(/@/g, "(at)")}`);
  lines.push(`/// @notice Porté depuis \`${ep.origin ?? ep.name}\`.`);
  for (const n of ep.notes ?? []) lines.push(`/// @dev ${n.replace(/\n/g, " ")}`);
  lines.push(`function ${ident(ep.name)}(${params}) external${mods ? " " + mods : ""}${ret} {`);
  const body: string[] = stmts(ctx, ep.body);
  if (ctx.usesSigned) {
    // les cosignatures suivent les arguments de l'appel : vérifiées une fois, avant le corps
    ctx.needs.add("cosign");
    lines.push(`/// @dev Cosignataires : leurs signatures suivent les arguments (voir \`pivotCosignDigest\`).`);
    lines.push(lines.splice(lines.length - 2, 1)[0]);
    body.unshift(`address[] memory ${COSIGNERS} = ${ep.view ? "_pivotCosignersView" : "_pivotCosigners"}();`);
  }
  if (todo || ctx.genTodo) {
    ctx.needs.add("NotPorted");
    body.unshift(`revert NotPorted(${JSON.stringify(ep.name)}); // des éléments n'ont pas été traduits (TODO ci-dessous)`);
  }
  lines.push(...body.map((l) => "    " + l));
  lines.push("}");
  return lines.join("\n");
}

function stmts(ctx: Ctx, body: Stmt[]): string[] {
  const out: string[] = [];
  for (const s of body) {
    try {
      // les appels (sous-programmes, autres contrats) sortent de leur expression : l'ordre d'évaluation de
      // Solidity n'est pas garanti, celui du pivot l'est (voir hoistCalls)
      for (const part of hoistCalls(s, hoister(ctx))) {
        // un appel (sous-programme, autre contrat) peut supprimer n'importe quel enregistrement
        const calls = part.k === "icall" || stmtExprs(part).some(hasCall);
        if (calls) ctx.live.clear();
        out.push(...stmt(ctx, part));
        if (calls) ctx.live.clear();
        else settle(ctx, part);
      }
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      if (s.k === "let") ctx.failed.add(s.name);
      ctx.genTodo++;
      ctx.firstTodo ??= oneLine(e.message);
      out.push(`// TODO(port): ${oneLine(e.message)}`);
    }
  }
  return out;
}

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

// ───────────────────────────── enregistrement absent
//
// La machine de référence arrête l'appel (`RecordMissing`) quand un enregistrement absent est lu ou modifié ;
// un `mapping` de Solidity rendrait des zéros. Chaque accès passe donc par `_pivotLive<Type>`, qui vérifie
// `_exists` — sauf là où l'existence est ACQUISE : après le `create` de cette clé, après un
// `require(exists(…))`, dans la branche d'un `if (exists(…))`. Ce savoir est perdu dès qu'il peut être
// faux : `delete` sur le même état, appel d'un sous-programme ou d'un autre contrat, boucle dont le corps
// supprime ou appelle. Un transfert ne le fait pas perdre : dans le modèle du pivot il n'exécute pas de code
// chez le destinataire. Une clé n'est suivie que si elle se réévalue toujours à la même valeur (voir stableKey).

/** La clé se réévalue-t-elle toujours à la même valeur dans ce point d'entrée ? */
function stableKey(ctx: Ctx, e: Expr): boolean {
  switch (e.k) {
    case "lit":
    case "const":
    case "caller":
    case "self":
      return true;
    case "var":
      return !ctx.unstable.has(e.name);
    case "cast":
      return stableKey(ctx, e.e);
    case "keyAddr":
      return stableKey(ctx, e.key);
    case "key":
      return e.args.every((a) => stableKey(ctx, a));
    default:
      return false;
  }
}

const liveId = (ctx: Ctx, state: string, key: Expr): string | undefined => (stableKey(ctx, key) ? `${state}|${JSON.stringify(key)}` : undefined);

/** Enregistrements dont l'existence découle de ce que la condition vaut `holds`. */
function existenceFacts(ctx: Ctx, cond: Expr, holds: boolean, out: Set<string> = new Set()): Set<string> {
  if (cond.k === "exists" && holds) {
    const id = liveId(ctx, cond.state, cond.key);
    if (id) out.add(id);
  } else if (cond.k === "un" && cond.op === "!") existenceFacts(ctx, cond.e, !holds, out);
  else if (cond.k === "bin" && ((cond.op === "&&" && holds) || (cond.op === "||" && !holds))) {
    existenceFacts(ctx, cond.l, holds, out);
    existenceFacts(ctx, cond.r, holds, out);
  }
  return out;
}

/** Le bloc se termine-t-il toujours par un arrêt ou un retour ? */
function terminates(body: Stmt[]): boolean {
  const last = body[body.length - 1];
  if (!last) return false;
  if (last.k === "revert" || last.k === "return") return true;
  return last.k === "if" && !!last.else && terminates(last.then) && terminates(last.else);
}

/** Le corps peut-il faire disparaître un enregistrement (suppression, appel) ? */
function mayUnsettle(body: Stmt[]): boolean {
  let found = false;
  walkStmts(body, (s) => {
    if (s.k === "delete" || s.k === "icall" || stmtExprs(s).some(hasCall)) found = true;
  });
  return found;
}

/** Met à jour les enregistrements acquis après une instruction simple (`if` et `while` s'en chargent eux-mêmes). */
function settle(ctx: Ctx, s: Stmt): void {
  switch (s.k) {
    case "create": {
      const id = liveId(ctx, s.state, s.key);
      if (id) ctx.live.add(id);
      return;
    }
    case "delete":
      // toute clé de cet état peut désigner l'enregistrement supprimé
      for (const id of [...ctx.live]) if (id.startsWith(`${s.state}|`)) ctx.live.delete(id);
      return;
    case "require":
      for (const id of existenceFacts(ctx, s.cond, true)) ctx.live.add(id);
      return;
  }
}

function noteKeyKind(ctx: Ctx, state: string, kind: "word" | "uint"): void {
  let set = ctx.recKinds.get(state);
  if (!set) ctx.recKinds.set(state, (set = new Set()));
  set.add(kind);
}

/** Clé d'un enregistrement, sur 32 octets. */
function recKey(ctx: Ctx, state: string, key: Expr): string {
  const t = typeOf(ctx, key);
  const s = expr(ctx, key);
  const note = (kind: "word" | "uint") => noteKeyKind(ctx, state, kind);
  // type inconnu : la clé est écrite telle quelle (une empreinte, sinon solc le dira)
  if (!t || t.k === "bytes32") {
    note("word");
    return s;
  }
  // une adresse range l'enregistrement sous son mot de 32 octets : la même clé que `cast` adresse → bytes32,
  // et que celle des interpréteurs en chaîne (src/bytecode.ts, SLOTK sur le mot de l'adresse)
  if (t.k === "address") {
    note("word");
    return castTo(t, { k: "bytes32" }, s);
  }
  if (t.k === "uint") {
    note("uint");
    if (ctx.mixedKeys.has(state)) throw new Untranslatable(`état \`${state}\` : enregistrements rangés tantôt sous un entier, tantôt sous une empreinte ou une adresse ; la machine de référence distingue ces clés, un mapping(bytes32) les confondrait`);
    return castTo(t, { k: "bytes32" }, s);
  }
  throw new Untranslatable(`état \`${state}\` : clé d'enregistrement de type ${solType(t)} (attendu : bytes32, adresse ou entier non signé)`);
}

/** Enregistrement lu ou modifié : vérifié présent, sauf si son existence est acquise ici. */
function liveRecord(ctx: Ctx, state: string, key: Expr): string {
  const ref = recordRef(ctx, state, key);
  const id = liveId(ctx, state, key);
  if (id && ctx.live.has(id)) return ref;
  const st = ctx.m.state.find((x) => x.name === state);
  if (st?.layout !== "records" || st.value.k !== "named") return ref;
  ctx.needs.add("RecordMissing");
  ctx.liveFns.add(st.value.name);
  return `_pivotLive${pascal(st.value.name)}(${ref})`;
}

// ───────────────────────────── sous-programmes

/** Ce qu'un corps fait, sous-programmes appelés compris (ceux déjà écrits). */
function effects(body: Stmt[], fns: Map<string, FnInfo>): { mutates: boolean; signed: boolean; external: boolean } {
  const r = { mutates: false, signed: false, external: false };
  const callee = (name: string) => {
    const f = fns.get(name);
    if (!f) return;
    r.mutates ||= f.mutates;
    r.signed ||= f.signed;
    r.external ||= f.external;
  };
  walkStmts(body, (s) => {
    if (s.k === "create" || s.k === "delete" || s.k === "emit" || s.k === "transfer") r.mutates = true;
    if (s.k === "transfer" && (s.asset.kind === "fungible" || s.from.k === "contract" || s.to.k !== "contract")) r.external = true;
    if (s.k === "assign") {
      let root = s.target;
      while (root.k === "field" || root.k === "index") root = root.of;
      if (root.k !== "var") r.mutates = true;
    }
    if (s.k === "icall") callee(s.fn);
    for (const e of stmtExprs(s))
      walkExpr(e, (x) => {
        if (x.k === "xcall") r.mutates = true;
        else if (x.k === "signed") r.signed = true;
        else if (x.k === "icall") callee(x.fn);
      });
  });
  return r;
}

/**
 * Un sous-programme devient une fonction interne : mêmes appelant, montant joint et état que le point
 * d'entrée, variables à lui, `return` en sort. S'il ne peut pas être traduit, il est écrit bloqué et
 * tout point d'entrée qui l'appelle l'est aussi (jamais d'appel à du code deviné).
 */
function subFn(mk: (ep: Entrypoint, view: boolean) => Ctx, f: FunctionDef, known: Map<string, FnInfo>): string {
  const fx = effects(f.body, known);
  const ep: Entrypoint = { name: f.name, params: f.params, body: f.body, ...(f.returns ? { returns: f.returns } : {}) };
  const ctx = mk(ep, !fx.mutates);
  const m = ctx.m;
  const sol = `_fn${pascal(f.name)}`;
  const params = f.params.map((p) => `${solType(p.type)}${isDynamic(p.type, m) ? " memory" : ""} ${ident(p.name)}`);
  if (fx.signed) params.push(`address[] memory ${COSIGNERS}`);
  const ret = f.returns ? ` returns (${solType(f.returns)}${isDynamic(f.returns, m) ? " memory" : ""})` : "";
  const body = stmts(ctx, f.body);
  const opaque = countOpaque(ep) > 0;
  const blocked = opaque || ctx.genTodo ? (ctx.firstTodo ?? "élément non traduit par le lecteur") : undefined;
  if (blocked) {
    ctx.needs.add("NotPorted");
    body.unshift(`revert NotPorted(${JSON.stringify(f.name)}); // sous-programme non traduit (TODO ci-dessous)`);
  }
  known.set(f.name, { def: f, sol, mutates: fx.mutates, signed: fx.signed, external: fx.external, ...(blocked ? { blocked } : {}) });
  const lines: string[] = [];
  if (f.doc) lines.push(`/// ${f.doc.replace(/\n/g, " ").replace(/@/g, "(at)")}`);
  lines.push(`/// @dev Sous-programme \`${f.name}\` : code partagé par plusieurs points d'entrée.`);
  lines.push(`function ${sol}(${params.join(", ")}) internal${fx.mutates ? "" : " view"}${ret} {`, ...body.map((l) => "    " + l), "}");
  return lines.join("\n");
}

/** Appel d'un sous-programme déjà écrit. */
function subCall(ctx: Ctx, name: string, args: Expr[]): string {
  const f = ctx.fns.get(name);
  if (!f) throw new Untranslatable(`sous-programme ${name} inconnu (ou déclaré plus loin)`);
  if (f.blocked) throw new Untranslatable(`sous-programme ${name} : ${f.blocked}`);
  if (f.def.params.length !== args.length) throw new Untranslatable(`sous-programme ${name} : ${args.length} argument(s) au lieu de ${f.def.params.length}`);
  if (ctx.view && f.mutates) throw new Untranslatable(`sous-programme ${name} : il modifie l'état, ce code est en lecture seule (view)`);
  const list = args.map((a, i) => coerce(ctx, a, f.def.params[i].type));
  if (f.signed) {
    ctx.usesSigned = true;
    list.push(COSIGNERS);
  }
  return `${f.sol}(${list.join(", ")})`;
}

// ───────────────────────────── cosignataires

/**
 * `signed(x)` : x est l'appelant, ou a cosigné CET appel. Une cosignature est un enregistrement de
 * 97 octets (nonce, r, s, v) ; ils suivent les arguments ABI, puis viennent leur nombre (1 octet) et
 * une marque de 32 octets. Le décodeur ABI ignore ce qui suit les arguments : un appel sans cosignataire
 * garde son encodage ordinaire. Chaque cosignataire signe (EIP-191) l'empreinte donnée par
 * `pivotCosignDigest` : la chaîne, ce contrat, l'appel (sélecteur et arguments), l'appelant, le montant
 * joint et un nonce de son choix. Une signature ne sert qu'une fois (sauf dans une lecture, qui ne peut
 * rien noter). Appelé par un autre contrat, sans signatures jointes, seul l'appelant a « signé ».
 */
const COSIGN_SUPPORT = [
  "// ───── Cosignataires",
  "/// Marque de fin d'appel quand des cosignatures sont jointes.",
  'bytes32 public constant PIVOT_COSIGN_MARK = keccak256("PivotCosign.v1");',
  "/// Cosignatures déjà utilisées : empreinte de (message signé, signataire).",
  "mapping(bytes32 => bool) public pivotCosignUsed;",
  "error BadSignature();",
  "/// Ce qu'un cosignataire signe (signature de message Ethereum, EIP-191, sur ces 32 octets) : la chaîne, ce contrat,",
  "/// l'appel (sélecteur et arguments ABI), l'appelant, le montant joint et un nonce de son choix.",
  "function pivotCosignDigest(bytes calldata call_, address caller, uint256 attached, uint256 nonce) public view returns (bytes32) {",
  '    return keccak256(abi.encode("PivotCosign", block.chainid, address(this), keccak256(call_), caller, attached, nonce));',
  "}",
  "function _pivotRecover() private view returns (address[] memory signers, bytes32[] memory onces) {",
  "    uint256 len = msg.data.length;",
  "    if (len < 37 || bytes32(msg.data[len - 32:]) != PIVOT_COSIGN_MARK) return (signers, onces);",
  "    uint256 n = uint8(msg.data[len - 33]);",
  "    if (len < 37 + n * 97) revert BadSignature();",
  "    uint256 start = len - 33 - n * 97;",
  "    signers = new address[](n);",
  "    onces = new bytes32[](n);",
  "    for (uint256 i = 0; i < n; i++) {",
  "        bytes calldata rec = msg.data[start + i * 97:start + i * 97 + 97];",
  "        bytes32 digest = pivotCosignDigest(msg.data[:start], msg.sender, msg.value, uint256(bytes32(rec[0:32])));",
  '        address signer = ecrecover(keccak256(abi.encodePacked("\\x19Ethereum Signed Message:\\n32", digest)), uint8(rec[96]), bytes32(rec[32:64]), bytes32(rec[64:96]));',
  "        bytes32 once = keccak256(abi.encode(digest, signer));",
  "        if (signer == address(0) || pivotCosignUsed[once]) revert BadSignature();",
  "        signers[i] = signer;",
  "        onces[i] = once;",
  "    }",
  "}",
  "/// Cosignataires de l'appel en cours ; leurs signatures sont notées comme utilisées.",
  "function _pivotCosigners() private returns (address[] memory signers) {",
  "    bytes32[] memory onces;",
  "    (signers, onces) = _pivotRecover();",
  "    for (uint256 i = 0; i < onces.length; i++) {",
  "        if (pivotCosignUsed[onces[i]]) revert BadSignature();",
  "        pivotCosignUsed[onces[i]] = true;",
  "    }",
  "}",
  "/// Idem dans une lecture (`view`) : vérifiées, pas notées.",
  "function _pivotCosignersView() private view returns (address[] memory signers) {",
  "    (signers, ) = _pivotRecover();",
  "}",
  "function _pivotSigned(address[] memory signers, address who) private view returns (bool) {",
  "    if (who == msg.sender) return true;",
  "    for (uint256 i = 0; i < signers.length; i++) if (signers[i] == who) return true;",
  "    return false;",
  "}",
];

// ───────────────────────────── appels à d'autres contrats

/**
 * `xcall` : appel de la fonction `fn` de l'interface `iface` à l'adresse visée, sans montant joint.
 * Les types des arguments sont ceux de l'appel (le pivot ne décrit pas l'interface) : ils fixent le
 * sélecteur. Adresse sans code → `UnknownProgram` ; fonction absente (échec sans données) →
 * `UnknownEntry` ; toute autre erreur de l'appelé remonte telle quelle ; plus de 8 appels emboîtés →
 * `CallTooDeep` (voir xcallSupport).
 */
function xcall(ctx: Ctx, e: Extract<Expr, { k: "xcall" }>): string {
  const args = e.args.map((a) => {
    const t = typeOf(ctx, a);
    if (!t || t.k === "opaque") throw new Untranslatable(`appel ${e.iface}.${e.fn} : type d'un argument inconnu`);
    return t;
  });
  const view = ctx.view;
  const key = `${view ? "view " : ""}${e.iface}.${e.fn}(${args.map(solType).join(",")})`;
  let x = ctx.xcalls.get(key);
  if (x && (x.returns ? solType(x.returns) : "") !== (e.returns ? solType(e.returns) : "")) throw new Untranslatable(`appel ${e.iface}.${e.fn} : deux types de retour différents pour la même fonction`);
  if (!x) {
    x = { iface: e.iface, fn: e.fn, args, ...(e.returns ? { returns: e.returns } : {}), view, wrapper: `_xcall${view ? "View" : ""}${pascal(e.iface)}${pascal(e.fn)}` };
    ctx.xcalls.set(key, x);
  }
  ctx.needs.add("UnknownProgram");
  ctx.needs.add("UnknownEntry");
  ctx.needs.add("CallTooDeep");
  return `${x.wrapper}(${[coerce(ctx, e.target, { k: "address" }), ...e.args.map((a) => expr(ctx, a))].join(", ")})`;
}

const ifaceName = (x: Xcall): string => `${pascal(x.iface)}${x.view ? "View" : ""}`;

/** Les interfaces des contrats appelés (une variante `…View` pour les appels faits depuis une lecture). */
function xcallInterfaces(m: PivotModule, xcalls: Map<string, Xcall>): string[] {
  const by = new Map<string, Xcall[]>();
  for (const x of xcalls.values()) by.set(ifaceName(x), [...(by.get(ifaceName(x)) ?? []), x]);
  const out: string[] = [];
  for (const [name, list] of by) {
    out.push(`/// @notice Interface \`${list[0].iface}\` d'un autre contrat, telle que ce contrat l'appelle${list[0].view ? " (en lecture)" : ""}.`);
    out.push(`interface ${name} {`);
    for (const x of list) out.push(`    function ${ident(x.fn)}(${x.args.map((t, i) => `${solType(t)}${isDynamic(t, m) ? " calldata" : ""} a${i}`).join(", ")}) external${x.view ? " view" : ""}${x.returns ? ` returns (${solType(x.returns)}${isDynamic(x.returns, m) ? " memory" : ""})` : ""};`);
    out.push("}", "");
  }
  return out;
}

function xcallWrapper(m: PivotModule, x: Xcall): string[] {
  const loc = (t: Type) => `${solType(t)}${isDynamic(t, m) ? " memory" : ""}`;
  const params = ["address target", ...x.args.map((t, i) => `${loc(t)} a${i}`)].join(", ");
  const data = `abi.encodeCall(${ifaceName(x)}.${ident(x.fn)}, (${x.args.map((_, i) => `a${i}`).join(", ")}))`;
  const call = `${x.view ? "_pivotXcallView" : "_pivotXcall"}(target, ${data})`;
  return [`function ${x.wrapper}(${params}) private${x.view ? " view" : ""}${x.returns ? ` returns (${loc(x.returns)})` : ""} {`, x.returns ? `    return abi.decode(${call}, (${solType(x.returns)}));` : `    ${call};`, "}"];
}

/**
 * L'appel lui-même. La profondeur des appels entre contrats issus du pivot suit l'appel : un octet et
 * une marque de 32 octets après les arguments (le décodeur ABI les ignore). Au-delà de 8 appels emboîtés :
 * `CallTooDeep`, comme la machine de référence. Un contrat étranger qui appelle sans cette marque repart de 0.
 */
function xcallSupport(xcalls: Map<string, Xcall>): string[] {
  const one = (view: boolean): string[] => [
    `function ${view ? "_pivotXcallView" : "_pivotXcall"}(address target, bytes memory data) private${view ? " view" : ""} returns (bytes memory ret) {`,
    "    if (target.code.length == 0) revert UnknownProgram();",
    "    uint256 len = msg.data.length;",
    "    uint256 depth = len >= 37 && bytes32(msg.data[len - 32:]) == PIVOT_DEPTH_MARK ? uint8(msg.data[len - 33]) : 0;",
    "    if (depth >= 8) revert CallTooDeep();",
    "    bool ok;",
    `    (ok, ret) = target.${view ? "staticcall" : "call"}(abi.encodePacked(data, uint8(depth + 1), PIVOT_DEPTH_MARK));`,
    "    if (!ok) {",
    "        // échec sans données : la fonction n'existe pas chez l'appelé (ou il n'accepte pas l'appel)",
    "        if (ret.length == 0) revert UnknownEntry();",
    "        assembly {",
    "            revert(add(ret, 32), mload(ret))",
    "        }",
    "    }",
    "}",
  ];
  const list = [...xcalls.values()];
  return ["/// Marque de fin d'appel : l'octet qui la précède est la profondeur de l'appel entre contrats.", 'bytes32 public constant PIVOT_DEPTH_MARK = keccak256("PivotCallDepth.v1");', ...(list.some((x) => !x.view) ? one(false) : []), ...(list.some((x) => x.view) ? one(true) : [])];
}

// ───────────────────────────── ordre d'évaluation : les appels sortent des expressions

/** Ce dont `hoistCalls` a besoin du générateur qui l'emploie. */
export interface Hoister {
  typeOf(e: Expr): Type | undefined;
  /** un nom de variable libre */
  fresh(): string;
  /** la variable `name`, de type `t`, existe désormais */
  declare(name: string, t: Type): void;
  /** refuse l'instruction (elle devient un TODO bloquant) */
  fail(message: string): never;
}

const isCallExpr = (e: Expr): e is Extract<Expr, { k: "icall" | "xcall" }> => e.k === "icall" || e.k === "xcall";
/** `let` ajouté par hoistCalls (à ne pas éliminer même si le corps d'origine ne le lit pas). */
export const isHoisted = (s: Stmt): boolean => s.k === "let" && (s as { hoisted?: boolean }).hoisted === true;

/** Sous-expressions directes, dans l'ordre où la machine de référence les évalue. `lazy` : à partir de ce rang, évaluées sous condition. */
function kids(e: Expr): { list: Expr[]; lazy?: number } {
  switch (e.k) {
    case "record":
    case "exists":
    case "mapGet":
    case "keyAddr":
      return { list: [e.key] };
    case "field":
      return { list: [e.of] };
    case "index":
      return { list: [e.of, e.index] };
    case "key":
    case "icall":
      return { list: e.args };
    case "signed":
      return { list: [e.who] };
    case "bin":
      return { list: [e.l, e.r], ...(e.op === "&&" || e.op === "||" ? { lazy: 1 } : {}) };
    case "un":
    case "cast":
      return { list: [e.e] };
    case "cond":
      return { list: [e.c, e.t, e.f], lazy: 1 };
    case "call":
      // l'actif (son jeton) est évalué avant le compte dont on lit le solde
      return { list: [...(e.asset?.kind === "fungible" ? [e.asset.token] : []), ...e.args] };
    case "struct":
      return { list: e.fields.map((f) => f.value) };
    case "xcall":
      return { list: [e.target, ...e.args] };
    default:
      return { list: [] };
  }
}

/** Le même nœud avec d'autres sous-expressions (même ordre que `kids`). */
function withKids(e: Expr, k: Expr[]): Expr {
  switch (e.k) {
    case "record":
    case "exists":
    case "mapGet":
    case "keyAddr":
      return { ...e, key: k[0] };
    case "field":
      return { ...e, of: k[0] };
    case "index":
      return { ...e, of: k[0], index: k[1] };
    case "key":
    case "icall":
      return { ...e, args: k };
    case "signed":
      return { ...e, who: k[0] };
    case "bin":
      return { ...e, l: k[0], r: k[1] };
    case "un":
    case "cast":
      return { ...e, e: k[0] };
    case "cond":
      return { ...e, c: k[0], t: k[1], f: k[2] };
    case "call":
      return e.asset?.kind === "fungible" ? { ...e, asset: { kind: "fungible", token: k[0] }, args: k.slice(1) } : { ...e, args: k };
    case "struct":
      return { ...e, fields: e.fields.map((f, i) => ({ ...f, value: k[i] })) };
    case "xcall":
      return { ...e, target: k[0], args: k.slice(1) };
    default:
      return e;
  }
}

/** L'expression contient-elle un appel (sous-programme ou autre contrat) ? */
export function hasCall(e: Expr): boolean {
  return isCallExpr(e) || kids(e).list.some(hasCall);
}

/** Valeur qu'aucun appel ne peut changer et dont le calcul ne peut pas échouer : inutile de la figer avant un appel. */
function inert(e: Expr): boolean {
  switch (e.k) {
    case "lit":
    case "var":
    case "const":
    case "caller":
    case "self":
    case "now":
    case "value":
      return true;
    case "signed":
      return inert(e.who);
    case "cast":
      return inert(e.e);
    case "un":
      return e.op === "!" && inert(e.e);
    case "bin":
      return ["==", "!=", "<", "<=", ">", ">=", "&&", "||"].includes(e.op) && inert(e.l) && inert(e.r);
    default:
      return false;
  }
}

/**
 * Réécrit une instruction pour que chaque appel (`icall`, `xcall`) soit seul à droite d'un `let` :
 * la machine de référence évalue une expression de gauche à droite, Solidity ne garantit aucun ordre
 * (et Rust refuse deux emprunts de `self` dans la même expression). Les appels sortent donc dans des
 * variables intermédiaires, dans l'ordre de la référence ; ce qui est évalué AVANT un appel et qu'il
 * pourrait changer (une lecture de l'état) ou devancer (un calcul qui peut échouer) est figé de même.
 * Un appel sous condition dans une expression (`a && f()`, `c ? f() : g()`), dans la condition d'une
 * boucle ou dans les valeurs initiales d'un `create` est refusé.
 */
export function hoistCalls(s: Stmt, h: Hoister): Stmt[] {
  if (!stmtExprs(s).some(hasCall)) return [s];
  const pre: Stmt[] = [];
  const temp = (init: Expr): Expr => {
    const t = h.typeOf(init);
    if (!t) return h.fail(isCallExpr(init) ? `appel de ${init.fn} : il ne renvoie rien, ou son type est inconnu` : "valeur de type inconnu à figer avant un appel");
    const name = h.fresh();
    h.declare(name, t);
    pre.push({ k: "let", name, type: t, init, hoisted: true } as Stmt);
    return { k: "var", name };
  };
  /** Une suite d'expressions évaluées dans l'ordre : tout ce qui précède le dernier appel est figé. */
  const seq = (list: Expr[]): Expr[] => {
    let last = -1;
    list.forEach((x, i) => {
      if (hasCall(x)) last = i;
    });
    return list.map((x, i) => {
      if (i > last) return x;
      const y = go(x);
      return i === last || inert(y) ? y : temp(y);
    });
  };
  /** Sous-expressions d'un nœud traitées, appels sous condition refusés. */
  const inner = (e: Expr): Expr => {
    const k = kids(e);
    if (k.lazy !== undefined && k.list.slice(k.lazy).some(hasCall)) return h.fail("appel de sous-programme ou d'un autre contrat sous condition dans une expression (&&, ||, ?:)");
    return withKids(e, seq(k.list));
  };
  const go = (e: Expr): Expr => {
    if (!hasCall(e)) return e;
    const r = inner(e);
    return isCallExpr(r) ? temp(r) : r;
  };
  const one = (e: Expr): Expr => seq([e])[0];
  switch (s.k) {
    case "let": {
      // l'appel reste à droite du `let` ; ses arguments sont traités
      const init = isCallExpr(s.init) ? inner(s.init) : one(s.init);
      return [...pre, { ...s, init }];
    }
    case "icall": {
      const args = seq(s.args);
      return [...pre, { ...s, args }];
    }
    case "assign": {
      if (hasCall(s.target)) return h.fail("appel dans la cible d'une affectation");
      const value = one(s.value);
      return [...pre, { ...s, value }];
    }
    case "require":
    case "if": {
      const cond = one(s.cond);
      return [...pre, { ...s, cond }];
    }
    case "while":
      return h.fail("appel de sous-programme ou d'un autre contrat dans la condition d'une boucle");
    case "emit": {
      const args = seq(s.args);
      return [...pre, { ...s, args }];
    }
    case "return": {
      const value = one(s.value!);
      return [...pre, { ...s, value }];
    }
    case "delete": {
      const key = one(s.key);
      return [...pre, { ...s, key }];
    }
    case "create": {
      if ((s.init ?? []).some((x) => hasCall(x.value))) return h.fail("appel dans les valeurs initiales d'un enregistrement");
      const key = one(s.key);
      return [...pre, { ...s, key }];
    }
    case "transfer": {
      // ordre de la référence : montant, jeton, payeur, bénéficiaire
      const list = [s.amount, ...(s.asset.kind === "fungible" ? [s.asset.token] : []), ...(s.from.k === "address" ? [s.from.expr] : []), ...(s.to.k === "address" ? [s.to.expr] : [])];
      const out = seq(list);
      let i = 0;
      const amount = out[i++];
      const asset: Asset = s.asset.kind === "fungible" ? { kind: "fungible", token: out[i++] } : s.asset;
      const from: Party = s.from.k === "address" ? { k: "address", expr: out[i++] } : s.from;
      const to: Party = s.to.k === "address" ? { k: "address", expr: out[i++] } : s.to;
      return [...pre, { ...s, amount, asset, from, to }];
    }
    default:
      return [s];
  }
}

function stmt(ctx: Ctx, s: Stmt): string[] {
  for (const e of stmtExprs(s))
    walkExpr(e, (x) => {
      if (x.k === "opaque") throw new Untranslatable(`[${x.lang}] ${x.text.replace(/\s+/g, " ")}${x.reason ? ` (${x.reason})` : ""}`);
    });
  switch (s.k) {
    case "note":
      return [`// ${s.text}`];
    case "opaque":
      return [`// TODO(port) [${s.lang}]${s.reason ? ` (${oneLine(s.reason)})` : ""} :`, ...s.text.split("\n").map((l) => `//   ${l}`)];
    case "let": {
      if (!isHoisted(s) && !usedLater(ctx, s.name) && pure(s.init)) return [];
      const t = s.type ?? typeOf(ctx, s.init) ?? { k: "uint", bits: 256 };
      if (s.init.k === "xcall" && !s.init.returns) {
        // l'appelé ne renvoie rien : la référence donne 0 à l'expression
        const call = `${xcall(ctx, s.init)};`;
        ctx.scope.set(s.name, t);
        return isHoisted(s) || usedLater(ctx, s.name) ? [call, `${solType(t)} ${ident(s.name)} = 0;`] : [call];
      }
      if (s.init.k === "icall" && !ctx.fns.get(s.init.fn)?.def.returns && ctx.fns.get(s.init.fn)) throw new Untranslatable(`sous-programme ${s.init.fn} : il ne renvoie rien, sa valeur ne peut pas être lue`);
      ctx.scope.set(s.name, t);
      const loc = isDynamic(t, ctx.m) ? " memory" : "";
      const from = (s as { redeclares?: string }).redeclares;
      const lines = [...(from ? [`// \`${from}\` redéclarée dans le programme d'origine : cette variable-ci est nommée \`${ident(s.name)}\``] : []), `${solType(t)}${loc} ${ident(s.name)} = ${coerce(ctx, s.init, t)};`];
      // pointeur storage pour les enregistrements adressés par cette clé
      if (t.k === "bytes32") lines.push(...pointersFor(ctx, s.name));
      return lines;
    }
    case "assign": {
      const tt = typeOf(ctx, s.target);
      if (s.target.k === "record") {
        // l'enregistrement entier est remplacé : il doit exister (la référence évalue la valeur d'abord)
        const slot = `${stateVar(s.target.state)}[${recKey(ctx, s.target.state, s.target.key)}]`;
        const v = tt ? coerce(ctx, s.value, tt) : expr(ctx, s.value);
        const id = liveId(ctx, s.target.state, s.target.key);
        if ((id && ctx.live.has(id)) || !tt) return [`${slot} = ${v};`];
        let tmp: string;
        do tmp = `rec_${ctx.tmp.n++}_`;
        while (ctx.scope.has(tmp));
        ctx.needs.add("RecordMissing");
        return [`${solType(tt)} memory ${tmp} = ${v};`, `if (!${slot}._exists) revert ${errName(ctx, "RecordMissing")}();`, `${slot} = ${tmp};`];
      }
      const target = expr(ctx, s.target);
      const v = tt ? coerce(ctx, s.value, tt) : expr(ctx, s.value);
      return [s.op ? `${target} ${s.op}= ${v};` : `${target} = ${v};`];
    }
    case "require":
      ctx.usedErrors.add(s.error);
      return [`if (!${paren(expr(ctx, s.cond))}) revert ${errName(ctx, s.error)}();`];
    case "revert":
      return [`revert ${errName(ctx, s.error)}();`];
    case "emit": {
      const ev = ctx.m.events.find((e) => e.name === s.event)!;
      return [`emit ${pascal(s.event)}(${s.args.map((a, i) => coerce(ctx, a, ev.fields[i].type)).join(", ")});`];
    }
    case "transfer":
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "create": {
      const map = recordRef(ctx, s.state, s.key);
      const err = s.error ?? "AlreadyExists";
      if (!s.error) ctx.needs.add("AlreadyExists");
      const lines = [`if (${map}._exists) revert ${errName(ctx, err)}();`, `${map}._exists = true;`];
      const st = ctx.m.state.find((x) => x.name === s.state)!;
      const td = ctx.m.types.find((t) => t.name === (st.value as { name: string }).name)!;
      for (const f of s.init ?? []) {
        const ft = td.fields?.find((x) => x.name === f.name)?.type;
        lines.push(`${map}.${ident(f.name)} = ${ft ? coerce(ctx, f.value, ft) : expr(ctx, f.value)};`);
      }
      return lines;
    }
    case "delete":
      return [`delete ${stateVar(s.state)}[${recKey(ctx, s.state, s.key)}];`];
    case "while": {
      // ce qui est acquis doit le rester à chaque tour : rien, si le corps peut supprimer ou appeler
      const entry = mayUnsettle(s.body) ? new Set<string>() : new Set(ctx.live);
      ctx.live = new Set(entry);
      const head = `while (${expr(ctx, s.cond)}) {`;
      for (const id of existenceFacts(ctx, s.cond, true)) ctx.live.add(id);
      const body = stmts(ctx, s.body);
      ctx.live = entry;
      return [head, ...body.map((l) => "    " + l), "}"];
    }
    case "icall":
      return [`${subCall(ctx, s.fn, s.args)};`];
    case "if": {
      // chaque branche part de ce qui est acquis à l'entrée, plus ce que la condition lui apprend ; après le
      // `if`, ne reste que ce que les deux branches (celles qui n'arrêtent pas l'appel) ont en commun
      const entry = new Set(ctx.live);
      const head = `if (${expr(ctx, s.cond)}) {`;
      ctx.live = new Set([...entry, ...existenceFacts(ctx, s.cond, true)]);
      const out = [head, ...stmts(ctx, s.then).map((l) => "    " + l)];
      const afterThen = terminates(s.then) ? undefined : ctx.live;
      ctx.live = new Set([...entry, ...existenceFacts(ctx, s.cond, false)]);
      const join = () => {
        const afterElse = s.else?.length && terminates(s.else) ? undefined : ctx.live;
        ctx.live = afterThen && afterElse ? new Set([...afterThen].filter((id) => afterElse.has(id))) : new Set(afterThen ?? afterElse ?? []);
      };
      if (s.else?.length) {
        if (s.else.length === 1 && s.else[0].k === "if" && !hasCall(s.else[0].cond)) {
          const inner = stmt(ctx, s.else[0]);
          out.push(`} else ${inner[0]}`, ...inner.slice(1));
          join();
          return out;
        }
        out.push("} else {", ...stmts(ctx, s.else).map((l) => "    " + l));
      }
      out.push("}");
      join();
      return out;
    }
    case "return":
      if (!s.value) return ["return;"];
      return [`return ${ctx.ep.returns ? coerce(ctx, s.value, ctx.ep.returns) : expr(ctx, s.value)};`];
  }
}

/** La variable est-elle lue quelque part dans le point d'entrée ? */
function usedLater(ctx: Ctx, name: string): boolean {
  let n = 0;
  walkStmts(ctx.ep.body, (s) => {
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "var" && x.name === name && n++);
    if ((s.k === "create" || s.k === "delete") && s.key.k === "var" && s.key.name === name) n++;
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

function pointersFor(ctx: Ctx, keyVar: string): string[] {
  const uses = new Set<string>();
  walkStmts(ctx.ep.body, (s) => {
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "record" && x.key.k === "var" && x.key.name === keyVar && uses.add(x.state));
    if ((s.k === "create" || s.k === "delete") && s.key.k === "var" && s.key.name === keyVar) uses.add(s.state);
  });
  const out: string[] = [];
  for (const state of uses) {
    const st = ctx.m.state.find((x) => x.name === state);
    if (!st || st.layout !== "records") continue;
    // un pointeur est calculé une fois : pas pour une clé dont la variable change ensuite
    if (ctx.unstable.has(keyVar)) continue;
    let local = ident(keyVar.replace(/_key$/, "").replace(/Key$/, ""));
    if (local === ident(keyVar) || ctx.scope.has(local) || [...ctx.ptrs.values()].includes(local)) local = `${local}Rec`;
    ctx.ptrs.set(`${state}|${keyVar}`, local);
    noteKeyKind(ctx, state, "word");
    out.push(`${solType(st.value)} storage ${local} = ${stateVar(state)}[${ident(keyVar)}];`);
  }
  return out;
}

function recordRef(ctx: Ctx, state: string, key: Expr): string {
  if (key.k === "var") {
    const p = ctx.ptrs.get(`${state}|${key.name}`);
    if (p) return p;
  }
  return `${stateVar(state)}[${recKey(ctx, state, key)}]`;
}

/** Nom Solidity d'une erreur du module (voir errorNames). */
function errName(ctx: Ctx, name: string): string {
  return ctx.errs.get(name) ?? name;
}

function party(ctx: Ctx, p: Party): string {
  return p.k === "contract" ? "address(this)" : expr(ctx, p.expr);
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): string[] {
  // un montant est un entier non signé de 256 bits ; un montant signé négatif arrête l'appel, comme sur la machine de référence
  const amt = coerce(ctx, amount, { k: "uint", bits: 256 });
  if (asset.kind === "native") {
    if (to.k === "contract") {
      if (from.k === "address" && from.expr.k === "caller") {
        ctx.needs.add("IncorrectNativeAmount");
        return [`if (msg.value != ${amt}) revert IncorrectNativeAmount();`];
      }
      throw new Untranslatable("transfert natif depuis un tiers vers le contrat (impossible sans signature du tiers)");
    }
    if (from.k === "contract") {
      ctx.needs.add("NativeTransferFailed");
      return [`{`, `    (bool ok_, ) = payable(${party(ctx, to)}).call{value: ${amt}}("");`, `    if (!ok_) revert NativeTransferFailed();`, `}`];
    }
    if (from.k === "address" && from.expr.k === "caller") {
      ctx.needs.add("IncorrectNativeAmount");
      ctx.needs.add("NativeTransferFailed");
      return [`if (msg.value != ${amt}) revert IncorrectNativeAmount();`, `{`, `    (bool ok_, ) = payable(${party(ctx, to)}).call{value: ${amt}}("");`, `    if (!ok_) revert NativeTransferFailed();`, `}`];
    }
    throw new Untranslatable("transfert natif entre deux tiers");
  }
  ctx.needs.add("erc20");
  const tok = `IERC20(${expr(ctx, asset.token)})`;
  if (from.k === "contract") return [`${tok}.safeTransfer(${party(ctx, to)}, ${amt});`];
  return [`${tok}.safeTransferFrom(${party(ctx, from)}, ${party(ctx, to)}, ${amt});`];
}

// ───────────────────────────── expressions

function lit(e: Extract<Expr, { k: "lit" }>): string {
  switch (e.type.k) {
    case "string":
      return JSON.stringify(e.value);
    case "bool":
      return e.value;
    case "named":
      return `${pascal(e.type.name)}.${e.value}`;
    case "address":
      // solc refuse une adresse de 40 chiffres sans sa somme de contrôle (EIP-55)
      return /^0x[0-9a-fA-F]{40}$/.test(e.value) ? checksumAddress(e.value) : `address(${e.value})`;
    case "bytes32":
      return /^0x/.test(e.value) ? e.value : `bytes32(${JSON.stringify(e.value)})`;
    default:
      return e.value;
  }
}

export function expr(ctx: Ctx, e: Expr): string {
  switch (e.k) {
    case "lit":
      return lit(e);
    case "var":
      if (ctx.failed.has(e.name)) throw new Untranslatable(`\`${e.name}\` dépend d'une instruction non traduite`);
      return ident(e.name);
    case "const":
      return e.name;
    case "caller":
      return "msg.sender";
    case "self":
      return "address(this)";
    case "now":
      return "uint64(block.timestamp)";
    case "value":
      return "msg.value";
    case "record":
      return liveRecord(ctx, e.state, e.key);
    case "exists":
      return `${recordRef(ctx, e.state, e.key)}._exists`;
    case "mapGet":
      return `${stateVar(e.state)}[${expr(ctx, e.key)}]`;
    case "stateVal":
      return stateVar(e.state);
    case "field": {
      const bt = typeOf(ctx, e.of);
      if (bt && bt.k !== "named") throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur de type ${solType(bt)} (compte externe sans équivalent EVM)`);
      return `${expr(ctx, e.of)}.${ident(e.name)}`;
    }
    case "index": {
      // un octet d'une suite d'octets est un entier de 8 bits dans le pivot (bytes1 en Solidity)
      const t = typeOf(ctx, e.of);
      const at = `${expr(ctx, e.of)}[${expr(ctx, e.index)}]`;
      return t?.k === "bytes" || t?.k === "bytes32" || t?.k === "fbytes" ? `uint8(${at})` : at;
    }
    case "key":
      return `derive${pascal(e.fn)}Key(${e.args.map((a, i) => {
        const k = ctx.m.keyFns.find((x) => x.name === e.fn)!;
        return coerce(ctx, a, k.params[i].type);
      }).join(", ")})`;
    case "keyAddr":
      ctx.needs.add("toAddr");
      return `_toAddr(${expr(ctx, e.key)})`;
    case "bin": {
      if (e.op === "**") return `(${expr(ctx, e.l)} ** ${expr(ctx, e.r)})`;
      // aligner les types des deux côtés si l'un est un littéral ou de largeur différente
      const lt = typeOf(ctx, e.l);
      const rt = typeOf(ctx, e.r);
      let l = expr(ctx, e.l);
      let r = expr(ctx, e.r);
      // deux textes se comparent par leur contenu
      if ((e.op === "==" || e.op === "!=") && (lt?.k === "string" || rt?.k === "string")) return `(keccak256(bytes(${l})) ${e.op} keccak256(bytes(${r})))`;
      if (isIntType(lt) && isIntType(rt)) {
        if (COMPARISONS.includes(e.op)) {
          const c = compareInts(ctx, e, lt, rt, l, r);
          if (c) return c;
        } else if (MIXABLE.includes(e.op) && lt.k !== rt.k && e.l.k !== "lit" && e.r.k !== "lit") {
          // signé et non signé dans un même calcul : la référence calcule dans le plus large des deux types (le
          // gauche à largeur égale). Écrit seulement quand ce type est signé et contient tout l'opérande non signé.
          const t = lt.bits >= rt.bits ? lt : rt;
          const u = lt.k === "uint" ? lt : rt;
          if (t.k !== "int" || u.bits >= t.bits) throw new Untranslatable(`opération ${e.op} entre ${solType(lt)} et ${solType(rt)} : un entier signé et un non signé, sans type de Solidity qui donne le résultat de la machine de référence`);
          if (lt.k === "uint") l = castTo(lt, t, l);
          else r = castTo(rt, t, r);
          return `(${l} ${e.op} ${r})`;
        }
      }
      if (lt && rt && sameKind(lt, rt) && widthOf(lt) !== widthOf(rt) && e.l.k !== "lit" && e.r.k !== "lit") {
        const w = widthOf(lt)! > widthOf(rt)! ? lt : rt;
        if (w === lt) r = coerce(ctx, e.r, lt);
        else l = coerce(ctx, e.l, rt);
      }
      return `(${l} ${e.op} ${r})`;
    }
    case "un":
      return `${e.op}(${expr(ctx, e.e)})`;
    case "cast":
      return castTo(typeOf(ctx, e.e), e.to, expr(ctx, e.e));
    case "cond": {
      const t = typeOf(ctx, e);
      return `((${expr(ctx, e.c)}) ? (${branch(ctx, e.t, t, e.f)}) : (${branch(ctx, e.f, t, e.t)}))`;
    }
    case "call":
      if (e.fn === "min" || e.fn === "max") {
        const a = typeOf(ctx, e.args[0]);
        const b = typeOf(ctx, e.args[1]);
        if (isIntType(a) && isIntType(b) && a.k !== b.k && e.args[0].k !== "lit" && e.args[1].k !== "lit") throw new Untranslatable(`${e.fn}() entre ${solType(a)} et ${solType(b)} : un entier signé et un non signé`);
        const t = typeOf(ctx, e);
        const [x, y] = [branch(ctx, e.args[0], t, e.args[1]), branch(ctx, e.args[1], t, e.args[0])];
        return `((${x} ${e.fn === "min" ? "<" : ">"} ${y}) ? ${x} : ${y})`;
      }
      if (e.fn === "len") return typeOf(ctx, e.args[0])?.k === "string" ? `bytes(${expr(ctx, e.args[0])}).length` : `${expr(ctx, e.args[0])}.length`;
      if (e.fn === "concat") return `string.concat(${e.args.map((a) => expr(ctx, a)).join(", ")})`;
      if (e.fn === "text") {
        ctx.needs.add("decimal");
        return `_decimal(${expr(ctx, e.args[0])})`;
      }
      if (e.fn === "hash") {
        // SHA-256 de chaque argument sur un mot de 32 octets, poids fort d'abord
        if (!e.args.length || e.args.length > 16) throw new Untranslatable("hash() : de 1 à 16 arguments");
        const words = e.args.map((a) => {
          const t = typeOf(ctx, a);
          if (t?.k === "bytes32") return expr(ctx, a);
          if (t?.k === "bool") return `bytes32(uint256(${expr(ctx, a)} ? 1 : 0))`;
          if (t?.k === "uint") return `bytes32(uint256(${expr(ctx, a)}))`;
          throw new Untranslatable("hash() attend des entiers non signés, des booléens ou des bytes32");
        });
        return `sha256(abi.encodePacked(${words.join(", ")}))`;
      }
      if (e.fn === "balance") {
        if (!e.asset || e.asset.kind === "native") return "address(this).balance";
        ctx.needs.add("erc20");
        return `IERC20(${expr(ctx, e.asset.token)}).balanceOf(${e.args[0] ? expr(ctx, e.args[0]) : "address(this)"})`;
      }
      if (e.fn === "decimals") {
        if (!e.asset || e.asset.kind === "native") return "uint8(18)";
        ctx.needs.add("erc20meta");
        return `IERC20Metadata(${expr(ctx, e.asset.token)}).decimals()`;
      }
      throw new Untranslatable(`fonction ${e.fn}`);
    case "xcall":
      if (!e.returns) throw new Untranslatable(`appel ${e.iface}.${e.fn} : il ne renvoie rien, sa valeur ne peut pas être lue ici`);
      return xcall(ctx, e);
    case "icall":
      return subCall(ctx, e.fn, e.args);
    case "signed":
      ctx.usesSigned = true;
      return `_pivotSigned(${COSIGNERS}, ${coerce(ctx, e.who, { k: "address" })})`;
    case "struct": {
      const td = ctx.m.types.find((t) => t.name === e.name)!;
      const isRec = ctx.m.state.some((s) => s.layout === "records" && s.value.k === "named" && s.value.name === e.name);
      const parts = (td.fields ?? []).map((f) => {
        const v = e.fields.find((x) => x.name === f.name);
        return `${ident(f.name)}: ${v ? coerce(ctx, v.value, f.type) : zero(f.type)}`;
      });
      if (isRec) parts.push("_exists: true");
      return `${pascal(e.name)}({${parts.join(", ")}})`;
    }
    case "opaque":
      throw new Untranslatable(`[${e.lang}] ${e.text}`);
  }
}

function oneLine(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

/** Entoure de parenthèses si l'expression n'en a pas déjà une paire englobante. */
function paren(s: string): string {
  if (s.startsWith("(") && s.endsWith(")")) {
    let d = 0;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "(") d++;
      else if (s[i] === ")") d--;
      if (d === 0 && i < s.length - 1) return `(${s})`;
    }
    return s;
  }
  return `(${s})`;
}

function zero(t: Type): string {
  switch (t.k) {
    case "bool":
      return "false";
    case "address":
      return "address(0)";
    case "bytes32":
      return "bytes32(0)";
    case "string":
      return '""';
    case "bytes":
      return '""';
    case "uint":
    case "int":
      return "0";
    default:
      throw new Untranslatable(`valeur par défaut pour ${solType(t)}`);
  }
}

/**
 * Une branche d'un choix (`c ? a : b`, min, max) dont le résultat est de type `t` ; `other` est l'autre
 * branche. Un littéral est écrit dans ce type quand solc, laissé à lui-même, lui en donnerait un autre :
 * face à une valeur signée (`1000` serait un uint16, et solc refuse de choisir entre uint16 et int256),
 * ou face à un autre littéral (`c ? 1 : 0` serait un uint8, dont la suite du calcul déborderait à 255).
 */
function branch(ctx: Ctx, e: Expr, t: Type | undefined, other: Expr): string {
  if (e.k !== "lit" || !isIntType(e.type) || !isIntType(t) || (t.k !== "int" && other.k !== "lit")) return expr(ctx, e);
  const [lo, hi] = intBounds(t);
  let v: bigint;
  try {
    v = BigInt(e.value);
  } catch {
    return expr(ctx, e);
  }
  if (v < lo || v > hi) throw new Untranslatable(`littéral ${e.value} hors des bornes de ${solType(t)} dans un choix (?:, min, max)`);
  return `${solType(t)}(${e.value})`;
}

type IntType = Extract<Type, { k: "uint" | "int" }>;
const isIntType = (t: Type | undefined): t is IntType => t?.k === "uint" || t?.k === "int";
const COMPARISONS = ["==", "!=", "<", "<=", ">", ">="];
/** Opérations écrites entre un signé et un non signé quand un type signé contient les deux opérandes. */
const MIXABLE = ["+", "-", "*", "/", "%", "&", "|", "^"];
const intBounds = (t: IntType): [bigint, bigint] => (t.k === "uint" ? [0n, (1n << BigInt(t.bits)) - 1n] : [-(1n << BigInt(t.bits - 1)), (1n << BigInt(t.bits - 1)) - 1n]);

/**
 * Comparaison de deux entiers quand Solidity ne sait pas l'écrire telle quelle : un signé contre un non
 * signé (solc refuse, et une conversion directe replierait -1 en 2^256 - 1), ou un littéral hors des bornes
 * du type d'en face. La machine de référence compare des entiers mathématiques ; ici les deux côtés sont
 * portés dans un type qui les contient tous les deux — int256 tant que le non signé a moins de 256 bits,
 * sinon `_pivotCmp`. Rend `undefined` quand la comparaison ordinaire convient déjà.
 */
function compareInts(ctx: Ctx, e: Extract<Expr, { k: "bin" }>, lt: IntType, rt: IntType, l: string, r: string): string | undefined {
  interface Side { t: IntType; s: string }
  /** Un littéral hors des bornes du type d'en face : écrit dans le type de 256 bits qui le contient. */
  const wide = (x: Expr, other: IntType): Side | undefined | null => {
    if (x.k !== "lit") return undefined;
    let v: bigint;
    try {
      v = BigInt(x.value);
    } catch {
      return undefined;
    }
    const [lo, hi] = intBounds(other);
    if (v >= lo && v <= hi) return null; // solc lui donne le type d'en face
    const t: IntType = v < 0n || (other.k === "int" && v <= intBounds({ k: "int", bits: 256 })[1]) ? { k: "int", bits: 256 } : { k: "uint", bits: 256 };
    const [wlo, whi] = intBounds(t);
    if (v < wlo || v > whi) throw new Untranslatable(`littéral ${x.value} : hors des entiers de 256 bits`);
    return { t, s: `${solType(t)}(${x.value})` };
  };
  const wl = wide(e.l, rt);
  const wr = wide(e.r, lt);
  // un littéral dans les bornes du type d'en face, ou deux littéraux : comparaison ordinaire
  if (wl === null || wr === null || (e.l.k === "lit" && e.r.k === "lit")) return undefined;
  if (!wl && !wr && lt.k === rt.k) return undefined;
  const a: Side = wl ?? { t: lt, s: l };
  const b: Side = wr ?? { t: rt, s: r };
  const to256 = (x: Side): string => (x.t.bits === 256 ? x.s : `${x.t.k}256(${x.s})`);
  if (a.t.k === b.t.k) return `(${to256(a)} ${e.op} ${to256(b)})`;
  const [sg, us] = a.t.k === "int" ? [a, b] : [b, a];
  if (us.t.bits < 256) {
    // le non signé tient dans int256 : sa valeur n'y change pas
    const asInt = (x: Side): string => (x === us ? `int256(uint256(${x.s}))` : to256(x));
    return `(${asInt(a)} ${e.op} ${asInt(b)})`;
  }
  ctx.needs.add("cmpMixed");
  const cmp = `_pivotCmp(${to256(sg)}, ${us.s})`;
  // l op r  ⇔  signe(l - r) op 0
  return sg === a ? `(${cmp} ${e.op} 0)` : `(0 ${e.op} ${cmp})`;
}

function sameKind(a: Type, b: Type): boolean {
  return a.k === b.k && (a.k === "uint" || a.k === "int");
}
function widthOf(t: Type): number | undefined {
  return t.k === "uint" || t.k === "int" ? t.bits : undefined;
}

/** Convertit une expression vers le type attendu (élargissement implicite, cast explicite sinon). */
function coerce(ctx: Ctx, e: Expr, to: Type): string {
  const s = expr(ctx, e);
  if (e.k === "lit") return s;
  const from = typeOf(ctx, e);
  if (!from) return s;
  if ((from.k === "uint" || from.k === "int") && from.k === to.k && from.bits <= (to as { bits: number }).bits) return s;
  if (from.k === to.k && from.k !== "uint" && from.k !== "int") return s;
  if ((from.k === "uint" || from.k === "int") && (to.k === "uint" || to.k === "int")) return from.k === to.k ? castTo(from, to, s) : checkedSign(ctx, from, to, s);
  return s;
}

/** Changement de signe que le pivot n'a pas écrit : vérifié (voir CHECKED_CONVERSIONS), jamais replié. */
function checkedSign(ctx: Ctx, from: Extract<Type, { k: "uint" | "int" }>, to: Extract<Type, { k: "uint" | "int" }>, s: string): string {
  const ts = solType(to);
  if (to.k === "uint") {
    ctx.needs.add("toUint");
    const v = `_pivotToUint(${s}, type(${ts}).max)`;
    return to.bits === 256 ? v : `${ts}(${v})`;
  }
  // un non signé plus étroit tient toujours dans le signé d'arrivée
  if (from.bits < to.bits) return castTo(from, to, s);
  ctx.needs.add("toInt");
  const v = `_pivotToInt(${s}, type(${ts}).max)`;
  return to.bits === 256 ? v : `${ts}(${v})`;
}

function castTo(from: Type | undefined, to: Type, s: string): string {
  const ts = solType(to);
  if (!from) return `${ts}(${s})`;
  if (from.k === "uint" && to.k === "int") return `${ts}(int256(uint256(${s})))`;
  if (from.k === "int" && to.k === "uint") return `${ts}(uint256(int256(${s})))`;
  if (from.k === "address" && to.k === "bytes32") return `bytes32(uint256(uint160(${s})))`;
  if (from.k === "bytes32" && to.k === "address") return `address(uint160(uint256(${s})))`;
  // une empreinte lue comme un entier, puis réduite : solc refuse `uint64(bytes32)` en une seule conversion
  if (from.k === "bytes32" && to.k === "uint") return to.bits === 256 ? `uint256(${s})` : `${ts}(uint256(${s}))`;
  if (from.k === "bytes32" && to.k === "int") return `${ts}(int256(uint256(${s})))`;
  if (from.k === "uint" && to.k === "bytes32") return `bytes32(uint256(${s}))`;
  if (from.k === to.k && (from.k === "uint" || from.k === "int") && from.bits === (to as { bits: number }).bits) return s;
  return `${ts}(${s})`;
}

// ───────────────────────────── inférence de types

export function typeOf(ctx: Ctx, e: Expr): Type | undefined {
  const m = ctx.m;
  const structField = (t: Type | undefined, name: string): Type | undefined => {
    if (t?.k !== "named") return undefined;
    return m.types.find((x) => x.name === t.name)?.fields?.find((f) => f.name === name)?.type;
  };
  switch (e.k) {
    case "lit":
      return e.type;
    case "var":
      return ctx.scope.get(e.name);
    case "const":
      return m.consts.find((c) => c.name === e.name)?.type;
    case "caller":
    case "self":
      return { k: "address" };
    case "now":
      return { k: "uint", bits: 64 };
    case "value":
      return { k: "uint", bits: 256 };
    case "record":
    case "stateVal":
    case "mapGet":
      return m.state.find((s) => s.name === e.state)?.value;
    case "exists":
      return { k: "bool" };
    case "field":
      return structField(typeOf(ctx, e.of), e.name);
    case "index": {
      const t = typeOf(ctx, e.of);
      return t?.k === "array" ? t.of : t?.k === "bytes" || t?.k === "bytes32" || t?.k === "fbytes" ? { k: "uint", bits: 8 } : undefined;
    }
    case "key":
      return { k: "bytes32" };
    case "keyAddr":
      return { k: "address" };
    case "bin": {
      if (["==", "!=", "<", "<=", ">", ">=", "&&", "||"].includes(e.op)) return { k: "bool" };
      const l = typeOf(ctx, e.l);
      const r = typeOf(ctx, e.r);
      if (e.l.k === "lit") return r ?? l;
      if (e.r.k === "lit") return l ?? r;
      if (l && r && sameKind(l, r)) return widthOf(l)! >= widthOf(r)! ? l : r;
      // signé et non signé : le plus large, le gauche à largeur égale (comme la machine de référence)
      if (isIntType(l) && isIntType(r) && MIXABLE.includes(e.op)) return l.bits >= r.bits ? l : r;
      return l ?? r;
    }
    case "un":
      return e.op === "!" ? typeOf(ctx, e.e) : typeOf(ctx, e.e);
    case "cast":
      return e.to;
    case "cond":
      return typeOf(ctx, e.t.k === "lit" ? e.f : e.t);
    case "call":
      if (e.fn === "len" || e.fn === "balance") return { k: "uint", bits: 256 };
      if (e.fn === "decimals") return { k: "uint", bits: 8 };
      if (e.fn === "concat" || e.fn === "text") return { k: "string" };
      if (e.fn === "hash") return { k: "bytes32" };
      return typeOf(ctx, e.args[0].k === "lit" ? e.args[1] : e.args[0]);
    case "struct":
      return { k: "named", name: e.name };
    case "signed":
      return { k: "bool" };
    case "icall":
      return (m.functions ?? []).find((x) => x.name === e.fn)?.returns;
    case "xcall":
      // sans valeur renvoyée, la référence donne 0
      return e.returns ?? { k: "uint", bits: 256 };
    case "opaque":
      return undefined;
  }
}

// ───────────────────────────── adresses littérales

/** Keccak-256 (celui d'Ethereum, pas SHA3-256) d'une suite d'octets, en hexadécimal. */
export function keccak256Hex(data: Uint8Array): string {
  const RC = [0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n, 0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x80000001n, 0x8000000080008008n];
  const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  const M = (1n << 64n) - 1n;
  const rol = (x: bigint, n: number) => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M);
  const rate = 136;
  const padded = new Uint8Array(Math.ceil((data.length + 1) / rate) * rate);
  padded.set(data);
  padded[data.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const st: bigint[] = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let w = 0n;
      for (let j = 7; j >= 0; j--) w = (w << 8n) | BigInt(padded[off + i * 8 + j]);
      st[i] ^= w;
    }
    for (let round = 0; round < 24; round++) {
      const c = [0, 1, 2, 3, 4].map((x) => st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]);
      for (let x = 0; x < 5; x++) {
        const d = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
        for (let y = 0; y < 25; y += 5) st[x + y] ^= d;
      }
      const b: bigint[] = new Array(25).fill(0n);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(st[x + 5 * y], ROT[x + 5 * y]);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) st[x + 5 * y] = b[x + 5 * y] ^ (~b[((x + 1) % 5) + 5 * y] & M & b[((x + 2) % 5) + 5 * y]);
      st[0] ^= RC[round];
    }
  }
  let out = "";
  for (let i = 0; i < 4; i++) for (let j = 0; j < 8; j++) out += Number((st[i] >> BigInt(8 * j)) & 0xffn).toString(16).padStart(2, "0");
  return out;
}

/** Adresse de 20 octets écrite avec sa somme de contrôle (EIP-55), telle que solc l'exige. */
export function checksumAddress(address: string): string {
  const hex = address.slice(2).toLowerCase();
  const h = keccak256Hex(new TextEncoder().encode(hex));
  return `0x${[...hex].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join("")}`;
}

export function paramsOf(fields: FieldDef[]): string {
  return fields.map((f) => `${solType(f.type)} ${ident(f.name)}`).join(", ");
}
