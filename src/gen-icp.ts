// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Rust ic-cdk (canister Internet Computer). PETIT générateur : peu de
// constructions, chacune écrite avec le comportement de la machine de référence (src/vm.ts), tout
// le reste BLOQUÉ avec sa raison (`stats.reasons`, et `ic_cdk::trap("NotPorted")` dans le code).
//
// Ce qui est écrit :
// - état : une variable (`Cell<T>`) ou une table (`RefCell<BTreeMap<K, V>>`) d'entiers de 8 à 128
//   bits, signés ou non, et de booléens ; une clé de table peut être une adresse (Principal). Une
//   clé jamais écrite vaut zéro, comme dans le pivot ;
// - calculs : dans le type que la machine leur donne, `checked_*` → `ArithmeticOverflow` ; diviseur
//   nul → `DivisionByZero` ; `cast` = `as` ; comparaisons, `&&`, `||`, `!`, `min`, `max`, `cond` ;
// - `require`, `revert`, `if`, `while` (100 000 tours au plus, comme la machine : `OutOfGas`),
//   `return`, l'appelant (`msg_caller`), l'adresse du canister ;
// - une ERREUR pivot est un arrêt (`ic_cdk::trap`) dont le texte est exactement son nom : l'état est
//   annulé par le protocole, l'appelant lit le nom dans le rejet.
//
// Ce qui est bloqué : enregistrements, clés dérivées, événements, transferts, montant joint (un
// appel de canister ne porte pas de monnaie : un point d'entrée `payable` n'a pas d'équivalent),
// heure, jetons, appels entre programmes, sous-programmes, cosignataires, textes, octets, structs,
// entiers de plus de 128 bits, mélange implicite de largeurs que Rust ne ferait pas sans perte.
//
// Limites dites : l'état vit dans le tas du canister (thread_local) — il est PERDU à une mise à
// niveau du code, aucun pre_upgrade/post_upgrade n'est écrit. Une `view` qui écrit l'état devient
// un `update` (un `query` jetterait l'écriture). Joué contre la machine de référence par
// src/run-icp-gen.ts (PocketIC) : voir test/gen-icp.test.ts.
import { countOpaque, type Entrypoint, type PivotModule, type Type } from "./ir.ts";
import { ascii, claim, firstOpaque, ident, one, rustBody, rustConsts, rustStr, typeName, Untranslatable, writesState, type RustTarget } from "./icp-sbf-rust.ts";

export interface IcpProject {
  files: Record<string, string>;
  moduleName: string;
  /** point d'entrée pivot → méthode du canister et mode d'appel */
  methods: Record<string, { method: string; mode: "query" | "update" }>;
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
}

function rustType(t: Type): string {
  if (t.k === "uint" && [8, 16, 32, 64, 128].includes(t.bits)) return `u${t.bits}`;
  if (t.k === "int" && [8, 16, 32, 64, 128].includes(t.bits)) return `i${t.bits}`;
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "candid::Principal";
  throw new Untranslatable(`${typeName(t)} : pas encore écrit pour Internet Computer`);
}
const storable = (t: Type): boolean => t.k === "bool" || ((t.k === "uint" || t.k === "int") && [8, 16, 32, 64, 128].includes(t.bits));

interface Field {
  rust: string;
  layout: "value" | "map";
  key?: Type;
  value: Type;
}

export function generateIcp(m: PivotModule): IcpProject {
  const moduleName = ident(m.name);
  const notes: string[] = [];
  const fields = new Map<string, Field>();
  const why = new Map<string, string>();
  const statics = new Set<string>();
  for (const s of m.state) {
    try {
      if (s.layout === "records") throw new Untranslatable("enregistrement : pas encore écrit pour Internet Computer");
      if (!storable(s.value)) throw new Untranslatable(`valeur ${typeName(s.value)} : seuls les entiers jusqu'à 128 bits et les booléens sont rangés`);
      if (s.layout === "map") {
        if (!s.key) throw new Untranslatable("table sans type de clé");
        rustType(s.key);
      }
      fields.set(s.name, { rust: claim(statics, ident(s.name).toUpperCase()), layout: s.layout, ...(s.layout === "map" ? { key: s.key! } : {}), value: s.value });
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      why.set(s.name, e.message);
      notes.push(`état ${s.name} : ${e.message}`);
    }
  }

  const field = (name: string): Field => {
    const f = fields.get(name);
    if (!f) throw new Untranslatable(`état ${name} : ${why.get(name) ?? "inconnu"}`);
    return f;
  };
  const zero = (t: Type): string => (t.k === "bool" ? "false" : "0");
  const target: RustTarget = {
    rustType,
    fail: (error) => `ic_cdk::trap(${rustStr(error)})`,
    state: (name) => {
      const f = field(name);
      return { layout: f.layout, ...(f.key ? { key: f.key } : {}), value: f.value };
    },
    // Chaque accès est un `with` complet : jamais un `with` dans un autre (RefCell paniquerait).
    readValue: (name) => `${field(name).rust}.with(|c| c.get())`,
    writeValue: (name, v) => [`${field(name).rust}.with(|c| c.set(${v}));`],
    readMap: (name, key) => {
      const f = field(name);
      return `{ let k: ${rustType(f.key!)} = ${key}; ${f.rust}.with(|t| t.borrow().get(&k).copied().unwrap_or(${zero(f.value)})) }`;
    },
    writeMap: (name, k, v) => [`${field(name).rust}.with(|t| { t.borrow_mut().insert(${k}, ${v}); });`],
    caller: () => "ic_cdk::api::msg_caller()",
    self: () => "ic_cdk::api::canister_self()",
    ret: (v) => [v === undefined ? "return;" : `return ${v};`],
  };

  const taken = new Set<string>([moduleName]);
  const { constName, lines: constLines } = rustConsts(m, target, new Set(statics), notes);
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const methods: IcpProject["methods"] = {};
  const fns: string[] = [];
  const fnNames = new Map<string, string>();
  for (const ep of m.entrypoints) fnNames.set(ep.name, claim(taken, ep.name));

  for (const ep of m.entrypoints) {
    const fn = fnNames.get(ep.name)!;
    // le nom public de la méthode reste celui du pivot, même si la fonction Rust a dû être renommée
    const attr = (mode: "query" | "update") => `#[ic_cdk::${mode}${fn === ep.name ? "" : `(name = ${rustStr(ep.name)})`}]`;
    const blocked = (reason: string) => {
      blockedNames.push(ep.name);
      reasons[ep.name] = [one(reason)];
      methods[ep.name] = { method: ep.name, mode: "update" };
      const params: string[] = [];
      let all = true;
      for (const p of ep.params) {
        try {
          params.push(`_${ident(p.name)}: ${rustType(p.type)}`);
        } catch {
          all = false; // un paramètre sans type Candid écrit ici : la méthode n'en déclare aucun, et échoue quand même
        }
      }
      let ret = "";
      try {
        if (ep.returns) ret = ` -> ${rustType(ep.returns)}`;
      } catch {
        ret = "";
      }
      fns.push(attr("update"));
      fns.push(`fn ${fn}(${all ? params.join(", ") : ""})${ret} {`);
      fns.push(`    // TODO(port): ${ascii(reason)}`);
      fns.push(`    ic_cdk::trap("NotPorted")`);
      fns.push("}", "");
    };
    if (countOpaque(ep) > 0) {
      blocked(firstOpaque(ep) ?? "élément opaque");
      continue;
    }
    if (ep.payable) {
      blocked("montant natif joint : un appel de canister ne porte pas de monnaie");
      continue;
    }
    try {
      const local = new Set(taken);
      const params = new Map<string, string>();
      const sig: string[] = [];
      for (const p of ep.params) {
        const n = claim(local, p.name);
        params.set(p.name, n);
        sig.push(`${n}: ${rustType(p.type)}`);
      }
      const ret = ep.returns ? ` -> ${rustType(ep.returns)}` : "";
      const body = rustBody(m, target, constName, ep, params, local);
      const mode = ep.view && !writesState(ep) ? "query" : "update";
      if (ep.view && mode === "update") notes.push(`${ep.name} : déclarée en lecture seule mais elle écrit l'état ; écrite en update, un query jetterait l'écriture`);
      fns.push(attr(mode));
      fns.push(`fn ${fn}(${sig.join(", ")})${ret} {`);
      for (const l of body) fns.push(`    ${l}`);
      fns.push("}", "");
      methods[ep.name] = { method: ep.name, mode };
      translatedNames.push(ep.name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      blocked(e.message);
    }
  }
  if (!m.entrypoints.length) fns.push("#[ic_cdk::update]", "fn rien() {}", "");

  const cells: string[] = [];
  for (const f of fields.values()) {
    if (f.layout === "value") cells.push(`    static ${f.rust}: std::cell::Cell<${rustType(f.value)}> = const { std::cell::Cell::new(${zero(f.value)}) };`);
    else cells.push(`    static ${f.rust}: std::cell::RefCell<std::collections::BTreeMap<${rustType(f.key!)}, ${rustType(f.value)}>> = const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };`);
  }

  const lines: string[] = [];
  lines.push(`// ${moduleName} — porté vers Internet Computer (ic-cdk) depuis ${ascii(m.source.chain)}${m.source.framework ? ` / ${ascii(m.source.framework)}` : ""}.`);
  lines.push(`// Généré depuis le format pivot ${m.pivot}. Licence d'origine : ${ascii(m.source.license ?? "inconnue")}.`);
  lines.push("// NON AUDITÉ. Une erreur pivot est un trap dont le texte est son nom (ArithmeticOverflow, DivisionByZero, OutOfGas compris).");
  lines.push("// Une méthode qui trappe \"NotPorted\" n'est PAS traduite : la raison est au-dessus du trap.");
  lines.push("// L'état est dans le tas du canister : il est perdu à une mise à niveau du code (pas de pre_upgrade/post_upgrade).");
  lines.push("#![allow(unused_mut, unused_variables, unused_parens, unused_braces, unreachable_code, dead_code, clippy::all)]");
  lines.push("");
  if (cells.length) lines.push("thread_local! {", ...cells, "}", "");
  if (constLines.length) lines.push(...constLines, "");
  lines.push(...fns);
  lines.push("ic_cdk::export_candid!();");
  if (notes.length) lines.push("", ...notes.map((n) => `// ${ascii(n)}`));
  const src = `${lines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`;
  const toml = `[package]
name = "${moduleName}"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
ic-cdk = "=0.20.3"
candid = "=0.10.41"

[profile.release]
opt-level = 3
lto = true
codegen-units = 1
panic = "abort"
overflow-checks = true

[workspace]
`;
  const porting = [
    `# ${moduleName} — notes de portage vers Internet Computer`,
    "",
    "Généré par `src/gen-icp.ts` depuis le format pivot. NON AUDITÉ.",
    "",
    `- Points d'entrée : ${m.entrypoints.length} ; traduits : ${translatedNames.length} ; bloqués : ${blockedNames.length}.`,
    "- Une erreur pivot est un `ic_cdk::trap` dont le texte est le nom de l'erreur ; l'état est annulé par le protocole.",
    "- Une méthode bloquée existe (même nom) et trappe `NotPorted`.",
    "- L'état est dans le tas du canister : il est perdu à une mise à niveau (aucun `pre_upgrade`/`post_upgrade`).",
    "- Un appel de canister ne porte pas de monnaie : rien de `payable` n'est traduit.",
    "- Une boucle s'arrête à 100 000 tours (`OutOfGas`), comme la machine de référence ; le plafond d'instructions du protocole peut tomber avant.",
    "- Compilation vérifiée par `cargo check --offline --target wasm32-unknown-unknown` ; comportement rejoué sous PocketIC par `src/run-icp-gen.ts` pour les scénarios de `test/gen-icp.test.ts` seulement.",
    "",
    ...(blockedNames.length ? ["## Bloqués", "", ...blockedNames.map((n) => `- \`${n}\` : ${reasons[n]![0]}`), ""] : []),
    ...(notes.length ? ["## Notes", "", ...notes.map((n) => `- ${n}`), ""] : []),
  ].join("\n");
  return {
    moduleName,
    methods,
    files: { "Cargo.toml": toml, "src/lib.rs": src, "PORTING_NOTES.md": porting },
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
  };
}
