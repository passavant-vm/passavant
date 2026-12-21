// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → ink! 5 (contrat natif Polkadot). PETIT générateur : peu de constructions,
// chacune écrite avec le comportement de la machine de référence (src/vm.ts), tout le reste BLOQUÉ
// avec sa raison (`stats.reasons`, et `Error::NotPorted` dans le code).
//
// Ce qui est écrit :
// - état : un champ par variable dans le `#[ink(storage)]`, ou une `ink::storage::Mapping<K, V>`
//   pour une table ; une clé jamais écrite vaut zéro, comme dans le pivot ;
// - calculs : dans le type que la machine leur donne, `checked_*` → `Error::ArithmeticOverflow` ;
//   diviseur nul → `Error::DivisionByZero` ; `cast` = `as` ; comparaisons, `&&`, `||`, `!`, `min`,
//   `max`, `cond` ;
// - `require`, `revert`, `if`, `while` (100 000 tours au plus, comme la machine : `OutOfGas`),
//   `return`, l'appelant (`self.env().caller()`), l'adresse du contrat ;
// - une ERREUR pivot est une variante de l'enum `Error` du contrat, rendue par le message sous
//   forme de `Err` : l'appel échoue avec ce nom, l'état est annulé par le protocole.
//
// Ce qui est bloqué : enregistrements, clés dérivées, événements, transferts, montant joint,
// heure, jetons, appels entre programmes, sous-programmes, cosignataires, textes, octets, structs,
// entiers de plus de 128 bits, mélange implicite de largeurs que Rust ne ferait pas sans perte.
//
// Compilation vérifiée hors ligne par `cargo contract check` (voir test/gen-ink.test.ts).
import { countOpaque, type Entrypoint, type PivotModule, type Type } from "./ir.ts";
import { ascii, claim, firstOpaque, ident, one, rustBody, rustConsts, terminates, typeName, Untranslatable, writesState, type RustTarget } from "./icp-sbf-rust.ts";

export interface InkProject {
  files: Record<string, string>;
  moduleName: string;
  /** point d'entrée pivot → nom de la méthode ink! et mode (`&self` / `&mut self`) */
  methods: Record<string, { method: string; mode: "view" | "mut" }>;
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
}

function rustType(t: Type): string {
  if (t.k === "uint" && [8, 16, 32, 64, 128].includes(t.bits)) return `u${t.bits}`;
  if (t.k === "int" && [8, 16, 32, 64, 128].includes(t.bits)) return `i${t.bits}`;
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "ink::primitives::AccountId";
  throw new Untranslatable(`${typeName(t)} : pas encore écrit pour ink!`);
}
const storable = (t: Type): boolean => t.k === "bool" || ((t.k === "uint" || t.k === "int") && [8, 16, 32, 64, 128].includes(t.bits));

/** nom snake_case du pivot → variante CamelCase de l'enum `Error` */
function variant(name: string): string {
  return name.split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0]!.toUpperCase() + w.slice(1)).join("") || "Err";
}

interface Field {
  rust: string;
  layout: "value" | "map";
  key?: Type;
  value: Type;
}

export function generateInk(m: PivotModule): InkProject {
  const moduleName = ident(m.name);
  const notes: string[] = [];
  const fields = new Map<string, Field>();
  const why = new Map<string, string>();
  const fieldNames = new Set<string>();
  for (const s of m.state) {
    try {
      if (s.layout === "records") throw new Untranslatable("enregistrement : pas encore écrit pour ink!");
      if (!storable(s.value)) throw new Untranslatable(`valeur ${typeName(s.value)} : seuls les entiers jusqu'à 128 bits et les booléens sont rangés`);
      if (s.layout === "map") {
        if (!s.key) throw new Untranslatable("table sans type de clé");
        rustType(s.key);
      }
      fields.set(s.name, { rust: claim(fieldNames, ident(s.name)), layout: s.layout, ...(s.layout === "map" ? { key: s.key! } : {}), value: s.value });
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

  // enum des erreurs du contrat : une variante par erreur déclarée du module, plus celles de la
  // machine que le moteur peut lever (ArithmeticOverflow, DivisionByZero, OutOfGas) et NotPorted
  const errTaken = new Set<string>();
  const errVariant = new Map<string, string>();
  for (const e of m.errors) errVariant.set(e.name, claim(errTaken, variant(e.name)));
  for (const e of ["ArithmeticOverflow", "DivisionByZero", "OutOfGas", "NotPorted"]) if (!errVariant.has(e)) errVariant.set(e, claim(errTaken, variant(e)));

  const target: RustTarget = {
    rustType,
    fail: (error) => {
      if (!errVariant.has(error)) errVariant.set(error, claim(errTaken, variant(error)));
      return `return Err(Error::${errVariant.get(error)})`;
    },
    state: (name) => {
      const f = field(name);
      return { layout: f.layout, ...(f.key ? { key: f.key } : {}), value: f.value };
    },
    readValue: (name) => `self.${field(name).rust}`,
    writeValue: (name, v) => [`self.${field(name).rust} = ${v};`],
    readMap: (name, key) => {
      const f = field(name);
      return `self.${f.rust}.get(&(${key})).unwrap_or(${zero(f.value)})`;
    },
    writeMap: (name, k, v) => [`self.${field(name).rust}.insert(&(${k}), &(${v}));`],
    caller: () => "self.env().caller()",
    self: () => "self.env().account_id()",
    ret: (v) => [v === undefined ? "return Ok(());" : `return Ok(${v});`],
  };

  const taken = new Set<string>([moduleName, "Contract", "Error"]);
  const { constName, lines: constLines } = rustConsts(m, target, new Set([...fieldNames]), notes);
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const methods: InkProject["methods"] = {};
  const fns: string[] = [];
  const fnNames = new Map<string, string>();
  for (const ep of m.entrypoints) fnNames.set(ep.name, claim(taken, ep.name));

  for (const ep of m.entrypoints) {
    const fn = fnNames.get(ep.name)!;
    const blocked = (reason: string) => {
      blockedNames.push(ep.name);
      reasons[ep.name] = [one(reason)];
      methods[ep.name] = { method: ep.name, mode: "mut" };
      const params: string[] = [];
      let all = true;
      for (const p of ep.params) {
        try {
          params.push(`_${ident(p.name)}: ${rustType(p.type)}`);
        } catch {
          all = false;
        }
      }
      let ret = "";
      try {
        if (ep.returns) ret = ` -> Result<${rustType(ep.returns)}, Error>`;
        else ret = " -> Result<(), Error>";
      } catch {
        ret = " -> Result<(), Error>";
      }
      fns.push("#[ink(message)]");
      fns.push(`pub fn ${fn}(&mut self${all && params.length ? `, ${params.join(", ")}` : ""})${ret} {`);
      fns.push(`    // TODO(port): ${ascii(reason)}`);
      fns.push(`    return Err(Error::NotPorted)`);
      fns.push("}", "");
    };
    if (countOpaque(ep) > 0) {
      blocked(firstOpaque(ep) ?? "élément opaque");
      continue;
    }
    if (ep.payable) {
      blocked("montant natif joint : pas encore porté vers ink! (tâche 4)");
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
      const ret = ` -> Result<${ep.returns ? rustType(ep.returns) : "()"}, Error>`;
      const body = rustBody(m, target, constName, ep, params, local);
      if (!terminates(ep.body)) body.push(...target.ret(undefined, undefined));
      const mut = writesState(ep);
      const mode = ep.view && !mut ? "view" : "mut";
      if (ep.view && mut) notes.push(`${ep.name} : déclarée en lecture seule mais elle écrit l'état ; écrite en &mut self, un &self en lecture seule ne le permettrait pas`);
      fns.push("#[ink(message)]");
      fns.push(`pub fn ${fn}(&${mut ? "mut " : ""}self${sig.length ? `, ${sig.join(", ")}` : ""})${ret} {`);
      for (const l of body) fns.push(`    ${l}`);
      fns.push("}", "");
      methods[ep.name] = { method: ep.name, mode };
      translatedNames.push(ep.name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      blocked(e.message);
    }
  }

  if (!m.entrypoints.length) {
    fns.push("#[ink(message)]", "pub fn rien(&self) -> Result<(), Error> {", "    return Ok(());", "}", "");
  }

  const structFields: string[] = [];
  const ctorInits: string[] = [];
  for (const f of fields.values()) {
    if (f.layout === "value") {
      structFields.push(`        pub ${f.rust}: ${rustType(f.value)},`);
      ctorInits.push(`                ${f.rust}: ${zero(f.value)},`);
    } else {
      structFields.push(`        pub ${f.rust}: ink::storage::Mapping<${rustType(f.key!)}, ${rustType(f.value)}>,`);
      ctorInits.push(`                ${f.rust}: ink::storage::Mapping::default(),`);
    }
  }

  const errorLines: string[] = ["    #[derive(Debug, PartialEq, Eq, Clone, parity_scale_codec::Encode, parity_scale_codec::Decode)]", "    #[cfg_attr(feature = \"std\", derive(scale_info::TypeInfo))]", "    pub enum Error {"];
  for (const [name, v] of errVariant) if (name !== "NotPorted") errorLines.push(`        ${v}, // ${ascii(name)}`);
  errorLines.push("        NotPorted,", "    }", "");

  const lines: string[] = [];
  lines.push(`// ${moduleName} — porté vers Polkadot (ink! 5) depuis ${ascii(m.source.chain)}${m.source.framework ? ` / ${ascii(m.source.framework)}` : ""}.`);
  lines.push(`// Généré depuis le format pivot ${m.pivot}. Licence d'origine : ${ascii(m.source.license ?? "inconnue")}.`);
  lines.push("// NON AUDITÉ. Une erreur pivot est un `Err(Error::…)` dont le nom est celui de l'erreur ; l'état est annulé par le protocole.");
  lines.push("// Un message bloqué existe (même nom) et rend `Err(Error::NotPorted)`.");
  lines.push("#![cfg_attr(not(feature = \"std\"), no_std, no_main)]");
  lines.push("// `wrapping_rem` n'est émis que pour `%` APRÈS le test `d == 0` (la machine : MIN % -1 vaut 0) ;");
  lines.push("// tout le reste passe par `checked_add/sub/mul/div`, comme la machine de référence.");
  lines.push("#![allow(clippy::arithmetic_side_effects)]");
  lines.push("// un `cast` du pivot est un `as` : la machine de référence ne borne pas une conversion explicite, Rust tronque pareil.");
  lines.push("#![allow(clippy::cast_possible_truncation)]");
  lines.push("#![allow(clippy::cast_sign_loss)]");
  lines.push("#![allow(clippy::cast_possible_wrap)]");
  lines.push("// les `return Ok(…)` en fin de message sont des retours explicites voulus.");
  lines.push("#![allow(clippy::needless_return)]");
  lines.push("#![allow(clippy::all)]");
  lines.push("");
  lines.push("#[ink::contract]");
  lines.push(`mod ${moduleName} {`);
  lines.push("");
  lines.push("    #[ink(storage)]");
  lines.push("    pub struct Contract {");
  lines.push(...structFields);
  lines.push("    }");
  lines.push("");
  lines.push(...errorLines);
  if (constLines.length) lines.push(...constLines.map((l) => `    ${l}`), "");
  lines.push("    impl Contract {");
  lines.push("        #[ink(constructor)]");
  lines.push("        pub fn new() -> Self {");
  lines.push("            Self {");
  lines.push(...ctorInits);
  lines.push("            }");
  lines.push("        }");
  lines.push("");
  for (const l of fns) lines.push(l === "" ? "" : `    ${l}`);
  lines.push("    }");
  lines.push("}");
  if (notes.length) lines.push("", ...notes.map((n) => `// ${ascii(n)}`));
  const src = `${lines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`;

  const toml = `[package]
name = "${moduleName}"
version = "0.1.0"
edition = "2021"

[dependencies]
ink = { version = "=5.1.1", default-features = false }
parity-scale-codec = { version = "=3.7.5", default-features = false, features = ["derive"] }
scale-info = { version = "=2.11.6", default-features = false, features = ["derive"] }

[lib]
name = "${moduleName}"
path = "src/lib.rs"
crate-type = ["cdylib"]

[features]
default = ["std"]
std = ["ink/std", "parity-scale-codec/std", "scale-info/std"]
ink-as-dependency = []

[profile.release]
overflow-checks = true
lto = true
codegen-units = 1

[workspace]
`;
  const porting = [
    `# ${moduleName} — notes de portage vers Polkadot (ink! 5)`,
    "",
    "Généré par `src/gen-ink.ts` depuis le format pivot. NON AUDITÉ.",
    "",
    `- Points d'entrée : ${m.entrypoints.length} ; traduits : ${translatedNames.length} ; bloqués : ${blockedNames.length}.`,
    "- Une erreur pivot est un `Err(Error::…)` : l'appel échoue avec le nom de l'erreur, l'état est annulé par le protocole.",
    "- Un message bloqué existe (même nom) et rend `Err(Error::NotPorted)`.",
    "- L'état vit dans le stockage du contrat (`#[ink(storage)]`) ; une `Mapping` absente vaut zéro, comme dans le pivot.",
    "- Une boucle s'arrête à 100 000 tours (`OutOfGas`), comme la machine de référence.",
    "- Compilation vérifiée hors ligne par `cargo contract check` (test/gen-ink.test.ts, PIVOT_INK=1).",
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
