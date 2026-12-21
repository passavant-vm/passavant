// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → NEAR (near-sdk 5.x, Rust).
//
// Même contrat que les autres générateurs : tout élément `opaque` (ou non traduisible ici)
// devient un TODO, et le point d'entrée concerné s'arrête d'emblée sur
// `env::panic_str("NotPorted")`. Rien n'est deviné. Le résultat donne, point d'entrée par
// point d'entrée, s'il est traduit ou bloqué, et pourquoi (`stats`).
//
// Choix de modèle (repris dans PORTING_NOTES.md généré) :
// - état     → champs de la struct `#[near(contract_state)]` ; `map` → `store::LookupMap<K, V>`
//   (case jamais écrite = valeur nulle) ; `records` → `LookupMap<CryptoHash, T>` (présent / absent) ;
// - clés     → SHA-256 des parties sérialisées en borsh ;
// - erreurs  → arrêt de l'appel avec un message stable : le NOM de l'erreur pivot ;
// - events   → lignes de journal NEP-297 (`EVENT_JSON:{…}`), par `#[near(event_json(…))]` ;
// - natif    → yoctoNEAR ; entrée par le montant joint (`#[payable]`), sortie par
//   `Promise::new(..).transfer(..)` : un REÇU exécuté après l'appel ;
// - jetons   → NEP-141 : tout y est asynchrone et il n'y a pas d'autorisation (allowance) :
//   transferts, soldes et décimales sont BLOQUÉS plutôt que simulés ;
// - entiers  → u8…u128, i8…i128, un `U256` (crate `uint`) pour 256 bits non signés et un `I256`
//   (complément à deux dans un U256) pour les entiers signés au-delà de 128 bits ; l'arithmétique passe
//   par des fonctions qui arrêtent l'appel en cas de dépassement (`ArithmeticOverflow`) ou de
//   division par zéro (`DivisionByZero`), comme la machine de référence ;
// - sous-programmes (`icall`) → dépliés dans le pivot par `inlineSubprograms` (gen-anchor.ts) ; ce qui
//   ne se déplie pas sans changer l'ordre ou le nombre des appels bloque le point d'entrée ;
// - cosignataires (`signed`) → même convention que l'interpréteur NEAR (near-host/src/pivot_host.rs) :
//   signature ed25519, le compte du signataire est le compte implicite de sa clé, usage unique.
import { inlineSubprograms } from "./gen-anchor.ts";
import { countOpaque, stmtExprs, walkExpr, walkStmts, type Asset, type Entrypoint, type Expr, type Party, type PivotModule, type Stmt, type Type } from "./ir.ts";

export interface NearOptions {
  /** nom de la struct du contrat (défaut : le nom du module en PascalCase) */
  contractName?: string;
  /** nom du crate (défaut : `<nom>_near`) */
  crateName?: string;
  generator?: string;
  /** version de near-sdk (défaut : 5.28.0) */
  sdkVersion?: string;
  /** chaîne Rust (défaut : 1.94.0) */
  toolchain?: string;
}

export interface NearProject {
  /** chemin relatif → contenu */
  files: Record<string, string>;
  contractName: string;
  crateName: string;
  /** nom de l'enum des événements NEP-297 (s'il y en a) */
  eventEnum: string;
  /** points d'entrée générés / bloqués par `NotPorted`, avec la raison de chaque blocage */
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
  warnings: string[];
}

const KEYWORDS = new Set([
  "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen", "env", "near", "require",
]);

export function snake(s: string): string {
  if (/^[A-Z0-9_]+$/.test(s)) return s.toLowerCase();
  return s
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .toLowerCase();
}
export function pascal(s: string): string {
  return snake(s)
    .split("_")
    .filter(Boolean)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join("");
}
/** Identifiant Rust d'un nom pivot (mot réservé → suffixe `_`). */
export function ident(s: string): string {
  const c = snake(s);
  return KEYWORDS.has(c) || /^[0-9]/.test(c) ? `${c}_` : c;
}

/** Compte NEAR tenant lieu d'adresse nulle : `system`, que personne ne peut posséder. */
export const NEAR_ZERO_ACCOUNT = "system";

class Untranslatable extends Error {}

interface Num {
  rs: string;
  /** U256 (crate uint) ou I256 (complément à deux dans un U256), et non un entier primitif */
  big: boolean;
  signed: boolean;
  bits: number;
}

function num(t: Type | undefined): Num | undefined {
  if (!t) return undefined;
  if (t.k === "uint") {
    for (const b of [8, 16, 32, 64, 128]) if (t.bits <= b) return { rs: `u${b}`, big: false, signed: false, bits: b };
    return { rs: "U256", big: true, signed: false, bits: 256 };
  }
  if (t.k === "int") {
    for (const b of [8, 16, 32, 64, 128]) if (t.bits <= b) return { rs: `i${b}`, big: false, signed: true, bits: b };
    return { rs: "I256", big: true, signed: true, bits: 256 };
  }
  return undefined;
}
const tag = (n: Num) => n.rs.toLowerCase();
const zeroOf = (n: Num) => (n.big ? `${n.rs}::zero()` : `0${n.rs}`);

/** Type Rust d'un type pivot, tel qu'il est rangé et calculé ; lève Untranslatable sans équivalent NEAR. */
export function nearType(t: Type): string {
  switch (t.k) {
    case "uint":
      return num(t)!.rs;
    case "int":
      return num(t)!.rs;
    case "bool":
      return "bool";
    case "address":
      return "AccountId";
    case "bytes32":
      return "CryptoHash";
    case "fbytes":
      return `[u8; ${t.len}]`;
    case "bytes":
      return "Vec<u8>";
    case "string":
      return "String";
    case "array":
      if (t.len !== undefined) {
        if (t.len > 32) throw new Untranslatable(`tableau de taille fixe ${t.len} (serde s'arrête à 32 éléments)`);
        return `[${nearType(t.of)}; ${t.len}]`;
      }
      return `Vec<${nearType(t.of)}>`;
    case "named":
      return pascal(t.name);
    case "opaque":
      throw new Untranslatable(`type source non traduit : ${t.text}`);
  }
}

/** Type à la frontière JSON (paramètres, valeurs renvoyées, événements) : 128 bits en chaîne décimale, empreinte en base58. */
function apiType(t: Type): string {
  const n = num(t);
  if (n && !n.big && n.bits === 128) return n.signed ? "I128" : "U128";
  if (t.k === "bytes32") return "Base58CryptoHash";
  return nearType(t);
}
function toApi(s: string, t: Type): string {
  const n = num(t);
  if (n && !n.big && n.bits === 128) return `${n.signed ? "I128" : "U128"}(${s})`;
  if (t.k === "bytes32") return `Base58CryptoHash::from(${s})`;
  return s;
}

interface Ctx {
  m: PivotModule;
  ep: Entrypoint;
  scope: Map<string, Type | undefined>;
  assigned: Set<string>;
  needs: Set<string>;
  failed: Set<string>;
  reasons: string[];
  returns?: Type;
  eventEnum: string;
  warnings: Set<string>;
  /** pourquoi un appel de sous-programme n'a pas été déplié (voir inlineSubprograms) */
  why: WeakMap<object, string>;
  /** le point d'entrée lit `signed` : les cosignatures sont vérifiées en tête, dans `cosigners_` */
  cosign: boolean;
}

const BUILTIN_ERRORS: Record<string, string> = {
  NotPorted: "point d'entrée non traduit",
  NotPayable: "montant joint refusé (message de near-sdk : « Method … doesn't accept deposit »)",
  AlreadyExists: "enregistrement déjà créé",
  RecordMissing: "enregistrement absent",
  IncorrectNativeAmount: "le montant joint n'est pas le montant annoncé",
  InsufficientBalance: "solde du contrat insuffisant",
  ArithmeticOverflow: "dépassement d'entier",
  DivisionByZero: "division par zéro",
  TextTooLong: "texte de plus de 1 024 octets",
  IndexOutOfBounds: "index hors du tableau",
  MissingReturn: "chemin sans valeur renvoyée",
  BadSignature: "cosignature refusée : mal formée, fausse, ou déjà utilisée",
};

/** Le point d'entrée reçoit-il de la monnaie native ? (même règle que la machine de référence) */
function isPayable(ep: Entrypoint): boolean {
  if (ep.payable) return true;
  let p = false;
  walkStmts(ep.body, (s) => {
    if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address" && s.from.expr.k === "caller") p = true;
  });
  return p || JSON.stringify(ep.body).includes('{"k":"value"}');
}

export function generateNear(module: PivotModule, opts: NearOptions = {}): NearProject {
  // sous-programmes : dépliés dans le pivot (même comportement, vérifié sur la machine de référence)
  const { m, why } = inlineSubprograms(module);
  const sdk = opts.sdkVersion ?? "5.28.0";
  const typeNames = new Set(m.types.map((t) => pascal(t.name)));
  const contractName = opts.contractName ?? (typeNames.has(pascal(m.name)) || pascal(m.name) === "Event" ? `${pascal(m.name)}Contract` : pascal(m.name));
  const crateName = opts.crateName ?? `${snake(m.name)}_near`;
  const eventEnum = typeNames.has("Event") || contractName === "Event" ? "ContractEvent" : "Event";
  const needs = new Set<string>();
  const warnings = new Set<string>();
  const mk = (ep: Entrypoint): Ctx => ({ m, ep, scope: new Map(ep.params.map((p) => [p.name, p.type])), assigned: new Set(), needs, failed: new Set(), reasons: [], eventEnum, warnings, why, cosign: false });
  const blank = mk({ name: "_", params: [], body: [] });

  // ── déclarations de types (un type sans équivalent est rangé en octets, et signalé)
  const declType = (t: Type, where: string, api = false): string => {
    try {
      if (t.k === "uint" && ![8, 16, 32, 64, 128, 256].includes(t.bits)) warnings.add(`\`${where}\` : uint${t.bits} est élargi à ${num(t)!.rs} — les débordements ne se produisent plus à ${t.bits} bits.`);
      if (t.k === "int" && ![8, 16, 32, 64, 128, 256].includes(t.bits)) warnings.add(`\`${where}\` : int${t.bits} est élargi à ${num(t)!.rs}.`);
      return api ? apiType(t) : nearType(t);
    } catch (e) {
      warnings.add(`\`${where}\` : ${(e as Error).message} — rangé en octets bruts (Vec<u8>), à reprendre à la main.`);
      return "Vec<u8>";
    }
  };

  const epNames = new Set(m.entrypoints.map((e) => ident(e.name)));
  const fns: string[] = [];
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const reasons: Record<string, string[]> = {};
  for (const ep of m.entrypoints) {
    const ctx = mk(ep);
    const r = fn(ctx, declType);
    fns.push(r.text);
    if (r.blocked) {
      blockedNames.push(ep.name);
      reasons[ep.name] = [...new Set(ctx.reasons)];
    } else translatedNames.push(ep.name);
  }

  const o: string[] = [];
  // constantes (un U256 ne peut pas être `const` : il est recopié à l'usage)
  const consts: string[] = [];
  for (const c of m.consts) {
    if (num(c.type)?.big) continue;
    try {
      consts.push(`pub const ${c.name.toUpperCase()}: ${c.type.k === "string" ? "&str" : nearType(c.type)} = ${c.type.k === "string" && c.value.k === "lit" ? JSON.stringify(c.value.value) : constExpr(blank, c.value, c.type)};`);
    } catch (e) {
      consts.push(`// TODO(port): constante ${c.name} non traduite (${one((e as Error).message)})`);
    }
  }
  if (consts.length) o.push(...consts, "");

  for (const t of m.types) {
    if (t.doc) o.push(`/// ${one(t.doc)}`);
    o.push("#[near(serializers = [borsh, json])]");
    if (t.kind === "enum") {
      o.push("#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]", `pub enum ${pascal(t.name)} {`, ...(t.variants ?? []).map((v, i) => `${i === 0 ? "    #[default]\n" : ""}    ${pascal(v)},`), "}", "");
    } else {
      o.push("#[derive(Clone, Debug, PartialEq)]", `pub struct ${pascal(t.name)} {`);
      const zeros: string[] = [];
      for (const f of t.fields ?? []) {
        if (f.doc) o.push(`    /// ${one(f.doc)}`);
        const rs = declType(f.type, `${t.name}.${f.name}`);
        if (rs === "u128" || rs === "i128") {
          needs.add(`dec_${rs}`);
          o.push(`    #[serde(with = "dec_${rs}")]`);
        }
        o.push(`    pub ${ident(f.name)}: ${rs},`);
        zeros.push(`${ident(f.name)}: ${safeZero(blank, f.type)}`);
      }
      o.push("}", "", `impl Default for ${pascal(t.name)} {`, "    fn default() -> Self {", `        Self { ${zeros.join(", ")} }`, "    }", "}", "");
    }
  }

  if (needs.has("cosign")) o.push(...COSIGNATURE_DECL);
  if (m.events.length) {
    o.push("/// Événements du contrat, écrits au journal au format NEP-297 (`EVENT_JSON:{…}`).", `#[near(event_json(standard = ${JSON.stringify(m.name)}))]`, `pub enum ${eventEnum} {`);
    for (const e of m.events) {
      o.push('    #[event_version("1.0.0")]');
      o.push(e.fields.length ? `    ${pascal(e.name)} { ${e.fields.map((f) => `${ident(f.name)}: ${declType(f.type, `${e.name}.${f.name}`, true)}`).join(", ")} },` : `    ${pascal(e.name)},`);
    }
    o.push("}", "");
  }

  // état du contrat
  o.push(`/// État du contrat. Sans appel d'initialisation : le premier appel part de l'état nul (\`Default\`).`, "#[near(contract_state)]", `pub struct ${contractName} {`);
  const init: string[] = [];
  m.state.forEach((s, i) => {
    if (s.doc) o.push(`    /// ${one(s.doc)}`);
    const v = declType(s.value, s.name);
    const prefix = i < 26 ? `b"${String.fromCharCode(97 + i)}"` : `b"s${i}".as_slice()`;
    if (s.layout === "value") {
      o.push(`    ${ident(s.name)}: ${v},`);
      init.push(`${ident(s.name)}: ${safeZero(blank, s.value)}`);
    } else {
      o.push(`    ${ident(s.name)}: LookupMap<${s.layout === "map" ? declType(s.key!, s.name) : "CryptoHash"}, ${v}>,`);
      init.push(`${ident(s.name)}: LookupMap::new(${prefix})`);
    }
  });
  o.push("}", "", `impl Default for ${contractName} {`, "    fn default() -> Self {", `        Self { ${init.join(", ")} }`, "    }", "}", "");

  o.push("#[near]", `impl ${contractName} {`);
  const body: string[] = [];
  for (const k of m.keyFns) {
    const name = `derive_${snake(k.name)}_key`;
    if (epNames.has(name)) continue;
    try {
      const ps = k.params.map((p) => ({ decl: `${ident(p.name)}: ${apiType(p.type)}`, arg: isCopyType(m, p.type) ? fromApi(ident(p.name), p.type) : `&${fromApi(ident(p.name), p.type)}` }));
      if (k.doc) body.push(`/// ${one(k.doc)}`);
      body.push(`/// Clé d'un enregistrement (différente de l'adresse ou de l'identifiant d'origine).`);
      body.push(`pub fn ${name}(&self, ${ps.map((p) => p.decl).join(", ")}) -> Base58CryptoHash {`, `    Base58CryptoHash::from(key_${snake(k.name)}(${ps.map((p) => p.arg).join(", ")}))`, "}", "");
    } catch {
      /* clé à paramètre non traduit : pas d'accès public */
    }
  }
  for (const s of m.state) {
    const g = `get_${snake(s.name)}`;
    if (epNames.has(g)) continue;
    try {
      const v = apiType(s.value);
      const f = `self.${ident(s.name)}`;
      body.push(`/// Lecture de l'état \`${s.name}\`.`);
      if (s.layout === "records") body.push(`pub fn ${g}(&self, key: Base58CryptoHash) -> Option<${v}> {`, `    ${f}.get(&CryptoHash::from(key)).cloned()`, "}", "");
      else if (s.layout === "map") body.push(`pub fn ${g}(&self, key: ${apiType(s.key!)}) -> ${v} {`, `    ${toApi(readOr(blank, `${f}.get(&${fromApi("key", s.key!)})`, s.value), s.value)}`, "}", "");
      else body.push(`pub fn ${g}(&self) -> ${v} {`, `    ${toApi(isCopyType(m, s.value) ? f : `${f}.clone()`, s.value)}`, "}", "");
    } catch {
      /* pas de lecteur pour ce type */
    }
  }
  body.push(fns.join("\n\n"));
  o.push(...indent(body), "}", "");

  // fonctions privées
  for (const k of m.keyFns) {
    try {
      const ps = k.params.map((p) => `${ident(p.name)}: ${isCopyType(m, p.type) ? "" : "&"}${nearType(p.type)}`);
      o.push(`/// Clé \`${k.name}\` : SHA-256 des parties sérialisées (borsh).`, `fn key_${snake(k.name)}(${ps.join(", ")}) -> CryptoHash {`, `    env::sha256_array(&borsh::to_vec(&${keyParts(k.parts.map((p) => (p.k === "lit" ? JSON.stringify(p.value) : ident(p.name))))}).unwrap())`, "}", "");
    } catch (e) {
      o.push(`// TODO(port): clé ${k.name} non traduite (${one((e as Error).message)})`, "");
    }
  }
  o.push(...helpers(needs));

  let code = o.join("\n");
  const head: string[] = [];
  head.push(`//! ${contractName} — porté depuis ${m.source.chain}${m.source.framework ? `/${m.source.framework}` : ""} \`${m.name}\`${m.source.programId ? ` (${m.source.programId})` : ""} via le format pivot.`);
  head.push(`//! ${opts.generator ?? "Généré par pivot-ir (gen-near)"}. Lire PORTING_NOTES.md avant tout déploiement.`);
  head.push(`//! Licence du programme d'origine : ${(m.source.license ?? "inconnue").replace(/\s*\(.*$/, "")}.`);
  head.push("#![allow(unused_variables, unused_mut, unused_parens, unreachable_code, dead_code, clippy::all)]");
  const uses = (re: RegExp) => re.test(code);
  const json = ["Base58CryptoHash", "U128", "I128"].filter((n) => uses(new RegExp(`\\b${n}\\b`)));
  if (json.length) head.push(`use near_sdk::json_types::${json.length > 1 ? `{${json.join(", ")}}` : json[0]};`);
  if (uses(/\bLookupMap\b/)) head.push("use near_sdk::store::LookupMap;");
  const wanted: Record<string, RegExp> = { borsh: /\bborsh::to_(vec|writer)/, env: /\benv::/, near: /./, require: /\brequire!/, AccountId: /\bAccountId\b/, CryptoHash: /\bCryptoHash\b/, NearToken: /\bNearToken::/, Promise: /\bPromise::/ };
  const root = Object.keys(wanted).filter((n) => uses(wanted[n]));
  head.push(`use near_sdk::{${root.join(", ")}};`, "");
  if (uses(/\bI256\b/)) code = `${I256_DECL}\n${code}`;
  if (uses(/\b[UI]256\b/)) code = `${U256_DECL}\n${code}`;
  const files: Record<string, string> = {};
  files["src/lib.rs"] = `${head.join("\n")}\n${code}`;
  files["Cargo.toml"] = cargoToml(crateName, sdk, m, uses(/\b[UI]256\b/));
  files["rust-toolchain.toml"] = `[toolchain]\nchannel = "${opts.toolchain ?? "1.94.0"}"\ntargets = ["wasm32-unknown-unknown"]\n`;
  files[".gitignore"] = "target\n";
  files["PORTING_NOTES.md"] = notes(m, contractName, blockedNames, reasons, [...warnings]);
  return { files, contractName, crateName, eventEnum, stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons }, warnings: [...warnings] };
}

const U256_DECL = `uint::construct_uint! {
    /// Entier non signé de 256 bits. JSON : chaîne décimale ; stockage (borsh) : 32 octets, poids faible d'abord.
    pub struct U256(4);
}
impl near_sdk::borsh::BorshSerialize for U256 {
    fn serialize<W: near_sdk::borsh::io::Write>(&self, writer: &mut W) -> near_sdk::borsh::io::Result<()> {
        writer.write_all(&self.to_little_endian())
    }
}
impl near_sdk::borsh::BorshDeserialize for U256 {
    fn deserialize_reader<R: near_sdk::borsh::io::Read>(reader: &mut R) -> near_sdk::borsh::io::Result<Self> {
        let mut bytes = [0u8; 32];
        reader.read_exact(&mut bytes)?;
        Ok(U256::from_little_endian(&bytes))
    }
}
impl near_sdk::serde::Serialize for U256 {
    fn serialize<S: near_sdk::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}
impl<'de> near_sdk::serde::Deserialize<'de> for U256 {
    fn deserialize<D: near_sdk::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as near_sdk::serde::Deserialize>::deserialize(deserializer)?;
        U256::from_dec_str(&text).map_err(|_| <D::Error as near_sdk::serde::de::Error>::custom("entier décimal de 256 bits attendu"))
    }
}
`;

const I256_DECL = `/// Entier signé de 256 bits, en complément à deux dans un U256.
/// JSON : chaîne décimale (signe « - ») ; stockage (borsh) : 32 octets, poids faible d'abord.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct I256(pub U256);
impl I256 {
    pub fn zero() -> Self {
        I256(U256::zero())
    }
    pub fn one() -> Self {
        I256(U256::one())
    }
    pub fn is_neg(self) -> bool {
        self.0.bit(255)
    }
    pub fn from_i128(x: i128) -> Self {
        if x >= 0 { I256(U256::from(x as u128)) } else { I256(!U256::from(!x as u128)) }
    }
    /// Valeur absolue (2^255 pour le plus petit entier).
    pub fn abs_u(self) -> U256 {
        if self.is_neg() { (!self.0).overflowing_add(U256::one()).0 } else { self.0 }
    }
    /// Signe et valeur absolue → entier, s'il tient sur 256 bits signés.
    pub fn from_sign_mag(neg: bool, mag: U256) -> Option<Self> {
        let limit = U256::one() << 255;
        if neg {
            if mag > limit { None } else { Some(I256((!mag).overflowing_add(U256::one()).0)) }
        } else if mag >= limit {
            None
        } else {
            Some(I256(mag))
        }
    }
    pub fn checked_add(self, o: Self) -> Option<Self> {
        let r = I256(self.0.overflowing_add(o.0).0);
        if self.is_neg() == o.is_neg() && r.is_neg() != self.is_neg() { None } else { Some(r) }
    }
    pub fn checked_sub(self, o: Self) -> Option<Self> {
        let r = I256(self.0.overflowing_sub(o.0).0);
        if self.is_neg() != o.is_neg() && r.is_neg() != self.is_neg() { None } else { Some(r) }
    }
    pub fn checked_mul(self, o: Self) -> Option<Self> {
        Self::from_sign_mag(self.is_neg() != o.is_neg(), self.abs_u().checked_mul(o.abs_u())?)
    }
    /// Division tronquée vers zéro ; \`None\` si le diviseur est nul ou si le quotient sort du type.
    pub fn checked_div(self, o: Self) -> Option<Self> {
        if o.0.is_zero() {
            return None;
        }
        Self::from_sign_mag(self.is_neg() != o.is_neg(), self.abs_u() / o.abs_u())
    }
    /// Reste du signe du dividende (diviseur non nul).
    pub fn rem(self, o: Self) -> Self {
        let mag = self.abs_u() % o.abs_u();
        if self.is_neg() { I256((!mag).overflowing_add(U256::one()).0) } else { I256(mag) }
    }
    pub fn from_dec_str(text: &str) -> Option<Self> {
        let (neg, digits) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        Self::from_sign_mag(neg, U256::from_dec_str(digits).ok()?)
    }
    pub fn to_dec_string(self) -> String {
        if self.is_neg() { format!("-{}", self.abs_u()) } else { self.0.to_string() }
    }
}
impl PartialOrd for I256 {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for I256 {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        // ordre signé : le bit de signe inversé, comparé en non signé
        let sign = U256::one() << 255;
        (self.0 ^ sign).cmp(&(other.0 ^ sign))
    }
}
impl core::ops::Not for I256 {
    type Output = I256;
    fn not(self) -> I256 {
        I256(!self.0)
    }
}
impl core::ops::BitAnd for I256 {
    type Output = I256;
    fn bitand(self, o: I256) -> I256 {
        I256(self.0 & o.0)
    }
}
impl core::ops::BitOr for I256 {
    type Output = I256;
    fn bitor(self, o: I256) -> I256 {
        I256(self.0 | o.0)
    }
}
impl core::ops::BitXor for I256 {
    type Output = I256;
    fn bitxor(self, o: I256) -> I256 {
        I256(self.0 ^ o.0)
    }
}
impl near_sdk::borsh::BorshSerialize for I256 {
    fn serialize<W: near_sdk::borsh::io::Write>(&self, writer: &mut W) -> near_sdk::borsh::io::Result<()> {
        writer.write_all(&self.0.to_little_endian())
    }
}
impl near_sdk::borsh::BorshDeserialize for I256 {
    fn deserialize_reader<R: near_sdk::borsh::io::Read>(reader: &mut R) -> near_sdk::borsh::io::Result<Self> {
        let mut bytes = [0u8; 32];
        reader.read_exact(&mut bytes)?;
        Ok(I256(U256::from_little_endian(&bytes)))
    }
}
impl near_sdk::serde::Serialize for I256 {
    fn serialize<S: near_sdk::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_dec_string())
    }
}
impl<'de> near_sdk::serde::Deserialize<'de> for I256 {
    fn deserialize<D: near_sdk::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as near_sdk::serde::Deserialize>::deserialize(deserializer)?;
        I256::from_dec_str(&text).ok_or_else(|| <D::Error as near_sdk::serde::de::Error>::custom("entier décimal signé de 256 bits attendu"))
    }
}
`;

function cargoToml(crate: string, sdk: string, m: PivotModule, u256: boolean): string {
  return `[package]
name = "${crate}"
version = "0.1.0"
edition = "2021"
publish = false
description = "Porté depuis ${m.source.chain} \`${m.name}\` via le format pivot (gen-near)"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
near-sdk = "=${sdk}"
${u256 ? 'uint = { version = "0.10", default-features = false }\n' : ""}
[dev-dependencies]
near-sdk = { version = "=${sdk}", features = ["unit-testing"] }

[profile.release]
codegen-units = 1
opt-level = "z"
lto = true
debug = false
panic = "abort"
# Filet de sécurité : le code généré vérifie déjà chaque opération.
overflow-checks = true

[profile.dev.package."*"]
opt-level = 3
`;
}

function notes(m: PivotModule, contractName: string, blocked: string[], reasons: Record<string, string[]>, warnings: string[]): string {
  const total = m.entrypoints.length;
  const l: string[] = [];
  l.push(`# Notes de portage — ${contractName} (NEAR / near-sdk)`, "");
  l.push(`Source : ${m.source.chain}${m.source.framework ? ` / ${m.source.framework}` : ""}, module \`${m.name}\`. Généré depuis le format pivot ${m.pivot}.`, "");
  l.push("## Licence", "");
  l.push(`Licence du programme d'origine : **${m.source.license ?? "inconnue"}**. Un portage est une œuvre dérivée : vérifiez que cette licence autorise la réutilisation (attention aux licences BUSL, propriétaires ou absentes) avant de publier ou de déployer.`, "");
  l.push("## État", "");
  l.push(`- Points d'entrée entièrement traduits : **${total - blocked.length}/${total}**.`);
  for (const b of blocked) l.push(`- \`${b}\` est bloqué (\`NotPorted\`) : ${(reasons[b] ?? []).join(" ; ") || "élément non traduit"}.`);
  l.push("", "## Différences de modèle à relire", "");
  l.push("- **Paiements sortants** : `Promise::new(..).transfer(..)` crée un REÇU exécuté APRÈS l'appel. Si le compte destinataire n'existe pas, le virement échoue, NEAR rend le montant au contrat, et l'état modifié par l'appel reste modifié. Le contrat vérifie son solde avant de créer le reçu (`InsufficientBalance`), sans tenir compte du NEAR immobilisé par le stockage.");
  l.push("- **Jetons (NEP-141)** : aucun transfert, solde ni nombre de décimales n'est traduit. Sur NEAR un jeton est un autre contrat : l'appeler est asynchrone (l'échec n'annule pas l'appel) et il n'existe pas d'autorisation (`approve` / `transferFrom`) — un dépôt passe par `ft_transfer_call` → `ft_on_transfer`. Les points d'entrée concernés sont bloqués, à écrire à la main.");
  l.push("- **Erreurs** : l'appel s'arrête avec le NOM de l'erreur pour message (`require!(…, \"TooEarly\")`). Il n'y a pas de code numérique sur NEAR.");
  l.push("- **Montant joint** : near-sdk refuse un montant joint aux méthodes sans `#[payable]` (message « Method … doesn't accept deposit »). Exception : une méthode de lecture (`&self`) appelée par transaction ne le refuse pas.");
  l.push("- **Clés d'enregistrements** : SHA-256 des parties sérialisées en borsh. Elles ne correspondent pas aux adresses d'origine (PDA Solana, identifiants XRPL). Les méthodes `derive_*_key` les calculent.");
  l.push(`- **Adresse nulle** : le compte \`${NEAR_ZERO_ACCOUNT}\` (que personne ne peut posséder) tient lieu d'adresse nulle.`);
  l.push("- **Adresse d'un enregistrement** : le compte implicite dont le nom est la clé en hexadécimal. Identifiant seulement : personne n'en a la clé privée, ne jamais y envoyer d'actifs.");
  l.push("- **Monnaie native** : yoctoNEAR (24 décimales). Les montants d'origine (lamports, drops, wei) ne sont pas convertis.");
  l.push("- **Temps** : `now` est en secondes (`env::block_timestamp() / 1_000_000_000`).");
  l.push("- **JSON** : entiers de 128 bits et `U256` en chaînes décimales, empreintes de 32 octets en base58 (paramètres et retours) ; entiers de 64 bits en nombres JSON (au-delà de 2^53, un client JavaScript doit les lire comme des entiers longs).");
  l.push("- **État initial** : pas de méthode d'initialisation ; le premier appel part de l'état nul.");
  l.push("- **Stockage** : chaque octet rangé immobilise du NEAR sur le compte du contrat ; le code généré ne le facture pas à l'appelant.");
  l.push("- **Signataires** : l'appelant est `env::predecessor_account_id()`. Un point d'entrée qui teste d'autres signatures (`signed`) reçoit un paramètre `cosignatures` (facultatif) : pour chacun, un nonce de 32 octets, la clé publique ed25519 et la signature, en hexadécimal. Le compte d'un cosignataire est le compte IMPLICITE de sa clé (un compte nommé ne peut pas cosigner), comme sur l'interpréteur NEAR. Message signé : `\"PivotCosign\"` · SHA-256(compte du contrat) · SHA-256(nom de la méthode) · SHA-256(compte appelant) · montant joint sur 32 octets (poids fort d'abord) · nonce · SHA-256(arguments sérialisés en borsh, à la suite, dans leur type de stockage). Une cosignature ne sert qu'une fois (`BadSignature` sinon) ; une cosignature fausse ou mal formée arrête l'appel (`BadSignature`).");
  l.push("- **Sous-programmes** : dépliés à chaque appel (le code généré n'a pas de fonction par sous-programme).");
  l.push("- **Entiers signés au-delà de 128 bits** : type `I256` (complément à deux sur 256 bits), mêmes règles que les autres entiers.");
  l.push("- **Équivalence** : le banc `src/near-replay.ts` rejoue un scénario sur ce code dans l'environnement de test de near-sdk et compare à la machine de référence ; cela ne remplace ni des tests métier ni un audit avant tout dépôt de valeur.");
  l.push("", "## Messages d'arrêt", "");
  for (const e of m.errors) l.push(`- \`${e.name}\`${e.message ? ` : ${e.message}` : ""}${e.code !== undefined ? ` (code d'origine ${e.code})` : ""}`);
  for (const [k, v] of Object.entries(BUILTIN_ERRORS)) if (!m.errors.some((e) => e.name === k)) l.push(`- \`${k}\` : ${v} (ajouté par le portage)`);
  const all = [...m.warnings, ...warnings];
  if (all.length) l.push("", "## Avertissements", "", ...all.map((w) => `- ${w}`));
  if (m.notes.length) l.push("", "## Notes du lecteur", "", ...m.notes.map((w) => `- ${w}`));
  l.push("");
  return l.join("\n");
}

/** Parties d'une clé, prêtes pour borsh : une seule valeur, ou un tuple (borsh en sérialise jusqu'à 20). */
function keyParts(parts: string[]): string {
  if (parts.length > 20) throw new Untranslatable("clé de plus de 20 parties");
  return parts.length === 1 ? parts[0] : `(${parts.join(", ")})`;
}

function indent(lines: string[]): string[] {
  return lines.flatMap((l) => l.split("\n")).map((l) => (l ? "    " + l : l));
}
function one(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

// ───────────────────────────── fonctions d'appui (écrites seulement si elles servent)

const COSIGN_HELPERS = [
  "/// Cosignataires de l'appel : chaque cosignature est vérifiée (ed25519), puis marquée utilisée.",
  "/// Message signé : \"PivotCosign\" · SHA-256(compte du contrat) · SHA-256(nom de la méthode) · SHA-256(compte appelant)",
  "/// · montant joint (32 octets, poids fort d'abord) · nonce (32 octets) · SHA-256(arguments en borsh, à la suite).",
  "/// Le compte d'un signataire est le compte implicite de sa clé (son écriture hexadécimale).",
  "fn cosigners(method: &str, args: &[u8], given: Option<Vec<Cosignature>>) -> Vec<AccountId> {",
  "    let mut out: Vec<AccountId> = Vec::new();",
  "    for c in given.unwrap_or_default() {",
  "        let nonce = unhex(&c.nonce);",
  "        let key: [u8; 32] = unhex(&c.public_key).try_into().unwrap_or_else(|_| env::panic_str(\"BadSignature\"));",
  "        let signature: [u8; 64] = unhex(&c.signature).try_into().unwrap_or_else(|_| env::panic_str(\"BadSignature\"));",
  "        require!(nonce.len() == 32, \"BadSignature\");",
  "        let mut message = b\"PivotCosign\".to_vec();",
  "        message.extend_from_slice(&env::sha256_array(env::current_account_id().as_bytes()));",
  "        message.extend_from_slice(&env::sha256_array(method.as_bytes()));",
  "        message.extend_from_slice(&env::sha256_array(env::predecessor_account_id().as_bytes()));",
  "        message.extend_from_slice(&[0u8; 16]);",
  "        message.extend_from_slice(&env::attached_deposit().as_yoctonear().to_be_bytes());",
  "        message.extend_from_slice(&nonce);",
  "        message.extend_from_slice(&env::sha256_array(args));",
  "        let signer: AccountId = c.public_key.to_lowercase().parse().unwrap_or_else(|_| env::panic_str(\"BadSignature\"));",
  "        // usage unique : une cosignature déjà vue est refusée (l'échec de l'appel annule cette marque avec le reste)",
  "        let mut once = b\"~cosign\".to_vec();",
  "        once.extend_from_slice(&env::sha256_array(&[message.as_slice(), signer.as_bytes()].concat()));",
  "        if env::storage_has_key(&once) || !env::ed25519_verify(&signature, &message, &key) {",
  "            env::panic_str(\"BadSignature\")",
  "        }",
  "        env::storage_write(&once, &[1]);",
  "        out.push(signer);",
  "    }",
  "    out",
  "}",
  "",
  "/// Cette adresse a-t-elle autorisé l'appel ? L'appelant, ou un cosignataire vérifié.",
  "fn signed_by(who: &AccountId, cosigners: &[AccountId]) -> bool {",
  "    *who == env::predecessor_account_id() || cosigners.contains(who)",
  "}",
  "",
  "fn unhex(text: &str) -> Vec<u8> {",
  "    let digits = text.as_bytes();",
  "    require!(digits.len() % 2 == 0, \"BadSignature\");",
  "    let value = |d: u8| (d as char).to_digit(16).unwrap_or_else(|| env::panic_str(\"BadSignature\")) as u8;",
  "    digits.chunks(2).map(|p| (value(p[0]) << 4) | value(p[1])).collect()",
  "}",
  "",
];

const COSIGNATURE_DECL = [
  "/// Accord d'un cosignataire pour UN appel (voir la fonction `cosigners`). Tout est en hexadécimal.",
  "#[near(serializers = [json])]",
  "pub struct Cosignature {",
  "    /// nonce de 32 octets, choisi par le signataire",
  "    pub nonce: String,",
  "    /// clé publique ed25519 (32 octets) : le compte du signataire est le compte implicite de ce nom",
  "    pub public_key: String,",
  "    /// signature ed25519 du message (64 octets)",
  "    pub signature: String,",
  "}",
  "",
];

const PRIMS = ["u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128"];

function helpers(needs: Set<string>): string[] {
  const o: string[] = [];
  const has = (n: string) => needs.has(n);
  const arith = [...needs].some((n) => /^(add|sub|mul|div|rem|pow|conv|u256_|i256_)/.test(n));
  if (arith || has("overflow")) o.push("/// Dépassement d'entier : l'appel s'arrête, rien n'est modifié.", "fn overflow() -> ! {", '    env::panic_str("ArithmeticOverflow")', "}", "");
  if (has("or_fail")) o.push("/// Résultat d'une opération vérifiée, ou arrêt de l'appel avec le message donné.", "fn or_fail<T>(value: Option<T>, message: &str) -> T {", "    value.unwrap_or_else(|| env::panic_str(message))", "}", "");
  if (has("conv")) o.push("/// Conversion d'entier sans perte, ou arrêt de l'appel.", "fn conv<A, B: TryFrom<A>>(x: A) -> B {", "    B::try_from(x).unwrap_or_else(|_| overflow())", "}", "");
  for (const t of [...PRIMS, "u256"]) {
    const T = t === "u256" ? "U256" : t;
    const signed = t.startsWith("i");
    const zero = t === "u256" ? "U256::zero()" : "0";
    const one_ = t === "u256" ? "U256::one()" : "1";
    for (const [op, f] of [["add", "checked_add"], ["sub", "checked_sub"], ["mul", "checked_mul"]]) if (has(`${op}_${t}`)) o.push(`fn ${op}_${t}(a: ${T}, b: ${T}) -> ${T} {`, `    a.${f}(b).unwrap_or_else(|| env::panic_str("ArithmeticOverflow"))`, "}", "");
    if (has(`div_${t}`)) o.push(`fn div_${t}(a: ${T}, b: ${T}) -> ${T} {`, `    require!(b != ${zero}, "DivisionByZero");`, `    a.checked_div(b).unwrap_or_else(|| env::panic_str("ArithmeticOverflow"))`, "}", "");
    if (has(`rem_${t}`)) o.push(`fn rem_${t}(a: ${T}, b: ${T}) -> ${T} {`, `    require!(b != ${zero}, "DivisionByZero");`, t === "u256" ? "    a % b" : "    a.wrapping_rem(b)", "}", "");
    if (has(`pow_${t}`)) {
      o.push(`/// Puissance exacte, ou arrêt de l'appel si le résultat sort du type.`, `fn pow_${t}(a: ${T}, b: u128) -> ${T} {`, "    if b == 0 {", `        return ${one_};`, "    }", `    if a == ${zero} || a == ${one_} {`, "        return a;", "    }");
      if (signed) o.push("    if a == -1 {", "        return if b % 2 == 0 { 1 } else { -1 };", "    }");
      o.push(`    if b > ${t === "u256" ? 256 : Number(t.slice(1))} {`, "        overflow()", "    }", t === "u256" ? "    a.checked_pow(U256::from(b)).unwrap_or_else(|| overflow())" : "    a.checked_pow(b as u32).unwrap_or_else(|| overflow())", "}", "");
    }
    const bits = t === "u256" ? 256 : Number(t.slice(1));
    if (has(`shl_${t}`)) o.push(`/// Décalage à gauche : les bits qui sortent du type sont perdus.`, `fn shl_${t}(a: ${T}, b: u128) -> ${T} {`, `    if b >= ${bits} { ${zero} } else { a << (b as ${t === "u256" ? "usize" : "u32"}) }`, "}", "");
    if (has(`shr_${t}`)) o.push(`fn shr_${t}(a: ${T}, b: u128) -> ${T} {`, `    if b >= ${bits} { ${signed ? "if a < 0 { -1 } else { 0 }" : zero} } else { a >> (b as ${t === "u256" ? "usize" : "u32"}) }`, "}", "");
  }
  // I256 : mêmes règles que la machine de référence (division tronquée vers zéro, reste du signe du dividende)
  for (const [op, f] of [["add", "checked_add"], ["sub", "checked_sub"], ["mul", "checked_mul"]]) if (has(`${op}_i256`)) o.push(`fn ${op}_i256(a: I256, b: I256) -> I256 {`, `    a.${f}(b).unwrap_or_else(|| env::panic_str("ArithmeticOverflow"))`, "}", "");
  if (has("div_i256")) o.push("fn div_i256(a: I256, b: I256) -> I256 {", '    require!(b != I256::zero(), "DivisionByZero");', '    a.checked_div(b).unwrap_or_else(|| env::panic_str("ArithmeticOverflow"))', "}", "");
  if (has("rem_i256")) o.push("fn rem_i256(a: I256, b: I256) -> I256 {", '    require!(b != I256::zero(), "DivisionByZero");', "    a.rem(b)", "}", "");
  if (has("pow_i256")) o.push("/// Puissance exacte, ou arrêt de l'appel si le résultat sort du type.", "fn pow_i256(a: I256, b: u128) -> I256 {", "    if b == 0 {", "        return I256::one();", "    }", "    if a == I256::zero() || a == I256::one() {", "        return a;", "    }", "    if a == I256::from_i128(-1) {", "        return if b % 2 == 0 { I256::one() } else { a };", "    }", "    if b > 256 {", "        overflow()", "    }", "    let mut r = I256::one();", "    for _ in 0..b {", "        r = r.checked_mul(a).unwrap_or_else(|| overflow());", "    }", "    r", "}", "");
  if (has("shl_i256")) o.push("/// Décalage à gauche : les bits qui sortent du type sont perdus.", "fn shl_i256(a: I256, b: u128) -> I256 {", "    if b >= 256 { I256::zero() } else { I256(a.0 << (b as usize)) }", "}", "");
  if (has("shr_i256")) o.push("/// Décalage à droite arithmétique : le signe est propagé.", "fn shr_i256(a: I256, b: u128) -> I256 {", "    if b >= 256 {", "        return if a.is_neg() { I256::from_i128(-1) } else { I256::zero() };", "    }", "    if a.is_neg() { I256(!((!a.0) >> (b as usize))) } else { I256(a.0 >> (b as usize)) }", "}", "");
  if (has("i256_from_u256")) o.push("/// U256 → I256 sans perte, ou arrêt de l'appel.", "fn i256_from_u256(x: U256) -> I256 {", "    if x.bit(255) {", "        overflow()", "    }", "    I256(x)", "}", "");
  if (has("u256_from_i256")) o.push("/// I256 → U256 sans perte (un négatif arrête l'appel).", "fn u256_from_i256(x: I256) -> U256 {", "    if x.is_neg() {", "        overflow()", "    }", "    x.0", "}", "");
  if (has("i256_to_i128")) o.push("/// I256 → i128 sans perte, ou arrêt de l'appel.", "fn i256_to_i128(x: I256) -> i128 {", "    if x > I256::from_i128(i128::MAX) || x < I256::from_i128(i128::MIN) {", "        overflow()", "    }", "    x.0.low_u128() as i128", "}", "");
  if (has("i256_sat_u128")) o.push("/// I256 → u128 pour un nombre de bits ou un exposant : négatif → arrêt, trop grand → plafonné.", "fn i256_sat_u128(x: I256) -> u128 {", "    if x.is_neg() {", "        overflow()", "    }", "    if x.0 > U256::from(u128::MAX) { u128::MAX } else { x.0.low_u128() }", "}", "");
  if (has("cosign")) o.push(...COSIGN_HELPERS);
  if (has("u256_to_u128")) o.push("/// U256 → u128 sans perte, ou arrêt de l'appel.", "fn u256_to_u128(x: U256) -> u128 {", "    if x > U256::from(u128::MAX) {", "        overflow()", "    }", "    x.low_u128()", "}", "");
  if (has("u256_sat_u128")) o.push("/// U256 → u128, plafonné (nombre de bits d'un décalage, exposant).", "fn u256_sat_u128(x: U256) -> u128 {", "    if x > U256::from(u128::MAX) { u128::MAX } else { x.low_u128() }", "}", "");
  if (has("u256_from_signed")) o.push("/// Entier signé → U256 en complément à deux (comme une conversion explicite Solidity).", "fn u256_from_signed(x: i128) -> U256 {", "    if x >= 0 { U256::from(x as u128) } else { U256::MAX - U256::from(!x as u128) }", "}", "");
  if (has("zero_account")) o.push(`/// Adresse « nulle » : le compte \`${NEAR_ZERO_ACCOUNT}\`, que personne ne peut posséder.`, "fn zero_account() -> AccountId {", `    "${NEAR_ZERO_ACCOUNT}".parse().unwrap()`, "}", "");
  if (has("key_account")) o.push("/// « Adresse » d'un enregistrement : le compte implicite nommé par la clé en hexadécimal.", "/// Identifiant seulement : personne n'en a la clé privée, ne jamais y envoyer d'actifs.", "fn key_account(key: CryptoHash) -> AccountId {", '    let name: String = key.iter().map(|byte| format!("{byte:02x}")).collect();', "    name.parse().unwrap()", "}", "");
  if (has("bytes_n")) o.push("/// Chaîne courte → octets de taille fixe, complétés par des zéros (comme `bytes32(\"…\")`).", "fn bytes_n<const N: usize>(s: &str) -> [u8; N] {", "    let mut out = [0u8; N];", "    let b = s.as_bytes();", "    let n = if b.len() < N { b.len() } else { N };", "    out[..n].copy_from_slice(&b[..n]);", "    out", "}", "");
  if (has("concat_text")) o.push("/// Textes mis bout à bout ; au-delà de 1 024 octets l'appel s'arrête (même plafond que la machine de référence).", "fn concat_text(parts: &[&str]) -> String {", "    let out = parts.concat();", '    require!(out.len() <= 1024, "TextTooLong");', "    out", "}", "");
  if (has("hash_words")) o.push("/// SHA-256 de mots de 32 octets mis bout à bout.", "fn hash_words(words: &[[u8; 32]]) -> CryptoHash {", "    env::sha256_array(&words.concat())", "}", "");
  if (has("at")) o.push("/// Élément d'un tableau, ou arrêt de l'appel si l'index en sort.", "fn at<T>(items: &[T], index: u64) -> &T {", '    items.get(index as usize).unwrap_or_else(|| env::panic_str("IndexOutOfBounds"))', "}", "");
  for (const t of ["u128", "i128"]) {
    if (has(`dec_${t}`)) o.push(`/// JSON d'un ${t} rangé dans une struct : chaîne décimale.`, `mod dec_${t} {`, "    use near_sdk::serde::{de::Error, Deserialize, Deserializer, Serializer};", `    pub fn serialize<S: Serializer>(value: &${t}, serializer: S) -> Result<S::Ok, S::Error> {`, "        serializer.serialize_str(&value.to_string())", "    }", `    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<${t}, D::Error> {`, "        String::deserialize(deserializer)?.parse().map_err(D::Error::custom)", "    }", "}", "");
  }
  return o;
}

// ───────────────────────────── fonctions

function fn(ctx: Ctx, declType: (t: Type, where: string, api?: boolean) => string): { text: string; blocked: boolean } {
  const { ep } = ctx;
  const payable = isPayable(ep);
  walkStmts(ep.body, (s) => {
    if (s.k === "assign") {
      let r = s.target;
      while (r.k === "field" || r.k === "index") r = r.of;
      if (r.k === "var") ctx.assigned.add(r.name);
    }
  });
  // valeur renvoyée : le type déclaré, sinon celui du premier `return` qui porte une valeur
  ctx.returns = ep.returns;
  const lines: string[] = [];
  if (ep.doc) lines.push(`/// ${one(ep.doc)}`);
  lines.push(`/// Porté depuis \`${ep.origin ?? ep.name}\`.`);
  for (const n of ep.notes ?? []) lines.push(`/// ${one(n)}`);

  const params: string[] = [];
  const pre: string[] = [];
  for (const p of ep.params) {
    try {
      const api = apiType(p.type);
      declType(p.type, `${ep.name}(${p.name})`, true);
      const inner = nearType(p.type);
      const mut = ctx.assigned.has(p.name) ? "mut " : "";
      if (api !== inner) {
        params.push(`${ident(p.name)}: ${api}`);
        pre.push(`let ${mut}${ident(p.name)}: ${inner} = ${fromApi(ident(p.name), p.type)};`);
      } else params.push(`${mut}${ident(p.name)}: ${api}`);
    } catch (e) {
      ctx.reasons.push(`paramètre \`${p.name}\` : ${one((e as Error).message)}`);
      ctx.failed.add(p.name);
    }
  }
  // cosignataires : les cosignatures sont un paramètre de plus, vérifiées avant le corps
  walkStmts(ep.body, (s) => {
    for (const e of stmtExprs(s)) walkExpr(e, (x) => x.k === "signed" && (ctx.cosign = true));
  });
  if (ctx.cosign) {
    const name = ep.params.some((p) => ident(p.name) === "cosignatures") ? "cosignatures_" : "cosignatures";
    params.push(`${name}: Option<Vec<Cosignature>>`);
    ctx.needs.add("cosign");
    const ok = ep.params.filter((p) => !ctx.failed.has(p.name));
    pre.push("// cosignatures : ed25519, compte implicite de la clé, usage unique (voir PORTING_NOTES.md)", "let mut args_: Vec<u8> = Vec::new();", ...ok.map((p) => `borsh::to_writer(&mut args_, &${ident(p.name)}).unwrap();`), `let cosigners_: Vec<AccountId> = cosigners(${JSON.stringify(ident(ep.name))}, &args_, ${name});`);
  }
  let ret = "";
  if (!ctx.returns) {
    // un `return v` sans type déclaré : la machine de référence renvoie v, il faut donc un type
    let first: Expr | undefined;
    walkStmts(ep.body, (s) => {
      if (s.k === "return" && s.value && !first) first = s.value;
    });
    if (first) ctx.reasons.push("valeur renvoyée sans type déclaré (`returns` absent du point d'entrée)");
  } else {
    try {
      ret = ` -> ${apiType(ctx.returns)}`;
      declType(ctx.returns, `${ep.name} (retour)`, true);
    } catch (e) {
      ctx.reasons.push(`valeur renvoyée : ${one((e as Error).message)}`);
    }
  }
  const body = stmts(ctx, ep.body);
  walkStmts(ep.body, (s) => {
    if (s.k === "opaque") ctx.reasons.push(`[${s.lang}] ${one(s.text).slice(0, 120)}${s.reason ? ` — ${one(s.reason)}` : ""}`);
  });
  if (countOpaque(ep) > 0 && !ctx.reasons.length) ctx.reasons.push("élément non traduit par le lecteur");
  const blocked = ctx.reasons.length > 0;
  // bloqué : `#[payable]` aussi, pour répondre `NotPorted` même avec un montant joint (l'appel échoue, le montant est rendu)
  if (payable || blocked) lines.push("#[payable]");
  // near-sdk refuse `#[payable]` sur une méthode `&self` : une lecture payable ou bloquée est écrite `&mut self`
  // des cosignatures sont consommées (écriture) : la méthode n'est alors pas une lecture
  const self = ep.view && !payable && !blocked && !ctx.cosign ? "&self" : "&mut self";
  lines.push(`pub fn ${ident(ep.name)}(${[self, ...params].join(", ")})${ret} {`);
  if (blocked) {
    // rien de la traduction partielle n'est exécuté : elle reste en commentaire, sous le TODO
    lines.push('    env::panic_str("NotPorted");', ...ctx.reasons.map((r) => `    // TODO(port): ${r}`));
    for (const l of [...pre, ...body].flatMap((x) => x.split("\n"))) lines.push(`    // ${l}`);
    lines.push("}");
    return { text: lines.join("\n"), blocked };
  }
  const last = ep.body[ep.body.length - 1];
  if (ctx.returns && !(last && (last.k === "return" || last.k === "revert"))) {
    body.push('env::panic_str("MissingReturn")');
    if (!last || last.k !== "if") ctx.warnings.add(`\`${ep.name}\` : un chemin se termine sans valeur renvoyée ; côté NEAR l'appel s'arrête alors sur \`MissingReturn\`.`);
  }
  lines.push(...indent([...pre, ...body]), "}");
  return { text: lines.join("\n"), blocked };
}

function fromApi(s: string, t: Type): string {
  const n = num(t);
  if (n && !n.big && n.bits === 128) return `${s}.0`;
  if (t.k === "bytes32") return `CryptoHash::from(${s})`;
  return s;
}

function stmts(ctx: Ctx, body: Stmt[]): string[] {
  const out: string[] = [];
  for (const s of body) {
    try {
      out.push(...stmt(ctx, s));
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      if (s.k === "let") ctx.failed.add(s.name);
      ctx.reasons.push(one(e.message));
      out.push(`// TODO(port): ${one(e.message)}`);
    }
  }
  return out;
}

const fail = (error: string): string => `env::panic_str(${JSON.stringify(error)});`;
const requireLine = (cond: string, error: string): string => `require!(${cond}, ${JSON.stringify(error)});`;

function stmt(ctx: Ctx, s: Stmt): string[] {
  for (const e of stmtExprs(s))
    walkExpr(e, (x) => {
      if (x.k === "opaque") throw new Untranslatable(`[${x.lang}] ${one(x.text)}${x.reason ? ` — ${x.reason}` : ""}`);
    });
  switch (s.k) {
    case "note":
      return [`// ${one(s.text)}`];
    case "opaque":
      return [`// TODO(port) [${s.lang}]${s.reason ? ` (${one(s.reason)})` : ""} :`, ...s.text.split("\n").map((l) => `//   ${l}`)];
    case "let": {
      const t = s.type ?? typeOf(ctx, s.init);
      const mut = ctx.assigned.has(s.name) ? "mut " : "";
      if (!t) throw new Untranslatable(`\`${s.name}\` : type de la valeur inconnu`);
      const line = `let ${mut}${ident(s.name)}: ${nearType(t)} = ${coerce(ctx, s.init, t)};`;
      ctx.scope.set(s.name, t);
      ctx.failed.delete(s.name);
      return [line];
    }
    case "assign":
      return assign(ctx, s);
    case "require":
      return [requireLine(expr(ctx, s.cond), s.error)];
    case "revert":
      return [fail(s.error)];
    case "emit": {
      const ev = ctx.m.events.find((e) => e.name === s.event)!;
      const fields = s.args.map((a, i) => `${ident(ev.fields[i].name)}: ${toApi(coerce(ctx, a, ev.fields[i].type), ev.fields[i].type)}`);
      return [`${ctx.eventEnum}::${pascal(s.event)}${fields.length ? ` { ${fields.join(", ")} }` : ""}.emit();`];
    }
    case "transfer":
      return transfer(ctx, s.asset, s.from, s.to, s.amount);
    case "create": {
      const st = ctx.m.state.find((x) => x.name === s.state)!;
      const name = (st.value as { name: string }).name;
      const value = structLit(ctx, name, s.init ?? []);
      const key = coerce(ctx, s.key, { k: "bytes32" });
      return [requireLine(`!self.${ident(s.state)}.contains_key(&${key})`, s.error ?? "AlreadyExists"), `self.${ident(s.state)}.insert(${key}, ${value});`];
    }
    case "delete":
      return [`self.${ident(s.state)}.remove(&${coerce(ctx, s.key, { k: "bytes32" })});`];
    case "if": {
      const out = [`if ${expr(ctx, s.cond)} {`, ...indent(stmts(ctx, s.then))];
      if (s.else?.length) out.push("} else {", ...indent(stmts(ctx, s.else)));
      out.push("}");
      return out;
    }
    case "while":
      return [`while ${expr(ctx, s.cond)} {`, ...indent(stmts(ctx, s.body)), "}"];
    case "return":
      if (!s.value) return ["return;"];
      if (!ctx.returns) throw new Untranslatable("valeur renvoyée sans type déclaré");
      return [`return ${toApi(coerce(ctx, s.value, ctx.returns), ctx.returns)};`];
    case "icall":
      throw new Untranslatable(ctx.why.get(s) ?? `sous-programme \`${s.fn}\` : non déplié`);
  }
}

/** Opération arithmétique vérifiée sur deux valeurs du même type Rust. */
function arith(ctx: Ctx, op: string, n: Num, l: string, r: string): string {
  const name = { "+": "add", "-": "sub", "*": "mul", "/": "div", "%": "rem" }[op];
  if (!name) throw new Untranslatable(`opérateur ${op}`);
  ctx.needs.add(`${name}_${tag(n)}`);
  return `${name}_${tag(n)}(${l}, ${r})`;
}

/** Affectation : la racine (variable, enregistrement, map, valeur d'état) est lue, modifiée, puis réécrite. */
function assign(ctx: Ctx, s: Extract<Stmt, { k: "assign" }>): string[] {
  let root = s.target;
  let indexed = false;
  while (root.k === "field" || root.k === "index") {
    if (root.k === "index") indexed = true;
    root = root.of;
  }
  const tt = typeOf(ctx, s.target);
  if (!tt) throw new Untranslatable("cible d'affectation de type inconnu");
  checkType(tt);
  const value = coerce(ctx, s.value, tt);
  const rhs = (place: string, v: string): string => {
    if (!s.op) return v;
    const n = num(tt);
    if (!n) throw new Untranslatable(`${s.op}= sur une valeur non entière`);
    if (s.checked?.error) {
      const zero = n.big ? `${n.rs}::zero()` : "0";
      ctx.needs.add("or_fail");
      const f = { "+": "checked_add", "-": "checked_sub", "*": "checked_mul", "/": "checked_div" }[s.op];
      const guard = s.op === "/" ? `${requireLine(`${v} != ${zero}`, "DivisionByZero")} ` : "";
      return guard ? `{ ${guard}or_fail(${place}.${f}(${v}), ${JSON.stringify(s.checked.error)}) }` : `or_fail(${place}.${f}(${v}), ${JSON.stringify(s.checked.error)})`;
    }
    return arith(ctx, s.op, n, place, v);
  };
  const sub = (base: string): string => path(ctx, s.target, root, base);
  const vt = nearType(tt);
  switch (root.k) {
    case "var": {
      if (ctx.failed.has(root.name)) throw new Untranslatable(`\`${root.name}\` dépend d'une instruction non traduite`);
      const p = sub(ident(root.name));
      if (!s.op) return [`${p} = ${value};`];
      return ["{", `    let v_: ${vt} = ${value};`, `    ${p} = ${rhs(p, "v_")};`, "}"];
    }
    case "stateVal": {
      const p = sub(`self.${ident(root.state)}`);
      if (!s.op) return [`${p} = ${value};`];
      return ["{", `    let v_: ${vt} = ${value};`, `    ${p} = ${rhs(p, "v_")};`, "}"];
    }
    case "record": {
      const st = ident(root.state);
      const key = coerce(ctx, root.key, { k: "bytes32" });
      if (s.target === root) return ["{", `    let k_: CryptoHash = ${key};`, `    let v_: ${vt} = ${value};`, `    ${requireLine(`self.${st}.contains_key(&k_)`, "RecordMissing")}`, `    self.${st}.insert(k_, v_);`, "}"];
      if (indexed) {
        const p = sub("rec_");
        return ["{", `    let k_: CryptoHash = ${key};`, `    let v_: ${vt} = ${value};`, `    let mut rec_ = self.${st}.get(&k_).unwrap_or_else(|| env::panic_str("RecordMissing")).clone();`, `    ${p} = ${rhs(p, "v_")};`, `    self.${st}.insert(k_, rec_);`, "}"];
      }
      const p = sub("rec_");
      return ["{", `    let k_: CryptoHash = ${key};`, `    let v_: ${vt} = ${value};`, `    let rec_ = self.${st}.get_mut(&k_).unwrap_or_else(|| env::panic_str("RecordMissing"));`, `    ${p} = ${rhs(p, "v_")};`, "}"];
    }
    case "mapGet": {
      const st = ctx.m.state.find((x) => x.name === root.state)!;
      const key = coerce(ctx, root.key, st.key!);
      const f = `self.${ident(root.state)}`;
      if (s.target === root && !s.op) return [`${f}.insert(${key}, ${value});`];
      const p = sub("cur_");
      return ["{", `    let k_: ${nearType(st.key!)} = ${key};`, `    let v_: ${vt} = ${value};`, `    let mut cur_: ${nearType(st.value)} = ${readOr(ctx, `${f}.get(&k_)`, st.value)};`, `    ${p} = ${rhs(p, "v_")};`, `    ${f}.insert(k_, cur_);`, "}"];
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
    if (!bt || bt.k !== "named") throw new Untranslatable(`champ \`${target.name}\` sur une valeur qui n'est pas une struct déclarée`);
    return `${path(ctx, target.of, root, base)}.${ident(target.name)}`;
  }
  if (target.k === "index") {
    const bt = typeOf(ctx, target.of);
    if (bt?.k !== "array") throw new Untranslatable("écriture indexée ailleurs que dans un tableau");
    // même arrêt que la lecture : un index hors du tableau donne IndexOutOfBounds, pas une panique Rust anonyme
    const i = coerce(ctx, target.index, { k: "uint", bits: 64 });
    const p = path(ctx, target.of, root, base);
    return `(*${p}.get_mut((${i}) as usize).unwrap_or_else(|| env::panic_str("IndexOutOfBounds")))`;
  }
  throw new Untranslatable("chemin d'affectation");
}

function transfer(ctx: Ctx, asset: Asset, from: Party, to: Party, amount: Expr): string[] {
  if (asset.kind !== "native") {
    if (from.k === "contract") throw new Untranslatable("transfert sortant d'un jeton NEP-141 : appel asynchrone (`ft_transfer`) dont l'échec n'annule pas l'appel — à écrire à la main, avec un rappel");
    throw new Untranslatable("prélèvement d'un jeton NEP-141 : il n'existe pas d'autorisation (allowance) sur NEAR ; un dépôt passe par `ft_transfer_call` → `ft_on_transfer`, à écrire à la main");
  }
  const u256: Type = { k: "uint", bits: 256 };
  const amt = coerce(ctx, amount, u256);
  const fromCaller = from.k === "address" && from.expr.k === "caller";
  const attached = "U256::from(env::attached_deposit().as_yoctonear())";
  if (fromCaller) {
    const check = requireLine(`${attached} == ${amt}`, "IncorrectNativeAmount");
    if (to.k === "contract") return [check];
    const dst = coerce(ctx, to.expr, { k: "address" });
    return ["{", `    let amount_: U256 = ${amt};`, `    ${requireLine(`${attached} == amount_`, "IncorrectNativeAmount")}`, "    // reçu exécuté après l'appel : voir PORTING_NOTES.md", `    Promise::new(${dst}).transfer(NearToken::from_yoctonear(amount_.low_u128())).detach();`, "}"];
  }
  if (from.k !== "contract") throw new Untranslatable("transfert natif depuis un tiers : sur NEAR seul le montant joint par l'appelant entre dans le contrat");
  const dst = to.k === "contract" ? "env::current_account_id()" : coerce(ctx, to.expr, { k: "address" });
  return ["{", `    let amount_: U256 = ${amt};`, `    ${requireLine("U256::from(env::account_balance().as_yoctonear()) >= amount_", "InsufficientBalance")}`, "    // reçu exécuté après l'appel : voir PORTING_NOTES.md", `    Promise::new(${dst}).transfer(NearToken::from_yoctonear(amount_.low_u128())).detach();`, "}"];
}

// ───────────────────────────── expressions

function isCopyType(m: PivotModule, t: Type | undefined): boolean {
  if (!t) return false;
  if (t.k === "named") return m.types.find((x) => x.name === t.name)?.kind === "enum";
  if (t.k === "array") return t.len !== undefined && isCopyType(m, t.of);
  return t.k === "uint" || t.k === "int" || t.k === "bool" || t.k === "bytes32" || t.k === "fbytes";
}

function zero(ctx: Ctx, t: Type): string {
  const n = num(t);
  if (n) return zeroOf(n);
  switch (t.k) {
    case "bool":
      return "false";
    case "address":
      ctx.needs.add("zero_account");
      return "zero_account()";
    case "bytes32":
      return "[0u8; 32]";
    case "fbytes":
      return `[0u8; ${t.len}]`;
    case "bytes":
    case "array":
      if (t.k === "array" && t.len !== undefined) return `[${Array.from({ length: t.len }, () => zero(ctx, t.of)).join(", ")}]`;
      return "Vec::new()";
    case "string":
      return "String::new()";
    case "named": {
      const td = ctx.m.types.find((x) => x.name === t.name);
      if (!td) throw new Untranslatable(`type inconnu ${t.name}`);
      return `${pascal(td.name)}::default()`;
    }
    default:
      throw new Untranslatable(`valeur nulle pour ${t.k}`);
  }
}
/** Valeur nulle d'une déclaration : un type non traduit est rangé en octets (voir declType). */
function safeZero(ctx: Ctx, t: Type): string {
  try {
    nearType(t);
    return zero(ctx, t);
  } catch {
    return "Vec::new()";
  }
}

function structLit(ctx: Ctx, name: string, init: { name: string; value: Expr }[]): string {
  const td = ctx.m.types.find((t) => t.name === name);
  if (!td) throw new Untranslatable(`type inconnu ${name}`);
  const parts = (td.fields ?? []).map((f) => {
    const v = init.find((x) => x.name === f.name);
    checkType(f.type);
    return `${ident(f.name)}: ${v ? coerce(ctx, v.value, f.type) : zero(ctx, f.type)}`;
  });
  return `${pascal(name)} { ${parts.join(", ")} }`;
}

/** `Option<&T>` lu dans une table → valeur, nulle si la case n'a jamais été écrite. */
function readOr(ctx: Ctx, opt: string, t: Type): string {
  nearType(t);
  if (t.k === "address") {
    ctx.needs.add("zero_account");
    return `${opt}.cloned().unwrap_or_else(zero_account)`;
  }
  return isCopyType(ctx.m, t) ? `${opt}.copied().unwrap_or_default()` : `${opt}.cloned().unwrap_or_default()`;
}

function numLit(value: string, n: Num): string {
  let v: bigint;
  try {
    v = BigInt(value.replace(/_/g, ""));
  } catch {
    throw new Untranslatable(`littéral numérique « ${value} »`);
  }
  if (!n.big) {
    const [lo, hi] = n.signed ? [-(1n << BigInt(n.bits - 1)), (1n << BigInt(n.bits - 1)) - 1n] : [0n, (1n << BigInt(n.bits)) - 1n];
    if (v < lo || v > hi) throw new Untranslatable(`littéral ${value} hors des bornes de ${n.rs}`);
    return v < 0n ? `(${v}${n.rs})` : `${v}${n.rs}`;
  }
  if (n.signed) {
    if (v < -(1n << 255n) || v >= 1n << 255n) throw new Untranslatable(`littéral ${value} hors des bornes de I256`);
    if (v === 0n) return "I256::zero()";
    if (v >= -(1n << 127n) && v < 1n << 127n) return `I256::from_i128(${v}i128)`;
    return `I256::from_dec_str("${v}").unwrap()`;
  }
  if (v < 0n || v >= 1n << 256n) throw new Untranslatable(`littéral ${value} hors des bornes de U256`);
  if (v === 0n) return "U256::zero()";
  if (v <= 0xffffffffffffffffn) return `U256::from(${v}u64)`;
  if (v < 1n << 128n) return `U256::from(${v}u128)`;
  return `U256::from_dec_str("${v}").unwrap()`;
}

function bytesLit(value: string, len: number, ctx: Ctx): string {
  if (/^0x[0-9a-fA-F]*$/.test(value)) {
    const hex = value.slice(2).padStart(len * 2, "0");
    if (hex.length !== len * 2) throw new Untranslatable(`littéral ${value} trop long pour ${len} octets`);
    return `[${hex.match(/../g)!.map((b) => `0x${b}`).join(", ")}]`;
  }
  ctx.needs.add("bytes_n");
  return `bytes_n::<${len}>(${JSON.stringify(value)})`;
}

function lit(ctx: Ctx, e: Extract<Expr, { k: "lit" }>, want?: Type): string {
  const t = want && (num(want) || want.k === e.type.k) ? want : e.type;
  checkType(t);
  const n = num(t);
  if (n && (e.type.k === "uint" || e.type.k === "int")) return numLit(e.value, n);
  switch (e.type.k) {
    case "bool":
      return e.value;
    case "string":
      return `String::from(${JSON.stringify(e.value)})`;
    case "named":
      return `${pascal(e.type.name)}::${pascal(e.value)}`;
    case "bytes32":
      return bytesLit(e.value, 32, ctx);
    case "fbytes":
      return bytesLit(e.value, e.type.len, ctx);
    case "address":
      if (/^(0x)?0*$/.test(e.value)) return zero(ctx, { k: "address" });
      throw new Untranslatable(`adresse littérale ${e.value} (à remplacer par un compte NEAR)`);
    default:
      throw new Untranslatable(`littéral de type ${e.type.k}`);
  }
}

/** Expression « place » (sans clone) : variable, champ, élément. */
function place(ctx: Ctx, e: Expr): string {
  switch (e.k) {
    case "var":
      if (ctx.failed.has(e.name)) throw new Untranslatable(`\`${e.name}\` dépend d'un élément non traduit`);
      if (!ctx.scope.has(e.name)) throw new Untranslatable(`variable \`${e.name}\` non déclarée`);
      return ident(e.name);
    case "field": {
      const bt = typeOf(ctx, e.of);
      if (!bt || bt.k !== "named") throw new Untranslatable(`champ \`${e.name}\` lu sur une valeur qui n'est pas une struct déclarée (compte externe sans équivalent NEAR)`);
      return `${place(ctx, e.of)}.${ident(e.name)}`;
    }
    case "index": {
      const bt = typeOf(ctx, e.of);
      if (!bt || (bt.k !== "array" && bt.k !== "bytes" && bt.k !== "bytes32" && bt.k !== "fbytes")) throw new Untranslatable("indexation d'une valeur non indexable");
      ctx.needs.add("at");
      return `(*at(&${place(ctx, e.of)}, ${coerce(ctx, e.index, { k: "uint", bits: 64 })}))`;
    }
    case "record":
      return `self.${ident(e.state)}.get(&${coerce(ctx, e.key, { k: "bytes32" })}).unwrap_or_else(|| env::panic_str("RecordMissing"))`;
    case "mapGet": {
      const st = ctx.m.state.find((x) => x.name === e.state)!;
      return readOr(ctx, `self.${ident(e.state)}.get(&${coerce(ctx, e.key, st.key!)})`, st.value);
    }
    case "stateVal":
      return `self.${ident(e.state)}`;
    default:
      return expr(ctx, e);
  }
}

/**
 * Pourquoi une expression n'a pas de type : le plus souvent elle dépend d'une variable dont la
 * déclaration n'a pas été traduite (la vraie raison est alors celle de cette déclaration) ; sinon
 * c'est le module pivot qui ne type pas la valeur, et c'est au lecteur de le faire.
 */
function untyped(ctx: Ctx, e: Expr): string {
  let why: string | undefined;
  walkExpr(e, (x) => {
    if (why || x.k !== "var") return;
    if (ctx.failed.has(x.name)) why = `valeur de type inconnu : \`${x.name}\` dépend d'une instruction non traduite (voir la raison précédente)`;
    else if (!ctx.scope.has(x.name)) why = `valeur de type inconnu : variable \`${x.name}\` non déclarée dans le pivot (à corriger dans le lecteur)`;
    else if (!ctx.scope.get(x.name)) why = `valeur de type inconnu : la variable \`${x.name}\` est déclarée sans type et sa valeur n'en donne pas (à corriger dans le lecteur)`;
  });
  return why ?? "valeur de type inconnu : le pivot ne donne pas de type à cette expression (à corriger dans le lecteur)";
}

function checkType(t: Type | undefined): void {
  if (!t) return;
  nearType(t);
}

function expr(ctx: Ctx, e: Expr, want?: Type): string {
  switch (e.k) {
    case "lit":
      return lit(ctx, e, want);
    case "var":
    case "field":
    case "index":
    case "record":
    case "stateVal": {
      const t = typeOf(ctx, e);
      if (!t) throw new Untranslatable(untyped(ctx, e));
      checkType(t);
      const p = place(ctx, e);
      return isCopyType(ctx.m, t) ? p : `${p}.clone()`;
    }
    case "mapGet":
      checkType(typeOf(ctx, e));
      return place(ctx, e);
    case "const": {
      const c = ctx.m.consts.find((x) => x.name === e.name);
      if (!c) throw new Untranslatable(`constante inconnue ${e.name}`);
      if (num(c.type)?.big) return coerce(ctx, c.value, c.type);
      return c.type.k === "string" ? `String::from(${c.name.toUpperCase()})` : c.name.toUpperCase();
    }
    case "caller":
      return "env::predecessor_account_id()";
    case "self":
      return "env::current_account_id()";
    case "now":
      return "(env::block_timestamp() / 1_000_000_000)";
    case "value":
      return "U256::from(env::attached_deposit().as_yoctonear())";
    case "exists":
      return `self.${ident(e.state)}.contains_key(&${coerce(ctx, e.key, { k: "bytes32" })})`;
    case "key": {
      const k = ctx.m.keyFns.find((x) => x.name === e.fn)!;
      const args = e.args.map((a, i) => {
        const t = k.params[i].type;
        const v = coerce(ctx, a, t);
        return isCopyType(ctx.m, t) ? v : `&${v}`;
      });
      return `key_${snake(e.fn)}(${args.join(", ")})`;
    }
    case "keyAddr":
      ctx.needs.add("key_account");
      return `key_account(${coerce(ctx, e.key, { k: "bytes32" })})`;
    case "bin":
      return bin(ctx, e);
    case "un": {
      const t = typeOf(ctx, e.e);
      if (e.op === "!") return `(!${expr(ctx, e.e)})`;
      const n = num(t);
      if (!n) throw new Untranslatable(`opérateur ${e.op} sur une valeur non entière`);
      const inner = e.e.k === "lit" ? lit(ctx, e.e, want && num(want) ? want : t) : expr(ctx, e.e);
      const nn = e.e.k === "lit" && want && num(want) ? num(want)! : n;
      if (e.op === "~") return `(!${inner})`;
      return arith(ctx, "-", nn, zeroOf(nn), inner);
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
    case "signed":
      if (!ctx.cosign) throw new Untranslatable("cosignataires (`signed`) hors d'un point d'entrée");
      return `signed_by(&${coerce(ctx, e.who, { k: "address" })}, &cosigners_)`;
    case "xcall":
      throw new Untranslatable("appel à un autre programme (`xcall`) : asynchrone sur NEAR (promesse et rappel), pas de valeur disponible pendant l'appel");
    case "icall":
      throw new Untranslatable(ctx.why.get(e) ?? `sous-programme \`${e.fn}\` : non déplié`);
  }
}

function call(ctx: Ctx, e: Extract<Expr, { k: "call" }>): string {
  if (e.fn === "min" || e.fn === "max") {
    const t = typeOf(ctx, e);
    if (!t || !num(t)) throw new Untranslatable(`${e.fn} sur des valeurs non entières`);
    return `core::cmp::${e.fn}(${coerce(ctx, e.args[0], t)}, ${coerce(ctx, e.args[1], t)})`;
  }
  if (e.fn === "len") {
    const t = typeOf(ctx, e.args[0]);
    if (!t || !["string", "bytes", "array", "bytes32", "fbytes"].includes(t.k)) throw new Untranslatable("longueur d'une valeur sans longueur");
    return `(${place(ctx, e.args[0])}.len() as u64)`;
  }
  if (e.fn === "balance") {
    if (e.asset && e.asset.kind !== "native") throw new Untranslatable("solde d'un jeton NEP-141 : lecture asynchrone (`ft_balance_of` par promesse), aucune valeur n'est disponible pendant l'appel");
    if (e.args[0]) throw new Untranslatable("solde natif d'un compte tiers : illisible depuis un contrat NEAR");
    return "U256::from(env::account_balance().as_yoctonear())";
  }
  if (e.fn === "decimals") {
    if (e.asset && e.asset.kind !== "native") throw new Untranslatable("décimales d'un jeton NEP-141 : lecture asynchrone (`ft_metadata` par promesse)");
    ctx.warnings.add(`\`${ctx.ep.name}\` : les décimales de la monnaie native valent 24 sur NEAR (yoctoNEAR).`);
    return "24u8";
  }
  if (e.fn === "concat") {
    ctx.needs.add("concat_text");
    return `concat_text(&[${e.args.map((a) => `&${coerce(ctx, a, { k: "string" })}`).join(", ")}])`;
  }
  if (e.fn === "text") {
    const n = num(typeOf(ctx, e.args[0]));
    if (!n || n.signed) throw new Untranslatable("text() attend un entier non signé");
    return `${expr(ctx, e.args[0])}.to_string()`;
  }
  if (e.fn === "hash") {
    // SHA-256 des arguments, chacun sur un mot de 32 octets (poids fort d'abord)
    const words = e.args.map((a) => {
      const t = typeOf(ctx, a);
      const n = num(t);
      if (t?.k === "bytes32") return expr(ctx, a);
      if (t?.k === "bool") return `U256::from(${expr(ctx, a)} as u8).to_big_endian()`;
      if (!n || n.signed) throw new Untranslatable("hash() attend des entiers non signés, des booléens ou des bytes32");
      return `${coerce(ctx, a, { k: "uint", bits: 256 })}.to_big_endian()`;
    });
    ctx.needs.add("hash_words");
    return `hash_words(&[${words.join(", ")}])`;
  }
  if (e.fn === "ots_verify") throw new Untranslatable("vérification d'une signature à usage unique (`ots_verify`) : pas encore traduite pour NEAR");
  throw new Untranslatable(`fonction ${e.fn}`);
}

const CMP = ["==", "!=", "<", "<=", ">", ">="];

/** Nombre de bits d'un décalage ou exposant, en u128 (négatif → dépassement, trop grand → plafonné). */
function count(ctx: Ctx, e: Expr): string {
  if (e.k === "lit" && (e.type.k === "uint" || e.type.k === "int")) return numLit(e.value, { rs: "u128", big: false, signed: false, bits: 128 });
  const n = num(typeOf(ctx, e));
  if (!n) throw new Untranslatable("décalage ou exposant non entier");
  const s = expr(ctx, e);
  if (n.big) {
    const f = n.signed ? "i256_sat_u128" : "u256_sat_u128";
    ctx.needs.add(f);
    return `${f}(${s})`;
  }
  if (n.signed) {
    ctx.needs.add("conv");
    return `conv::<${n.rs}, u128>(${s})`;
  }
  return n.bits === 128 ? s : `(${s} as u128)`;
}

function bin(ctx: Ctx, e: Extract<Expr, { k: "bin" }>): string {
  if (e.op === "&&" || e.op === "||") return `(${expr(ctx, e.l)} ${e.op} ${expr(ctx, e.r)})`;
  const lt = typeOf(ctx, e.l);
  const rt = typeOf(ctx, e.r);
  const ln = num(lt);
  const rn = num(rt);
  if (e.op === "<<" || e.op === ">>" || e.op === "**") {
    if (!ln) throw new Untranslatable(`opérateur ${e.op} sur une valeur non entière`);
    const f = `${e.op === "<<" ? "shl" : e.op === ">>" ? "shr" : "pow"}_${tag(ln)}`;
    ctx.needs.add(f);
    if (e.op === "**") ctx.needs.add("overflow");
    return `${f}(${expr(ctx, e.l)}, ${count(ctx, e.r)})`;
  }
  // type commun des deux côtés (même règle que la machine de référence)
  let common: Type | undefined;
  if (e.l.k === "lit" && e.r.k !== "lit") common = rt;
  else if (e.r.k === "lit" && e.l.k !== "lit") common = lt;
  else if (ln && rn) common = (lt as { bits: number }).bits >= (rt as { bits: number }).bits ? lt : rt;
  else common = lt ?? rt;
  if (!common) throw new Untranslatable(`opération ${e.op} sur des valeurs de type inconnu`);
  if (ln && rn && ln.signed !== rn.signed && e.l.k !== "lit" && e.r.k !== "lit") throw new Untranslatable(`opération ${e.op} entre un entier signé et un non signé`);
  const cn = num(common);
  const l = coerce(ctx, e.l, common);
  const r = coerce(ctx, e.r, common);
  if (CMP.includes(e.op)) {
    if (!cn && e.op !== "==" && e.op !== "!=") throw new Untranslatable(`comparaison ${e.op} sur un type ${common.k}`);
    return `(${l} ${e.op} ${r})`;
  }
  if (e.op === "&" || e.op === "|" || e.op === "^") {
    if (!cn && common.k !== "bool") throw new Untranslatable(`opération ${e.op} sur un type ${common.k}`);
    return `(${l} ${e.op} ${r})`;
  }
  if (!cn) throw new Untranslatable(`opération ${e.op} sur un type ${common.k}`);
  return arith(ctx, e.op, cn, l, r);
}

function sameRs(a: Type, b: Type): boolean {
  try {
    return nearType(a) === nearType(b);
  } catch {
    return false;
  }
}

/** Expression convertie vers le type attendu. Une conversion implicite d'entier ne perd rien : sinon l'appel s'arrête. */
function coerce(ctx: Ctx, e: Expr, to: Type): string {
  checkType(to);
  if (e.k === "lit") return lit(ctx, e, to);
  if (e.k === "un" && e.e.k === "lit" && num(to)) return expr(ctx, e, to);
  if (e.k === "cond") {
    const t = typeOf(ctx, e);
    if (!t || sameRs(t, to)) return expr(ctx, e, to);
  }
  const from = typeOf(ctx, e);
  if (!from) throw new Untranslatable(`${untyped(ctx, e)} (là où ${to.k} est attendu)`);
  if (sameRs(from, to)) return expr(ctx, e);
  const f = num(from);
  const t = num(to);
  if (f && t) return widen(ctx, expr(ctx, e), f, t);
  return cast(ctx, from, to, e);
}

/** Conversion d'entier exacte (implicite) : sans perte, ou arrêt de l'appel. */
function widen(ctx: Ctx, s: string, f: Num, t: Num): string {
  if (f.big && t.big) {
    if (f.signed === t.signed) return s;
    const g = t.signed ? "i256_from_u256" : "u256_from_i256";
    ctx.needs.add(g);
    return `${g}(${s})`;
  }
  if (t.big && t.signed) return f.signed ? `I256::from_i128(${s} as i128)` : `I256(U256::from(${s}))`;
  if (f.big && f.signed) {
    ctx.needs.add("conv");
    if (t.signed) {
      ctx.needs.add("i256_to_i128");
      return t.rs === "i128" ? `i256_to_i128(${s})` : `conv::<i128, ${t.rs}>(i256_to_i128(${s}))`;
    }
    ctx.needs.add("u256_from_i256");
    ctx.needs.add("u256_to_u128");
    return t.rs === "u128" ? `u256_to_u128(u256_from_i256(${s}))` : `conv::<u128, ${t.rs}>(u256_to_u128(u256_from_i256(${s})))`;
  }
  if (!f.big && t.big) {
    if (!f.signed) return `U256::from(${s})`;
    ctx.needs.add("conv");
    return `U256::from(conv::<${f.rs}, u128>(${s}))`;
  }
  if (f.big) {
    ctx.needs.add("u256_to_u128");
    if (t.rs === "u128") return `u256_to_u128(${s})`;
    ctx.needs.add("conv");
    return `conv::<u128, ${t.rs}>(u256_to_u128(${s}))`;
  }
  if (t.bits > f.bits && (f.signed === t.signed || !f.signed)) return `(${s} as ${t.rs})`;
  ctx.needs.add("conv");
  return `conv::<${f.rs}, ${t.rs}>(${s})`;
}

/** Conversion explicite (`cast`) : repli en complément à deux, comme `as` en Rust. */
function cast(ctx: Ctx, from: Type | undefined, to: Type, e: Expr): string {
  checkType(to);
  if (e.k === "lit" && num(to) && (e.type.k === "uint" || e.type.k === "int")) {
    // un littéral converti : replié à la compilation
    const n = num(to)!;
    let v = BigInt(e.value);
    const mod = 1n << BigInt(n.bits);
    v = ((v % mod) + mod) % mod;
    if (n.signed && v >= mod >> 1n) v -= mod;
    return numLit(v.toString(), n);
  }
  const s = expr(ctx, e);
  if (!from) throw new Untranslatable(`conversion vers ${to.k} d'une valeur de type inconnu`);
  if (sameRs(from, to)) return s;
  const f = num(from);
  const t = num(to);
  if (f && t) {
    if (!f.big && !t.big) return `(${s} as ${t.rs})`;
    // I256 : repli en complément à deux, extension du signe à l'élargissement
    if (t.big && t.signed) return f.big ? `I256(${s})` : f.signed ? `I256::from_i128(${s} as i128)` : `I256(U256::from(${s}))`;
    if (f.big && f.signed) return t.big ? `${s}.0` : t.rs === "u128" ? `${s}.0.low_u128()` : `(${s}.0.low_u128() as ${t.rs})`;
    if (!f.big && t.big) {
      if (!f.signed) return `U256::from(${s})`;
      ctx.needs.add("u256_from_signed");
      return `u256_from_signed(${s} as i128)`;
    }
    if (f.big && !t.big) return t.rs === "u128" ? `${s}.low_u128()` : `(${s}.low_u128() as ${t.rs})`;
    return s;
  }
  if (from.k === "bytes32" && t) {
    const big = `U256::from_big_endian(&${s})`;
    if (t.big && t.signed) return `I256(${big})`;
    return t.big ? big : t.rs === "u128" ? `${big}.low_u128()` : `(${big}.low_u128() as ${t.rs})`;
  }
  if (f && to.k === "bytes32") {
    if (f.signed) throw new Untranslatable("conversion d'un entier signé vers bytes32");
    return `${f.big ? s : `U256::from(${s})`}.to_big_endian()`;
  }
  if (from.k === "address" && to.k === "bytes32") {
    // même convention que l'interpréteur NEAR (near-host : `account_word`) : le mot d'un compte est le SHA-256 de son nom
    ctx.warnings.add(`\`${ctx.ep.name}\` : une adresse convertie en bytes32 devient le SHA-256 du nom du compte (convention de l'interpréteur NEAR) ; la conversion inverse n'existe pas.`);
    return `env::sha256_array(${s}.as_bytes())`;
  }
  throw new Untranslatable(`conversion ${from.k} → ${to.k}`);
}

/** Expression d'une constante : littéraux et opérations simples, évaluables à la compilation. */
function constExpr(ctx: Ctx, e: Expr, t: Type): string {
  const n = num(t);
  if (e.k === "lit") return lit(ctx, e, t);
  if (e.k === "const") return e.name.toUpperCase();
  if (e.k === "bin" && n && ["+", "-", "*", "/", "%"].includes(e.op)) return `(${constExpr(ctx, e.l, t)} ${e.op} ${constExpr(ctx, e.r, t)})`; // un dépassement dans une constante est refusé par le compilateur Rust
  throw new Untranslatable("expression de constante");
}

// ───────────────────────────── inférence de types (mêmes règles que la machine de référence)

function typeOf(ctx: Ctx, e: Expr): Type | undefined {
  const m = ctx.m;
  const isInt = (t: Type | undefined): t is Extract<Type, { k: "uint" | "int" }> => t?.k === "uint" || t?.k === "int";
  const wider = (a: Type | undefined, b: Type | undefined) => (isInt(a) && isInt(b) ? (a.bits >= b.bits ? a : b) : (a ?? b));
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
      return { k: "uint", bits: 256 };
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
      if (t?.k === "array") return t.of;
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
      return wider(l, r);
    }
    case "un":
      return typeOf(ctx, e.e);
    case "cast":
      return e.to;
    case "cond":
      return typeOf(ctx, e.t.k === "lit" ? e.f : e.t);
    case "call": {
      if (e.fn === "len") return { k: "uint", bits: 64 };
      if (e.fn === "balance") return { k: "uint", bits: 256 };
      if (e.fn === "decimals") return { k: "uint", bits: 8 };
      if (e.fn === "concat" || e.fn === "text") return { k: "string" };
      if (e.fn === "hash") return { k: "bytes32" };
      if (e.fn === "ots_verify") return { k: "bool" };
      const a = typeOf(ctx, e.args[0]);
      const b = typeOf(ctx, e.args[1]);
      if (e.args[0].k === "lit") return b ?? a;
      if (e.args[1].k === "lit") return a ?? b;
      return wider(a, b);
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
