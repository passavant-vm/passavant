// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Rust Solana natif (programme SBF, sans Anchor). PETIT générateur : peu de
// constructions, chacune écrite avec le comportement de la machine de référence (src/vm.ts), tout
// le reste BLOQUÉ avec sa raison (`stats.reasons`, et `Custom(3)` = NotPorted dans le code).
//
// Ce qui est écrit :
// - état : des variables uint de 8, 16, 32 ou 64 bits et des booléens, dans UN compte d'état. Ce
//   compte est l'adresse dérivée du programme pour la graine "state" ; l'instruction 255 (`init`,
//   ouverte à tous : l'état de départ est nul, comme dans le pivot) le crée. Chaque point d'entrée
//   qui touche l'état REFUSE un compte qui n'appartient pas au programme, qui n'a pas la bonne
//   taille, ou qui n'est pas cette adresse dérivée — sans quoi n'importe qui passerait son propre
//   compte d'état ;
// - calculs : dans le type que la machine leur donne (un uint8 est un `u8` Rust), `checked_*` →
//   `ArithmeticOverflow` ; diviseur nul → `DivisionByZero` ; comparaisons, `&&`, `||`, `!`, `min`,
//   `max`, `cond`, `cast` ; `require`, `revert`, `if`, `while` (100 000 tours au plus, `OutOfGas`),
//   `return` ;
// - une ERREUR pivot est `ProgramError::Custom(code)` ; la table code ↔ nom est dans l'en-tête du
//   fichier produit, dans PORTING_NOTES.md et dans `errorCodes`.
//
// Convention d'appel (le pivot n'en a pas, celle-ci est celle du générateur) : octet 0 de
// l'instruction = numéro du point d'entrée (son rang dans le module) ; puis chaque paramètre sur
// 8 octets, petit-boutiste ; un paramètre hors des bornes de son type, ou une longueur inexacte,
// est refusé (`InvalidInstructionData`). Comptes : [0] = le compte d'état (inscriptible si le point
// d'entrée écrit). Valeur renvoyée : `set_return_data`, 8 octets petit-boutistes (bool : 0 ou 1).
// État : 8 octets d'en-tête (octet 0 = « bump » de l'adresse dérivée), puis 8 octets par variable.
//
// Ce qui est bloqué : tables, enregistrements, adresses (appelant, signataires : aucun contrôle
// d'accès n'est donc traduit), entiers signés ou de plus de 64 bits, événements, transferts,
// montant joint, heure, jetons, appels entre programmes, sous-programmes, textes, octets, structs.
//
// Limite dite : le plafond de calcul d'une transaction Solana peut tomber avant les 100 000 tours
// d'une boucle. Joué contre la machine de référence par src/run-sbf-gen.ts (LiteSVM) : voir
// test/gen-sbf.test.ts.
import { countOpaque, type PivotModule, type Type } from "./ir.ts";
import { ascii, claim, firstOpaque, ident, one, rustBody, rustConsts, typeName, Untranslatable, writesState, type RustTarget } from "./icp-sbf-rust.ts";

export interface SbfProject {
  files: Record<string, string>;
  moduleName: string;
  /** code de `ProgramError::Custom` → nom de l'erreur pivot */
  errorCodes: Record<number, string>;
  /** convention d'appel : numéro de chaque point d'entrée, et s'il lui faut le compte d'état */
  entries: Record<string, { index: number; state: boolean; writes: boolean }>;
  /** disposition du compte d'état : taille, et décalage de chaque variable */
  layout: { bytes: number; fields: Record<string, { offset: number; type: Type }> };
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; translatedNames: string[]; reasons: Record<string, string[]> };
}

/** Numéro de l'instruction qui crée le compte d'état. */
export const SBF_INIT = 255;
/** Codes réservés ; les erreurs du module commencent à 100. */
export const SBF_FIXED_CODES: Record<string, number> = { ArithmeticOverflow: 1, DivisionByZero: 2, NotPorted: 3, OutOfGas: 4 };
const HEADER = 8;

function rustType(t: Type): string {
  if (t.k === "uint" && [8, 16, 32, 64].includes(t.bits)) return `u${t.bits}`;
  if (t.k === "bool") return "bool";
  if (t.k === "address") throw new Untranslatable("adresse : pas encore écrite pour Solana natif");
  throw new Untranslatable(`${typeName(t)} : Solana natif n'écrit ici que les uint de 8 à 64 bits et les booléens`);
}

interface Field {
  offset: number;
  type: Type;
}

const HELPERS = `const STATE_SEED: &[u8] = b"state";

/// Le compte d'état : celui du programme, à l'adresse dérivée, de la bonne taille. Rien d'autre.
fn state_account<'a, 'b>(program_id: &Pubkey, accounts: &'a [AccountInfo<'b>]) -> Result<&'a AccountInfo<'b>, ProgramError> {
    let state = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    if state.owner != program_id {
        return Err(ProgramError::IllegalOwner);
    }
    let bump = {
        let raw = state.try_borrow_data()?;
        if raw.len() != STATE_BYTES {
            return Err(ProgramError::InvalidAccountData);
        }
        raw[0]
    };
    let expected = Pubkey::create_program_address(&[STATE_SEED, &[bump]], program_id).map_err(|_| ProgramError::InvalidSeeds)?;
    if expected != *state.key {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(state)
}

/// Instruction 255 : crée le compte d'état (à zéro). Comptes : [état, payeur signataire, programme système].
/// Ouverte à tous ; une seconde fois : AccountAlreadyInitialized. Des lamports déjà versés à l'adresse ne la bloquent pas.
fn init(program_id: &Pubkey, accounts: &[AccountInfo], args: &[u8]) -> ProgramResult {
    if !args.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    if accounts.len() < 3 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (state, payer, system) = (&accounts[0], &accounts[1], &accounts[2]);
    let (expected, bump) = Pubkey::find_program_address(&[STATE_SEED], program_id);
    if expected != *state.key {
        return Err(ProgramError::InvalidSeeds);
    }
    if state.owner == program_id {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    if *system.key != solana_program::system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let seeds: &[&[u8]] = &[STATE_SEED, &[bump]];
    let need = Rent::get()?.minimum_balance(STATE_BYTES).saturating_sub(state.lamports());
    if need > 0 {
        invoke(&system_instruction::transfer(payer.key, state.key, need), &[payer.clone(), state.clone(), system.clone()])?;
    }
    invoke_signed(&system_instruction::allocate(state.key, STATE_BYTES as u64), &[state.clone(), system.clone()], &[seeds])?;
    invoke_signed(&system_instruction::assign(state.key, program_id), &[state.clone(), system.clone()], &[seeds])?;
    state.try_borrow_mut_data()?[0] = bump;
    Ok(())
}

fn read_word(state: &AccountInfo, at: usize) -> Result<u64, ProgramError> {
    let raw = state.try_borrow_data()?;
    let bytes: [u8; 8] = raw.get(at..at + 8).and_then(|s| s.try_into().ok()).ok_or(ProgramError::InvalidAccountData)?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_bool(state: &AccountInfo, at: usize) -> Result<bool, ProgramError> {
    match read_word(state, at)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProgramError::InvalidAccountData),
    }
}

fn write_word(state: &AccountInfo, at: usize, v: u64) -> ProgramResult {
    let mut raw = state.try_borrow_mut_data()?;
    raw.get_mut(at..at + 8).ok_or(ProgramError::InvalidAccountData)?.copy_from_slice(&v.to_le_bytes());
    Ok(())
}
`;

const PARAMS = `/// Paramètre numéro \`i\` : 8 octets petit-boutistes.
fn param_word(args: &[u8], i: usize) -> Result<u64, ProgramError> {
    let bytes: [u8; 8] = args.get(i * 8..i * 8 + 8).and_then(|s| s.try_into().ok()).ok_or(ProgramError::InvalidInstructionData)?;
    Ok(u64::from_le_bytes(bytes))
}

fn param_bool(args: &[u8], i: usize) -> Result<bool, ProgramError> {
    match param_word(args, i)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
`;

export function generateSbf(m: PivotModule): SbfProject {
  const moduleName = ident(m.name);
  const notes: string[] = [];
  const fields = new Map<string, Field>();
  const why = new Map<string, string>();
  let offset = HEADER;
  for (const s of m.state) {
    try {
      if (s.layout === "map") throw new Untranslatable("table : pas encore écrite pour Solana natif (un compte par clé)");
      if (s.layout === "records") throw new Untranslatable("enregistrement : pas encore écrit pour Solana natif");
      rustType(s.value);
      fields.set(s.name, { offset, type: s.value });
      offset += 8;
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      why.set(s.name, e.message);
      notes.push(`état ${s.name} : ${e.message}`);
    }
  }
  const hasState = fields.size > 0;
  const bytes = hasState ? offset : 0;

  const codes = new Map<string, number>(Object.entries(SBF_FIXED_CODES));
  let nextCode = 100;
  const codeOf = (name: string): number => {
    let c = codes.get(name);
    if (c === undefined) {
      c = nextCode++;
      codes.set(name, c);
    }
    return c;
  };
  // d'abord les erreurs déclarées, dans l'ordre du module : leurs codes ne dépendent pas des corps
  for (const e of m.errors) if (!(e.name in SBF_FIXED_CODES)) codeOf(e.name);

  const field = (name: string): Field => {
    const f = fields.get(name);
    if (!f) throw new Untranslatable(`état ${name} : ${why.get(name) ?? "inconnu"}`);
    return f;
  };
  let usedState = false;
  const target: RustTarget = {
    rustType,
    fail: (error) => `return Err(ProgramError::Custom(${codeOf(error)}))`,
    state: (name) => ({ layout: "value", value: field(name).type }),
    readValue: (name) => {
      const f = field(name);
      usedState = true;
      if (f.type.k === "bool") return `read_bool(state, ${f.offset})?`;
      if (f.type.k === "uint" && f.type.bits === 64) return `read_word(state, ${f.offset})?`;
      return `${rustType(f.type)}::try_from(read_word(state, ${f.offset})?).map_err(|_| ProgramError::InvalidAccountData)?`;
    },
    writeValue: (name, v) => {
      usedState = true;
      return [`write_word(state, ${field(name).offset}, u64::from(${v}))?;`];
    },
    readMap: () => {
      throw new Untranslatable("table : pas encore écrite pour Solana natif");
    },
    writeMap: () => {
      throw new Untranslatable("table : pas encore écrite pour Solana natif");
    },
    caller: () => {
      throw new Untranslatable("appelant : les adresses ne sont pas encore écrites pour Solana natif");
    },
    self: () => {
      throw new Untranslatable("adresse du programme : les adresses ne sont pas encore écrites pour Solana natif");
    },
    ret: (v) => (v === undefined ? ["return Ok(());"] : [`set_return_data(&u64::from(${v}).to_le_bytes());`, "return Ok(());"]),
  };

  const taken = new Set<string>(["process_instruction", "state_account", "init", "read_word", "read_bool", "write_word", "param_word", "param_bool", "state", "args", "program_id", "accounts", moduleName]);
  const { constName, lines: constLines } = rustConsts(m, target, new Set(["STATE_BYTES", "STATE_SEED"]), notes);
  const reasons: Record<string, string[]> = {};
  const blockedNames: string[] = [];
  const translatedNames: string[] = [];
  const entries: SbfProject["entries"] = {};
  const fns: string[] = [];
  const arms: string[] = [];
  const fnNames = m.entrypoints.map((ep) => claim(taken, `ep_${ep.name}`));

  m.entrypoints.forEach((ep, index) => {
    if (index >= SBF_INIT) throw new Error(`${m.name} : plus de ${SBF_INIT} points d'entrée, l'octet de sélection ne suffit pas`);
    const fn = fnNames[index]!;
    const blocked = (reason: string) => {
      blockedNames.push(ep.name);
      reasons[ep.name] = [one(reason)];
      entries[ep.name] = { index, state: false, writes: false };
      fns.push(`// ${index} : ${ascii(ep.name)} — NON TRADUIT`);
      fns.push(`fn ${fn}() -> ProgramResult {`);
      fns.push(`    // TODO(port): ${ascii(reason)}`);
      fns.push(`    Err(ProgramError::Custom(${SBF_FIXED_CODES.NotPorted}))`);
      fns.push("}", "");
      arms.push(`        ${index} => ${fn}(),`);
    };
    if (countOpaque(ep) > 0) return blocked(firstOpaque(ep) ?? "élément opaque");
    if (ep.payable) return blocked("montant natif joint : pas encore écrit pour Solana natif");
    const savedCodes = new Map(codes);
    const savedNext = nextCode;
    try {
      const local = new Set(taken);
      const params = new Map<string, string>();
      const decode: string[] = [`if args.len() != ${ep.params.length * 8} {`, "    return Err(ProgramError::InvalidInstructionData);", "}"];
      ep.params.forEach((p, i) => {
        const rust = rustType(p.type);
        const n = claim(local, p.name);
        params.set(p.name, n);
        if (p.type.k === "bool") decode.push(`let mut ${n}: bool = param_bool(args, ${i})?;`);
        else if (rust === "u64") decode.push(`let mut ${n}: u64 = param_word(args, ${i})?;`);
        else decode.push(`let mut ${n}: ${rust} = ${rust}::try_from(param_word(args, ${i})?).map_err(|_| ProgramError::InvalidInstructionData)?;`);
      });
      usedState = false;
      const body = rustBody(m, target, constName, ep, params, local);
      const needs = usedState;
      fns.push(`// ${index} : ${ascii(ep.name)}(${ep.params.map((p) => `${ascii(p.name)}: ${typeName(p.type)}`).join(", ")})${ep.returns ? ` -> ${typeName(ep.returns)}` : ""}`);
      fns.push(`fn ${fn}(${needs ? "state: &AccountInfo, " : ""}args: &[u8]) -> ProgramResult {`);
      for (const l of [...decode, ...body]) fns.push(`    ${l}`);
      fns.push("    Ok(())");
      fns.push("}", "");
      arms.push(needs ? `        ${index} => ${fn}(state_account(program_id, accounts)?, args),` : `        ${index} => ${fn}(args),`);
      entries[ep.name] = { index, state: needs, writes: needs && writesState(ep) };
      translatedNames.push(ep.name);
    } catch (e) {
      if (!(e instanceof Untranslatable)) throw e;
      // les codes d'erreur pris par un corps abandonné ne restent pas dans la table
      codes.clear();
      for (const [k, v] of savedCodes) codes.set(k, v);
      nextCode = savedNext;
      blocked(e.message);
    }
  });

  const errorCodes: Record<number, string> = Object.fromEntries([...codes].map(([name, code]) => [code, name]));
  const table = [...codes].sort((a, b) => a[1] - b[1]);
  const stateNeeded = Object.values(entries).some((e) => e.state);

  const lines: string[] = [];
  lines.push(`// ${moduleName} — porté vers Solana natif (SBF) depuis ${ascii(m.source.chain)}${m.source.framework ? ` / ${ascii(m.source.framework)}` : ""}.`);
  lines.push(`// Généré depuis le format pivot ${m.pivot}. Licence d'origine : ${ascii(m.source.license ?? "inconnue")}.`);
  lines.push("// NON AUDITÉ. Aucun contrôle d'accès du pivot n'est traduit : tout ce qui lit l'appelant est bloqué.");
  lines.push("// Instruction : octet 0 = numéro du point d'entrée, puis 8 octets petit-boutistes par paramètre.");
  if (stateNeeded) {
    lines.push(`// État : ${bytes} octets dans le compte dérivé de la graine "state" (comptes[0]) ; l'instruction ${SBF_INIT} le crée.`);
    lines.push(`//   octet 0 : bump de l'adresse dérivée${[...fields].map(([n, f]) => ` ; ${f.offset}..${f.offset + 8} : ${ascii(n)} (${typeName(f.type)})`).join("")}`);
  } else lines.push("// Aucun compte d'état : rien de ce qui est traduit ne lit ni n'écrit l'état.");
  lines.push("// Erreurs : ProgramError::Custom(code).");
  for (const [name, code] of table) lines.push(`//   ${code} = ${ascii(name)}${name === "NotPorted" ? " (point d'entrée NON TRADUIT, la raison est dans sa fonction)" : ""}`);
  lines.push("#![allow(unused_mut, unused_variables, unused_parens, unused_braces, unreachable_code, dead_code, unused_imports, unexpected_cfgs, deprecated, clippy::all)]");
  lines.push("use solana_program::account_info::AccountInfo;");
  lines.push("use solana_program::entrypoint::ProgramResult;");
  lines.push("use solana_program::program::{invoke, invoke_signed, set_return_data};");
  lines.push("use solana_program::program_error::ProgramError;");
  lines.push("use solana_program::pubkey::Pubkey;");
  lines.push("use solana_program::rent::Rent;");
  lines.push("use solana_program::system_instruction;");
  lines.push("use solana_program::sysvar::Sysvar;");
  lines.push("");
  if (stateNeeded) lines.push(`const STATE_BYTES: usize = ${bytes};`, HELPERS.trimEnd(), "");
  lines.push(PARAMS.trimEnd(), "");
  if (constLines.length) lines.push(...constLines, "");
  lines.push(...fns);
  lines.push("pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {");
  lines.push("    let Some((&index, args)) = data.split_first() else {");
  lines.push("        return Err(ProgramError::InvalidInstructionData);");
  lines.push("    };");
  lines.push("    match index {");
  lines.push(...arms);
  if (stateNeeded) lines.push(`        ${SBF_INIT} => init(program_id, accounts, args),`);
  lines.push("        _ => Err(ProgramError::InvalidInstructionData),");
  lines.push("    }");
  lines.push("}");
  lines.push("");
  lines.push("solana_program::entrypoint!(process_instruction);");
  if (notes.length) lines.push("", ...notes.map((n) => `// ${ascii(n)}`));
  const src = `${lines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`;
  const toml = `[package]
name = "${moduleName}"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib", "lib"]

[dependencies]
solana-program = "=2.3.0"

[profile.release]
overflow-checks = true
lto = "fat"
codegen-units = 1

[workspace]
`;
  const porting = [
    `# ${moduleName} — notes de portage vers Solana natif`,
    "",
    "Généré par `src/gen-sbf.ts` depuis le format pivot. NON AUDITÉ.",
    "",
    `- Points d'entrée : ${m.entrypoints.length} ; traduits : ${translatedNames.length} ; bloqués : ${blockedNames.length}.`,
    "- Aucun contrôle d'accès du pivot n'est traduit : tout point d'entrée qui lit l'appelant est bloqué.",
    "",
    "## Convention d'appel",
    "",
    "Octet 0 de l'instruction : numéro du point d'entrée. Ensuite 8 octets petit-boutistes par paramètre (bool : 0 ou 1).",
    "Valeur renvoyée : `return data`, 8 octets petit-boutistes.",
    "",
    "| n° | point d'entrée | compte d'état | état |",
    "|---:|---|---|---|",
    ...m.entrypoints.map((ep) => `| ${entries[ep.name]!.index} | \`${ep.name}\` | ${entries[ep.name]!.state ? (entries[ep.name]!.writes ? "inscriptible" : "lecture") : "aucun"} | ${blockedNames.includes(ep.name) ? "BLOQUÉ" : "traduit"} |`),
    ...(stateNeeded ? [`| ${SBF_INIT} | \`init\` (créé par le générateur) | [état inscriptible, payeur signataire inscriptible, programme système] | — |`] : []),
    "",
    "## Compte d'état",
    "",
    ...(stateNeeded
      ? [
          `Adresse dérivée du programme pour la graine \`"state"\`, ${bytes} octets, créée par l'instruction ${SBF_INIT} (ouverte à tous, une seule fois ; l'état de départ est nul).`,
          "Tout autre compte passé à sa place est refusé (propriétaire, taille, adresse dérivée).",
          "",
          "| octets | contenu |",
          "|---|---|",
          "| 0 | bump de l'adresse dérivée (1..7 : zéro) |",
          ...[...fields].map(([n, f]) => `| ${f.offset}..${f.offset + 8} | \`${n}\` (${typeName(f.type)}), petit-boutiste |`),
        ]
      : ["Aucun."]),
    "",
    "## Erreurs",
    "",
    "| `Custom(code)` | erreur pivot |",
    "|---:|---|",
    ...table.map(([name, code]) => `| ${code} | \`${name}\` |`),
    "",
    "Les autres échecs sont ceux du programme lui-même : `InvalidInstructionData` (numéro inconnu, longueur inexacte, paramètre hors bornes), `IllegalOwner` / `InvalidAccountData` / `InvalidSeeds` (compte d'état refusé).",
    "",
    "- Une boucle s'arrête à 100 000 tours (`OutOfGas`), comme la machine de référence ; le plafond de calcul d'une transaction peut tomber avant.",
    "- Compilation vérifiée par `cargo check --offline` et `cargo-build-sbf --offline` ; comportement rejoué sous LiteSVM par `src/run-sbf-gen.ts` pour les scénarios de `test/gen-sbf.test.ts` seulement.",
    "",
    ...(blockedNames.length ? ["## Bloqués", "", ...blockedNames.map((n) => `- \`${n}\` : ${reasons[n]![0]}`), ""] : []),
    ...(notes.length ? ["## Notes", "", ...notes.map((n) => `- ${n}`), ""] : []),
  ].join("\n");
  return {
    moduleName,
    errorCodes,
    entries,
    layout: { bytes, fields: Object.fromEntries(fields) },
    files: { "Cargo.toml": toml, "src/lib.rs": src, "PORTING_NOTES.md": porting },
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, translatedNames, reasons },
  };
}
