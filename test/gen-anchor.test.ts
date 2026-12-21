// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur pivot → Solana/Anchor : mapping, pivots XRPL, aller-retour Solana, compilation.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { anchorCoverage, generateAnchor, inlineSubprograms, PLACEHOLDER_PROGRAM_ID, type AnchorOutput } from "../src/gen-anchor.ts";
import { PIVOT_VERSION, type Entrypoint, type Expr, type PivotModule, type Stmt } from "../src/ir.ts";
import { validate } from "../src/validate.ts";
import { atelier, atelierScenario, refused, replay } from "./fixture-atelier.ts";
import { escrow } from "./fixture-escrow.ts";

const root = path.resolve(import.meta.dirname, "../..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-anchor-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const lib = (o: AnchorOutput) => o.files[o.libPath];
/** Corps d'une instruction ou d'une struct, de son en-tête à l'accolade fermante de même niveau. */
function section(src: string, head: string): string {
  const i = src.indexOf(head);
  assert.notEqual(i, -1, `« ${head} » introuvable`);
  const indent = (src.slice(src.lastIndexOf("\n", i) + 1, i) + head).match(/^\s*/)![0];
  const end = src.indexOf(`\n${indent}}`, i);
  return src.slice(i, end + indent.length + 2);
}

/** Petit module d'un seul point d'entrée, pour tester une règle à la fois. */
function mini(ep: Partial<Entrypoint> & { body: Stmt[] }, extra: Partial<PivotModule> = {}): PivotModule {
  return {
    pivot: PIVOT_VERSION,
    name: "mini",
    source: { chain: "evm" },
    types: [],
    state: [],
    keyFns: [],
    events: [],
    errors: [{ name: "Nope" }],
    consts: [],
    notes: [],
    warnings: [],
    ...extra,
    entrypoints: [{ name: "run", params: [], ...ep }],
  };
}
const v = (name: string): Expr => ({ k: "var", name });
const u64 = { k: "uint", bits: 64 } as const;
const address = { k: "address" } as const;

/** Vérifie que parenthèses, crochets et accolades sont équilibrés (hors chaînes et commentaires). */
function balanced(src: string): string | undefined {
  const code = src.replace(/\/\/.*$/gm, "").replace(/b?"(?:[^"\\]|\\.)*"/g, '""').replace(/'(?:[^'\\]|\\.)'/g, "''");
  const stack: string[] = [];
  const close: Record<string, string> = { ")": "(", "]": "[", "}": "{" };
  for (const c of code) {
    if ("([{".includes(c)) stack.push(c);
    else if (c in close && stack.pop() !== close[c]) return `« ${c} » inattendu`;
  }
  return stack.length ? `${stack.length} délimiteur(s) non fermé(s)` : undefined;
}

/** Tout fichier lib.rs généré doit avoir la forme d'un programme Anchor. */
function wellFormed(m: PivotModule, o: AnchorOutput): void {
  const src = lib(o);
  assert.equal(balanced(src), undefined, `${m.name} : délimiteurs`);
  assert.match(src, /^use anchor_lang::prelude::\*;$/m);
  assert.match(src, /^declare_id!\("[1-9A-HJ-NP-Za-km-z]{32,44}"\);$/m);
  assert.match(src, new RegExp(`#\\[program\\]\\npub mod ${o.programName} \\{`));
  assert.equal((src.match(/^ {4}pub fn /gm) ?? []).length, m.entrypoints.length, `${m.name} : une fonction par point d'entrée`);
  assert.equal((src.match(/^#\[derive\(Accounts\)\]$/gm) ?? []).length, m.entrypoints.length, `${m.name} : une struct Accounts par point d'entrée`);
  for (const acc of src.matchAll(/Context<([A-Za-z0-9]+)>/g)) assert.match(src, new RegExp(`pub struct ${acc[1]}(<'info>)? \\{`));
  // un point d'entrée non porté échoue toujours ; un point d'entrée porté n'a aucun TODO
  for (const e of o.entrypoints) {
    // un point d'entrée dont le nom est un mot réservé de Rust (`move`) reçoit un `_` final
    const body = section(src, src.includes(`    pub fn ${e.name}(`) ? `    pub fn ${e.name}(` : `    pub fn ${e.name}_(`);
    assert.equal(/return err!\(\w+::NotPorted\);/.test(body), !e.ported, `${m.name}.${e.name} : NotPorted`);
    assert.equal(body.includes("TODO(port)"), !e.ported, `${m.name}.${e.name} : TODO`);
  }
  assert.ok(o.files["Cargo.toml"].includes("overflow-checks = true"));
  assert.ok(o.files["Anchor.toml"].includes(`${o.programName} = "`));
  assert.ok(o.files[`programs/${o.programName}/Cargo.toml`].includes("anchor-lang"));
}

/** Tous les modules générés pendant les tests : compilés ensemble à la fin. */
const generated: { m: PivotModule; o: AnchorOutput }[] = [];
function gen(m: PivotModule): AnchorOutput {
  assert.deepEqual(validate(m), [], `${m.name} : pivot invalide`);
  const o = generateAnchor(m);
  wellFormed(m, o);
  if (!generated.some((g) => g.o.programName === o.programName)) generated.push({ m, o });
  return o;
}

describe("génération Anchor : séquestre natif écrit à la main", () => {
  const o = gen(escrow());
  const src = lib(o);
  it("renvoie les fichiers d'un projet Anchor", () => {
    assert.deepEqual(Object.keys(o.files).sort(), ["Anchor.toml", "Cargo.toml", "programs/native_escrow/Cargo.toml", "programs/native_escrow/src/lib.rs"]);
    assert.ok(src.includes(`declare_id!("${PLACEHOLDER_PROGRAM_ID}")`));
    assert.match(o.warnings.join("\n"), /anchor keys sync/);
  });
  it("record + keyFn → compte PDA : seeds tirées de la keyFn, bump, init payé par l'appelant", () => {
    const acc = section(src, "pub struct EscrowCreate<'info>");
    assert.ok(acc.includes(`#[account(init, payer = signer, space = 8 + Escrow::INIT_SPACE, seeds = [b"escrow", signer.key().as_ref(), seq.to_le_bytes().as_ref()], bump)]`), acc);
    assert.ok(acc.includes("pub escrow: Account<'info, Escrow>,"));
    assert.ok(acc.includes("pub signer: Signer<'info>,"));
    assert.ok(acc.includes("pub system_program: Program<'info, System>,"));
    assert.match(src, /#\[account\]\n#\[derive\(InitSpace, Default\)\]\npub struct Escrow \{\n {4}pub payer: Pubkey,\n {4}pub payee: Pubkey,\n {4}pub amount: u128,\n {4}pub finish_after: u64,\n\}/);
  });
  it("montant natif joint (`value`) → argument en lamports versé à la trésorerie par system_program::transfer", () => {
    const f = section(src, "    pub fn escrow_create(");
    assert.match(f, /pub fn escrow_create\(ctx: Context<EscrowCreate>, payee: Pubkey, seq: u32, finish_after: u64, attached_lamports: u64\) -> Result<\(\)>/);
    assert.match(f, /system_program::transfer\(CpiContext::new\(ctx\.accounts\.system_program\.key\(\), system_program::Transfer \{ from: ctx\.accounts\.signer\.to_account_info\(\), to: ctx\.accounts\.treasury\.to_account_info\(\) \}\), attached_lamports\)\?;/);
    assert.ok(f.includes("ctx.accounts.escrow.payer = ctx.accounts.signer.key();"));
    assert.ok(f.includes("ctx.accounts.escrow.amount = attached_lamports as u128;") || f.includes("ctx.accounts.escrow.amount = (attached_lamports as u128);"), f);
  });
  it("delete → close (loyer rendu au payeur) ; sortie native → lamports de la trésorerie ; now → Clock", () => {
    const acc = section(src, "pub struct EscrowFinish<'info>");
    assert.ok(acc.includes("#[account(mut, close = payer)]\n    pub escrow: Account<'info, Escrow>,"), acc);
    assert.ok(acc.includes("#[account(mut, address = escrow.payer @ NativeEscrowError::InvalidRecipient)]\n    pub payer: UncheckedAccount<'info>,"), acc);
    assert.ok(acc.includes(`#[account(mut, seeds = [b"pivot_treasury"], bump)]\n    pub treasury: Account<'info, Treasury>,`), acc);
    const f = section(src, "    pub fn escrow_finish(");
    // la clé fournie par l'appelant devient le compte lui-même : plus d'argument
    assert.match(f, /pub fn escrow_finish\(ctx: Context<EscrowFinish>\) -> Result<\(\)>/);
    assert.ok(f.includes("require!((Clock::get()?.unix_timestamp as u64) >= ctx.accounts.escrow.finish_after, NativeEscrowError::TooEarly);"), f);
    assert.ok(f.includes("require_keys_eq!(ctx.accounts.payee.key(), payee, NativeEscrowError::InvalidRecipient);"));
    assert.ok(f.includes("ctx.accounts.treasury.sub_lamports(lamports)?;") && f.includes("ctx.accounts.payee.add_lamports(lamports)?;"));
    assert.ok(f.includes("emit!(EscrowFinished { payee, amount });"));
  });
  it("require → require! + #[error_code] ; emit → emit! + #[event]", () => {
    assert.match(src, /#\[error_code\]\npub enum NativeEscrowError \{\n {4}TooEarly, \/\/ code d'origine 1\n {4}AlreadyExists,\n {4}NotFound,/);
    assert.match(src, /#\[event\]\npub struct EscrowFinished \{\n {4}pub payee: Pubkey,\n {4}pub amount: u128,\n\}/);
  });
  it("un élément opaque bloque l'instruction (TODO + NotPorted) au lieu d'être deviné", () => {
    const f = section(src, "    pub fn escrow_cancel(");
    assert.match(f, /-> Result<\(\)> \{\n\s+\/\/ des éléments.*\n\s+return err!\(NativeEscrowError::NotPorted\);\n\s+\/\/ TODO\(port\) \[xrpl\]/);
    assert.deepEqual(anchorCoverage(o), { ported: 2, total: 3 });
    assert.equal(o.entrypoints[2].ported, false);
    assert.deepEqual(o.stats, { entrypoints: 3, blocked: 1, blockedNames: ["escrow_cancel"] });
  });
});

describe("génération Anchor : règles de mapping", () => {
  it("state `value` → compte de configuration PDA ; affectation vérifiée → checked_*", () => {
    const o = gen(
      mini(
        { params: [{ name: "n", type: u64 }], body: [{ k: "assign", target: { k: "stateVal", state: "total" }, op: "+", value: v("n"), checked: { error: "Nope" } }] },
        { name: "mini_config", state: [{ name: "total", layout: "value", value: u64 }] },
      ),
    );
    const src = lib(o);
    assert.ok(src.includes(`#[account(init_if_needed, payer = signer, space = 8 + Config::INIT_SPACE, seeds = [b"pivot_config"], bump)]\n    pub config: Account<'info, Config>,`), src);
    assert.ok(src.includes("ctx.accounts.config.total = ctx.accounts.config.total.checked_add(n).ok_or(MiniConfigError::Nope)?;"));
    assert.match(src, /pub struct Config \{\n {4}pub total: u64,\n\}/);
    assert.ok(o.files["programs/mini_config/Cargo.toml"].includes('features = ["init-if-needed"]'));
  });
  it("map → un PDA par clé ; en lecture seule le compte peut ne pas exister (valeur par défaut)", () => {
    const o = gen(
      mini(
        { params: [{ name: "who", type: address }], view: true, returns: u64, body: [{ k: "return", value: { k: "mapGet", state: "balances", key: v("who") } }] },
        { name: "mini_map", state: [{ name: "balances", layout: "map", key: address, value: u64 }] },
      ),
    );
    const src = lib(o);
    assert.ok(src.includes(`#[account(seeds = [b"balances", who.as_ref()], bump)]\n    pub balances: UncheckedAccount<'info>,`), src);
    assert.ok(src.includes("#[instruction(who: Pubkey)]"));
    assert.ok(src.includes("let loaded_balances = load_or_default::<BalancesEntry>(&ctx.accounts.balances)?;"));
    assert.ok(src.includes("return Ok(loaded_balances.value);"));
  });
  it("transfer fungible → token::transfer SPL, comptes de jetons vérifiés, trésorerie signataire en sortie", () => {
    const o = gen(
      mini(
        {
          params: [{ name: "token", type: address }, { name: "to", type: address }, { name: "amount", type: u64 }],
          body: [
            { k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: v("amount") },
            { k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "contract" }, to: { k: "address", expr: v("to") }, amount: v("amount") },
          ],
        },
        { name: "mini_token" },
      ),
    );
    const src = lib(o);
    assert.ok(src.includes("use anchor_spl::token::{self, Token, TokenAccount, Transfer};"), src);
    assert.ok(src.includes("pub signer_token: Account<'info, TokenAccount>,") && src.includes("pub treasury_token: Account<'info, TokenAccount>,") && src.includes("pub to_token: Account<'info, TokenAccount>,"));
    assert.ok(src.includes("pub token_program: Program<'info, Token>,"));
    assert.ok(src.includes("require_keys_eq!(from.mint, token, MiniTokenError::InvalidTokenAccount);"));
    assert.ok(src.includes("require_keys_eq!(to.owner, ctx.accounts.treasury.key(), MiniTokenError::InvalidTokenAccount);"));
    assert.ok(src.includes("authority: ctx.accounts.signer.to_account_info() }), amount)?;"));
    assert.ok(src.includes(`let signer_seeds: &[&[&[u8]]] = &[&[b"pivot_treasury", &[ctx.bumps.treasury]]];`));
    assert.ok(src.includes("CpiContext::new_with_signer(ctx.accounts.token_program.key(), Transfer { from: from.to_account_info(), to: to.to_account_info(), authority: ctx.accounts.treasury.to_account_info() }, signer_seeds), amount)?;"));
    assert.ok(o.files["programs/mini_token/Cargo.toml"].includes("anchor-spl"));
  });
  it("seed calculée pendant l'exécution → argument fourni par l'appelant et vérifié dans le corps", () => {
    const key: Expr = { k: "key", fn: "ticket", args: [{ k: "caller" }, v("n")] };
    const o = gen(
      mini(
        {
          body: [
            { k: "assign", target: { k: "stateVal", state: "count" }, op: "+", value: { k: "lit", type: u64, value: "1" } },
            { k: "let", name: "n", type: u64, init: { k: "stateVal", state: "count" } },
            { k: "let", name: "ticket_key", init: key },
            { k: "create", state: "ticket", key: v("ticket_key"), init: [{ name: "owner", value: { k: "caller" } }] },
          ],
        },
        {
          name: "mini_seed",
          types: [{ kind: "struct", name: "Ticket", fields: [{ name: "owner", type: address }] }],
          state: [{ name: "count", layout: "value", value: u64 }, { name: "ticket", layout: "records", value: { k: "named", name: "Ticket" } }],
          keyFns: [{ name: "ticket", params: [{ name: "owner", type: address }, { name: "n", type: u64 }], parts: [{ k: "lit", value: "ticket" }, { k: "param", name: "owner" }, { k: "param", name: "n" }] }],
        },
      ),
    );
    const src = lib(o);
    assert.ok(src.includes("pub fn run(ctx: Context<Run>, ticket_n: u64) -> Result<()>"), src);
    assert.ok(src.includes(`seeds = [b"ticket", signer.key().as_ref(), ticket_n.to_le_bytes().as_ref()], bump`));
    assert.ok(src.includes("require!(n == ticket_n, MiniSeedError::SeedMismatch);"));
  });
  it("ce que la cible ne sait pas exprimer devient un TODO bloquant (solde natif, test d'existence libre)", () => {
    const o = gen(mini({ returns: u64, view: true, body: [{ k: "return", value: { k: "call", fn: "balance", args: [], asset: { kind: "native" } } }] }, { name: "mini_todo" }));
    assert.equal(o.entrypoints[0].ported, false);
    assert.match(lib(o), /return err!\(MiniTodoError::NotPorted\);\n\s+\/\/ TODO\(port\): solde natif/);
  });
});

// ───────────────────────────── sous-programmes, boucles, cosignataires, textes
// Le code Anchor produit est COMPILÉ (bloc « compilation » plus bas) mais ces tests ne l'exécutent pas :
// aucune machine Solana n'est branchée sur le code produit. Ce qui est exécuté ici, c'est le dépliage
// des sous-programmes, fait au niveau du pivot : le module déplié et le module d'origine sont joués
// sur la machine de référence et doivent répondre pareil, appel par appel.

describe("génération Anchor : sous-programmes, boucles, cosignataires, textes", () => {
  const m = atelier();
  const o = gen(m);
  const src = lib(o);

  it("module d'essai : tout est traduit sauf la boucle dont la clé de compte change à chaque tour", () => {
    assert.deepEqual(anchorCoverage(o), { ported: 6, total: 7 });
    assert.deepEqual(o.entrypoints.find((e) => e.name === "payout")!.todos, ["compte `balances` : sa clé change à chaque tour de boucle (sur Solana chaque clé est un compte à citer avant l'exécution)"]);
  });

  it("sous-programmes dépliés dans chaque instruction : arguments liés une fois, sortie anticipée → if / else", () => {
    const dep = section(src, "    pub fn deposit(");
    assert.ok(dep.includes("let credit_0_who: Pubkey = who;\n        let credit_0_amount: u64 = amount;\n        require!(credit_0_amount > 0, AtelierError::ZeroAmount);"), dep);
    assert.ok(dep.includes("let mut fee_1_result: u64 = 0;\n        if fee_1_amount < 100 {\n            fee_1_result = 0;\n        } else {\n            fee_1_result = fee_1_amount / 10;\n        }"), dep);
    assert.ok(dep.includes("ctx.accounts.balances.value = ctx.accounts.balances.value.checked_add(credit_0_amount - fee_1_result)"), dep);
    assert.ok(!src.includes("icall"));
  });

  it("le dépliage ne change pas le comportement : module d'origine et module déplié rejoués sur la machine de référence", () => {
    const flat = inlineSubprograms(m).m;
    assert.deepEqual(validate(flat), []);
    const calls = (x: PivotModule) => JSON.stringify(x.entrypoints).match(/"k":"icall"/g)?.length ?? 0;
    assert.equal(calls(m) > 0 && calls(flat) === 0, true, "plus aucun appel de sous-programme dans les points d'entrée");
    const a = replay(m, atelierScenario);
    assert.deepEqual(replay(flat, atelierScenario), a);
    assert.deepEqual(a.map((s) => (s as { answer: string }).answer), atelierScenario.steps.map((s) => s.expect));
  });

  it("while → boucle Rust avec le plafond de tours de la référence (100 000, puis OutOfGas)", () => {
    const sum = section(src, "    pub fn sum_to(");
    assert.ok(sum.includes("let mut turns_0: u32 = 0;\n        while i < n {\n            turns_0 += 1;\n            require!(turns_0 <= 100000, AtelierError::OutOfGas);\n            i = i.checked_add(1).ok_or(AtelierError::ArithmeticOverflow)?;"), sum);
    assert.match(src, /#\[msg\("Boucle trop longue[^"]*"\)\]\n\s+OutOfGas,/);
  });

  it("signed → l'adresse figure parmi les comptes signataires de la transaction, nommés ou restants", () => {
    assert.ok(section(src, "    pub fn admin_reset(").includes("if has_signed(&ctx.accounts.to_account_infos(), ctx.remaining_accounts, &check_owner_5_who) {"));
    assert.match(src, /fn has_signed\(named: &\[AccountInfo\], remaining: &\[AccountInfo\], who: &Pubkey\) -> bool \{\n    named\.iter\(\)\.any\(\|a\| a\.is_signer && a\.key == who\) \|\| remaining\.iter\(\)\.any\(\|a\| a\.is_signer && a\.key == who\)\n\}/);
  });

  it("concat / text → String, longueur plafonnée comme dans la référence", () => {
    assert.ok(section(src, "    pub fn deposit(").includes(`ctx.accounts.config.note = concat_text(&[("depot #".to_string()).as_str(), id.to_string().as_str()])?;`));
    assert.match(src, /fn concat_text\(parts: &\[&str\]\) -> Result<String> \{/);
    assert.match(src, /require!\(\w+\.len\(\) <= 1024, AtelierError::TextTooLong\);/);
  });

  it("ce qui changerait l'ordre ou le nombre des appels est refusé ; xcall reste bloqué avec sa raison", () => {
    const q = gen({
      ...atelier([
        ...refused.map((r) => ({ name: r.name, params: [{ name: "x", type: u64 }], body: r.body })),
        { name: "far", params: [{ name: "x", type: address }], body: [{ k: "assign", target: { k: "stateVal", state: "total" }, value: { k: "xcall", target: v("x"), iface: "IFeed", fn: "latest", args: [], returns: u64 } }] },
      ]),
      name: "atelier_refus",
    });
    for (const r of refused) assert.match(q.entrypoints.find((e) => e.name === r.name)!.todos.join("\n"), r.why);
    assert.match(q.entrypoints.find((e) => e.name === "far")!.todos.join("\n"), /xcall IFeed\.latest/);
    assert.deepEqual(anchorCoverage(q), { ported: 6, total: 10 });
  });

  it("paiement natif à un destinataire qui change à chaque tour : cherché parmi les comptes restants", () => {
    const at = (list: string): Expr => ({ k: "index", of: v(list), index: v("i") });
    const len: Expr = { k: "call", fn: "len", args: [v("to")] };
    const body: Stmt[] = [
      { k: "let", name: "i", type: u64, init: { k: "lit", type: u64, value: "0" } },
      { k: "while", cond: { k: "bin", op: "<", l: v("i"), r: len }, body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: at("to") }, amount: at("amounts") }, { k: "assign", target: v("i"), op: "+", value: { k: "lit", type: u64, value: "1" } }] },
    ];
    const p = gen(mini({ params: [{ name: "to", type: { k: "array", of: address } }, { name: "amounts", type: { k: "array", of: u64 } }], body }, { name: "mini_spray" }));
    assert.equal(p.entrypoints[0].ported, true);
    const run = section(lib(p), "    pub fn run(");
    assert.ok(run.includes("let to_info = remaining_account(ctx.remaining_accounts, &to_key)?;\n                ctx.accounts.treasury.sub_lamports(lamports)?;"), run);
    assert.match(lib(p), /fn remaining_account<'a, 'info>\(/);
  });
});

describe("génération Anchor : défauts de compilation corrigés", () => {
  it("init_if_needed sur la seule trésorerie : l'option init-if-needed de anchor-lang est demandée", () => {
    const o = gen(mini({ payable: true, body: [{ k: "require", cond: { k: "bin", op: ">", l: { k: "value" }, r: { k: "lit", type: u64, value: "0" } }, error: "Nope" }] }, { name: "mini_pay" }));
    assert.match(lib(o), /#\[account\(init_if_needed, payer = \w+, space = 8, seeds = \[b"pivot_treasury"\], bump\)\]/);
    assert.match(o.files["programs/mini_pay/Cargo.toml"], /anchor-lang = \{ version = "[^"]+", features = \["init-if-needed"\] \}/);
  });

  it("littéral à la borne d'un type de plus de 128 bits → borne du type Rust qui le porte, avec avertissement ; autre grand littéral refusé", () => {
    const u256 = { k: "uint", bits: 256 } as const;
    const st = [{ name: "cap", layout: "value" as const, value: u256 }];
    const set = (value: string): Stmt[] => [{ k: "assign", target: { k: "stateVal", state: "cap" }, value: { k: "lit", type: u256, value } }];
    const o = gen(mini({ body: set(String(2n ** 256n - 1n)) }, { name: "mini_wide", state: st }));
    assert.ok(lib(o).includes("ctx.accounts.config.cap = u128::MAX;"), lib(o));
    assert.ok(o.warnings.some((w) => /u128::MAX/.test(w)), o.warnings.join("\n"));
    const no = gen(mini({ body: set(String(2n ** 200n)) }, { name: "mini_wide_no", state: st }));
    assert.match(no.entrypoints[0].todos.join("\n"), /dépasse 128 bits/);
  });

  it("texte affecté à des octets → into_bytes ; type du contrat homonyme d'un type Anchor → renommé", () => {
    const o = gen(mini({ body: [{ k: "let", name: "data", type: { k: "bytes" }, init: { k: "lit", type: { k: "string" }, value: "" } }, { k: "assign", target: { k: "stateVal", state: "blob" }, value: v("data") }] }, { name: "mini_bytes", state: [{ name: "blob", layout: "value", value: { k: "bytes" } }] }));
    assert.equal(o.entrypoints[0].ported, true);
    assert.match(lib(o), /let data: Vec<u8> = .*\.into_bytes\(\);/);
    const rec = { k: "named", name: "Account" } as const;
    const r = gen(
      mini(
        { params: [{ name: "who", type: address }], body: [{ k: "assign", target: { k: "field", of: { k: "mapGet", state: "accounts", key: v("who") }, name: "amount" }, value: { k: "lit", type: u64, value: "1" } }] },
        { name: "mini_reserved", types: [{ name: "Account", kind: "struct", fields: [{ name: "amount", type: u64 }] }], state: [{ name: "accounts", layout: "map", key: address, value: rec }] },
      ),
    );
    assert.equal(r.entrypoints[0].ported, true);
    assert.ok(!/pub struct Account\b/.test(lib(r)) && /pub struct AccountRecord\b/.test(lib(r)), lib(r));
  });

  it("adresse littérale : 32 octets → Pubkey ; 20 octets (adresse d'une autre chaîne) → refusée avec la raison", () => {
    const pin = (value: string, name: string) => gen(mini({ body: [{ k: "assign", target: { k: "stateVal", state: "owner" }, value: { k: "lit", type: address, value } }] }, { name, state: [{ name: "owner", layout: "value", value: address }] }));
    assert.match(lib(pin(`0x${"07".repeat(32)}`, "mini_pin")), /ctx\.accounts\.config\.owner = Pubkey::new_from_array\(\[(0x07, ){31}0x07\]\);/);
    const no = pin(`0x${"07".repeat(20)}`, "mini_pin_no");
    assert.equal(no.entrypoints[0].ported, false);
    assert.match(no.entrypoints[0].todos.join("\n"), /20 octets/);
  });
});

// ───────────────────────────── pivots produits par les lecteurs voisins

const readers = {
  xrpl: path.join(root, "07-xrpl-to-evm-porter"),
  solana: path.join(root, "05-solana-to-evm-porter"),
  casper: path.join(root, "06-casper-to-evm-porter"),
};
const has = (dir: string, ...p: string[]) => fs.existsSync(path.join(dir, "src/cli.ts")) && fs.existsSync(path.join(dir, ...p));
function pivotOf(reader: string, source: string, out: string): PivotModule[] {
  const dst = path.join(tmp, out);
  execFileSync(process.execPath, ["src/cli.ts", "pivot", source, "-o", dst], { cwd: reader, stdio: "pipe" });
  const files = fs.statSync(dst).isDirectory() ? fs.readdirSync(dst).filter((f) => f.endsWith(".pivot.json")).map((f) => path.join(dst, f)) : [dst];
  return files.map((f) => JSON.parse(fs.readFileSync(f, "utf8")) as PivotModule);
}

describe("XRPL → pivot → Anchor (dareskro-xrpl)", { skip: !has(readers.xrpl, "examples/dareskro-xrpl") && "lecteur XRPL absent" }, () => {
  const m = pivotOf(readers.xrpl, "examples/dareskro-xrpl", "xrpl").find((x) => x.name === "dareskro")!;
  const o = gen(m);
  const src = lib(o);
  it("traduit tout ce que le pivot exprime : seuls les points d'entrée opaques restent bloqués", () => {
    // manque connu du générateur : `escrow_finish` compare l'empreinte d'un secret (`hash`), pas encore traduite pour Anchor
    const opaque = m.entrypoints.filter((e) => e.name === "escrow_finish" || JSON.stringify(e.body).includes('"k":"opaque"')).map((e) => e.name);
    assert.deepEqual(o.entrypoints.filter((e) => !e.ported).map((e) => e.name), opaque);
    assert.deepEqual(anchorCoverage(o), { ported: m.entrypoints.length - opaque.length, total: m.entrypoints.length });
  });
  it("objets du ledger → PDA ; Sequence du compte → table PDA ; la seed issue du compteur est vérifiée", () => {
    const acc = section(src, "pub struct EscrowCreate<'info>");
    assert.ok(acc.includes(`seeds = [b"account_sequence", signer.key().as_ref()], bump)]\n    pub account_sequence: Account<'info, AccountSequenceEntry>,`), acc);
    assert.ok(acc.includes(`#[account(init, payer = signer, space = 8 + Escrow::INIT_SPACE, seeds = [b"escrow", signer.key().as_ref(), escrow_seq.to_le_bytes().as_ref()], bump)]`), acc);
    const f = section(src, "    pub fn escrow_create(");
    assert.ok(f.includes("ctx.accounts.account_sequence.value = ctx.accounts.account_sequence.value.checked_add(1).ok_or(DareskroError::ArithmeticOverflow)?;"));
    assert.ok(f.includes("require!(seq == escrow_seq, DareskroError::SeedMismatch);"), f);
  });
  it("XRP ou jeton selon `token` : comptes SPL optionnels, exigés seulement dans la branche jeton", () => {
    const acc = section(src, "pub struct EscrowCancel<'info>");
    assert.ok(acc.includes("pub treasury_token: Option<Account<'info, TokenAccount>>,"), acc);
    assert.ok(acc.includes(`#[account(mut, close = owner_account, seeds = [b"escrow", owner.key().as_ref(), offer_sequence.to_le_bytes().as_ref()], bump)]`), acc);
    const f = section(src, "    pub fn escrow_cancel(");
    assert.ok(f.includes("let from = required(&ctx.accounts.treasury_token)?;"));
    assert.ok(f.includes("ctx.accounts.treasury.sub_lamports(lamports)?;"));
    assert.ok(f.includes("let lamports: u64 = u64::try_from(amount).map_err(|_| error!(DareskroError::ValueOutOfRange))?;"));
  });
  it("chèque : la clé passée en paramètre devient le compte ; il est fermé au profit de son créateur", () => {
    const acc = section(src, "pub struct CheckCash<'info>");
    assert.ok(acc.includes("#[account(mut, close = account)]\n    pub check: Account<'info, Check>,"), acc);
    assert.ok(acc.includes("address = check.account @ DareskroError::InvalidRecipient"));
    assert.match(section(src, "    pub fn check_cash("), /pub fn check_cash\(ctx: Context<CheckCash>, amount: u128\)/);
  });
});

describe("aller-retour Solana → pivot → Anchor", { skip: !has(readers.solana, "examples/vault") && "lecteur Solana absent" }, () => {
  const squash = (s: string) => s.replace(/\s+/g, " ");
  const original = (name: string) => fs.readFileSync(path.join(readers.solana, `examples/${name}/programs/${name}/src/lib.rs`), "utf8");
  /** Extrait un bloc `attr\npub struct|enum Nom { … }` sans espaces superflus ni commentaires. */
  const decl = (src: string, kind: string, name: string) => squash(section(src.replace(/ *\/\/.*$/gm, ""), `pub ${kind} ${name} {`));

  it("vault : mêmes instructions, mêmes seeds, mêmes contraintes, mêmes déclarations", () => {
    const m = pivotOf(readers.solana, "examples/vault", "vault.pivot.json")[0];
    const o = gen(m);
    const src = lib(o);
    const orig = original("vault");
    assert.deepEqual(anchorCoverage(o), { ported: 4, total: 4 });
    assert.ok(src.includes(orig.match(/declare_id!\("[^"]+"\);/)![0]), "identifiant du programme conservé");
    assert.deepEqual([...src.matchAll(/^ {4}pub fn (\w+)/gm)].map((x) => x[1]), [...orig.matchAll(/^ {4}pub fn (\w+)/gm)].map((x) => x[1]));
    // seeds et contraintes identiques à l'original
    for (const expected of [
      `seeds = [b"vault", owner.key().as_ref(), mint.key().as_ref()]`,
      `seeds = [b"vault_token", vault.key().as_ref()]`,
      "token::mint = mint",
      "token::authority = vault",
      "has_one = owner @ VaultError::Unauthorized",
      "close = owner",
      "space = 8 + Vault::INIT_SPACE",
    ]) {
      assert.ok(squash(orig).includes(expected), `l'original ne contient pas ${expected}`);
      assert.ok(src.includes(expected), `le code généré ne contient pas ${expected}`);
    }
    const init = section(src, "pub struct InitializeVault<'info>");
    for (const field of ["pub vault: Account<'info, Vault>,", "pub vault_token: Account<'info, TokenAccount>,", "pub mint: Account<'info, Mint>,", "#[account(mut)]\n    pub owner: Signer<'info>,", "pub token_program: Program<'info, Token>,", "pub system_program: Program<'info, System>,"]) {
      assert.ok(orig.includes(field) && init.includes(field), field);
    }
    // déclarations : compte, events, erreurs (avec leurs messages)
    assert.equal(decl(src, "struct", "Vault"), decl(orig, "struct", "Vault"));
    for (const ev of ["VaultCreated", "Deposited", "Withdrawn"]) assert.equal(decl(src, "struct", ev), decl(orig, "struct", ev));
    assert.ok(decl(src, "enum", "VaultError").startsWith(decl(orig, "enum", "VaultError").replace(/ \}$/, "")), "les erreurs d'origine viennent en premier, dans l'ordre");
    // corps : les mêmes appels SPL, signés par le PDA du coffre
    const w = section(src, "    pub fn withdraw(");
    assert.ok(w.includes(`&[&[b"vault", seed_0.as_ref(), seed_1.as_ref(), &[ctx.bumps.vault]]]`), w);
    assert.ok(w.includes("Transfer { from: ctx.accounts.vault_token.to_account_info(), to: to.to_account_info(), authority: ctx.accounts.vault.to_account_info() }, signer_seeds), amount)?;"));
    assert.ok(w.includes("checked_sub(amount).ok_or(VaultError::InsufficientFunds)?;"));
    const d = section(src, "    pub fn deposit(");
    assert.ok(d.includes("authority: ctx.accounts.owner.to_account_info() }), amount)?;"));
    assert.ok(d.includes("ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(amount).ok_or(VaultError::Overflow)?;"));
    assert.ok(d.includes("ctx.accounts.vault.last_deposit_at = Clock::get()?.unix_timestamp;"));
    assert.ok(section(src, "    pub fn close_vault(").includes("token::close_account(CpiContext::new_with_signer(ctx.accounts.token_program.key(), CloseAccount { account: ctx.accounts.vault_token.to_account_info(), destination: ctx.accounts.owner.to_account_info(), authority: ctx.accounts.vault.to_account_info() }, signer_seeds))?;"));
  });

  it("counter : compte non PDA (clé fournie), has_one, constante, mêmes signatures", () => {
    const m = pivotOf(readers.solana, "examples/counter", "counter.pivot.json")[0];
    const o = gen(m);
    const src = lib(o);
    const orig = original("counter");
    assert.deepEqual(anchorCoverage(o), { ported: 5, total: 5 });
    const sig = (s: string) => [...s.matchAll(/^ {4}pub fn (\w+)\(ctx: Context<\w+>(.*?)\) -> Result<\(\)>/gm)].map((x) => x[1] + x[2]);
    assert.deepEqual(sig(src), sig(orig));
    const init = section(src, "pub struct Initialize<'info>");
    for (const line of ["#[account(init, payer = authority, space = 8 + Counter::INIT_SPACE)]\n    pub counter: Account<'info, Counter>,", "#[account(mut)]\n    pub authority: Signer<'info>,", "pub system_program: Program<'info, System>,"]) {
      assert.ok(orig.includes(line) && init.includes(line), line);
    }
    const upd = section(src, "pub struct Increment<'info>");
    assert.ok(upd.includes("#[account(mut, has_one = authority @ CounterError::Unauthorized)]\n    pub counter: Account<'info, Counter>,"), upd);
    assert.ok(orig.includes("#[account(mut, has_one = authority @ CounterError::Unauthorized)]"));
    assert.ok(upd.includes("pub authority: Signer<'info>,"));
    assert.equal(decl(src, "struct", "Counter"), decl(orig, "struct", "Counter"));
    assert.ok(src.includes("pub const MAX_STEP: u64 = 1000;") || src.includes("pub const MAX_STEP: u64 = 1_000;"));
    assert.ok(src.includes("require!(amount <= MAX_STEP, CounterError::StepTooLarge);"));
    assert.ok(src.includes("ctx.accounts.counter.count = ctx.accounts.counter.count.checked_add(1).ok_or(CounterError::Overflow)?;"));
  });
});

describe("Casper → pivot → Anchor", { skip: !has(readers.casper, "examples/odra-tlw/contract") && "lecteur Casper absent" }, () => {
  it("time-lock wallet : variables d'état et tables Odra → comptes PDA, 5 points d'entrée sur 5", () => {
    const m = pivotOf(readers.casper, "examples/odra-tlw/contract", "tlw.pivot.json")[0];
    const o = gen(m);
    assert.deepEqual(anchorCoverage(o), { ported: m.entrypoints.length, total: m.entrypoints.length });
    assert.ok(lib(o).includes(`seeds = [b"balances", caller.key().as_ref()], bump`));
  });
});

// ───────────────────────────── modules des quatre lecteurs récents : défauts de compilation corrigés

describe("génération Anchor : variable locale structurée modifiée, message d'erreur à accolades", () => {
  const settings = { k: "named", name: "Settings" } as const;
  const types = [{ name: "Settings", kind: "struct" as const, fields: [{ name: "owner", type: address }, { name: "step", type: u64 }] }];
  const state = [{ name: "settings", layout: "value" as const, value: settings }];

  it("`v.champ = …` sur une variable locale : elle est déclarée `mut` (et n'est plus tenue pour une valeur stable)", () => {
    const o = gen(
      mini(
        {
          params: [{ name: "step", type: u64 }],
          body: [
            { k: "let", name: "cfg", type: settings, init: { k: "stateVal", state: "settings" } },
            { k: "require", cond: { k: "bin", op: "==", l: { k: "field", of: v("cfg"), name: "owner" }, r: { k: "caller" } }, error: "Nope" },
            { k: "assign", target: { k: "field", of: v("cfg"), name: "step" }, value: v("step") },
            { k: "assign", target: { k: "stateVal", state: "settings" }, value: v("cfg") },
          ],
        },
        { name: "mini_struct_local", types, state },
      ),
    );
    assert.equal(o.entrypoints[0].ported, true, o.entrypoints[0].todos.join("\n"));
    const body = section(lib(o), "    pub fn run(");
    assert.match(body, /let mut cfg: Settings = ctx\.accounts\.config\.settings\.clone\(\);/);
    // l'ordre de la référence : lecture, contrôle, modification de la copie locale, puis réécriture de l'état
    assert.match(body, /let mut cfg: [^\n]+\n\s+require!\(cfg\.owner == [^\n]+\n\s+cfg\.step = step;\n\s+ctx\.accounts\.config\.settings = cfg\.clone\(\);/);
  });

  it("une variable locale jamais modifiée reste sans `mut`", () => {
    const o = gen(mini({ returns: u64, view: true, body: [{ k: "let", name: "cfg", type: settings, init: { k: "stateVal", state: "settings" } }, { k: "return", value: { k: "field", of: v("cfg"), name: "step" } }] }, { name: "mini_struct_read", types, state }));
    assert.equal(o.entrypoints[0].ported, true, o.entrypoints[0].todos.join("\n"));
    assert.ok(!/let mut cfg\b/.test(lib(o)), lib(o));
  });

  it("argument modifié par le corps : repris dans une variable `mut` du même nom", () => {
    const o = gen(
      mini(
        { params: [{ name: "n", type: u64 }], body: [{ k: "assign", target: v("n"), op: "+", value: { k: "lit", type: u64, value: "1" } }, { k: "assign", target: { k: "stateVal", state: "total" }, value: v("n") }] },
        { name: "mini_param_assign", state: [{ name: "total", layout: "value", value: u64 }] },
      ),
    );
    assert.equal(o.entrypoints[0].ported, true, o.entrypoints[0].todos.join("\n"));
    assert.match(section(lib(o), "    pub fn run("), /-> Result<\(\)> \{\n\s+let mut n = n;\n\s+n = n\.checked_add\(1\)\.ok_or\(\w+::ArithmeticOverflow\)\?;/);
  });

  it("message d'erreur contenant des accolades : écrit tel quel (`#[msg]` est une chaîne de format)", () => {
    const o = gen(mini({ body: [{ k: "revert", error: "BadStep" }] }, { name: "mini_msg_braces", errors: [{ name: "BadStep", message: "Step must be between 1 and {max}" }] }));
    assert.ok(lib(o).includes(`#[msg("Step must be between 1 and {{max}}")]`), lib(o));
  });
});

const recent = { cosmwasm: path.join(root, "11-cosmwasm-reader"), soroban: path.join(root, "13-soroban-reader") };

describe("CosmWasm et Soroban → pivot → Anchor (exemples des lecteurs)", () => {
  // noms de programme propres à ces tests : `counter`, `vault` et `escrow` sont déjà ceux d'autres modules compilés plus bas
  const read = (reader: string, example: string, name: string): PivotModule => ({ ...pivotOf(reader, `examples/${example}`, `${name}.pivot.json`)[0], name });
  const absent = (reader: string, example: string) => !has(reader, "examples", example) && "lecteur absent de cette machine";

  it("CosmWasm counter : `config.step = …` et `config.owner = …` sur la copie locale de la configuration", { skip: absent(recent.cosmwasm, "counter") }, () => {
    const o = gen(read(recent.cosmwasm, "counter", "cw_counter"));
    assert.deepEqual(anchorCoverage(o), { ported: 10, total: 10 });
    for (const [fn, field, value] of [["set_step", "step", "step"], ["transfer_ownership", "owner", "new_owner"]]) {
      const body = section(lib(o), `    pub fn ${fn}(`);
      assert.match(body, /let mut config: ConfigRecord = ctx\.accounts\.config\.config\.clone\(\);/, fn);
      assert.match(body, new RegExp(`config\\.${field} = ${value};\\n\\s+ctx\\.accounts\\.config\\.config = config\\.clone\\(\\);`), fn);
    }
    // les points d'entrée qui ne font que lire la configuration gardent une copie non modifiable
    assert.match(section(lib(o), "    pub fn increment("), /let config: ConfigRecord = /);
    assert.ok(lib(o).includes(`#[msg("Step must be between 1 and {{max}}")]`));
  });

  it("CosmWasm vault : `config.paused = …`", { skip: absent(recent.cosmwasm, "vault") }, () => {
    const o = gen(read(recent.cosmwasm, "vault", "cw_vault"));
    assert.deepEqual(o.entrypoints.filter((e) => !e.ported).map((e) => e.name), []);
    assert.match(section(lib(o), "    pub fn set_paused("), /let mut config: ConfigRecord = [^\n]+\n(?:[^\n]*\n)*?\s+config\.paused = paused;\n\s+ctx\.accounts\.config\.config = config\.clone\(\);/);
  });

  it("Soroban escrow : `deal.settled = true` sur l'enregistrement rendu par un sous-programme déplié", { skip: absent(recent.soroban, "escrow") }, () => {
    const o = gen(read(recent.soroban, "escrow", "soroban_escrow"));
    assert.deepEqual(o.entrypoints.filter((e) => !e.ported).map((e) => e.name), []);
    for (const fn of ["release", "refund"]) {
      const body = section(lib(o), `    pub fn ${fn}(`);
      assert.match(body, /let mut deal: Deal = load_deal_\d+_result\.clone\(\);/, fn);
      assert.match(body, /\n\s+deal\.settled = true;\n/, fn);
      // l'enregistrement modifié est réécrit en entier, avant le transfert
      assert.ok(body.indexOf("deal.settled = true;") < body.indexOf("set_inner(deal.clone())") && body.indexOf("set_inner(deal.clone())") < body.indexOf("token::transfer("), fn);
    }
  });
});

// ───────────────────────────── compilation

describe("compilation Rust (cargo check)", () => {
  const cargo = spawnSync("cargo", ["--version"], { encoding: "utf8" });
  const skip = process.env.PIVOT_SKIP_CARGO ? "PIVOT_SKIP_CARGO défini" : cargo.status !== 0 ? "cargo n'est pas installé : seule la structure est vérifiée (tests ci-dessus)" : false;
  it("tous les programmes générés par ces tests compilent", { skip, timeout: 900_000 }, (t) => {
    assert.ok(generated.length >= 6, "au moins les six modules de base");
    const ws = path.join(tmp, "workspace");
    for (const { o } of generated) {
      for (const [p, c] of Object.entries(o.files)) {
        if (p === "Anchor.toml") continue;
        fs.mkdirSync(path.dirname(path.join(ws, p)), { recursive: true });
        fs.writeFileSync(path.join(ws, p), c);
      }
    }
    // même Cargo.lock que l'exemple Solana quand il existe : versions déjà en cache, résultat reproductible
    const lock = path.join(readers.solana, "examples/vault/Cargo.lock");
    if (fs.existsSync(lock)) fs.copyFileSync(lock, path.join(ws, "Cargo.lock"));
    const env = { ...process.env, CARGO_TARGET_DIR: process.env.PIVOT_CARGO_TARGET_DIR ?? path.join(os.tmpdir(), "pivot-anchor-target") };
    let r = spawnSync("cargo", ["check", "--offline"], { cwd: ws, env, encoding: "utf8" });
    if (r.status !== 0 && /offline|failed to (download|get|select)|no matching package/i.test(r.stderr)) r = spawnSync("cargo", ["check"], { cwd: ws, env, encoding: "utf8" });
    if (r.status !== 0 && /failed to (download|get)|network|Could not resolve host|no matching package/i.test(r.stderr)) return t.skip("dépendances Anchor indisponibles (pas de cache cargo, pas de réseau)");
    const errors = r.stderr.split("\n").filter((l) => /^error/.test(l));
    assert.equal(r.status, 0, `cargo check a échoué :\n${errors.slice(0, 20).join("\n")}\n${r.stderr.slice(-3000)}`);
  });
});
