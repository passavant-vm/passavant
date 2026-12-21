// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Compile et rejoue le programme Solana GÉNÉRÉ par src/gen-sbf.ts.
//
// - `sbfCheck` : `cargo check --offline` du projet généré (compilateur de la machine, pas SBF).
// - `buildGeneratedSbf` : `cargo-build-sbf --offline` → le binaire SBF qu'on déposerait.
// - `runOnGeneratedSbf` : ce binaire est chargé dans LiteSVM (la machine Solana locale qu'emploie
//   aussi solana-host/harness), le compte d'état est créé par l'instruction 255 du programme, et
//   chaque étape du scénario est une transaction signée par le compte de l'appelant. La trace
//   rendue a la forme commune (src/scenario.ts), pour `compare` avec la machine de référence.
//
// Ce n'est pas src/run-solana.ts (qui joue l'INTERPRÉTEUR solana-host). Le banc Rust (tests/replay.rs,
// écrit ici dans un projet à part) reprend les dépendances et le Cargo.lock de solana-host/harness
// pour résoudre sans réseau ; le projet généré prend le Cargo.lock de solana-host/program.
//
// Ce qui est comparé : réussite, nom de l'erreur (`Custom(code)` → table `errorCodes` du projet),
// valeur renvoyée (return data), et les étapes `read` (le banc lit le compte d'état lui-même, selon
// `layout`). Ce qui ne l'est pas : les soldes (le générateur bloque tout ce qui déplace de la
// monnaie : ils restent ceux du départ ; les frais sont payés par un compte à part) et les
// événements (bloqués, toujours vides). Un montant joint ou des cosignataires : refusés ici.
//
// `probes` : trois essais d'intrusion joués après le scénario — un faux compte d'état qui
// appartient au programme système, un faux compte d'état qui appartient au programme mais n'est pas
// l'adresse dérivée (n'importe qui peut en créer un), une seconde initialisation. Les trois doivent
// échouer ; le banc rend l'erreur de chacun.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateSbf, SBF_INIT, type SbfProject } from "./gen-sbf.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, type Arg, type J, type Scenario, type StepTrace } from "./scenario.ts";

const HOST = new URL("../solana-host/", import.meta.url).pathname;
const SOLANA_BIN = path.join(os.homedir(), ".local/share/solana/install/active_release/bin");

export function sbfToolchain(): boolean {
  return fs.existsSync(path.join(SOLANA_BIN, "cargo-build-sbf"));
}

export function writeSbfProject(dir: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  // mêmes versions que l'interpréteur : résolution sans réseau
  fs.copyFileSync(path.join(HOST, "program/Cargo.lock"), path.join(dir, "Cargo.lock"));
}

const env = (target: string, more: Record<string, string> = {}) => ({ ...process.env, PATH: `${SOLANA_BIN}${path.delimiter}${process.env.PATH ?? ""}`, CARGO_TARGET_DIR: target, CARGO_NET_OFFLINE: "true", ...more });
const tail = (r: { stdout: string | null; stderr: string | null }, n = 4000) => `${r.stdout ?? ""}\n${r.stderr ?? ""}`.slice(-n);

/** `cargo check` hors ligne du projet généré ; rend le journal d'erreur, ou `undefined` s'il compile. */
export function sbfCheck(files: Record<string, string>, dir: string, target: string): string | undefined {
  writeSbfProject(dir, files);
  const r = spawnSync("cargo", ["check", "--offline"], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 28, env: env(target) });
  return r.status === 0 ? undefined : tail(r);
}

/** Compile le projet généré en SBF, hors ligne (`PIVOT_SBF_ARCH` : jeu d'instructions, comme src/run-solana.ts) ; rend le chemin du .so. */
export function buildGeneratedSbf(p: SbfProject, dir: string, target: string): string {
  writeSbfProject(dir, p.files);
  const r = spawnSync("cargo-build-sbf", ["--offline", ...(process.env.PIVOT_SBF_ARCH ? ["--arch", process.env.PIVOT_SBF_ARCH] : [])], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 28, env: env(target) });
  const so = path.join(target, "deploy", `${p.moduleName}.so`);
  if (r.status !== 0 || !fs.existsSync(so)) throw new Error(`cargo-build-sbf a échoué :\n${tail(r)}`);
  return so;
}

const BENCH_TOML = `[package]
name = "pivot_sbf_gen_bench"
version = "0.1.0"
edition = "2021"
publish = false

[dev-dependencies]
litesvm = "0.18"
serde_json = "1"
solana-account = "4"
solana-address = { version = "2.8", features = ["curve25519"] }
solana-instruction = "3.5"
solana-keypair = "3.1"
solana-signer = "3"
solana-transaction = "4"
solana-transaction-error = "3.4"

[workspace]
`;

const BENCH_RS = `// Banc écrit par src/run-sbf-gen.ts : joue un plan (PIVOT_PLAN) sur un programme généré, dans LiteSVM.
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::{address, Address};
use solana_instruction::{account_meta::AccountMeta, error::InstructionError, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

const SYSTEM: Address = address!("11111111111111111111111111111111");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn send(svm: &mut LiteSVM, payer: &Keypair, who: Option<&Keypair>, ix: Instruction) -> Value {
    svm.expire_blockhash();
    let mut signers: Vec<&Keypair> = vec![payer];
    if let Some(k) = who {
        signers.push(k);
    }
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&payer.pubkey()), &signers, svm.latest_blockhash());
    match svm.send_transaction(tx) {
        Ok(meta) => json!({ "ok": true, "ret": hex(&meta.return_data.data) }),
        Err(e) => {
            let code = if let TransactionError::InstructionError(_, InstructionError::Custom(code)) = e.err { json!(code) } else { Value::Null };
            json!({ "ok": false, "code": code, "detail": format!("{:?}", e.err) })
        }
    }
}

#[test]
fn replay() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let mut svm = LiteSVM::new();
    let program = Keypair::new().pubkey();
    svm.add_program_from_file(program, plan["so"].as_str().unwrap()).unwrap();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    let (state, _) = Address::find_program_address(&[b"state"], &program);
    let state_bytes = plan["state_bytes"].as_u64().unwrap() as usize;
    let has_state = state_bytes > 0;
    let init = |svm: &mut LiteSVM| send(svm, &payer, None, Instruction { program_id: program, accounts: vec![AccountMeta::new(state, false), AccountMeta::new(payer.pubkey(), true), AccountMeta::new_readonly(SYSTEM, false)], data: vec![255] });
    let mut out_init = Value::Null;
    if has_state {
        // un tiers a déjà versé des lamports à l'adresse du compte d'état : l'initialisation doit réussir quand même
        svm.set_account(state, Account { lamports: 1, data: vec![], owner: SYSTEM, executable: false, rent_epoch: 0 }).unwrap();
        out_init = init(&mut svm);
        assert_eq!(out_init["ok"], json!(true), "init : {out_init}");
    }
    let keys: Vec<(String, Keypair)> = plan["accounts"].as_array().unwrap().iter().map(|n| (n.as_str().unwrap().to_string(), Keypair::new())).collect();
    let peek = |svm: &LiteSVM| if has_state { hex(&svm.get_account(&state).map(|a| a.data).unwrap_or_default()) } else { String::new() };
    let call = |svm: &mut LiteSVM, s: &Value, account: Address| {
        let who = &keys.iter().find(|(n, _)| n == s["from"].as_str().unwrap()).unwrap().1;
        let mut accounts = vec![];
        if s["state"] == json!(true) {
            accounts.push(if s["writes"] == json!(true) { AccountMeta::new(account, false) } else { AccountMeta::new_readonly(account, false) });
        }
        // l'appelant signe la transaction (le programme ne le lit pas : rien de ce qui est traduit n'en dépend)
        accounts.push(AccountMeta::new_readonly(who.pubkey(), true));
        send(svm, &payer, Some(who), Instruction { program_id: program, accounts, data: unhex(s["data"].as_str().unwrap()) })
    };
    let mut steps = Vec::new();
    for s in plan["steps"].as_array().unwrap() {
        let mut r = call(&mut svm, s, state);
        r["state"] = json!(peek(&svm));
        steps.push(r);
    }
    // essais d'intrusion, après le scénario (ils ne doivent rien changer)
    let mut probes = serde_json::Map::new();
    if has_state {
        let before = peek(&svm);
        if let Some(s) = plan["steps"].as_array().unwrap().iter().find(|s| s["state"] == json!(true)) {
            let foreign = Keypair::new().pubkey();
            svm.set_account(foreign, Account { lamports: 1_000_000_000, data: vec![0; state_bytes], owner: SYSTEM, executable: false, rent_epoch: 0 }).unwrap();
            probes.insert("foreign_owner".into(), call(&mut svm, s, foreign));
            let rogue = Keypair::new().pubkey();
            svm.set_account(rogue, Account { lamports: 1_000_000_000, data: vec![0; state_bytes], owner: program, executable: false, rent_epoch: 0 }).unwrap();
            probes.insert("not_derived".into(), call(&mut svm, s, rogue));
            probes.insert("rogue_state_after".into(), json!(hex(&svm.get_account(&rogue).unwrap().data)));
        }
        probes.insert("second_init".into(), init(&mut svm));
        probes.insert("unchanged".into(), json!(before == peek(&svm)));
    }
    let result = json!({ "init": out_init, "steps": steps, "probes": probes });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
}
`;

function word(a: Arg, t: Type, what: string): Buffer {
  const b = Buffer.alloc(8);
  if (t.k === "bool") b.writeBigUInt64LE(a === true || a === "true" ? 1n : 0n);
  else if (t.k === "uint" && (typeof a === "number" || typeof a === "string")) b.writeBigUInt64LE(BigInt(a));
  else throw new Error(`${what} : argument non joué par ce banc`);
  return b;
}

function decodeWord(hex: string, t: Type): J {
  const v = Buffer.from(hex, "hex").readBigUInt64LE(0);
  return t.k === "bool" ? v !== 0n : v.toString();
}

export interface SbfProbes {
  /** erreur rendue quand le compte d'état passé appartient au programme système */
  foreignOwner?: string;
  /** erreur rendue quand le compte d'état passé appartient au programme mais n'est pas l'adresse dérivée */
  notDerived?: string;
  /** erreur rendue par une seconde initialisation */
  secondInit?: string;
  /** le vrai compte d'état, et le faux, sont restés intacts */
  unchanged?: boolean;
}

export interface SbfGenOptions {
  work?: string;
  /** dossier `target` de cargo, partagé entre les appels (PIVOT_SBF_GEN_TARGET par défaut) */
  target?: string;
  /** reçoit le résultat des essais d'intrusion */
  probes?: SbfProbes;
}

/** Rejoue `sc` sur le programme généré depuis `m`, dans LiteSVM. */
export function runOnGeneratedSbf(m: PivotModule, sc: Scenario, opts: SbfGenOptions = {}): StepTrace[] {
  const work = opts.work ?? fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sbf-gen-"));
  const target = opts.target ?? process.env.PIVOT_SBF_GEN_TARGET ?? path.join(os.tmpdir(), "pivot-sbf-gen-target");
  const p = generateSbf(m);
  const so = buildGeneratedSbf(p, path.join(work, "program"), path.join(target, "program"));

  const steps: { from: string; data: string; state: boolean; writes: boolean }[] = [];
  for (const s of sc.steps) {
    if (!("call" in s)) continue;
    const ep = m.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.value && BigInt(s.value) !== 0n) throw new Error(`${s.call} : montant joint non joué par ce banc`);
    if (s.signers?.length) throw new Error(`${s.call} : cosignataires non joués par ce banc`);
    const e = p.entries[ep.name]!;
    const blocked = p.stats.blockedNames.includes(ep.name);
    // un point d'entrée bloqué ne lit pas ses paramètres : il est appelé sans eux
    const data = Buffer.concat([Buffer.from([e.index]), ...(blocked ? [] : ep.params.map((prm) => word((s.args ?? {})[prm.name] as Arg, prm.type, `${s.call}.${prm.name}`)))]);
    steps.push({ from: s.from, data: data.toString("hex"), state: e.state, writes: e.writes });
  }

  const bench = path.join(work, "bench");
  fs.mkdirSync(path.join(bench, "tests"), { recursive: true });
  fs.mkdirSync(path.join(bench, "src"), { recursive: true });
  fs.writeFileSync(path.join(bench, "Cargo.toml"), BENCH_TOML);
  fs.writeFileSync(path.join(bench, "src/lib.rs"), "");
  fs.writeFileSync(path.join(bench, "tests/replay.rs"), BENCH_RS);
  fs.copyFileSync(path.join(HOST, "harness/Cargo.lock"), path.join(bench, "Cargo.lock"));
  const planFile = path.join(work, "plan.json");
  const outFile = path.join(work, "out.json");
  fs.rmSync(outFile, { force: true });
  fs.writeFileSync(planFile, JSON.stringify({ so, state_bytes: Object.values(p.entries).some((e) => e.state) ? p.layout.bytes : 0, accounts: Object.keys(sc.accounts), steps }));
  const r = spawnSync("cargo", ["test", "--offline", "--test", "replay", "--", "--nocapture"], { cwd: bench, encoding: "utf8", maxBuffer: 1 << 28, env: env(path.join(target, "bench"), { PIVOT_PLAN: planFile, PIVOT_OUT: outFile }) });
  if (r.status !== 0 || !fs.existsSync(outFile)) throw new Error(`le banc LiteSVM a échoué :\n${tail(r)}`);
  type Raw = { ok: boolean; ret?: string; code?: number | null; detail?: string; state?: string };
  const raw = JSON.parse(fs.readFileSync(outFile, "utf8")) as { steps: Raw[]; probes: Record<string, Raw | boolean | string> };
  const errorOf = (x: Raw): string => (typeof x.code === "number" ? (p.errorCodes[x.code] ?? `Custom(${x.code})`) : `rejet : ${x.detail ?? "?"}`);

  if (opts.probes) {
    const pr = raw.probes;
    const err = (k: string): string | undefined => (pr[k] && typeof pr[k] === "object" ? ((pr[k] as Raw).ok ? "ACCEPTÉ" : (pr[k] as Raw).detail) : undefined);
    const fo = err("foreign_owner");
    const nd = err("not_derived");
    const si = err("second_init");
    if (fo !== undefined) opts.probes.foreignOwner = fo;
    if (nd !== undefined) opts.probes.notDerived = nd;
    if (si !== undefined) opts.probes.secondInit = si;
    if (typeof pr.unchanged === "boolean") opts.probes.unchanged = pr.unchanged && (pr.rogue_state_after === undefined || /^0*$/.test(String(pr.rogue_state_after)));
  }

  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  const balances = (): StepTrace["balances"] => ({
    native: Object.fromEntries([...Object.entries(sc.accounts).map(([a, n]) => [`@${a}`, String(n)]), ["@contract", "0"]]),
    ...Object.fromEntries(Object.entries(sc.tokens ?? {}).map(([tok, holders]) => [`$${tok}`, Object.fromEntries([...accounts, "@contract"].map((a) => [a, String(holders[a.slice(1)] ?? 0)]))])),
  });
  const out: StepTrace[] = [];
  let i = 0;
  // état avant le premier appel : nul (le compte vient d'être créé)
  let state = "00".repeat(p.layout.bytes);
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: balances() };
    if ("read" in s) {
      const f = p.layout.fields[s.read];
      if (!f) throw new Error(`état ${s.read} : pas dans le compte d'état généré, lecture non jouable`);
      t.read = decodeWord(state.slice(f.offset * 2, f.offset * 2 + 16), f.type);
    } else {
      const x = raw.steps[i++]!;
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      if (x.state !== undefined && x.state !== "") state = x.state;
      t.ok = x.ok;
      if (!x.ok) t.error = errorOf(x);
      else {
        if (ep.returns && x.ret) t.returned = decodeWord(x.ret, ep.returns);
        t.events = [];
      }
    }
    out.push(t);
  }
  return out;
}
