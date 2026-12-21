// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Banc du générateur Cairo (src/gen-cairo.ts) : compile un projet GÉNÉRÉ avec `scarb build`, et
// rejoue un scénario sur le contrat généré dans la machine de test de Cairo (`scarb cairo-test`,
// livrée avec Scarb : aucun nœud, aucun réseau), pour comparer sa trace à celle de la machine de
// référence (src/scenario.ts, `runOnVm` + `compare`).
//
// Comment un scénario est joué :
// - le projet généré est copié dans un dossier de travail, avec un test `scenario::replay` écrit
//   pour ce scénario ; le contrat y est déployé (`deploy_syscall`), chaque appel est un
//   `call_contract_syscall` fait sous l'adresse du compte (`set_contract_address`) : c'est elle que
//   `get_caller_address` rend au contrat. Un appel qui panique rend `Err`, et la machine de test
//   défait ce qu'il avait écrit ;
// - erreur : la première valeur de la panique est une chaîne courte, que `errors` du projet ramène
//   au nom de l'erreur pivot ;
// - valeur renvoyée : décodée selon le type pivot du point d'entrée ; lecture d'état : relue dans le
//   stockage du contrat à l'adresse de sa case (`storage_read_syscall`), sans passer par un point d'entrée.
//
// Ce qui N'EST PAS comparé, et pourquoi : les soldes et les événements. Ce générateur n'écrit ni
// transfert, ni montant joint, ni événement (ces points d'entrée sont bloqués) : aucun appel
// traduit ne peut donc déplacer de valeur ni émettre quoi que ce soit. La trace porte les soldes de
// départ du scénario et une liste d'événements vide. Un scénario qui joint un montant ou des
// cosignataires est refusé par ce banc.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { CairoProject } from "./gen-cairo.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, type Arg, type J, type Scenario, type StepTrace } from "./scenario.ts";

const TEST_GAS = 1_000_000_000_000_000n;

export function scarbBin(): string {
  const local = path.join(os.homedir(), ".cache/pivot-tools/scarb/bin/scarb");
  return process.env.PIVOT_SCARB_BIN ?? (fs.existsSync(local) ? local : "scarb");
}

function scarbEnv(): NodeJS.ProcessEnv {
  const scarb = scarbBin();
  // cache de Scarb : à côté des outils locaux s'ils sont là (le registre y est déjà, rien n'est téléchargé)
  const tools = path.join(os.homedir(), ".cache/pivot-tools");
  const cache = process.env.SCARB_CACHE ?? (fs.existsSync(path.join(tools, "scarb-cache")) ? path.join(tools, "scarb-cache") : undefined);
  return { ...process.env, PATH: `${path.dirname(scarb)}${path.delimiter}${process.env.PATH ?? ""}`, SCARB_OFFLINE: "true", ...(cache ? { SCARB_CACHE: cache } : {}) };
}

function writeProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-cairo-gen-"));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

/** `scarb build` d'un projet généré, dans un dossier jetable. */
export function scarbBuild(files: Record<string, string>): { ok: boolean; log: string } {
  const dir = writeProject(files);
  try {
    const r = spawnSync(scarbBin(), ["build"], { cwd: dir, env: scarbEnv(), encoding: "utf8", maxBuffer: 1 << 26 });
    if (r.error) return { ok: false, log: `scarb n'a pas pu être lancé : ${r.error.message}` };
    return { ok: r.status === 0 && fs.existsSync(path.join(dir, "target/dev")), log: `${r.stdout}${r.stderr}` };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const ZERO = "@0";

class Bench {
  accounts = new Map<string, bigint>();
  constructor(sc: Scenario) {
    Object.keys(sc.accounts).forEach((a, i) => this.accounts.set(`@${a}`, BigInt(0x1000 + i)));
  }
  /** Expression Cairo (un felt252) d'une adresse de scénario. */
  addressFelt(a: Arg): string {
    if (a === "@contract") return "at_felt";
    if (a === ZERO) return "0";
    const known = typeof a === "string" ? this.accounts.get(a) : undefined;
    if (known === undefined) throw new Error(`adresse de scénario inconnue : ${JSON.stringify(a)}`);
    return `0x${known.toString(16)}`;
  }
  label(felt: bigint, at: bigint): string {
    if (felt === 0n) return ZERO;
    if (felt === at) return "@contract";
    for (const [name, v] of this.accounts) if (v === felt) return name;
    return `0x${felt.toString(16)}`;
  }
  /** Valeur de scénario → felts d'un appel (sérialisation Starknet). */
  calldata(a: Arg | undefined, t: Type): string[] {
    if (t.k === "address") return [this.addressFelt(a as Arg)];
    if (t.k === "bool") return [a === true || a === "true" ? "1" : "0"];
    if (t.k === "uint") {
      const v = BigInt(a as string | number);
      if (t.bits === 256) return [`0x${(v & ((1n << 128n) - 1n)).toString(16)}`, `0x${(v >> 128n).toString(16)}`];
      return [`0x${v.toString(16)}`];
    }
    throw new Error(`type ${t.k} : ce banc ne sait pas le passer en argument`);
  }
  /** Felts renvoyés → valeur normalisée. */
  decode(felts: bigint[], t: Type, at: bigint): J {
    if (t.k === "address") return this.label(felts[0] ?? 0n, at);
    if (t.k === "bool") return (felts[0] ?? 0n) !== 0n;
    if (t.k === "uint") return (t.bits === 256 ? (felts[0] ?? 0n) + ((felts[1] ?? 0n) << 128n) : (felts[0] ?? 0n)).toString();
    throw new Error(`type ${t.k} : ce banc ne sait pas le relire`);
  }
}

function shortString(felt: bigint): string {
  const h = felt.toString(16);
  return Buffer.from(h.length % 2 ? `0${h}` : h, "hex").toString("latin1");
}

export interface CairoRun {
  trace: StepTrace[];
  /** durée de `scarb cairo-test`, compilation comprise, en millisecondes */
  ms: number;
}

/** Rejoue `sc` sur le contrat Cairo généré `p` (depuis `m`) ; rend sa trace, comparable à celle de `runOnVm`. */
export function runOnGeneratedCairo(m: PivotModule, p: CairoProject, sc: Scenario): CairoRun {
  const bench = new Bench(sc);
  const body: string[] = [];
  const say = (i: number, kind: string, felts: string) => `println!("PV|${i}|${kind}|{}", join(${felts}));`;
  sc.steps.forEach((s, i) => {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const field = p.names.state[s.read];
      if (!st || !field) throw new Error(`état ${s.read} : pas écrit par le générateur, ce banc ne peut pas le relire`);
      // le stockage d'un contrat n'est pas visible du dehors : on relit ses cases à leur adresse
      // (sn_keccak du nom, puis Pedersen avec chaque mot de la clé pour une Map), sous l'adresse du contrat
      const keys = st.layout === "map" ? bench.calldata(s.key as Arg, st.key!) : [];
      const words = st.value.k === "uint" && st.value.bits === 256 ? 2 : 1;
      body.push("set_contract_address(at);", say(i, "read", `slots(selector!("${field}"), array![${keys.join(", ")}].span(), ${words})`));
      return;
    }
    const ep = m.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.value !== undefined && BigInt(s.value) !== 0n) throw new Error("montant joint : un appel Starknet n'en porte pas, ce banc ne le joue pas");
    if (s.signers?.length) throw new Error("cosignataires : ce banc ne les joue pas");
    // un point d'entrée bloqué garde ses paramètres seulement si tous ses types s'écrivent : sinon on l'appelle sans rien
    let data: string[] = [];
    try {
      data = ep.params.flatMap((q) => bench.calldata((s.args ?? {})[q.name], q.type));
    } catch (e) {
      if (!p.stats.blockedNames.includes(ep.name)) throw e;
    }
    if (s.at !== undefined) body.push(`set_block_timestamp(${s.at});`);
    body.push(`set_contract_address(addr(${bench.addressFelt(`@${s.from}`)}));`);
    body.push(`match call_contract_syscall(at, selector!("${p.names.entry[ep.name]}"), array![${data.join(", ")}].span()) {`, `    Result::Ok(d) => { ${say(i, "ok", "d")} },`, `    Result::Err(d) => { ${say(i, "err", "d.span()")} },`, "}");
  });
  const scenario = `// Écrit par src/run-cairo-gen.ts : le scénario à rejouer sur le contrat généré.
use starknet::storage_access::{storage_address_from_base_and_offset, storage_base_address_from_felt252};
use starknet::syscalls::{call_contract_syscall, deploy_syscall, storage_read_syscall};
use starknet::testing::{set_block_timestamp, set_contract_address};
use starknet::{ContractAddress, SyscallResultTrait};

fn join(mut xs: Span<felt252>) -> ByteArray {
    let mut out: ByteArray = "";
    let mut first = true;
    while let Some(x) = xs.pop_front() {
        if !first {
            out.append(@",");
        }
        first = false;
        out.append(@format!("{}", *x));
    }
    out
}

/// Les mots d'une case du stockage du contrat courant.
fn slots(name: felt252, mut keys: Span<felt252>, words: u8) -> Span<felt252> {
    let mut h = name;
    while let Some(k) = keys.pop_front() {
        h = core::pedersen::pedersen(h, *k);
    }
    let base = storage_base_address_from_felt252(h);
    let mut out = array![];
    let mut i: u8 = 0;
    while i != words {
        out.append(storage_read_syscall(0, storage_address_from_base_and_offset(base, i)).unwrap_syscall());
        i += 1;
    }
    out.span()
}

fn addr(x: felt252) -> ContractAddress {
    x.try_into().unwrap()
}

#[test]
#[available_gas(${TEST_GAS})]
fn replay() {
    set_block_timestamp(1);
    let (at, _) = deploy_syscall(crate::${p.moduleName}::TEST_CLASS_HASH.try_into().unwrap(), 0, array![].span(), true).unwrap_syscall();
    let at_felt: felt252 = at.into();
    println!("PV|at|{}", at_felt);
${body.map((l) => `    ${l}`).join("\n")}
    println!("PV|fin");
}
`;
  const files = { ...p.files };
  files["Scarb.toml"] = files["Scarb.toml"]!.replace("[[target.starknet-contract]]", '[dev-dependencies]\ncairo_test = "2.22.0"\n\n[[target.starknet-contract]]');
  files["src/lib.cairo"] = `${files["src/lib.cairo"]}\n#[cfg(test)]\nmod scenario;\n`;
  files["src/scenario.cairo"] = scenario;
  const dir = writeProject(files);
  try {
    const t0 = Date.now();
    const r = spawnSync(scarbBin(), ["cairo-test", "-f", "scenario::replay"], { cwd: dir, env: scarbEnv(), encoding: "utf8", maxBuffer: 1 << 28 });
    const ms = Date.now() - t0;
    if (r.error) throw new Error(`scarb n'a pas pu être lancé (${scarbBin()}) : ${r.error.message}`);
    const lines = r.stdout.split("\n").filter((l) => l.startsWith("PV|")).map((l) => l.split("|"));
    if (r.status !== 0 || lines[lines.length - 1]?.[1] !== "fin") throw new Error(`rejeu Cairo : scarb cairo-test a échoué (code ${r.status}) :\n${(r.stdout + r.stderr).split("\n").filter((l) => !l.startsWith("PV|")).join("\n").slice(-3000)}`);
    const at = BigInt(lines.find((l) => l[1] === "at")![2]!);
    const balances: StepTrace["balances"] = { native: { ...Object.fromEntries(Object.entries(sc.accounts).map(([a, v]) => [`@${a}`, BigInt(v).toString()])), "@contract": "0" } };
    for (const [tok, holders] of Object.entries(sc.tokens ?? {})) balances[`$${tok}`] = { ...Object.fromEntries(Object.keys(sc.accounts).map((a) => [`@${a}`, BigInt(holders[a] ?? 0).toString()])), "@contract": "0" };
    const trace = sc.steps.map((s, i): StepTrace => {
      const line = lines.find((l) => l[1] === String(i));
      if (!line) throw new Error(`rejeu Cairo : pas de réponse pour l'étape ${i}`);
      const felts = (line[3] ?? "").split(",").filter((x) => x !== "").map((x) => BigInt(x));
      const t: StepTrace = { step: describeStep(s), balances };
      if ("read" in s) {
        t.read = bench.decode(felts, m.state.find((x) => x.name === s.read)!.value, at);
        return t;
      }
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      t.ok = line[2] === "ok";
      if (!t.ok) {
        const short = felts.length ? shortString(felts[0]!) : "";
        t.error = p.errors[short] ?? `Revert(${short})`;
      } else {
        if (ep.returns) t.returned = bench.decode(felts, ep.returns, at);
        t.events = [];
      }
      return t;
    });
    return { trace, ms };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
