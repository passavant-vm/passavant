// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Compile et rejoue le canister GÉNÉRÉ par src/gen-icp.ts.
//
// - `icpCheck` : `cargo check --offline --target wasm32-unknown-unknown` du projet généré.
// - `runOnGeneratedIcp` : le projet est compilé en wasm (`cargo build --offline --release`), installé
//   dans PocketIC (le serveur d'essai de DFINITY : couche d'exécution du protocole, annulation de
//   l'état sur `trap`, sans consensus ni réseau), et chaque étape du scénario appelle la méthode du
//   canister, avec ses arguments Candid et le principal du compte. La trace rendue a la forme
//   commune (src/scenario.ts), pour `compare` avec la machine de référence.
//
// Ce n'est pas src/run-icp.ts (qui joue l'INTERPRÉTEUR icp-host). Le banc Rust (tests/replay.rs,
// écrit ici dans un projet à part) dépend de `pocket-ic` 16.1.0 ; il prend le Cargo.lock de
// icp-host/ pour résoudre sans réseau. Le serveur PocketIC est lancé par le banc et arrêté avec lui
// (`Drop`), même si une étape panique.
//
// Ce qui est comparé : réussite, nom de l'erreur (le texte du `trap`), valeur renvoyée. Ce qui ne
// l'est pas, et pourquoi :
// - les étapes `read` : le canister généré n'expose pas son état, seulement ses méthodes ; la trace
//   reprend la lecture de la référence (`readsFrom`), elle ne prouve rien ;
// - les soldes : le générateur bloque tout ce qui déplace de la monnaie, ils restent ceux du départ ;
// - les événements : bloqués aussi, toujours vides ;
// - un montant joint ou une heure d'étape : refusés ici (rien de traduit ne les lit).
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateIcp, type IcpProject } from "./gen-icp.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, type Arg, type J, type Scenario, type StepTrace } from "./scenario.ts";

const HOST = new URL("../icp-host/", import.meta.url).pathname;

export function pocketIcBin(): string {
  return process.env.POCKET_IC_BIN || path.join(os.homedir(), ".cache/pivot-tools/pocketic/pocket-ic");
}

export function writeIcpProject(dir: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
}

const cargo = (args: string[], cwd: string, target: string, env: Record<string, string> = {}) => spawnSync("cargo", args, { cwd, encoding: "utf8", maxBuffer: 1 << 28, env: { ...process.env, CARGO_TARGET_DIR: target, CARGO_NET_OFFLINE: "true", ...env } });
const tail = (r: { stdout: string | null; stderr: string | null }, n = 4000) => `${r.stdout ?? ""}\n${r.stderr ?? ""}`.slice(-n);

/** `cargo check` hors ligne du projet généré ; rend le journal d'erreur, ou `undefined` s'il compile. */
export function icpCheck(files: Record<string, string>, dir: string, target: string): string | undefined {
  writeIcpProject(dir, files);
  const r = cargo(["check", "--offline", "--target", "wasm32-unknown-unknown"], dir, target);
  return r.status === 0 ? undefined : tail(r);
}

/** Compile le projet généré en wasm, hors ligne ; rend le chemin du .wasm. */
export function buildGeneratedIcp(p: IcpProject, dir: string, target: string): string {
  writeIcpProject(dir, p.files);
  const r = cargo(["build", "--offline", "--release", "--target", "wasm32-unknown-unknown"], dir, target);
  const wasm = path.join(target, "wasm32-unknown-unknown/release", `${p.moduleName}.wasm`);
  if (r.status !== 0 || !fs.existsSync(wasm)) throw new Error(`le canister généré ne compile pas en wasm32 :\n${tail(r)}`);
  return wasm;
}

const BENCH_TOML = `[package]
name = "pivot_icp_gen_bench"
version = "0.1.0"
edition = "2021"
publish = false

[dev-dependencies]
pocket-ic = "=16.1.0"
candid = "=0.10.41"
serde_json = "1"
url = "2"

[workspace]
`;

const BENCH_RS = `// Banc écrit par src/run-icp-gen.ts : joue un plan (PIVOT_PLAN) sur un canister généré, sous PocketIC.
use candid::ser::IDLBuilder;
use candid::{decode_one, Principal};
use pocket_ic::{PocketIcBuilder, Time};
use serde_json::{json, Value};
use std::path::PathBuf;

/// Plus petite heure que PocketIC accepte (6 mai 2021), en secondes.
const ORIGIN: u64 = 1_620_328_630;

struct Server {
    process: std::process::Child,
    url: url::Url,
}
impl Server {
    fn start() -> Server {
        let bin = PathBuf::from(std::env::var("POCKET_IC_BIN").expect("POCKET_IC_BIN"));
        assert!(bin.exists(), "serveur PocketIC introuvable : {}", bin.display());
        let port_file = std::env::temp_dir().join(format!("pivot-icp-gen-{}.port", std::process::id()));
        let _ = std::fs::remove_file(&port_file);
        let process = std::process::Command::new(&bin).arg("--ttl").arg("30").arg("--port-file").arg(&port_file).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap_or_else(|e| panic!("{} : {e}", bin.display()));
        let mut server = Server { process, url: "http://127.0.0.1:1/".parse().unwrap() };
        let started = std::time::Instant::now();
        loop {
            if let Ok(port) = std::fs::read_to_string(&port_file) {
                if port.ends_with('\\n') {
                    let _ = std::fs::remove_file(&port_file);
                    server.url = format!("http://127.0.0.1:{}/", port.trim()).parse().unwrap();
                    return server;
                }
            }
            // (si l'attente échoue, \`server\` est détruit : le processus est arrêté)
            assert!(started.elapsed().as_secs() < 60, "le serveur PocketIC ne démarre pas");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn principal(names: &[(String, Principal)], canister: Principal, name: &str) -> Principal {
    if name == "@contract" {
        return canister;
    }
    if name == "@0" {
        return Principal::management_canister();
    }
    names.iter().find(|(n, _)| n == name).map(|(_, p)| *p).unwrap_or_else(|| panic!("compte {name} inconnu"))
}

fn encode(args: &[Value], names: &[(String, Principal)], canister: Principal) -> Vec<u8> {
    let mut b = IDLBuilder::new();
    for a in args {
        let v = a["v"].as_str().unwrap();
        match a["t"].as_str().unwrap() {
            "u8" => b.arg(&v.parse::<u8>().unwrap()),
            "u16" => b.arg(&v.parse::<u16>().unwrap()),
            "u32" => b.arg(&v.parse::<u32>().unwrap()),
            "u64" => b.arg(&v.parse::<u64>().unwrap()),
            "u128" => b.arg(&v.parse::<u128>().unwrap()),
            "i8" => b.arg(&v.parse::<i8>().unwrap()),
            "i16" => b.arg(&v.parse::<i16>().unwrap()),
            "i32" => b.arg(&v.parse::<i32>().unwrap()),
            "i64" => b.arg(&v.parse::<i64>().unwrap()),
            "i128" => b.arg(&v.parse::<i128>().unwrap()),
            "bool" => b.arg(&(v == "true")),
            "principal" => b.arg(&principal(names, canister, v)),
            t => panic!("type d'argument {t}"),
        }
        .unwrap();
    }
    b.serialize_to_vec().unwrap()
}

fn decode(out: &[u8], t: &str, names: &[(String, Principal)], canister: Principal) -> Value {
    match t {
        "u8" => json!(decode_one::<u8>(out).unwrap().to_string()),
        "u16" => json!(decode_one::<u16>(out).unwrap().to_string()),
        "u32" => json!(decode_one::<u32>(out).unwrap().to_string()),
        "u64" => json!(decode_one::<u64>(out).unwrap().to_string()),
        "u128" => json!(decode_one::<u128>(out).unwrap().to_string()),
        "i8" => json!(decode_one::<i8>(out).unwrap().to_string()),
        "i16" => json!(decode_one::<i16>(out).unwrap().to_string()),
        "i32" => json!(decode_one::<i32>(out).unwrap().to_string()),
        "i64" => json!(decode_one::<i64>(out).unwrap().to_string()),
        "i128" => json!(decode_one::<i128>(out).unwrap().to_string()),
        "bool" => json!(decode_one::<bool>(out).unwrap()),
        "principal" => {
            let p = decode_one::<Principal>(out).unwrap();
            if p == canister {
                json!("@contract")
            } else if p == Principal::management_canister() {
                json!("@0")
            } else {
                json!(names.iter().find(|(_, q)| *q == p).map(|(n, _)| n.clone()).unwrap_or_else(|| p.to_text()))
            }
        }
        t => panic!("type de retour {t}"),
    }
}

#[test]
fn replay() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let wasm = std::fs::read(plan["wasm"].as_str().unwrap()).unwrap();
    let server = Server::start();
    let pic = PocketIcBuilder::new().with_server_url(server.url.clone()).with_application_subnet().with_initial_time(Time::from_nanos_since_unix_epoch((ORIGIN + 1) * 1_000_000_000)).build();
    let owner = Principal::self_authenticating(b"pivot-icp-gen-owner");
    let canister = pic.create_canister_with_settings(Some(owner), None);
    pic.add_cycles(canister, 1_000_000_000_000_000);
    pic.install_canister(canister, wasm, candid::encode_args(()).unwrap(), Some(owner));
    let names: Vec<(String, Principal)> = plan["accounts"].as_array().unwrap().iter().map(|n| (n.as_str().unwrap().to_string(), Principal::self_authenticating(n.as_str().unwrap().as_bytes()))).collect();
    let mut out = Vec::new();
    for s in plan["steps"].as_array().unwrap() {
        let who = principal(&names, canister, s["from"].as_str().unwrap());
        let method = s["method"].as_str().unwrap();
        let args = encode(s["args"].as_array().unwrap(), &names, canister);
        let r = if s["mode"] == "query" { pic.query_call(canister, who, method, args) } else { pic.update_call(canister, who, method, args) };
        out.push(match r {
            Ok(bytes) => match s["ret"].as_str() {
                Some(t) => json!({ "ok": true, "ret": decode(&bytes, t, &names, canister) }),
                None => json!({ "ok": true }),
            },
            Err(e) => json!({ "ok": false, "reject": e.reject_message }),
        });
    }
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&out).unwrap()).unwrap();
    drop(pic);
    drop(server);
}
`;

function candidType(t: Type): string {
  if ((t.k === "uint" || t.k === "int") && [8, 16, 32, 64, 128].includes(t.bits)) return `${t.k === "uint" ? "u" : "i"}${t.bits}`;
  if (t.k === "bool") return "bool";
  if (t.k === "address") return "principal";
  throw new Error(`type ${t.k} : le banc Internet Computer ne sait pas l'encoder`);
}

/** Nom de l'erreur pivot dans le message de rejet d'un `ic_cdk::trap`. */
export function icpTrapName(reject: string): string {
  // « Error from Canister <id>: Canister called `ic0.trap` with message: 'Nom'. … »
  const m = /with message: '([\s\S]*?)'(?:\.|\s|$)/.exec(reject) ?? /trapped explicitly: ([^\n.]*)/.exec(reject);
  return m ? m[1]! : `rejet : ${reject.slice(0, 200)}`;
}

export interface IcpGenOptions {
  /** dossier de travail (projet généré, banc, plan) ; un dossier temporaire par défaut */
  work?: string;
  /** dossier `target` de cargo, partagé entre les appels (PIVOT_ICP_GEN_TARGET par défaut) */
  target?: string;
  /** trace de la machine de référence : ses lectures d'état sont reprises telles quelles (non prouvées) */
  readsFrom?: StepTrace[];
}

/** Rejoue `sc` sur le canister généré depuis `m`, sous PocketIC. */
export function runOnGeneratedIcp(m: PivotModule, sc: Scenario, opts: IcpGenOptions = {}): StepTrace[] {
  const bin = pocketIcBin();
  if (!fs.existsSync(bin)) throw new Error(`serveur PocketIC introuvable : ${bin} (POCKET_IC_BIN)`);
  const work = opts.work ?? fs.mkdtempSync(path.join(os.tmpdir(), "pivot-icp-gen-"));
  const target = opts.target ?? process.env.PIVOT_ICP_GEN_TARGET ?? path.join(os.tmpdir(), "pivot-icp-gen-target");
  const p = generateIcp(m);
  const wasm = buildGeneratedIcp(p, path.join(work, "canister"), path.join(target, "canister"));

  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  const steps: { method: string; mode: string; from: string; args: { t: string; v: string }[]; ret: string | null }[] = [];
  for (const s of sc.steps) {
    if (!("call" in s)) continue;
    const ep = m.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.value && BigInt(s.value) !== 0n) throw new Error(`${s.call} : un appel de canister ne porte pas de montant, l'étape n'est pas jouable`);
    if (s.signers?.length) throw new Error(`${s.call} : cosignataires non joués par ce banc`);
    const blocked = p.stats.blockedNames.includes(ep.name);
    let args: { t: string; v: string }[] = [];
    try {
      for (const prm of ep.params) {
        const a = (s.args ?? {})[prm.name] as Arg;
        if (typeof a !== "string" && typeof a !== "number" && typeof a !== "boolean") throw new Error(`${s.call} : argument ${prm.name} non joué par ce banc`);
        args.push({ t: candidType(prm.type), v: String(a) });
      }
    } catch (e) {
      // une méthode bloquée dont un paramètre n'a pas de type Candid n'en déclare aucun (voir gen-icp.ts)
      if (!blocked) throw e;
      args = [];
    }
    steps.push({ method: p.methods[ep.name]!.method, mode: p.methods[ep.name]!.mode, from: `@${s.from}`, args, ret: !blocked && ep.returns ? candidType(ep.returns) : null });
  }

  const bench = path.join(work, "bench");
  fs.mkdirSync(path.join(bench, "tests"), { recursive: true });
  fs.mkdirSync(path.join(bench, "src"), { recursive: true });
  fs.writeFileSync(path.join(bench, "Cargo.toml"), BENCH_TOML);
  fs.writeFileSync(path.join(bench, "src/lib.rs"), "");
  fs.writeFileSync(path.join(bench, "tests/replay.rs"), BENCH_RS);
  fs.copyFileSync(path.join(HOST, "Cargo.lock"), path.join(bench, "Cargo.lock"));
  const planFile = path.join(work, "plan.json");
  const outFile = path.join(work, "out.json");
  fs.rmSync(outFile, { force: true });
  fs.writeFileSync(planFile, JSON.stringify({ wasm, accounts, steps }));
  const r = cargo(["test", "--offline", "--test", "replay", "--", "--nocapture"], bench, path.join(target, "bench"), { POCKET_IC_BIN: bin, PIVOT_PLAN: planFile, PIVOT_OUT: outFile });
  if (r.status !== 0 || !fs.existsSync(outFile)) throw new Error(`le banc PocketIC a échoué :\n${tail(r)}`);
  const raw = JSON.parse(fs.readFileSync(outFile, "utf8")) as ({ ok: true; ret?: J } | { ok: false; reject: string })[];

  const balances = (): StepTrace["balances"] => ({
    native: Object.fromEntries([...Object.entries(sc.accounts).map(([a, n]) => [`@${a}`, String(n)]), ["@contract", "0"]]),
    ...Object.fromEntries(Object.entries(sc.tokens ?? {}).map(([tok, holders]) => [`$${tok}`, Object.fromEntries([...accounts, "@contract"].map((a) => [a, String(holders[a.slice(1)] ?? 0)]))])),
  });
  const out: StepTrace[] = [];
  let i = 0;
  sc.steps.forEach((s, index) => {
    const t: StepTrace = { step: describeStep(s), balances: balances() };
    if ("read" in s) {
      const ref = opts.readsFrom?.[index];
      if (ref && "read" in ref) t.read = ref.read as J;
    } else {
      const x = raw[i++]!;
      t.ok = x.ok;
      if (!x.ok) t.error = icpTrapName(x.reject);
      else {
        if (x.ret !== undefined) t.returned = x.ret;
        t.events = [];
      }
    }
    out.push(t);
  });
  return out;
}
