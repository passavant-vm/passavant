// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Rejoue un scénario sur le contrat NEAR GÉNÉRÉ par src/gen-near.ts, dans l'environnement de test
// de near-sdk (`MockedBlockchain`, celui de `testing_env!` : les fonctions de l'hôte sont celles de
// nearcore, le code du contrat est du Rust natif), et rend la trace sous la forme commune
// (src/scenario.ts) pour la comparer à la machine de référence.
//
// Ce n'est pas src/run-plan.ts : ce mécanisme-là prépare un programme pivot compilé en mots de
// 256 bits pour un interpréteur. Ici on appelle les méthodes du contrat généré, avec les mêmes
// arguments JSON qu'un client NEAR.
//
// Il n'y a pas de chaîne : le banc Rust (écrit par `nearHarness`, dans tests/replay.rs du projet
// généré) en tient le rôle, comme near-host/tests/scenario.rs :
// - grand livre des soldes natifs (le gaz n'est pas facturé aux comptes) ;
// - annulation de l'état quand un appel échoue ;
// - exécution, après chaque appel réussi, des reçus de virement qu'il a créés ;
// - ce que fait l'enveloppe engendrée par `#[near]` : lire l'état (ou `Default`), refuser un montant
//   joint à une méthode sans `#[payable]`, ranger l'état. Le banc sait quelles méthodes sont
//   `#[payable]` en lisant le code GÉNÉRÉ, pas le module pivot.
// - cosignataires (`signers` d'une étape) : un compte qui cosigne quelque part dans le scénario est,
//   partout, le compte IMPLICITE d'une clé ed25519 tirée de son nom ; ce fichier calcule lui-même le
//   message (arguments en borsh) et le signe, sans rien demander au contrat.
// Limites : pas de jeton NEP-141 simulé (le générateur bloque tout ce qui touche aux jetons), pas
// de programme voisin.
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, sign as edSign, type KeyObject } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateNear, ident, NEAR_ZERO_ACCOUNT, pascal, snake, type NearProject } from "./gen-near.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, type Arg, type J, type Scenario, type StepTrace } from "./scenario.ts";

// ───────────────────────────── base58 (alphabet de Bitcoin, celui de NEAR)

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    s = "1" + s;
  }
  return s;
}
export function unbase58(s: string, len: number): Uint8Array {
  let n = 0n;
  for (const c of s) {
    const d = B58.indexOf(c);
    if (d < 0) throw new Error(`base58 invalide : ${s}`);
    n = n * 58n + BigInt(d);
  }
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}
const hex = (b: Uint8Array | number[]): string => `0x${[...b].map((x) => Number(x).toString(16).padStart(2, "0")).join("")}`;
const unhex = (s: string): number[] => (/^0x([0-9a-fA-F]{2})*$/.test(s) ? (s.slice(2).match(/../g) ?? []).map((x) => parseInt(x, 16)) : [...Buffer.from(s, "utf8")]);

// ───────────────────────────── méthodes du contrat généré

export interface NearMethod {
  name: string;
  params: string[];
  /** types Rust des paramètres, tels qu'écrits */
  types: string[];
  mutates: boolean;
  payable: boolean;
  /** `#[init]` : fonction associée qui construit l'état */
  init: boolean;
  /** rend une `Promise` (rien à sérialiser : le reçu part quand elle est lâchée) */
  promise: boolean;
}

/** Sépare une liste de paramètres au niveau 0 (`a: T<U, V>, b: W`). */
function splitParams(s: string): string[] {
  const out: string[] = [];
  let d = 0;
  let cur = "";
  for (const ch of s) {
    if (ch === "<" || ch === "(" || ch === "[") d++;
    if (ch === ">" || ch === ")" || ch === "]") d--;
    if (ch === "," && d === 0) {
      out.push(cur.trim());
      cur = "";
    } else cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** Méthodes publiques des blocs `#[near] impl` (ou `#[near_bindgen] impl`), lues dans le code du contrat. */
export function nearMethods(lib: string): NearMethod[] {
  const out: NearMethod[] = [];
  const lines = lib.split("\n");
  lines.forEach((l, i) => {
    const m = l.match(/^ {4}pub fn (\w+)\((.*)\)(?: -> (.*))? \{$/);
    if (!m) return;
    const attrs: string[] = [];
    for (let j = i - 1; j >= 0 && /^\s*(#\[|\/\/)/.test(lines[j]); j--) attrs.push(lines[j].trim());
    const all = splitParams(m[2]);
    const self = all[0]?.match(/^&(mut )?self$/);
    const init = attrs.some((x) => /^#\[init\b/.test(x));
    if (!self && !init) return;
    const ps = (self ? all.slice(1) : all).map((x) => x.replace(/^mut /, "").match(/^(\w+): (.*)$/)).filter((x): x is RegExpMatchArray => !!x);
    out.push({ name: m[1], params: ps.map((x) => x[1]), types: ps.map((x) => x[2]), mutates: init || !!self?.[1], payable: attrs.includes("#[payable]"), init, promise: /^(near_sdk::)?Promise$/.test(m[3] ?? "") });
  });
  return out;
}

/** Une caisse near-sdk à rejouer : le code généré, ou un contrat écrit à la main. */
export interface NearCrate {
  files: Record<string, string>;
  crateName: string;
  contractName: string;
}

/** Le banc Rust (tests/replay.rs) d'un contrat near-sdk. */
export function nearHarness(p: NearCrate): string {
  const methods = nearMethods(p.files["src/lib.rs"]);
  const arms = methods.map((m) => {
    const args = m.params.map((x) => `arg(a, ${JSON.stringify(x)})`).join(", ");
    const guard = m.mutates && !m.payable ? `if deposit != 0 { env::panic_str("Method ${m.name} doesn't accept deposit") } ` : "";
    if (m.init) return `        ${JSON.stringify(m.name)} => { ${guard}if env::state_exists() { env::panic_str("The contract has already been initialized") } let c = ${p.contractName}::${m.name}(${args}); env::state_write(&c); Value::Null }`;
    const call = m.promise ? `{ let _ = c.${m.name}(${args}); Value::Null }` : `serde_json::to_value(c.${m.name}(${args})).unwrap()`;
    return `        ${JSON.stringify(m.name)} => { ${guard}let mut c: ${p.contractName} = env::state_read().unwrap_or_default(); let out = ${call}; ${m.mutates ? "env::state_write(&c); " : ""}out }`;
  });
  return HARNESS.replace("CRATE", p.crateName.replace(/-/g, "_")).replace("ARMS", arms.join("\n"));
}

const HARNESS = `// Banc de rejeu d'un scénario sur le contrat généré (écrit par src/near-replay.ts).
// Sans PIVOT_PLAN, le test ne fait rien.
use near_sdk::mock::MockAction;
use near_sdk::serde_json::{self, json, Map, Value};
use near_sdk::test_utils::{get_created_receipts, get_logs, VMContextBuilder};
use near_sdk::{env, AccountId, Gas, NearToken};
use std::collections::{BTreeMap, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use CRATE::*;

/// Vrai pendant l'exécution d'un appel du contrat : son arrêt est alors un résultat, pas une panne du banc.
static QUIET: AtomicBool = AtomicBool::new(false);

fn arg<T: near_sdk::serde::de::DeserializeOwned>(a: &Value, k: &str) -> T {
    serde_json::from_value(a[k].clone()).unwrap_or_else(|e| panic!("banc : argument {k} illisible ({e})"))
}

/// Ce que fait l'enveloppe engendrée par \`#[near]\` : état lu (ou \`Default\`), montant joint refusé
/// hors \`#[payable]\`, appel, état rangé (méthodes \`&mut self\` et \`#[init]\`).
#[allow(unused_mut)]
fn dispatch(method: &str, a: &Value, deposit: u128) -> Value {
    match method {
ARMS
        other => panic!("banc : méthode inconnue {other}"),
    }
}

/// Nombres JSON → chaînes décimales (un u64 ne tient pas dans un nombre JavaScript).
fn strings(v: Value) -> Value {
    match v {
        Value::Number(n) => Value::String(n.to_string()),
        Value::Array(a) => Value::Array(a.into_iter().map(strings).collect()),
        Value::Object(o) => Value::Object(o.into_iter().map(|(k, x)| (k, strings(x))).collect()),
        other => other,
    }
}

struct World {
    contract: AccountId,
    /// heure du bloc, en secondes
    now: u64,
    /// stockage du contrat : remplacé seulement quand un appel réussit
    storage: HashMap<Vec<u8>, Vec<u8>>,
    /// soldes natifs, en yoctoNEAR
    ledger: BTreeMap<String, u128>,
    /// clés dérivées rencontrées : identifiant du plan → octets (hex)
    keys: Map<String, Value>,
}

impl World {
    fn run(&mut self, who: &str, deposit: u128, view: bool, method: &str, args: &Value) -> Result<(Value, Vec<String>), String> {
        let mut ctx = VMContextBuilder::new();
        ctx.current_account_id(self.contract.clone())
            .predecessor_account_id(who.parse().unwrap())
            .signer_account_id(who.parse().unwrap())
            .block_timestamp(self.now * 1_000_000_000)
            .account_balance(NearToken::from_yoctonear(self.ledger[self.contract.as_str()]))
            .attached_deposit(NearToken::from_yoctonear(deposit))
            .prepaid_gas(Gas::from_tgas(300))
            .is_view(view);
        env::set_blockchain_interface(near_sdk::MockedBlockchain::new(ctx.build(), near_sdk::test_vm_config(), near_sdk::RuntimeFeesConfig::test(), vec![], self.storage.clone(), Default::default(), None));
        QUIET.store(true, Ordering::Relaxed);
        let r = catch_unwind(AssertUnwindSafe(|| dispatch(method, args, deposit)));
        QUIET.store(false, Ordering::Relaxed);
        let ret = r.map_err(|e| e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panique".into()))?;
        let logs = get_logs();
        if view {
            return Ok((ret, logs));
        }
        let receipts = get_created_receipts();
        self.storage = near_sdk::mock::with_mocked_blockchain(|b| b.take_storage());
        let contract = self.contract.to_string();
        *self.ledger.get_mut(who).unwrap() -= deposit;
        *self.ledger.get_mut(&contract).unwrap() += deposit;
        // les reçus créés par l'appel s'exécutent après lui
        for r in receipts {
            for a in r.actions {
                match a {
                    MockAction::Transfer { deposit, .. } => {
                        let amount = deposit.as_yoctonear();
                        let to = r.receiver_id.to_string();
                        // un compte nommé doit exister ; un compte implicite est créé par le virement.
                        // Sinon NEAR rend le montant au contrat : rien ne bouge.
                        let implicit = to.len() == 64 && to.bytes().all(|b| b.is_ascii_hexdigit());
                        if self.ledger.contains_key(&to) || implicit {
                            *self.ledger.get_mut(&contract).unwrap() -= amount;
                            *self.ledger.entry(to).or_insert(0) += amount;
                        }
                    }
                    other => panic!("banc : reçu non pris en charge {other:?}"),
                }
            }
        }
        Ok((ret, logs))
    }

    /// Remplace chaque clé dérivée du plan par sa valeur, calculée par le contrat lui-même.
    fn resolve(&mut self, v: &Value) -> Value {
        match v {
            Value::Array(a) => Value::Array(a.iter().map(|x| self.resolve(x)).collect()),
            Value::Object(o) if o.contains_key("$key") => {
                let k = &o["$key"];
                let args = self.resolve(&k["args"]);
                let contract = self.contract.to_string();
                let (b58, _) = self.run(&contract, 0, true, k["method"].as_str().unwrap(), &args).unwrap_or_else(|e| panic!("banc : clé {} : {e}", k["method"]));
                let bytes: [u8; 32] = serde_json::from_value::<near_sdk::json_types::Base58CryptoHash>(b58.clone()).unwrap().into();
                self.keys.insert(k["id"].as_str().unwrap().to_string(), Value::String(bytes.iter().map(|b| format!("{b:02x}")).collect()));
                if k["form"] == "array" { json!(bytes) } else { b58 }
            }
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), self.resolve(x))).collect()),
            other => other.clone(),
        }
    }
}

#[test]
fn replay() {
    let Ok(plan_path) = std::env::var("PIVOT_PLAN") else { return };
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !QUIET.load(Ordering::Relaxed) {
            default_hook(info)
        }
    }));
    let plan: Value = serde_json::from_slice(&std::fs::read(plan_path).unwrap()).unwrap();
    let contract: AccountId = plan["contract"].as_str().unwrap().parse().unwrap();
    let mut ledger: BTreeMap<String, u128> = plan["accounts"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().parse().unwrap())).collect();
    ledger.insert(contract.to_string(), 0);
    let mut w = World { contract, now: plan["start"].as_u64().unwrap(), storage: HashMap::new(), ledger, keys: Map::new() };
    let mut steps = vec![];
    for s in plan["steps"].as_array().unwrap() {
        let args = w.resolve(&s["args"]);
        let method = s["method"].as_str().unwrap();
        let mut t = Map::new();
        if s["view"] == true {
            let contract = w.contract.to_string();
            let (ret, _) = w.run(&contract, 0, true, method, &args).unwrap_or_else(|e| panic!("banc : lecture {method} : {e}"));
            t.insert("read".into(), strings(ret));
        } else {
            let who = s["from"].as_str().unwrap();
            let deposit: u128 = s["deposit"].as_str().unwrap().parse().unwrap();
            if let Some(at) = s["at"].as_u64() {
                w.now = at;
            }
            // sans les fonds, la chaîne ne fait même pas partir l'appel
            let r = if w.ledger[who] < deposit { Err("InsufficientBalance".to_string()) } else { w.run(who, deposit, false, method, &args) };
            match r {
                Ok((ret, logs)) => {
                    t.insert("ok".into(), json!(true));
                    t.insert("returned".into(), strings(ret));
                    // événements NEP-297 du journal, nombres mis en chaînes eux aussi
                    let events: Vec<Value> = logs.iter().filter_map(|l| l.strip_prefix("EVENT_JSON:")).map(|j| strings(serde_json::from_str(j).unwrap())).collect();
                    t.insert("events".into(), json!(events));
                }
                Err(e) => {
                    t.insert("ok".into(), json!(false));
                    t.insert("error".into(), json!(e));
                }
            }
        }
        t.insert("balances".into(), Value::Object(w.ledger.iter().map(|(k, v)| (k.clone(), json!(v.to_string()))).collect()));
        steps.push(Value::Object(t));
    }
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_vec(&json!({ "steps": steps, "keys": w.keys })).unwrap()).unwrap();
}
`;

// ───────────────────────────── scénario → plan, trace brute → trace commune

const CONTRACT_ACCOUNT = "contract.test";
const plainAccount = (name: string): string => nearAccount(name);
/** Compte NEAR d'un nom de scénario (minuscules, chiffres, tirets). */
export function nearAccount(name: string): string {
  if (name === "@0") return NEAR_ZERO_ACCOUNT;
  if (name === "@contract") return CONTRACT_ACCOUNT;
  const s = name.replace(/^@/, "").toLowerCase().replace(/[^a-z0-9]/g, "-").replace(/^-+|-+$/g, "");
  return `${s}.test`;
}

/** Texte JSON d'une valeur : les bigint y sont des nombres écrits en entier. */
function jsonText(v: unknown): string {
  if (typeof v === "bigint") return v.toString();
  if (Array.isArray(v)) return `[${v.map(jsonText).join(",")}]`;
  if (v !== null && typeof v === "object") return `{${Object.entries(v).map(([k, x]) => `${JSON.stringify(k)}:${jsonText(x)}`).join(",")}}`;
  return JSON.stringify(v);
}

type Where = "api" | "field" | "item";

const sha256 = (b: Uint8Array | string): Buffer => createHash("sha256").update(b).digest();
const u32le = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
/** Entier en complément à deux, poids faible d'abord. */
function intLe(v: bigint, bytes: number): Buffer {
  const b = Buffer.alloc(bytes);
  let x = BigInt.asUintN(bytes * 8, v);
  for (let i = 0; i < bytes; i++, x >>= 8n) b[i] = Number(x & 0xffn);
  return b;
}

/** Clé ed25519 d'un cosignataire du scénario (tirée de son nom) et son compte implicite. */
export function nearCosigner(name: string): { key: KeyObject; publicKey: string; account: string } {
  const seed = sha256(`pivot-near-cosigner:${name.replace(/^@/, "")}`);
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { key, publicKey, account: publicKey };
}

/** Message qu'un cosignataire signe pour un appel du contrat généré (voir `cosigners` dans le code généré). */
export function nearCosignMessage(contract: string, method: string, caller: string, attached: bigint, nonce: Uint8Array, borshArgs: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from("PivotCosign"), sha256(contract), sha256(method), sha256(caller), Buffer.from(attached.toString(16).padStart(64, "0"), "hex"), nonce, sha256(borshArgs)]);
}

class Codec {
  private m: PivotModule;
  private names: Map<string, string>;
  private nextKey = 0;
  /** identifiant de clé du plan → étiquette commune (`#escrow("@alice",7)`) */
  keyLabels = new Map<string, string>();
  /** octets (hex) → étiquette, une fois le plan joué */
  labelOf = new Map<string, string>();
  /** nom de scénario → compte NEAR (un cosignataire a un compte implicite) */
  acct: (name: string) => string;
  constructor(m: PivotModule, sc: Scenario, acct: (name: string) => string = nearAccount) {
    this.m = m;
    this.acct = acct;
    this.names = new Map([...Object.keys(sc.accounts).map((a) => [acct(`@${a}`), `@${a}`] as const), [CONTRACT_ACCOUNT, "@contract"], [NEAR_ZERO_ACCOUNT, "@0"]]);
    // une adresse convertie en bytes32 par le contrat : SHA-256 du nom du compte
    for (const [account, name] of this.names) this.labelOf.set(hex(sha256(account)), name);
  }

  /** Octets d'un bytes32 de scénario (« @nom » : le mot du compte, SHA-256 de son nom). */
  private word32(a: Arg | undefined): number[] {
    return typeof a === "string" && a.startsWith("@") ? [...sha256(this.acct(a))] : unhex(String(a));
  }

  /** Sérialisation borsh d'une valeur de scénario dans le type de stockage du contrat généré (arguments cosignés, clés dérivées). */
  borsh(a: Arg | undefined, t: Type): Buffer {
    if (a !== null && typeof a === "object" && !Array.isArray(a) && "key" in a && Array.isArray(a.key)) {
      const [fn, ...rest] = a.key as [string, ...Arg[]];
      const k = this.m.keyFns.find((x) => x.name === fn);
      if (!k) throw new Error(`fonction de clé ${fn} inconnue`);
      const text = (v: string) => Buffer.concat([u32le(Buffer.byteLength(v)), Buffer.from(v)]);
      return sha256(Buffer.concat(k.parts.map((p) => (p.k === "lit" ? text(p.value) : this.borsh(rest[k.params.findIndex((x) => x.name === p.name)], k.params.find((x) => x.name === p.name)!.type)))));
    }
    switch (t.k) {
      case "uint":
      case "int": {
        const bytes = [8, 16, 32, 64, 128].find((b) => t.bits <= b) ?? 256;
        return intLe(BigInt(a as string | number), bytes / 8);
      }
      case "bool":
        return Buffer.from([a === true || a === "true" ? 1 : 0]);
      case "address":
      case "string": {
        const v = Buffer.from(t.k === "address" ? this.acct(String(a)) : String(a));
        return Buffer.concat([u32le(v.length), v]);
      }
      case "bytes32":
        return Buffer.from(this.word32(a));
      case "fbytes":
        return Buffer.from(unhex(String(a)));
      case "bytes": {
        const v = Buffer.from(unhex(String(a)));
        return Buffer.concat([u32le(v.length), v]);
      }
      case "array": {
        const items = ((a as Arg[] | undefined) ?? []).map((x) => this.borsh(x, t.of));
        return Buffer.concat(t.len !== undefined ? items : [u32le(items.length), ...items]);
      }
      case "named": {
        const d = this.m.types.find((x) => x.name === t.name);
        if (d?.kind === "struct") return Buffer.concat((d.fields ?? []).map((f) => this.borsh((a as Record<string, Arg>)[f.name], f.type)));
        return Buffer.from([Math.max(0, (d?.variants ?? []).indexOf(String(a)))]);
      }
      case "opaque":
        throw new Error("argument de type non traduit");
    }
  }

  /** Valeur de scénario → valeur JSON attendue par le contrat généré. */
  enc(a: Arg | undefined, t: Type | undefined, where: Where = "api"): unknown {
    if (a !== null && typeof a === "object" && !Array.isArray(a) && "key" in a && Array.isArray(a.key)) {
      const [fn, ...rest] = a.key as [string, ...Arg[]];
      const k = this.m.keyFns.find((x) => x.name === fn);
      if (!k) throw new Error(`fonction de clé ${fn} inconnue`);
      const id = `key:${this.nextKey++}`;
      this.keyLabels.set(id, `#${fn}(${rest.map((r) => JSON.stringify(r)).join(",")})`);
      return { $key: { method: `derive_${snake(fn)}_key`, args: Object.fromEntries(k.params.map((p, i) => [ident(p.name), this.enc(rest[i], p.type)])), id, form: where === "api" ? "b58" : "array" } };
    }
    if (!t) throw new Error("argument sans type");
    switch (t.k) {
      case "uint":
      case "int": {
        const n = BigInt(a as string | number);
        // 128 bits : chaîne (U128/I128, ou champ `dec_u128`) ; dans une liste : nombre. 256 bits : toujours une chaîne.
        if (t.bits > 128) return n.toString();
        if (t.bits > 64 && where !== "item") return n.toString();
        return n;
      }
      case "bool":
        return a === true || a === "true";
      case "address":
        return this.acct(String(a));
      case "bytes32":
        return where === "api" ? base58(Uint8Array.from(this.word32(a))) : this.word32(a);
      case "fbytes":
      case "bytes":
        return unhex(String(a));
      case "string":
        return String(a);
      case "array":
        return ((a as Arg[] | undefined) ?? []).map((x) => this.enc(x, t.of, "item"));
      case "named": {
        const d = this.m.types.find((x) => x.name === t.name);
        if (d?.kind === "struct") return Object.fromEntries((d.fields ?? []).map((f) => [ident(f.name), this.enc((a as Record<string, Arg>)[f.name], f.type, "field")]));
        return pascal(String(a));
      }
      case "opaque":
        throw new Error("argument de type non traduit");
    }
  }

  private bytes(v: unknown, len?: number): string {
    const h = typeof v === "string" ? hex(unbase58(v, len ?? 32)) : hex((v as string[]).map(Number));
    return this.labelOf.get(h) ?? h;
  }

  /** Valeur JSON rendue par le contrat (nombres déjà en chaînes) → forme commune. */
  norm(v: unknown, t: Type | undefined): J {
    if (v === undefined || v === null) return null;
    if (!t) return typeof v === "object" ? JSON.stringify(v) : (v as J);
    switch (t.k) {
      case "uint":
      case "int":
        return String(v);
      case "bool":
        return v === true;
      case "address":
        return this.names.get(String(v)) ?? String(v).toLowerCase();
      case "bytes32":
        return this.bytes(v, 32);
      case "fbytes":
      case "bytes":
        return this.bytes(v);
      case "string":
        return String(v);
      case "array":
        return (v as unknown[]).map((x) => this.norm(x, t.of));
      case "named": {
        const d = this.m.types.find((x) => x.name === t.name);
        if (d?.kind === "struct") return Object.fromEntries((d.fields ?? []).map((f) => [f.name, this.norm((v as Record<string, unknown>)[ident(f.name)], f.type)]));
        return d?.variants?.find((x) => pascal(x) === v) ?? String(v);
      }
      case "opaque":
        return JSON.stringify(v);
    }
  }

  /** Nom du scénario d'un compte NEAR. */
  label(account: string): string {
    return this.names.get(account) ?? account;
  }
}

/** Message d'arrêt du contrat → nom d'erreur de la trace. */
export function nearError(message: string): string {
  // en natif, `env::panic_str` passe par l'hôte simulé, qui enveloppe le message
  const guest = message.match(/GuestPanic \{ panic_msg: "((?:[^"\\]|\\.)*)" \}/);
  if (guest) message = guest[1].replace(/\\(.)/g, "$1");
  if (/^Method \w+ doesn't accept deposit$/.test(message)) return "NotPayable";
  return message;
}

export interface NearReplay {
  trace: StepTrace[];
  project: NearProject;
  /** dossier du projet généré (avec tests/replay.rs) */
  dir: string;
  /** sortie de cargo */
  log: string;
}

/** Dossier `target` commun aux projets générés (hors du dépôt). */
export const nearTargetDir = (): string => process.env.PIVOT_NEAR_TARGET ?? path.join(os.tmpdir(), "pivot-near-target");

/** Écrit un projet généré dans un dossier neuf, avec le fichier de verrou de near-host (mêmes versions : compilation hors ligne). */
export function writeNearProject(p: NearCrate, extra: Record<string, string> = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-near-"));
  for (const [rel, content] of Object.entries({ ...p.files, ...extra })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  const lock = process.env.PIVOT_NEAR_LOCK ?? new URL("../near-host/Cargo.lock", import.meta.url).pathname;
  if (fs.existsSync(lock)) fs.copyFileSync(lock, path.join(dir, "Cargo.lock"));
  return dir;
}

/** Lance cargo dans un projet généré : hors ligne d'abord (verrou de near-host), en ligne sinon. */
export function nearCargo(dir: string, args: string[], env: Record<string, string> = {}): { ok: boolean; log: string } {
  const run = (offline: boolean) => spawnSync("cargo", [...args.slice(0, 1), ...(offline ? ["--offline"] : []), ...args.slice(1)], { cwd: dir, env: { ...process.env, CARGO_TARGET_DIR: nearTargetDir(), ...env }, encoding: "utf8", maxBuffer: 1 << 26 });
  let r = run(fs.existsSync(path.join(dir, "Cargo.lock")));
  if (r.status !== 0 && /offline|no matching package|failed to (select|load|get)/i.test(r.stderr ?? "")) r = run(false);
  return { ok: r.status === 0, log: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

/** Joue un scénario sur le contrat NEAR généré depuis `m`. Demande cargo (voir PIVOT_NEAR dans les tests). */
export function runOnGeneratedNear(m: PivotModule, sc: Scenario, opts: { project?: NearProject; cosign?: CosignTweak } = {}): NearReplay {
  const project = opts.project ?? generateNear(m);
  const r = replayNear(m, sc, project, nearError, opts.cosign);
  return { ...r, project };
}

/** Message d'arrêt d'un contrat near-sdk écrit à la main → nom d'erreur du module lu (voir 12-near-reader). */
export function nearOriginalError(m: PivotModule, message: string): string {
  let msg = nearError(message);
  if (msg === "NotPayable") return msg;
  // `assert_eq!(a, b, "message")` : le message est suivi des deux valeurs
  const eq = msg.match(/^assertion `left [!=]= right` failed: ([^\n]*)\n/);
  if (eq) msg = eq[1];
  if (msg === "The contract is not initialized") return "NotInitialized";
  if (msg === "The contract has already been initialized") return "AlreadyInitialized";
  if (/^attempt to (add|subtract|multiply|negate) with overflow$/.test(msg)) return "ArithmeticOverflow";
  if (/^attempt to (divide|calculate the remainder) (by zero|with a divisor of zero)$/.test(msg)) return "DivisionByZero";
  return m.errors.find((e) => (e.message ?? e.name) === msg)?.name ?? msg;
}

/**
 * Joue un scénario sur un contrat near-sdk D'ORIGINE (le juge du lecteur NEAR) : `m` est le module
 * que le lecteur en a tiré, il ne sert qu'à nommer les points d'entrée, les types et les erreurs.
 * Les étapes de lecture d'état n'ont pas d'équivalent (le contrat n'a pas de lecteur engendré) : le
 * scénario ne doit pas en contenir.
 */
export function runOnOriginalNear(m: PivotModule, sc: Scenario, crate: NearCrate): Omit<NearReplay, "project"> {
  return replayNear(m, sc, crate, (msg) => nearOriginalError(m, msg));
}

/**
 * Ce qu'un test change à une cosignature pour vérifier qu'elle est refusée : rejouer un nonce (par
 * défaut il est propre à l'étape et au signataire), ou signer pour un autre appelant que celui qui appelle.
 */
export type CosignTweak = (step: number, signer: string) => { nonce?: Uint8Array; caller?: string } | undefined;

function replayNear(m: PivotModule, sc: Scenario, project: NearCrate, errorName: (message: string) => string, tweak: CosignTweak = () => undefined): Omit<NearReplay, "project"> {
  // un compte qui cosigne quelque part est partout le compte implicite de sa clé
  const cosigning = new Set(sc.steps.flatMap((s) => ("call" in s ? (s.signers ?? []) : [])));
  const nearAccount = (name: string): string => (cosigning.has(name.replace(/^@/, "")) ? nearCosigner(name).account : plainAccount(name));
  if (sc.tokens && Object.keys(sc.tokens).length) throw new Error("le banc NEAR ne simule pas de jeton NEP-141 (le générateur bloque les jetons)");
  const methods = new Map(nearMethods(project.files["src/lib.rs"]).map((x) => [x.name, x]));
  const codec = new Codec(m, sc, nearAccount);
  const steps = sc.steps.map((s, stepIndex) => {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      if (!st) throw new Error(`état ${s.read} inconnu`);
      const method = `get_${snake(st.name)}`;
      if (!methods.has(method)) throw new Error(`le contrat n'a pas de lecteur ${method}`);
      const kt: Type | undefined = st.layout === "map" ? st.key : st.layout === "records" ? { k: "bytes32" } : undefined;
      return { view: true, method, args: kt ? { key: codec.enc(s.key, kt) } : {} };
    }
    const ep = m.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    const method = methods.get(ident(ep.name));
    if (!method) throw new Error(`le contrat généré n'a pas de méthode ${ident(ep.name)}`);
    // seuls les paramètres que la méthode générée a gardés (un point d'entrée bloqué peut en avoir perdu)
    const args = Object.fromEntries(
      ep.params
        .filter((p) => method.params.includes(ident(p.name)))
        .map((p) => {
          const v = codec.enc((s.args ?? {})[p.name], p.type);
          // `U64` / `I64` (near_sdk::json_types) : un entier 64 bits écrit en chaîne
          const rust = method.types[method.params.indexOf(ident(p.name))];
          return [ident(p.name), typeof v === "bigint" && /^(near_sdk::json_types::)?[UI]64$/.test(rust) ? v.toString() : v];
        }),
    );
    // cosignatures : seulement si la méthode générée en attend (le point d'entrée teste `signed`)
    const cosParam = method.params.find((x, i) => method.types[i] === "Option<Vec<Cosignature>>");
    const cos = (s.signers ?? []).filter((x) => x !== s.from);
    if (cosParam && cos.length) {
      const kept = ep.params.filter((p) => method.params.includes(ident(p.name)));
      const message = (nonce: Uint8Array, caller: string) => nearCosignMessage(CONTRACT_ACCOUNT, method.name, nearAccount(`@${caller}`), BigInt(s.value ?? 0), nonce, Buffer.concat(kept.map((p) => codec.borsh((s.args ?? {})[p.name], p.type))));
      args[cosParam] = cos.map((who) => {
        const c = nearCosigner(who);
        const tw = tweak(stepIndex, who);
        const nonce = tw?.nonce ?? sha256(`nonce:${stepIndex}:${who}`);
        return { nonce: Buffer.from(nonce).toString("hex"), public_key: c.publicKey, signature: edSign(null, message(nonce, tw?.caller ?? s.from), c.key).toString("hex") };
      });
    }
    return { method: method.name, from: nearAccount(`@${s.from}`), deposit: BigInt(s.value ?? 0).toString(), ...(s.at !== undefined ? { at: s.at } : {}), args };
  });
  // même heure de départ que la machine de référence
  const plan = { contract: CONTRACT_ACCOUNT, start: 1, accounts: Object.fromEntries(Object.entries(sc.accounts).map(([a, v]) => [nearAccount(`@${a}`), BigInt(v).toString()])), steps };
  const dir = writeNearProject(project, { "tests/replay.rs": nearHarness(project) });
  const planFile = path.join(dir, "plan.json");
  const outFile = path.join(dir, "trace.json");
  fs.writeFileSync(planFile, jsonText(plan));
  const r = nearCargo(dir, ["test", "--test", "replay"], { PIVOT_PLAN: planFile, PIVOT_OUT: outFile });
  if (!r.ok || !fs.existsSync(outFile)) throw new Error(`le contrat NEAR ne se compile pas ou le banc a échoué (${dir}) :\n${r.log.slice(-4000)}`);
  const raw = JSON.parse(fs.readFileSync(outFile, "utf8")) as { steps: { ok?: boolean; error?: string; returned?: unknown; events?: { event: string; data?: Record<string, unknown> }[]; read?: unknown; balances: Record<string, string> }[]; keys: Record<string, string> };
  for (const [id, h] of Object.entries(raw.keys)) codec.labelOf.set(`0x${h}`, codec.keyLabels.get(id) ?? id);
  const accounts = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  const trace = sc.steps.map((s, i): StepTrace => {
    const x = raw.steps[i];
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) t.read = codec.norm(x.read, m.state.find((st) => st.name === s.read)!.value);
    else {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      t.ok = x.ok;
      if (!x.ok) t.error = errorName(x.error ?? "");
      else {
        if (ep.returns && x.returned !== null && x.returned !== undefined) t.returned = codec.norm(x.returned, ep.returns);
        t.events = (x.events ?? []).map((ev) => {
          const def = m.events.find((e) => snake(e.name) === ev.event);
          if (!def) return { name: ev.event, args: [JSON.stringify(ev.data ?? null)] };
          return { name: def.name, args: def.fields.map((f) => codec.norm(ev.data?.[ident(f.name)], f.type)) };
        });
      }
    }
    t.balances = { native: Object.fromEntries(accounts.map((a) => [a, x.balances[nearAccount(a)] ?? "0"])) };
    return t;
  });
  return { trace, dir, log: r.log };
}
