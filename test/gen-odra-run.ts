// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario sur le contrat Odra PRODUIT par gen-odra, dans la VM de test d'Odra, et vérifie
// étape par étape qu'il répond comme la machine de référence.
//
// La VM de test d'Odra se pilote en Rust : on écrit donc, à partir de la trace de la machine de
// référence (`runOnVm`), un test Rust qui rejoue chaque étape du scénario et compare son résultat
// (valeur renvoyée, nom de l'erreur, lecture de l'état) à celui de la référence. Les soldes ne sont pas
// comparés ici ; les événements le sont sur demande (`events`). `cargo test` compile le contrat produit
// et lance ce test.
//
// Deux contrats (`neighbour`) : le voisin est produit lui aussi par gen-odra, rangé dans le même crate
// (`withNeighbour`), déposé dans la même VM de test et joué d'abord, comme `runOnVm` le fait.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { odraModuleFile, odraType, ODRA_COSIGNATURES_ARG, snake, type OdraProject } from "../src/gen-odra.ts";
import type { PivotModule, Type } from "../src/ir.ts";
import type { Neighbour, Scenario, StepTrace } from "../src/scenario.ts";

export interface FlowOptions {
  /** l'autre contrat du scénario (appelé par `xcall`) : son module, le projet produit, ses étapes préalables */
  neighbour?: { n: Neighbour; p: OdraProject };
  /** compare aussi les événements de chaque appel réussi (champs entiers, booléens, textes, adresses nommées) */
  events?: boolean;
}

/** Les fichiers du projet `p` avec, en plus, le module du contrat voisin `q` (même crate : un seul `cargo test`). */
export function withNeighbour(p: OdraProject, q: OdraProject, neighbour: PivotModule): Record<string, string> {
  const mod = odraModuleFile(neighbour);
  const file = `src/${mod}.rs`;
  if (p.files[file]) return p.files; // le même module, déposé deux fois
  return { ...p.files, [file]: q.files[file], "src/lib.rs": `${p.files["src/lib.rs"]}pub mod ${mod};\n` };
}

const KEYWORDS = new Set(["type", "move", "ref", "match", "loop", "fn", "mod", "use", "in", "as", "self", "env"]);
const ident = (s: string): string => (KEYWORDS.has(snake(s)) ? `${snake(s)}_` : snake(s));
const pascal = (s: string): string => snake(s).split("_").filter(Boolean).map((x) => x.charAt(0).toUpperCase() + x.slice(1)).join("");

/** Le test Rust (tests/flow.rs) qui rejoue `sc` et attend les résultats de `ref` (trace de la machine de référence). */
export function odraFlow(m: PivotModule, p: OdraProject, sc: Scenario, ref: StepTrace[]): string {
  return odraFlows(m, p, [{ sc, ref, name: "same_results_as_the_reference_machine" }]);
}

/** Idem pour plusieurs scénarios du même contrat : un test Rust par scénario (chacun déploie le sien), une seule compilation. */
export function odraFlows(m: PivotModule, p: OdraProject, runs: { sc: Scenario; ref: StepTrace[]; name: string }[], opts: FlowOptions = {}): string {
  const modFile = odraModuleFile(m);
  const o: string[] = [];
  o.push("// Écrit par test/gen-odra-run.ts à partir de la trace de la machine de référence : ne pas modifier à la main.");
  o.push("#![allow(unused_imports, unused_variables, unused_mut)]");
  o.push(`use ${p.crateName}::${modFile}::*;`);
  o.push("use odra::casper_types::account::AccountHash;", "use odra::casper_types::bytesrepr::{Bytes, ToBytes};", "use odra::casper_types::{U128, U256, U512};", "use odra::host::{Deployer, HostRef, NoArgs};", "use odra::prelude::*;", "");
  for (const r of runs) o.push(...flowTest(m, p, r.sc, r.ref, r.name, opts), "");
  return o.join("\n");
}

function flowTest(m: PivotModule, p: OdraProject, sc: Scenario, ref: StepTrace[], name: string, opts: FlowOptions): string[] {
  const modFile = odraModuleFile(m);
  const src = p.files[`src/${modFile}.rs`];
  const errName = /pub enum PortError \{/.test(src) ? "PortError" : "Error";
  const accounts = Object.keys(sc.accounts);
  const nb = opts.neighbour;
  const nbMod = nb ? odraModuleFile(nb.n.m) : "";
  const nbPath = nb ? `${p.crateName}::${nbMod}` : "";
  const nbSrc = nb ? nb.p.files[`src/${nbMod}.rs`] : "";
  const acct = (name: string): string => {
    if (name === "@0") return "Address::Account(AccountHash::new([0u8; 32]))";
    if (name === "@contract") return "Addressable::address(&c)";
    if (nb && name === `@${nb.n.name ?? "neighbour"}`) return "Addressable::address(&nb)";
    if (/^0x([0-9a-fA-F]{2}){1,32}$/.test(name)) return `Address::Account(AccountHash::new([${name.slice(2).toLowerCase().padStart(64, "0").match(/../g)!.map((b) => `0x${b}`).join(", ")}]))`;
    if (!name.startsWith("@") || !accounts.includes(name.slice(1))) throw new Error(`compte ${name} inconnu du scénario`);
    return `a_${ident(name.slice(1))}`;
  };
  /** Valeur de scénario (ou valeur normalisée d'une trace) → expression Rust du type pivot `t`. */
  const litOf = (mod: PivotModule, prefix: string) => (v: unknown, t: Type): string => {
    const lit = litOf(mod, prefix);
    const m = mod;
    switch (t.k) {
      case "uint":
      case "int": {
        const rs = odraType(t);
        return /^[A-Z]/.test(rs) ? `${rs}::from_dec_str("${BigInt(v as string | number)}").unwrap()` : `${BigInt(v as string | number)}${rs}`;
      }
      case "bool":
        return String(v === true || v === "true");
      case "address":
        return acct(String(v));
      case "string":
        return `String::from(${JSON.stringify(String(v))})`;
      case "bytes32":
        return `[${String(v).slice(2).padStart(64, "0").match(/../g)!.map((b) => `0x${b}`).join(", ")}]`;
      case "array":
        if (t.of.k === "uint" && t.of.bits <= 8) throw new Error("liste d'octets : non prise en charge par ce test");
        return `vec![${((v as unknown[]) ?? []).map((x) => lit(x, t.of)).join(", ")}]`;
      case "named": {
        const d = m.types.find((x) => x.name === t.name);
        if (d?.kind === "enum") return `${prefix}${pascal(t.name)}::${pascal(String(v))}`;
        if (d?.kind === "struct") return `${prefix}${pascal(t.name)} { ${(d.fields ?? []).map((f) => `${ident(f.name)}: ${lit((v as Record<string, unknown>)[f.name], f.type)}`).join(", ")} }`;
        throw new Error(`type ${t.name} inconnu`);
      }
      default:
        throw new Error(`valeur de type ${t.k} : non prise en charge par ce test`);
    }
  };
  const lit = litOf(m, "");
  const o: string[] = [];
  o.push("#[test]", `fn ${name}() {`, "    let env = odra_test::env();", `    let mut c = ${p.moduleName}::deploy(&env, NoArgs);`);
  accounts.forEach((a, i) => o.push(`    let a_${ident(a)} = env.get_account(${i});`));
  // un montant joint que l'appelant n'a pas (`InsufficientBalance` chez la référence) : les comptes de la VM de test
  // reçoivent alors le solde du scénario (le surplus part chez un compte à part), et Odra refuse l'appel lui-même
  const isOwnError = (e: string) => new RegExp(`\\n    ${e} = \\d+,`).test(src);
  const exactBalances = ref.some((r) => r.ok === false && r.error === "InsufficientBalance" && !isOwnError("InsufficientBalance"));
  if (exactBalances) {
    o.push(`    let sink = env.get_account(${accounts.length});`);
    accounts.forEach((a) => o.push("    {", `        env.set_caller(a_${ident(a)});`, `        let have = env.balance_of(&a_${ident(a)});`, `        env.transfer(sink, have - U512::from_dec_str("${BigInt(sc.accounts[a])}").unwrap()).unwrap();`, "    }"));
  }
  if (nb) {
    // le voisin : déposé dans la même VM, ses étapes jouées d'abord, sans rien vérifier (comme `runOnVm`)
    const nlit = litOf(nb.n.m, `${nbPath}::`);
    o.push(`    let mut nb = ${nbPath}::${nb.p.moduleName}::deploy(&env, NoArgs);`);
    for (const s of nb.n.steps) {
      if (!("call" in s)) continue;
      const ep = nb.n.m.entrypoints.find((e) => e.name === s.call);
      if (!ep) throw new Error(`point d'entrée ${s.call} inconnu chez le voisin`);
      const target = s.value ? `nb.with_tokens(U512::from(${BigInt(s.value)}u64))` : "nb";
      o.push("    {", `        env.set_caller(a_${ident(s.from)});`, `        let _ = ${target}.try_${nb.p.renamed[ep.name] ?? ident(ep.name)}(${ep.params.map((q) => nlit((s.args ?? {})[q.name], q.type)).join(", ")});`, "    }");
    }
  }
  // heure des étapes (`at`, en secondes) : l'horloge de la VM de test ne fait qu'avancer ; la référence part de 1 s
  const timed = sc.steps.some((s) => "call" in s && s.at !== undefined);
  if (timed) o.push("    let set_time = |secs: u64| {", "        let now = env.block_time();", `        assert!(secs * 1000 >= now, "l'horloge de la VM de test ne recule pas");`, "        env.advance_block_time(secs * 1000 - now);", "    };", "    set_time(1);");
  let nonce = 0;
  let checked = 0;
  let eventsChecked = 0;
  sc.steps.forEach((s, i) => {
    const r = ref[i];
    const label = JSON.stringify(`étape ${i} : ${r.step}`);
    o.push(`    // ${r.step.replace(/\n/g, " ")}`);
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read)!;
      const getter = p.getters[s.read] ?? `get_${snake(s.read)}`;
      if (st.layout === "records") {
        // enregistrement : désigné par sa clé dérivée (`{ key: [fonction, arguments…] }`), ou par une adresse quand il est rangé sous elle
        const k = s.key as unknown;
        let key: string;
        if (k !== null && typeof k === "object" && !Array.isArray(k) && Array.isArray((k as { key?: unknown[] }).key)) {
          const [fn, ...rest] = (k as { key: [string, ...unknown[]] }).key;
          const kf = m.keyFns.find((x) => x.name === fn);
          if (!kf) throw new Error(`fonction de clé ${fn} inconnue`);
          key = `c.derive_${snake(fn)}_key(${rest.map((x, j) => lit(x, kf.params[j].type)).join(", ")})`;
        } else if (typeof k === "string" && k.startsWith("@")) key = `${acct(k)}.value()`;
        else throw new Error("lecture d'un enregistrement : clé non prise en charge par ce test");
        o.push(`    assert_eq!(c.${getter}(${key}), ${r.read === null ? "None" : `Some(${lit(r.read, st.value)})`}, "{}", ${label});`);
        checked++;
        return;
      }
      const key = st.layout === "map" ? lit(s.key, st.key!) : "";
      // la lecture ajoutée par le générateur : `get_<nom>`, ou `get_<nom>_state` quand un point d'entrée porte déjà ce nom
      o.push(`    assert_eq!(c.${getter}(${key}), ${lit(r.read, st.value)}, "{}", ${label});`);
      checked++;
      return;
    }
    const ep = m.entrypoints.find((e) => e.name === s.call)!;
    // nom de la fonction Odra : celui du pivot, sauf nom réservé par Odra (`new` → `new_`)
    const epName = p.renamed[ep.name] ?? ident(ep.name);
    if (s.at !== undefined) o.push(`    set_time(${BigInt(s.at)}u64);`);
    const cosigned = new RegExp(`pub fn ${epName}\\([^)]*${ODRA_COSIGNATURES_ARG}: Vec<Bytes>`).test(src);
    o.push("    {", `        env.set_caller(a_${ident(s.from)});`);
    ep.params.forEach((q, j) => o.push(`        let p${j}: ${odraType(q.type)} = ${lit((s.args ?? {})[q.name], q.type)};`));
    const args = ep.params.map((_, j) => `p${j}.clone()`);
    if (cosigned) {
      o.push("        let mut cosignatures: Vec<Bytes> = Vec::new();");
      for (const who of (s.signers ?? []).filter((x) => x !== s.from)) {
        nonce++;
        o.push("        {", "            let mut args: Vec<u8> = Vec::new();");
        ep.params.forEach((_, j) => o.push(`            args.extend_from_slice(&p${j}.to_bytes().unwrap());`));
        o.push("            let mut nonce = [0u8; 32];", `            nonce[24..].copy_from_slice(&${nonce}u64.to_be_bytes());`);
        o.push(`            let message = c.pivot_cosign_message(String::from(${JSON.stringify(epName)}), a_${ident(s.from)}, U512::from(${BigInt(s.value ?? 0)}u64), nonce, Bytes::from(args));`);
        o.push("            let mut rec = nonce.to_vec();", `            rec.extend_from_slice(&env.public_key(&a_${ident(who)}).to_bytes().unwrap());`, `            rec.extend_from_slice(&env.sign_message(&message, &a_${ident(who)}));`, "            cosignatures.push(Bytes::from(rec));", "        }");
      }
      args.push("cosignatures");
    }
    const target = s.value ? `c.with_tokens(U512::from(${BigInt(s.value)}u64))` : "c";
    if (opts.events) o.push("        let events_before = env.events_count(&c);");
    o.push(`        let r = ${target}.try_${epName}(${args.join(", ")});`);
    if (r.ok === false && r.error === "NotPayable" && !/\n    NotPayable = \d+,/.test(src)) {
      // montant joint à un point d'entrée qui n'en accepte pas : Odra le refuse lui-même, avant le corps
      o.push(`        assert_eq!(r.unwrap_err(), OdraError::ExecutionError(ExecutionError::NonPayable), "{}", ${label});`);
    } else if (r.ok === false && r.error === "InsufficientBalance" && !isOwnError("InsufficientBalance")) {
      // fonds insuffisants (montant joint ou paiement du contrat) : c'est la VM qui refuse
      o.push(`        assert_eq!(r.unwrap_err(), OdraError::VmError(odra::VmError::BalanceExceeded), "{}", ${label});`);
    } else if (r.ok === false) {
      if (isOwnError(r.error!)) o.push(`        assert_eq!(r.unwrap_err(), ${errName}::${r.error}.into(), "{}", ${label});`);
      // erreur du contrat appelé : Casper n'en transmet que le code, celui de SON énumération
      else if (nb && new RegExp(`\\n    ${r.error} = \\d+,`).test(nbSrc)) o.push(`        assert_eq!(r.unwrap_err(), ${nbPath}::${/pub enum PortError \{/.test(nbSrc) ? "PortError" : "Error"}::${r.error}.into(), "{}", ${label});`);
      else throw new Error(`erreur ${r.error} de la référence : absente de l'énumération du contrat produit`);
    } else if (ep.returns) o.push(`        assert_eq!(r.unwrap(), ${lit(r.returned, ep.returns)}, "{}", ${label});`);
    else o.push(`        r.expect(${label});`);
    if (opts.events && r.ok) {
      // les événements de l'appel : leur nombre, et chacun avec ses valeurs (sérialisées comme le contrat les émet)
      o.push(`        assert_eq!(env.events_count(&c) - events_before, ${(r.events ?? []).length}u32, "événements, {}", ${label});`);
      for (const ev of r.events ?? []) {
        const def = m.events.find((x) => x.name === ev.name);
        if (!def) throw new Error(`événement ${ev.name} inconnu`);
        o.push(`        assert!(env.emitted_event(&c, ${pascal(ev.name)} { ${def.fields.map((f, j) => `${ident(f.name)}: ${lit(ev.args[j], f.type)}`).join(", ")} }), "événement ${ev.name}, {}", ${label});`);
        eventsChecked++;
      }
    }
    o.push("    }");
    checked++;
  });
  o.push(`    println!("${name} : étapes vérifiées : ${checked}");`);
  if (opts.events) o.push(`    println!("${name} : événements vérifiés : ${eventsChecked}");`);
  o.push("}");
  return o;
}

/** Écrit le projet et son test, lance `cargo test` ; rend la sortie. Variables : PIVOT_CARGO_LOCK, PIVOT_CARGO_TARGET (comme test/gen-odra.test.ts). */
export function cargoTestFlow(files: Record<string, string>, flow: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-odra-"));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  fs.mkdirSync(path.join(dir, "tests"));
  fs.writeFileSync(path.join(dir, "tests/flow.rs"), flow);
  const lock = process.env.PIVOT_CARGO_LOCK;
  if (lock) fs.copyFileSync(lock, path.join(dir, "Cargo.lock"));
  const env = { ...process.env, CARGO_TARGET_DIR: process.env.PIVOT_CARGO_TARGET ?? path.join(os.tmpdir(), "pivot-odra-target") };
  try {
    return execFileSync("cargo", ["test", ...(lock ? ["--offline"] : []), "--", "--nocapture"], { cwd: dir, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 26 });
  } catch (e) {
    const x = e as { stdout?: string; stderr?: string };
    throw new Error(`cargo test a échoué dans ${dir}\n${(x.stderr ?? "").slice(-6000)}\n${(x.stdout ?? "").slice(-3000)}`);
  }
}
