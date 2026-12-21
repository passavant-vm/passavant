// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Rejoue un scénario sur le contrat Clarity GÉNÉRÉ (src/gen-clarity.ts), dans le simnet local de
// `clarinet console` (une base en mémoire, aucun réseau, aucune clé : la console laisse choisir
// l'appelant). La trace a la forme de celle de la machine de référence (src/scenario.ts).
//
// Ce qui est joué : chaque appel (`contract-call?` depuis le compte nommé), sa réussite, son
// erreur ramenée au nom pivot (numéros de `ClarityProject.errors` ; arrêts de la machine Clarity :
// ArithmeticOverflow / ArithmeticUnderflow → ArithmeticOverflow, DivisionByZero), la valeur
// renvoyée, les lectures d'état, et le solde STX de chaque compte et du contrat après chaque étape.
// Ce qui ne l'est pas : un montant joint (Clarity n'en a pas, le générateur bloque ces points
// d'entrée) et les jetons. L'heure n'avance pas (le générateur bloque `now`).
//
// Lectures d'état : Clarity n'ouvre pas ses variables de l'extérieur. La copie du contrat déposée
// dans le simnet reçoit donc, en plus, une fonction de lecture par état (`pivot-read-<nom>` ; le
// tiret ne peut pas venir d'un nom pivot). Le fichier rendu par le générateur n'est pas modifié.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateClarity, type ClarityProject } from "./gen-clarity.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, type Arg, type J, type Scenario, type StepTrace } from "./scenario.ts";

export const CLARINET = process.env.PIVOT_CLARINET_BIN || path.join(os.homedir(), ".cache/pivot-tools/clarinet/clarinet");
/** Compte du scaffold Clarinet (settings/Devnet.toml) : c'est lui qui dépose le contrat. */
const DEPLOYER = "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM";
const C32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** Adresse Stacks de test (version 26, « ST… ») tirée d'un nom : aucune clé derrière, la console n'en demande pas. */
export function stacksAddress(name: string): string {
  const version = 26;
  const data = createHash("sha256").update(`pivot:${name}`).digest().subarray(0, 20);
  const sum = createHash("sha256").update(createHash("sha256").update(Buffer.concat([Buffer.from([version]), data])).digest()).digest().subarray(0, 4);
  const bytes = Buffer.concat([data, sum]);
  let n = BigInt(`0x${bytes.toString("hex")}`);
  let out = "";
  while (n > 0n) {
    out = C32[Number(n % 32n)] + out;
    n /= 32n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = `0${out}`;
  }
  return `S${C32[version]}${out}`;
}

/** clarinet lit et écrit `~/.clarinet` : on lui donne un dossier à lui, jamais celui de l'utilisateur. */
export function clarinetEnv(): NodeJS.ProcessEnv {
  const home = path.join(os.tmpdir(), "pivot-clarinet-home");
  fs.mkdirSync(home, { recursive: true });
  return { ...process.env, HOME: home, NO_COLOR: "1" };
}

export function writeClarityProject(files: Record<string, string>, dir: string): void {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
}

/** `clarinet check` sur un projet généré ; rend le message de l'outil en cas de refus. */
export function clarinetCheck(files: Record<string, string>): { ok: boolean; detail: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-clar-"));
  try {
    writeClarityProject(files, dir);
    const r = spawnSync(CLARINET, ["check"], { cwd: dir, encoding: "utf8", env: clarinetEnv(), maxBuffer: 1 << 24, timeout: 300_000 });
    return { ok: r.status === 0, detail: `${r.stdout ?? ""}${r.stderr ?? ""}${r.error ? String(r.error) : ""}` };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function literal(v: Arg | undefined, t: Type, addr: (name: string) => string): string {
  if (t.k === "uint") return `u${BigInt(v as string | number)}`;
  if (t.k === "int") return `${BigInt(v as string | number)}`;
  if (t.k === "bool") return v === true || v === "true" ? "true" : "false";
  if (t.k === "address" && typeof v === "string" && v.startsWith("@")) return `'${addr(v)}`;
  if ((t.k === "bytes32" || t.k === "fbytes") && typeof v === "string" && /^0x([0-9a-fA-F]{2})*$/.test(v)) return v;
  throw new Error(`valeur ${JSON.stringify(v)} de type ${t.k} : le rejeu Clarity ne sait pas l'écrire`);
}

/** Valeur Clarity imprimée par la console → forme normalisée. */
function norm(text: string, t: Type | undefined, label: (a: string) => string | undefined): J {
  const s = text.trim();
  if (t?.k === "uint" && /^u\d+$/.test(s)) return s.slice(1);
  if (t?.k === "int" && /^-?\d+$/.test(s)) return s;
  if (t?.k === "bool" && (s === "true" || s === "false")) return s === "true";
  if (t?.k === "address" && s.startsWith("'")) return label(s.slice(1)) ?? s.slice(1);
  if (/^0x[0-9a-fA-F]*$/.test(s)) return s.toLowerCase();
  return s;
}

export interface ClarityReplay {
  project: ClarityProject;
  trace: StepTrace[];
  /** sortie brute de la console, pour un diagnostic */
  log: string;
}

export function runOnGeneratedClarity(m: PivotModule, sc: Scenario): ClarityReplay {
  if (!fs.existsSync(CLARINET)) throw new Error(`clarinet introuvable : ${CLARINET}`);
  const project = generateClarity(m);
  const contract = `${DEPLOYER}.${project.contractName}`;
  const names = Object.keys(sc.accounts);
  const addrOf = new Map<string, string>([...names.map((n) => [`@${n}`, stacksAddress(n)] as [string, string]), ["@contract", contract]]);
  const labelOf = new Map([...addrOf].map(([k, v]) => [v, k]));
  const addr = (n: string): string => {
    const a = addrOf.get(n);
    if (!a) throw new Error(`compte ${n} inconnu du scénario`);
    return a;
  };
  const label = (a: string) => labelOf.get(a);

  // fonctions de lecture ajoutées à la copie jouée (voir l'en-tête)
  const clarPath = `contracts/${project.contractName}.clar`;
  const getters: string[] = [];
  for (const s of m.state) {
    const name = project.state[s.name];
    if (!name) continue;
    if (s.layout === "value") getters.push(`(define-read-only (pivot-read-${name}) (var-get ${name}))`);
    else if (s.layout === "map" && s.key) getters.push(`(define-read-only (pivot-read-${name} (k ${s.key.k === "address" ? "principal" : s.key.k === "uint" ? "uint" : s.key.k === "int" ? "int" : s.key.k === "bool" ? "bool" : "(buff 32)"})) (map-get? ${name} k))`);
  }
  const files = { ...project.files, [clarPath]: `${project.files[clarPath]}\n;; lectures ajoutees pour le rejeu (src/run-clarity-gen.ts)\n${getters.join("\n")}\n` };

  const cmds: string[] = [];
  const mark = (i: number, part: number) => cmds.push(`u${9_000_000_000 + i * 10 + part}`);
  for (const [n, amount] of Object.entries(sc.accounts)) if (BigInt(amount) > 0n) cmds.push(`::mint_stx ${addr(`@${n}`)} ${BigInt(amount)}`);
  const holders = [...new Set([...names.map((n) => `@${n}`), "@contract"])];
  sc.steps.forEach((s, i) => {
    mark(i, 0);
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const name = st && project.state[s.read];
      if (!st || !name) throw new Error(`état ${s.read} : pas écrit par le générateur Clarity`);
      cmds.push(`(contract-call? '${contract} pivot-read-${name}${s.key !== undefined ? ` ${literal(s.key, st.key ?? { k: "bytes32" }, addr)}` : ""})`);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call);
      if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
      if (s.value !== undefined && BigInt(s.value) !== 0n) throw new Error(`${s.call} : un montant joint ne se rejoue pas en Clarity`);
      cmds.push(`::set_tx_sender ${addr(`@${s.from}`)}`);
      const blocked = project.stats.blockedNames.includes(ep.name);
      // un point d'entrée bloqué a perdu ses paramètres quand leur type ne s'écrit pas : il échoue de toute façon
      let args = "";
      try {
        args = ep.params.map((p) => ` ${literal((s.args ?? {})[p.name], p.type, addr)}`).join("");
      } catch (e) {
        if (!blocked) throw e;
      }
      cmds.push(`(contract-call? '${contract} ${project.functions[ep.name]}${args})`);
    }
    mark(i, 1);
    for (const h of holders) cmds.push(`(stx-get-balance '${addr(h)})`);
    mark(i, 2);
  });

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-clar-run-"));
  let out: string;
  try {
    writeClarityProject(files, dir);
    const r = spawnSync(CLARINET, ["console"], { cwd: dir, encoding: "utf8", env: clarinetEnv(), input: `${cmds.join("\n")}\n`, maxBuffer: 1 << 26, timeout: 600_000 });
    out = `${r.stdout ?? ""}`;
    if (r.error || !out.includes("u9000000000")) throw new Error(`clarinet console n'a pas joué le scénario : ${r.error ?? ""}\n${out.slice(-2000)}\n${r.stderr ?? ""}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  const lines = out.split("\n");
  const between = (a: string, b: string): string[] => {
    const i = lines.indexOf(a);
    const j = lines.indexOf(b, i + 1);
    if (i < 0 || j < 0) throw new Error(`sortie de la console incomplète (repères ${a}, ${b})\n${out.slice(-3000)}`);
    return lines.slice(i + 1, j);
  };
  const trace: StepTrace[] = [];
  sc.steps.forEach((s, i) => {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    const res = between(`u${9_000_000_000 + i * 10}`, `u${9_000_000_000 + i * 10 + 1}`).filter((l) => l.trim() && !/^tx-sender switched/.test(l) && !/^Events emitted$/.test(l) && !/^\{"type":"/.test(l)); // les virements STX s'affichent avant le résultat ; ils se lisent dans les soldes
    const text = res.join("\n").trim();
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read)!;
      const some = /^\(some (.*)\)$/s.exec(text);
      // clé jamais écrite : la valeur nulle du type, comme dans la machine de référence
      t.read = text === "none" ? (st.value.k === "bool" ? false : st.value.k === "uint" || st.value.k === "int" ? "0" : null) : norm(some ? some[1]! : text, st.value, label);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      const ok = /^\(ok (.*)\)$/s.exec(text);
      const err = /^\(err (u\d+)\)$/.exec(text);
      const runtime = /Runtime\((\w+)/.exec(text);
      if (ok) {
        t.ok = true;
        if (ep.returns) t.returned = norm(ok[1]!, ep.returns, label);
        t.events = [];
      } else {
        t.ok = false;
        if (err) t.error = project.errors[err[1]!] ?? `err ${err[1]}`;
        else if (runtime) t.error = runtime[1] === "ArithmeticUnderflow" || runtime[1] === "ArithmeticOverflow" ? "ArithmeticOverflow" : runtime[1]!;
        else t.error = `clarinet : ${text.slice(0, 300)}`;
      }
    }
    const bal = between(`u${9_000_000_000 + i * 10 + 1}`, `u${9_000_000_000 + i * 10 + 2}`).filter((l) => /^u\d+$/.test(l.trim()));
    if (bal.length !== holders.length) throw new Error(`soldes illisibles à l'étape ${i} : ${bal.join(" | ")}`);
    t.balances = { native: Object.fromEntries(holders.map((h, k) => [h, bal[k]!.trim().slice(1)])) };
    trace.push(t);
  });
  return { project, trace, log: out };
}
