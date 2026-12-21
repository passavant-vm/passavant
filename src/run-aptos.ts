// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Aptos (aptos-host/, Move) : le MÊME programme pivot que celui donné aux autres
// interpréteurs, exécuté par un module Move dans la machine Move locale de `aptos move test`
// (aucun nœud, aucun réseau, aucun compte : ni profil ni clé).
//
// Comment un scénario est joué :
// - Move n'a ni nœud local léger ni moyen de rattraper une interruption. Le scénario entier devient
//   donc UN test Move, écrit ici dans un paquet temporaire qui dépend de aptos-host/ : chaque étape
//   y est un appel à `pivot_trace` (aptos-host/sources/pivot_trace.move), qui passe par l'entrée
//   `try_call` de l'interpréteur — la même exécution que `call`, mais qui rend le résultat au lieu
//   d'interrompre, et remet elle-même l'état comme avant quand l'appel échoue ;
// - ce que le test observe (réussite, sélecteur d'erreur, mot renvoyé, événements, textes, mots
//   d'état, soldes) est écrit sur la sortie par `std::debug::print`, une ligne par fait, et relu ici ;
// - les comptes sont des adresses fixes (empreinte de leur nom), sans clé : dans un test Move on
//   obtient le signataire d'une adresse directement. Plusieurs signataires : leurs adresses sont
//   données à `try_call` (sur la chaîne : transaction multi-agents, entrées `call_2` … `call_5`) ;
// - jetons : des actifs fongibles de test (`fungible_asset`), créés et distribués au début du test ;
// - le solde du « contrat » est ce que l'hôte doit au programme (ses comptes) ; à chaque étape on
//   vérifie que le coffre de l'hôte détient exactement ce qu'il doit, en APT et en jetons ;
// - le gaz : `aptos move test` ne le mesure pas (il ne borne que le nombre d'instructions Move).
//
// Outil : Aptos CLI (`PIVOT_APTOS_BIN`, défaut ~/.cache/pivot-tools/aptos/aptos). Il est lancé avec
// son propre dossier personnel (`PIVOT_APTOS_HOME`, défaut ~/.cache/pivot-tools/aptos/home) : il n'y
// lit aucun profil et y garde seulement le cadre Aptos téléchargé (dépendance Move épinglée).
import { execFile } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { keccak256 } from "ethers";
import { compileProgram, decodeWord, deriveKey, encodeWord, errorSelector, isLongText, isTextHandle, listBlob, listOf, textBlob, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";

// PIVOT_APTOS_HOST_DIR : une autre copie du paquet (pour rejouer un scénario sur une version antérieure de l'interpréteur)
const HOST_DIR = process.env.PIVOT_APTOS_HOST_DIR ? path.resolve(process.env.PIVOT_APTOS_HOST_DIR) + path.sep : fileURLToPath(new URL("../aptos-host/", import.meta.url));
const HOST_SOURCE = path.join(HOST_DIR, "sources", "pivot_host.move");

const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
const sha256 = (text: string) => `0x${createHash("sha256").update(text).digest("hex")}`;

/** Adresse sous laquelle le module est publié dans le test (aucune clé : dans un test Move on signe pour n'importe quelle adresse). */
export const APTOS_HOST_ADDRESS = sha256("pivot-host:aptos");
/** Compte qui crée les jetons de test (même valeur que dans pivot_trace.move). */
const TOKEN_CREATOR = hex64(0x70cn);
/** Nombre de cosignataires qu'une transaction Aptos peut porter par les entrées de l'hôte (`call_2` … `call_5`). */
export const APTOS_MAX_COSIGNERS = 4;

/** Adresse d'un compte nommé du scénario. */
export const aptosAccount = (name: string) => sha256(`pivot-scenario:${name}`);
/** Adresse d'un jeton de test : celle de l'objet nommé créé par TOKEN_CREATOR (sha3-256(créateur ‖ nom ‖ 0xFE)). */
export const aptosToken = (name: string) => `0x${createHash("sha3-256").update(Buffer.concat([Buffer.from(TOKEN_CREATOR.slice(2), "hex"), Buffer.from(name, "utf8"), Buffer.from([0xfe])])).digest("hex")}`;
/** Adresse du programme `id` : même calcul que `program_word` dans pivot_host.move. */
export const aptosProgramAddress = (id: number, host = APTOS_HOST_ADDRESS) => keccak256(`0x${Buffer.from("pivot-program").toString("hex")}${host.slice(2)}${hex64(BigInt(id)).slice(2)}`);

/** Erreurs de l'hôte, lues dans la source Move : nom → code d'interruption (le sélecteur). */
export function aptosHostErrors(): Map<string, number> {
  const out = new Map<string, number>();
  for (const x of fs.readFileSync(HOST_SOURCE, "utf8").matchAll(/^\s*const E_\w+: u64 = 0x([0-9a-f]{8}); \/\/ (\w+)$/gm)) out.set(x[2], Number.parseInt(x[1], 16));
  return out;
}

export interface AptosTools {
  bin: string;
  home: string;
}

/** Où est l'outil, et le dossier personnel qu'on lui donne (jamais celui de l'utilisateur). */
export function aptosTools(): AptosTools {
  const base = path.join(os.homedir(), ".cache", "pivot-tools", "aptos");
  return { bin: process.env.PIVOT_APTOS_BIN ?? path.join(base, "aptos"), home: process.env.PIVOT_APTOS_HOME ?? path.join(base, "home") };
}

/** Nombre maximal d'instructions Move du test (défaut de l'outil : 100 000 ; un scénario entier en demande bien plus). */
const INSTRUCTIONS = process.env.PIVOT_APTOS_INSTRUCTIONS ?? "100000000000";

/** Lance `aptos move test` sur un paquet ; rend la sortie entière. Aucun profil, aucun réseau de chaîne. */
export async function aptosMoveTest(packageDir: string, extra: string[] = []): Promise<{ ok: boolean; output: string; seconds: number }> {
  const tools = aptosTools();
  if (!fs.existsSync(tools.bin)) throw new Error(`Aptos CLI introuvable : ${tools.bin} (PIVOT_APTOS_BIN)`);
  fs.mkdirSync(tools.home, { recursive: true });
  // le cadre Aptos (dépendance git épinglée) n'est téléchargé que la première fois
  const fetched = fs.existsSync(path.join(tools.home, ".move")) && fs.readdirSync(path.join(tools.home, ".move")).length > 0;
  const args = ["move", "test", "--package-dir", packageDir, "--output-dir", path.join(packageDir, "build"), "--named-addresses", `pivot_host=${APTOS_HOST_ADDRESS}`, "--instructions", INSTRUCTIONS, ...(fetched ? ["--skip-fetch-latest-git-deps"] : []), ...extra];
  const started = Date.now();
  return new Promise((resolve, reject) => {
    execFile(tools.bin, args, { env: { ...process.env, HOME: tools.home, APTOS_DISABLE_TELEMETRY: "true", NO_COLOR: "1" }, maxBuffer: 1 << 30, timeout: 3_600_000 }, (err, stdout, stderr) => {
      const output = `${stdout}\n${stderr}`.replace(/\x1b\[[0-9;]*m/g, "");
      if (err && (err as NodeJS.ErrnoException).code === "ENOENT") return reject(err);
      resolve({ ok: !err, output, seconds: (Date.now() - started) / 1000 });
    });
  });
}

export interface AptosRun {
  trace: StepTrace[];
  program: Program;
  /** commissions perçues par l'hôte à la fin du scénario (octas) */
  feesAccrued: bigint;
  /** taille du programme déposé, et de l'appel le plus gros (octets d'arguments) */
  sizes: { program: number; largestArgs: number };
  /** durée de `aptos move test` (compilation comprise), en secondes */
  seconds: number;
  /** source Move du test produit (pour le relire ou le rejouer à la main) */
  source: string;
}

const addr = (a: string) => `@0x${a.slice(2).padStart(64, "0")}`;
const bytes = (hexText: string) => `x"${hexText.replace(/^0x/, "")}"`;
const vec = (items: string[]) => `vector[${items.join(", ")}]`;
const U64 = (1n << 64n) - 1n;
const u64 = (v: bigint, what: string) => {
  if (v < 0n || v > U64) throw new Error(`interpréteur Aptos : ${what} (${v}) ne tient pas sur 64 bits (les montants d'un actif fongible sont des u64)`);
  return v;
};

/** Une action du scénario, prête pour l'interpréteur (adresses et arguments déjà en octets). */
type Action =
  | { op: "deploy"; code: string }
  | { op: "at"; seconds: number }
  | { op: "call"; step: number; from: string; cosigners: string[]; id: number; entry: number; attached: bigint; args: string }
  | { op: "peek"; step: number; id: number; state: number; keyed: boolean; key: string; offset: number }
  | { op: "balances"; step: number };

/** Rang donné aux appels du voisin : ils ne sont pas dans la trace. */
const SILENT = 1_000_000;

/**
 * Traduit un scénario en actions. `world` dit où sont les choses : l'adresse de l'hôte et celle de
 * chaque compte nommé (elles diffèrent entre le test Move et la simulation de transactions).
 */
async function plan(m: PivotModule, sc: Scenario, opts: { neighbour?: Neighbour }, world: { host: string; account(name: string): string }) {
  const addresses = new Map<string, string>([["@0", hex64(0n)]]);
  const names = new Map<string, string>([[hex64(0n), "@0"]]);
  const register = (name: string, address: string) => {
    const a = hex64(BigInt(address));
    addresses.set(name, a);
    names.set(a, name);
  };
  const address = (n: string) => {
    const a = addresses.get(n);
    if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
    return a;
  };

  const prepare = (mod: PivotModule, id: number, links: Record<string, string[]> = {}) => {
    const program = compileProgram(mod, { links });
    const word = (v: unknown, t: Type): string => {
      // adresse : déjà un mot de 32 octets (compte nommé), ou constante de 20 octets du programme
      if (t.k === "address") return `0x${String(v).slice(2).toLowerCase().padStart(64, "0")}`;
      if (t.k === "named") {
        const d = mod.types.find((x) => x.name === t.name);
        if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
      }
      return encodeWord(mod, t, v);
    };
    const chain: Chain = {
      label: (a) => names.get(a.toLowerCase()),
      address,
      // même calcul que l'instruction KEY du module : keccak-256 des mots mis bout à bout
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        return deriveKey(mod, k, args.map((v, i) => word(v, def.params[i].type)));
      },
    };
    return { mod, id, word, tr: new Translator(mod, chain), program };
  };

  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  for (const a of accounts) register(a, world.account(a.slice(1)));
  const tokens = Object.keys(sc.tokens ?? {}).map((t) => `$${t}`);
  for (const t of tokens) register(t, aptosToken(t.slice(1)));
  // le voisin est déposé d'abord : numéro 1, le programme joué a le suivant
  const peer = opts.neighbour ? prepare(opts.neighbour.m, 1) : undefined;
  if (peer && opts.neighbour!.name) register(`@${opts.neighbour!.name}`, aptosProgramAddress(1, world.host));
  const p = prepare(m, peer ? 2 : 1, linksOf(opts.neighbour));
  register("@contract", aptosProgramAddress(p.id, world.host));

  const actions: Action[] = [];
  let largestArgs = 0;
  let clock = 1;
  const at = (s: Extract<Step, { call: string }>) => {
    if (s.at === undefined) return;
    if (s.at < clock) throw new Error(`interpréteur Aptos : l'heure d'un bloc ne peut pas reculer (${clock} puis ${s.at})`);
    if (s.at !== clock) actions.push({ op: "at", seconds: s.at });
    clock = s.at;
  };
  const call = async (q: ReturnType<typeof prepare>, step: number, s: Extract<Step, { call: string }>): Promise<Action> => {
    const entry = q.program.entries.find((e) => e.name === s.call);
    const ep = q.mod.entrypoints.find((e) => e.name === s.call);
    if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    let args = "";
    const long: { index: number; text: string }[] = [];
    const lists: { index: number; words: string[] }[] = [];
    if (!entry.blocked)
      for (const [index, prm] of ep.params.entries()) {
        const v = await q.tr.resolve((s.args ?? {})[prm.name], prm.type);
        // un texte long suit les mots des arguments ; l'interpréteur met son mot à sa place
        if (isLongText(prm.type, v)) long.push({ index, text: String(v) });
        // une liste aussi : ses éléments suivent, l'interpréteur met sa désignation à la place
        const of = listOf(q.mod, prm.type);
        if (of) lists.push({ index, words: (v as unknown[]).map((x) => q.word(x, of)) });
        args += isLongText(prm.type, v) || of ? "00".repeat(32) : q.word(v, prm.type).slice(2);
      }
    args += textBlob(long) + listBlob(lists);
    largestArgs = Math.max(largestArgs, args.length / 2);
    const cosigners = [...new Set((s.signers ?? []).filter((x) => x !== s.from))];
    if (cosigners.length > APTOS_MAX_COSIGNERS) throw new Error(`interpréteur Aptos : ${cosigners.length} cosignataires, ${APTOS_MAX_COSIGNERS} au plus (entrées call_2 … call_5)`);
    return { op: "call", step, from: s.from, cosigners, id: q.id, entry: entry.index, attached: u64(BigInt(s.value ?? 0), "le montant joint"), args };
  };

  if (peer) actions.push({ op: "deploy", code: peer.program.code });
  actions.push({ op: "deploy", code: p.program.code });
  // le voisin d'abord ; ses appels ne sont pas dans la trace
  for (const [i, s] of (opts.neighbour?.steps ?? []).entries()) {
    if (!("call" in s)) continue;
    at(s);
    actions.push(await call(peer!, SILENT + i, s));
  }
  for (const [i, s] of sc.steps.entries()) {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const lay = p.program.state[s.read];
      if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key = s.key !== undefined && kt ? p.word(await p.tr.resolve(s.key, kt), kt) : hex64(0n);
      for (const offset of new Set([0, ...lay.words.map((w) => w.offset)])) actions.push({ op: "peek", step: i, id: p.id, state: lay.index, keyed: st.layout !== "value", key, offset });
    } else {
      at(s);
      actions.push(await call(p, i, s));
    }
    actions.push({ op: "balances", step: i });
  }

  // codes d'interruption → noms d'erreurs ; ceux de l'hôte sont relus dans la source du module
  const codes = new Map<number, string>();
  const addCode = (code: number, name: string) => {
    if (codes.has(code) && codes.get(code) !== name) throw new Error(`les erreurs ${codes.get(code)} et ${name} ont le même sélecteur (${code})`);
    codes.set(code, name);
  };
  for (const [name, code] of aptosHostErrors()) {
    if (code !== Number.parseInt(errorSelector(name), 16)) throw new Error(`aptos-host/sources/pivot_host.move : le code de ${name} devrait être 0x${errorSelector(name)}`);
    addCode(code, name);
  }
  for (const [sel, name] of Object.entries({ ...(peer?.program.errors ?? {}), ...p.program.errors })) addCode(Number.parseInt(sel, 16), name);
  const errorName = (code: number) => codes.get(code) ?? `Revert(0x${code.toString(16).padStart(8, "0")})`;

  return { actions, accounts, tokens, addresses, names, address, peer, p, errorName, sizes: { program: (p.program.code.length - 2) / 2, largestArgs } };
}

export async function runOnAptosHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour; keep?: boolean } = {}): Promise<AptosRun> {
  const w = await plan(m, sc, opts, { host: APTOS_HOST_ADDRESS, account: aptosAccount });
  const { p, peer, accounts, tokens, names } = w;
  const at = (name: string) => addr(w.addresses.get(name) ?? aptosAccount(name.slice(1)));

  // ── le test Move
  const lines: string[] = [`t::setup(${u64(opts.fee ?? 0n, "la commission")});`];
  for (const a of accounts) lines.push(`t::fund(${at(a)}, ${u64(BigInt(sc.accounts[a.slice(1)]), `le solde de ${a}`)});`);
  for (const t of tokens) {
    const holders = Object.entries(sc.tokens![t.slice(1)]);
    lines.push(`t::token(b"${t.slice(1)}", ${at(t)}, ${vec(holders.map(([a]) => at(`@${a}`)))}, ${vec(holders.map(([a, amount]) => String(u64(BigInt(amount), `le solde en ${t} de ${a}`))))});`);
  }
  for (const a of w.actions) {
    if (a.op === "deploy") lines.push(`t::deploy(${bytes(a.code)});`);
    else if (a.op === "at") lines.push(`t::at(${a.seconds});`);
    else if (a.op === "call") lines.push(`t::call(${a.step}, ${at(`@${a.from}`)}, ${vec(a.cosigners.map((x) => at(`@${x}`)))}, ${a.id}, ${a.entry}, ${a.attached}, ${bytes(a.args)});`);
    else if (a.op === "peek") lines.push(`t::peek(${a.step}, ${a.id}, ${a.state}, ${a.keyed}, ${a.key}, ${a.offset});`);
    else lines.push(`t::balances(${a.step}, ${p.id}, ${vec(accounts.map(at))}, ${vec(tokens.map(at))});`);
  }
  lines.push("t::fees();");

  // des fonctions courtes : une seule fonction de plusieurs milliers d'appels serait refusée ou très lente à vérifier
  const PART = 40;
  const parts: string[] = [];
  for (let i = 0; i < lines.length; i += PART) parts.push(`    fun part_${parts.length}() {\n${lines.slice(i, i + PART).map((l) => `        ${l}`).join("\n")}\n    }`);
  const source = `// Écrit par src/run-aptos.ts : le scénario « ${sc.name.replace(/[\r\n]/g, " ")} » rejoué sur l'interpréteur Aptos.\n#[test_only]\nmodule pivot_host::scenario {\n    use pivot_host::pivot_trace as t;\n\n${parts.join("\n\n")}\n\n    #[test]\n    fun replay() {\n${parts.map((_, i) => `        part_${i}();`).join("\n")}\n    }\n}\n`;

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-aptos-"));
  const keep = opts.keep || !!process.env.PIVOT_APTOS_KEEP;
  let output = "";
  let seconds = 0;
  try {
    fs.mkdirSync(path.join(dir, "sources"));
    fs.writeFileSync(path.join(dir, "Move.toml"), `[package]\nname = "PivotScenario"\nversion = "0.0.1"\n\n[dependencies]\nPivotHost = { local = ${JSON.stringify(HOST_DIR)} }\n`);
    fs.writeFileSync(path.join(dir, "sources", "scenario.move"), source);
    const r = await aptosMoveTest(dir, ["--filter", "scenario"]);
    output = r.output;
    seconds = r.seconds;
    if (!r.ok || !/\[ PASS\s+\] .*::scenario::replay/.test(output)) throw new Error(`interpréteur Aptos : le test Move du scénario n'a pas abouti${keep ? ` (paquet : ${dir})` : ""}\n${output.split("\n").filter((l) => !l.startsWith("[debug]")).slice(-40).join("\n")}`);
  } finally {
    if (!keep) fs.rmSync(dir, { recursive: true, force: true });
  }

  // ── relecture de ce que le test a écrit
  const facts = [...output.matchAll(/^\[debug\] "([^"]*)"$/gm)].map((x) => x[1].split("|"));
  const of = (kind: string, step?: number) => facts.filter((f) => f[0] === kind && (step === undefined || Number(f[1]) === step));
  const deployed = of("D").map((f) => [Number(f[1]), hex64(BigInt(f[2].replace(/^@/, "")))] as const);
  for (const [id, address] of deployed) if (address !== aptosProgramAddress(id)) throw new Error(`interpréteur Aptos : adresse du programme ${id} inattendue (${address})`);
  if (deployed.length !== (peer ? 2 : 1)) throw new Error("interpréteur Aptos : dépôt du programme non constaté");
  const texts = new Map<string, string>();
  for (const f of of("T")) texts.set(hex64(BigInt(f[1])), Buffer.from(f[2].replace(/^0x/, ""), "hex").toString("utf8"));

  const unword = (word: bigint, t: Type): unknown => {
    const h = hex64(word);
    // adresse sans nom tenant sur 20 octets (constante du programme) : même écriture que la machine de référence
    if (t.k === "address") return names.has(h) || word >> 160n !== 0n ? h : `0x${word.toString(16).padStart(40, "0")}`;
    if (t.k === "string" && isTextHandle(h) && !texts.has(h)) throw new Error(`interpréteur Aptos : texte long ${h} jamais rangé`);
    return decodeWord(m, t, h, texts);
  };
  const rebuild = (words: { path: string; value: unknown }[]): unknown => {
    if (words.length === 1 && words[0].path === "") return words[0].value;
    const o: Record<string, unknown> = {};
    for (const x of words) {
      const parts = x.path.split(".");
      let cur = o;
      for (const part of parts.slice(0, -1)) cur = (cur[part] ??= {}) as Record<string, unknown>;
      cur[parts[parts.length - 1]] = x.value;
    }
    return o;
  };

  const trace: StepTrace[] = [];
  for (const [i, s] of sc.steps.entries()) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read)!;
      const lay = p.program.state[s.read];
      const read = new Map(of("R", i).map((f) => [Number(f[2]), BigInt(f[3])]));
      const peek = (offset: number) => {
        const x = read.get(offset);
        if (x === undefined) throw new Error(`interpréteur Aptos : lecture de ${s.read} absente de la sortie`);
        return x;
      };
      if (st.layout === "records" && peek(0) === 0n) t.read = null;
      else t.read = p.tr.norm(rebuild(lay.words.map((x) => ({ path: x.path, value: unword(peek(x.offset), x.type) }))), st.value);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      const c = of("C", i)[0];
      if (!c) throw new Error(`interpréteur Aptos : appel « ${t.step} » absent de la sortie`);
      t.ok = c[2] === "true";
      if (!t.ok) t.error = w.errorName(Number(c[3]));
      else {
        if (ep.returns) t.returned = p.tr.norm(unword(BigInt(c[4]), ep.returns), ep.returns);
        t.events = [];
        // comme la machine de référence : seulement les événements du programme appelé, pas ceux d'un programme qu'il appelle
        for (const e of of("E", i).filter((f) => Number(f[2]) === p.id)) {
          const ev = p.program.events[hex64(BigInt(e[3]))];
          const words = e[4] ? e[4].split(",").map((x) => BigInt(x)) : [];
          if (!ev) t.events.push({ name: `?${hex64(BigInt(e[3]))}`, args: [] });
          else t.events.push({ name: ev.name, args: ev.types.map((ty, n) => p.tr.norm(unword(words[n], ty), ty) as J) });
        }
      }
    }
    // solvabilité : le coffre détient exactement ce que l'hôte doit aux programmes, plus les commissions perçues
    for (const v of of("V", i)) if (v[3] !== v[4]) throw new Error(`interpréteur Aptos : après « ${t.step} » le coffre détient ${v[3]} (actif ${v[2]}) mais l'hôte doit ${v[4]}`);
    const rows = of("B", i);
    if (rows.length !== 1 + tokens.length) throw new Error(`interpréteur Aptos : soldes après « ${t.step} » absents de la sortie`);
    for (const row of rows) {
      const values = row[3].split(",");
      const asset = Number(row[2]) === 0 ? "native" : tokens[Number(row[2]) - 1];
      t.balances[asset] = Object.fromEntries([...accounts, "@contract"].map((a, n) => [a, values[n]]));
    }
    trace.push(t);
  }
  const fees = of("F")[0];
  if (!fees) throw new Error("interpréteur Aptos : commissions absentes de la sortie");
  return { trace, program: p.program, feesAccrued: BigInt(fees[1]), sizes: w.sizes, seconds, source };
}

// ───────────────────────────── transactions simulées (mesure du gaz)
// `aptos move sim` tient une chaîne Aptos locale dans un dossier (aucun nœud, aucun réseau) : on y
// publie le module, puis chaque appel du scénario est une VRAIE transaction passée par la machine
// d'Aptos avec son barème de gaz. C'est lent (un lancement de l'outil par transaction) : on s'en
// sert pour mesurer le gaz et pour vérifier que l'entrée `call` interrompt bien avec le sélecteur,
// pas pour comparer les soldes (chaque compte paie son gaz). Jetons et cosignataires : non joués ici.

/**
 * Clé de test jetable d'un nom, et son adresse Aptos (sha3-256(clé publique ‖ 0x00)). Dérivée du
 * nom à chaque fois, jamais écrite sur disque ; elle ne sert qu'à signer dans la simulation locale.
 */
export function aptosSimKey(name: string): { privateKey: string; address: string } {
  const seed = createHash("sha256").update(`pivot-scenario:${name}`).digest();
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const pub = createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
  return { privateKey: `0x${seed.toString("hex")}`, address: `0x${createHash("sha3-256").update(Buffer.concat([pub, Buffer.from([0])])).digest("hex")}` };
}

async function cli(args: string[]): Promise<{ ok: boolean; result?: unknown; output: string }> {
  const tools = aptosTools();
  if (!fs.existsSync(tools.bin)) throw new Error(`Aptos CLI introuvable : ${tools.bin} (PIVOT_APTOS_BIN)`);
  fs.mkdirSync(tools.home, { recursive: true });
  return new Promise((resolve, reject) => {
    execFile(tools.bin, args, { env: { ...process.env, HOME: tools.home, APTOS_DISABLE_TELEMETRY: "true", NO_COLOR: "1" }, maxBuffer: 1 << 28, timeout: 1_800_000 }, (err, stdout, stderr) => {
      if (err && (err as NodeJS.ErrnoException).code === "ENOENT") return reject(err);
      const output = `${stdout}\n${stderr}`.replace(/\x1b\[[0-9;]*m/g, "");
      let result: unknown;
      const start = stdout.search(/^\{/m);
      if (start >= 0) {
        try {
          result = (JSON.parse(stdout.slice(start)) as { Result?: unknown }).Result;
        } catch {
          /* pas de résultat lisible */
        }
      }
      resolve({ ok: !err && result !== undefined, result, output });
    });
  });
}

export interface AptosSimCall {
  /** rang de l'étape dans le scénario */
  step: number;
  ok: boolean;
  /** nom de l'erreur (sélecteur relu dans le code d'interruption), ou l'état rendu par la machine */
  error?: string;
  /** unités de gaz de la transaction (exécution, lectures et écritures, frais de stockage) */
  gas: number;
  status: string;
}

export interface AptosSim {
  calls: AptosSimCall[];
  /** publication du module : gaz, et taille du paquet annoncée par l'outil (octets) */
  publish: { gas: number; packageBytes: number };
  /** dépôt du programme : gaz, taille (octets) */
  deploy: { gas: number; bytes: number };
  /** prix de l'unité de gaz retenu par l'outil (octas) */
  gasUnitPrice: number;
  /** APT que l'hôte attribue au programme à la fin, et commissions perçues */
  native: bigint;
  feesAccrued: bigint;
  /** barème de la genèse locale de l'outil : paramètres `txn.*` (limites et prix) */
  schedule: Record<string, string>;
  program: Program;
}

/** Barème de gaz de la genèse locale de l'outil (ressource 0x1::gas_schedule::GasScheduleV2) : toutes les entrées. */
export async function aptosGasSchedule(session?: string): Promise<{ featureVersion: number; entries: Record<string, string> }> {
  const dir = session ? undefined : fs.mkdtempSync(path.join(os.tmpdir(), "pivot-aptos-gas-"));
  try {
    const s = session ?? path.join(dir!, "session");
    if (!session) {
      const init = await cli(["move", "sim", "init", "--path", s]);
      if (!init.ok) throw new Error(`aptos move sim init : ${init.output.slice(-2000)}`);
    }
    const r = await cli(["move", "sim", "view-resource", "--session", s, "--account", "0x1", "--resource", "0x1::gas_schedule::GasScheduleV2"]);
    const v = r.result as { feature_version?: string | number; entries?: { key: string; val: string }[] } | undefined;
    if (!r.ok || !v?.entries) throw new Error(`barème de gaz illisible : ${r.output.slice(-2000)}`);
    return { featureVersion: Number(v.feature_version), entries: Object.fromEntries(v.entries.map((e) => [e.key, e.val])) };
  } finally {
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Rejoue les appels d'un scénario comme des transactions de la chaîne locale simulée.
 * `gasMoney` : APT donné à chaque compte en plus de son solde, pour payer le gaz (défaut 100 APT) —
 * un compte que le scénario veut à sec ne l'est donc pas ici. `maxGas` : plafond de gaz demandé pour
 * chaque appel (défaut : le maximum du barème).
 */
export async function simulateOnAptos(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour; gasMoney?: bigint; maxGas?: number; keep?: boolean } = {}): Promise<AptosSim> {
  if (Object.keys(sc.tokens ?? {}).length) throw new Error("simulation Aptos : les jetons ne sont pas joués (seulement par le test Move)");
  const host = aptosSimKey("pivot-host");
  const w = await plan(m, sc, opts, { host: host.address, account: (n) => aptosSimKey(n).address });
  if (w.actions.some((a) => a.op === "call" && a.cosigners.length)) throw new Error("simulation Aptos : les cosignataires ne sont pas joués (l'outil n'écrit pas de transaction multi-agents)");
  const gasMoney = opts.gasMoney ?? 10_000_000_000n;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-aptos-sim-"));
  const session = path.join(dir, "session");
  const keep = opts.keep || !!process.env.PIVOT_APTOS_KEEP;
  const must = async (what: string, args: string[]) => {
    const r = await cli(args);
    if (!r.ok) throw new Error(`simulation Aptos : ${what} a échoué${keep ? ` (dossier : ${dir})` : ""}\n${r.output.slice(-3000)}`);
    return r;
  };
  type Tx = { gas_used: number; gas_unit_price: number; success: boolean; vm_status: string };
  const signed = (who: { privateKey: string; address: string }) => ["--session", session, "--private-key", who.privateKey, "--sender-account", who.address, "--assume-yes"];
  try {
    await must("la création de la session", ["move", "sim", "init", "--path", session]);
    const schedule = Object.fromEntries(Object.entries((await aptosGasSchedule(session)).entries).filter(([k]) => k.startsWith("txn.")));
    const maxGas = String(opts.maxGas ?? Number(schedule["txn.maximum_number_of_gas_units"]));
    await must("le financement de l'hôte", ["move", "sim", "fund", "--session", session, "--account", host.address, "--amount", gasMoney.toString()]);
    const pub = await must("la publication du module", ["move", "publish", ...signed(host), "--package-dir", HOST_DIR, "--output-dir", path.join(dir, "build"), "--named-addresses", `pivot_host=${host.address}`, "--skip-fetch-latest-git-deps"]);
    const published = pub.result as Tx;
    if (!published.success) throw new Error(`simulation Aptos : publication refusée (${published.vm_status})`);
    const run = async (who: { privateKey: string; address: string }, fn: string, args: string[]) => (await must(`l'appel de ${fn}`, ["move", "run", ...signed(who), "--max-gas", maxGas, "--function-id", `${host.address}::pivot_host::${fn}`, ...(args.length ? ["--args", ...args] : [])])).result as Tx;
    if (opts.fee) {
      const r = await run(host, "set_fee", [`u64:${u64(opts.fee, "la commission")}`]);
      if (!r.success) throw new Error(`simulation Aptos : commission refusée (${r.vm_status})`);
    }
    for (const a of w.accounts) await must(`le financement de ${a}`, ["move", "sim", "fund", "--session", session, "--account", w.address(a), "--amount", (u64(BigInt(sc.accounts[a.slice(1)]), `le solde de ${a}`) + gasMoney).toString()]);
    await must("l'heure de départ", ["move", "sim", "new-block", "--session", session, "--timestamp-usecs", "1000000"]);
    const calls: AptosSimCall[] = [];
    let deploy = { gas: 0, bytes: 0 };
    for (const a of w.actions) {
      if (a.op === "deploy") {
        const r = await run(host, "deploy", [`hex:${a.code}`]);
        if (!r.success) throw new Error(`simulation Aptos : programme refusé (${r.vm_status})`);
        deploy = { gas: r.gas_used, bytes: (a.code.length - 2) / 2 };
      } else if (a.op === "at") {
        await must("l'heure du bloc", ["move", "sim", "new-block", "--session", session, "--timestamp-usecs", `${a.seconds}000000`]);
      } else if (a.op === "call") {
        const r = await run(aptosSimKey(a.from), "call", [`u64:${a.id}`, `u64:${a.entry}`, `u64:${a.attached}`, `hex:0x${a.args}`]);
        if (a.step >= SILENT) continue;
        // « Move abort in 0x…::pivot_host: 0x23369fa6 », ou « … : E_NOT_PAYABLE(0x1574f9f3): … » quand le code est une constante du module
        const abort = /Move abort in 0x[0-9a-f]+::pivot_host: (?:\w+\()?0x([0-9a-f]+)/.exec(r.vm_status);
        calls.push({ step: a.step, ok: r.success, ...(r.success ? {} : { error: abort ? w.errorName(Number.parseInt(abort[1], 16)) : r.vm_status }), gas: r.gas_used, status: r.vm_status });
      }
    }
    const view = async (fn: string, args: string[]) => BigInt(((await must(`la lecture de ${fn}`, ["move", "view", "--session", session, "--function-id", `${host.address}::pivot_host::${fn}`, ...(args.length ? ["--args", ...args] : [])])).result as string[])[0]);
    const packageBytes = Number(/package size (\d+) bytes/.exec(pub.output)?.[1] ?? 0);
    return { calls, publish: { gas: published.gas_used, packageBytes }, deploy, gasUnitPrice: published.gas_unit_price, native: await view("native_balance", [`u64:${w.p.id}`]), feesAccrued: await view("fees_accrued", []), schedule, program: w.p.program };
  } finally {
    if (!keep) fs.rmSync(dir, { recursive: true, force: true });
  }
}
