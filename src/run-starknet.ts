// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur StarkNet (starknet-host/, Cairo) : le MÊME programme pivot que celui donné aux
// autres interpréteurs, exécuté par un contrat Cairo dans la machine de test de Cairo
// (`scarb cairo-test`, livrée avec Scarb : aucun nœud, aucun réseau). Ce fichier traduit un
// scénario en une suite de commandes, la fait rejouer par `starknet-host/src/replay.cairo`, puis
// remet ce qu'il lit sous la forme commune pour le comparer à la machine de référence.
//
// Pourquoi `scarb cairo-test` et pas `snforge` : snforge 0.65 exige le binaire
// `universal-sierra-compiler`, absent de cette machine. La machine de test de Cairo suffit :
// déploiement, appelant et heure choisis, événements, échec d'un appel rattrapé avec retour de
// l'état en arrière, gaz Sierra consommé par appel (`core::testing::get_available_gas`).
//
// Ce qui diffère sur StarkNet, et comment c'est joué ici :
// - un appel ne transporte pas de valeur : le montant joint est un paramètre, que l'hôte prélève
//   chez l'appelant sur un jeton ERC-20 (ici un jeton d'essai à la place de STRK). Chaque compte
//   du scénario a autorisé l'hôte une fois pour toutes ; sur un réseau il le ferait dans la même
//   transaction que l'appel ;
// - les soldes natifs des comptes sont leurs soldes de ce jeton : la machine de test ne fait pas
//   payer le gaz, ils se comparent donc à l'unité près. Le solde du « contrat » est ce que l'hôte
//   doit au programme ; à chaque étape on vérifie que l'hôte détient bien tout ce qu'il doit ;
// - plusieurs signataires : chaque cosignataire approuve d'abord l'empreinte de l'appel
//   (`approve_call`) ;
// - le scénario tient en une transaction de test ; il faut donc relancer `scarb cairo-test` par
//   scénario (quelques secondes de compilation à chaque fois).
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { keccak256, toUtf8Bytes } from "ethers";
import { compileProgram, decodeWord, deriveKey, encodeWord, errorSelector, isLongText, listOf, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";
import { NATIVE } from "./vm.ts";

const DIR = new URL("../starknet-host/", import.meta.url).pathname;

/** Erreurs de l'hôte : relues dans la source du contrat (nom → sélecteur). */
export function hostErrorSelectors(): Map<string, string> {
  const src = fs.readFileSync(path.join(DIR, "src/host.cairo"), "utf8");
  const out = new Map<string, string>();
  for (const [, sel, name] of src.matchAll(/pub const \w+: u32 = 0x([0-9a-f]{8}); \/\/ (\w+)/g)) out.set(name, sel);
  return out;
}

/** Plafond de gaz d'un test (la machine de test n'en a pas d'autre) : très au-delà d'une transaction réelle. */
const TEST_GAS = 1_000_000_000_000_000n;

const MASK_251 = (1n << 251n) - 1n;
const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
/** Adresse d'essai d'un compte nommé (« @alice ») : 250 bits tirés de son nom (une adresse StarkNet a jusqu'à 251 bits). */
export const accountWord = (name: string) => BigInt(keccak256(toUtf8Bytes(`pivot-starknet:${name}`))) & ((1n << 250n) - 1n);
const SHORT_PIVOT_PROGRAM = BigInt(`0x${Buffer.from("pivot-program").toString("hex")}`);
const PANIC_MARK = BigInt(`0x${Buffer.from("PIVOT").toString("hex")}`);

/** Adresse d'un programme : même calcul que `address_of_program` du contrat. */
export function starknetProgramAddress(host: bigint, id: number): bigint {
  return BigInt(keccak256(`0x${[SHORT_PIVOT_PROGRAM, host, BigInt(id)].map((x) => x.toString(16).padStart(64, "0")).join("")}`)) & MASK_251;
}

/** Octets → mots de 31 octets (poids fort d'abord, le dernier complété de zéros à droite). */
function words31(b: Uint8Array): bigint[] {
  const out: bigint[] = [];
  for (let i = 0; i < b.length; i += 31) out.push(BigInt(`0x${Buffer.from(b.subarray(i, i + 31)).toString("hex").padEnd(62, "0")}`));
  return out;
}

/** Sérialisation Cairo d'un `ByteArray` : nombre de mots pleins, mots de 31 octets, reste, longueur du reste. */
function byteArray(b: Uint8Array): bigint[] {
  const full = Math.floor(b.length / 31);
  const out: bigint[] = [BigInt(full)];
  for (let i = 0; i < full; i++) out.push(BigInt(`0x${Buffer.from(b.subarray(i * 31, i * 31 + 31)).toString("hex")}`));
  const rest = b.subarray(full * 31);
  out.push(rest.length ? BigInt(`0x${Buffer.from(rest).toString("hex")}`) : 0n, BigInt(rest.length));
  return out;
}

function bytesOfByteArray(f: bigint[]): Buffer {
  const full = Number(f[0]);
  const parts = f.slice(1, 1 + full).map((w) => Buffer.from(w.toString(16).padStart(62, "0"), "hex"));
  const n = Number(f[2 + full]);
  if (n) parts.push(Buffer.from(f[1 + full].toString(16).padStart(n * 2, "0"), "hex"));
  return Buffer.concat(parts);
}

const u256 = (v: bigint): bigint[] => [v & ((1n << 128n) - 1n), v >> 128n];

/** Un appel, tel que le contrat le reçoit. */
export interface StarknetCall {
  caller: bigint;
  program: number;
  entry: number;
  attached: bigint;
  /** un mot par paramètre ; pour une liste : (début << 16) | longueur dans `lists` */
  args: bigint[];
  lists?: bigint[];
  /** textes de plus de 31 octets : rang du paramètre, octets */
  texts?: { index: number; bytes: Uint8Array }[];
  cosigners?: bigint[];
}

function callSpec(c: StarknetCall): bigint[] {
  return [
    c.caller,
    BigInt(c.program),
    BigInt(c.entry),
    ...u256(c.attached),
    BigInt(c.args.length),
    ...c.args.flatMap(u256),
    BigInt(c.lists?.length ?? 0),
    ...(c.lists ?? []).flatMap(u256),
    BigInt(c.texts?.length ?? 0),
    ...(c.texts ?? []).flatMap((t) => [BigInt(t.index), ...byteArray(t.bytes)]),
    BigInt(c.cosigners?.length ?? 0),
    ...(c.cosigners ?? []),
  ];
}

/** Ce que le contrat a répondu à une commande (une ligne « PV|… », et les événements et textes qui la suivent). */
export interface Reply {
  kind: string;
  fields: string[];
  events: { keys: bigint[]; data: bigint[] }[];
  texts: Map<string, string>;
}

/** Résultat d'un appel, décodé. */
export interface StarknetOutcome {
  ok: boolean;
  result: bigint;
  /** données de la panique (échec) */
  panic: bigint[];
  /** sélecteur de l'erreur pivot (8 chiffres hexadécimaux), si la panique en porte un */
  selector?: string;
  /** gaz Sierra consommé par l'appel, mesuré par la machine de test */
  gas: bigint;
  events: { program: number; topic: bigint; words: bigint[] }[];
  texts: Map<string, string>;
}

const list = (s: string) => (s === "" ? [] : s.split(",").map((x) => BigInt(x)));

export function outcomeOf(r: Reply): StarknetOutcome {
  if (r.kind !== "C") throw new Error(`réponse ${r.kind} : un appel était attendu`);
  const ok = r.fields[0] === "ok";
  const panic = ok ? [] : list(r.fields[1]);
  const at = panic.indexOf(PANIC_MARK);
  const events = r.events
    .filter((e) => e.keys.length === 3)
    .map((e) => ({ program: Number(e.keys[2]), topic: e.keys[0] | (e.keys[1] << 128n), words: e.data.flatMap((x, i) => (i % 2 ? [e.data[i - 1] | (x << 128n)] : [])) }));
  return { ok, result: ok ? BigInt(r.fields[1]) : 0n, panic, ...(at >= 0 && at + 1 < panic.length ? { selector: panic[at + 1].toString(16).padStart(8, "0") } : {}), gas: BigInt(r.fields[2]), events, texts: r.texts };
}

/** Texte lisible d'une panique sans sélecteur pivot (chaînes courtes de Cairo). */
function panicText(panic: bigint[]): string {
  return panic.map((f) => {
    const h = f.toString(16);
    const s = Buffer.from(h.length % 2 ? `0${h}` : h, "hex").toString("latin1");
    return /^[\x20-\x7e]+$/.test(s) ? s : `0x${h}`;
  }).join(" / ");
}

// ───────────────────────────── banc : un paquet Scarb de travail, hors du dépôt

const scarbBin = () => process.env.PIVOT_SCARB ?? (fs.existsSync(path.join(os.homedir(), ".cache/pivot-tools/scarb/bin/scarb")) ? path.join(os.homedir(), ".cache/pivot-tools/scarb/bin/scarb") : "scarb");

let bench: string | undefined;
/** Copie les sources du contrat dans un dossier de travail (un par processus) où écrire le scénario à rejouer. */
function workDir(): string {
  if (bench) return bench;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-starknet-"));
  fs.mkdirSync(path.join(dir, "src"));
  fs.copyFileSync(path.join(DIR, "Scarb.toml"), path.join(dir, "Scarb.toml"));
  for (const f of fs.readdirSync(path.join(DIR, "src"))) if (f.endsWith(".cairo") && f !== "lib.cairo") fs.copyFileSync(path.join(DIR, "src", f), path.join(dir, "src", f));
  // le même paquet, sans ses propres tests, avec le scénario en plus
  const lib = fs.readFileSync(path.join(DIR, "src/lib.cairo"), "utf8").split("\n#[cfg(test)]\nmod tests {")[0];
  fs.writeFileSync(path.join(dir, "src/lib.cairo"), `${lib}\n#[cfg(test)]\nmod scenario;\n`);
  process.on("exit", () => fs.rmSync(dir, { recursive: true, force: true }));
  return (bench = dir);
}

export interface StarknetRunStats {
  /** durée de `scarb cairo-test` (compilation comprise), en millisecondes */
  ms: number;
  /** gaz Sierra total du test, tel que l'estime la machine de test */
  testGas?: bigint;
}

/** Fait rejouer une suite de commandes par le contrat ; rend une réponse par commande. */
export function replay(stream: bigint[], stats?: StarknetRunStats): Reply[] {
  const dir = workDir();
  const items = [...stream, 0n].map((x) => `0x${x.toString(16)}`);
  const lines: string[] = [];
  for (let i = 0; i < items.length; i += 8) lines.push(`        ${items.slice(i, i + 8).join(", ")},`);
  fs.writeFileSync(path.join(dir, "src/scenario.cairo"), `// Écrit par src/run-starknet.ts : le scénario à rejouer.\n#[test]\n#[available_gas(${TEST_GAS})]\nfn replay() {\n    crate::replay::run(\n        array![\n${lines.join("\n")}\n        ]\n            .span(),\n    );\n}\n`);
  const scarb = scarbBin();
  // cache de Scarb : à côté des outils locaux s'ils sont là, sinon celui de Scarb par défaut
  const tools = path.join(os.homedir(), ".cache/pivot-tools");
  const local = process.env.SCARB_CACHE ?? (fs.existsSync(tools) ? path.join(tools, "scarb-cache") : undefined);
  const env = { ...process.env, PATH: `${path.dirname(scarb)}${path.delimiter}${process.env.PATH ?? ""}`, ...(local ? { SCARB_CACHE: local } : {}) };
  const t0 = Date.now();
  const r = spawnSync(scarb, ["cairo-test", "-f", "scenario::replay"], { cwd: dir, env, encoding: "utf8", maxBuffer: 1 << 28 });
  if (stats) stats.ms = Date.now() - t0;
  if (r.error) throw new Error(`scarb introuvable (${scarb}) : ${r.error.message} — PIVOT_SCARB pour le désigner`);
  const out = r.stdout.split("\n");
  const replies: Reply[] = [];
  for (const l of out) {
    if (!l.startsWith("PV|")) continue;
    const [, kind, ...fields] = l.split("|");
    const last = replies[replies.length - 1];
    if (kind === "E") last.events.push({ keys: list(fields[0]), data: list(fields[1]) });
    else if (kind === "T") last.texts.set(hex64(BigInt(fields[0])), bytesOfByteArray(list(fields[1])).toString("utf8"));
    else replies.push({ kind, fields, events: [], texts: new Map() });
  }
  if (r.status !== 0 || replies.pop()?.kind !== "Z") throw new Error(`interpréteur StarkNet : le rejeu a échoué (scarb cairo-test, code ${r.status}) :\n${(r.stdout + r.stderr).split("\n").filter((l) => !l.startsWith("PV|") && !/^(warn|help):/.test(l)).join("\n").slice(-3000)}`);
  const gas = /gas usage est\.: (\d+)/.exec(r.stdout);
  if (stats && gas) stats.testGas = BigInt(gas[1]);
  return replies;
}

/** Commandes du rejeu (voir starknet-host/src/replay.cairo). */
export const CMD = {
  host: (fee: bigint, owner: bigint) => [1n, ...u256(fee), owner],
  token: (salt: number) => [2n, BigInt(salt)],
  fund: (token: bigint, account: bigint, amount: bigint) => [3n, token, account, ...u256(amount)],
  program: (code: Uint8Array) => [4n, BigInt(code.length), BigInt(Math.ceil(code.length / 31)), ...words31(code)],
  /** `approve` : les cosignataires donnent d'abord leur accord (sinon ils sont censés l'avoir déjà donné) */
  call: (time: number, c: StarknetCall, approve = true) => [5n, BigInt(time), approve ? 1n : 0n, ...callSpec(c)],
  peek: (id: number, state: number, keyed: boolean, key: bigint, offset: number) => [6n, BigInt(id), BigInt(state), keyed ? 1n : 0n, ...u256(key), BigInt(offset)],
  balance: (token: bigint, account: bigint) => [7n, token, account],
  nativeOf: (id: number) => [8n, BigInt(id)],
  tokenOf: (id: number, token: bigint) => [9n, BigInt(id), token],
  fees: () => [10n],
  approve: (who: bigint, c: StarknetCall) => [11n, who, ...callSpec(c)],
  withdrawFees: (who: bigint, to: bigint) => [12n, who, to],
  allow: (token: bigint, account: bigint, amount: bigint) => [13n, token, account, ...u256(amount)],
};

/** Exploitant de l'hôte dans les rejeux. */
export const OWNER = accountWord("#exploitant");

export interface StarknetWorld {
  host: bigint;
  native: bigint;
  /** adresses des jetons d'essai, par sel (1, 2, …) */
  tokens: bigint[];
}

let world: StarknetWorld | undefined;
/**
 * Adresses de l'hôte et des jetons d'essai. Elles ne dépendent que du code des contrats, mais il
 * faut les connaître avant d'écrire le scénario (arguments, clés dérivées) : un premier rejeu,
 * une fois par processus, ne fait que les déployer et les lire.
 */
export function starknetWorld(tokens = 4): StarknetWorld {
  if (world && world.tokens.length >= tokens) return world;
  const n = Math.max(tokens, 4);
  const r = replay([...CMD.host(0n, OWNER), ...Array.from({ length: n }, (_, i) => CMD.token(i + 1)).flat()]);
  return (world = { host: BigInt(r[0].fields[0]), native: BigInt(r[0].fields[1]), tokens: r.slice(1).map((x) => BigInt(x.fields[0])) });
}

// ───────────────────────────── scénario

export interface StarknetRun {
  trace: StepTrace[];
  program: Program;
  /** commissions perçues par l'hôte à la fin du scénario (unités du jeton natif) */
  feesAccrued: bigint;
  /** gaz Sierra de chaque appel du scénario, mesuré par la machine de test de Cairo */
  cost: number[];
  calls: StarknetOutcome[];
  /** dépôt du programme : gaz, octets, cases de stockage (mots de 31 octets, plus la longueur) */
  deploy: { gas: bigint; bytes: number; words: number };
  /** nombre d'éléments du corps passés à chaque appel (taille des données d'appel) */
  calldata: number[];
  stats: StarknetRunStats;
  world: StarknetWorld;
}

export async function runOnStarknetHost(m: PivotModule, sc: Scenario, opts: { fee?: bigint; neighbour?: Neighbour } = {}): Promise<StarknetRun> {
  const tokenNames = Object.keys(sc.tokens ?? {});
  const w = starknetWorld(tokenNames.length);
  const addresses = new Map<string, string>([["@0", hex64(0n)]]);
  const names = new Map<string, string>([[hex64(0n), "@0"]]);
  const register = (name: string, word: bigint) => {
    addresses.set(name, hex64(word));
    names.set(hex64(word), name);
  };
  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  for (const a of accounts) register(a, accountWord(a));
  tokenNames.forEach((t, i) => register(`$${t}`, w.tokens[i]));
  const at = (name: string) => BigInt(addresses.get(name)!);
  // le voisin est déposé d'abord : il a l'identifiant 1, le programme principal le suivant
  const peerId = opts.neighbour ? 1 : 0;
  const mainId = peerId + 1;
  if (opts.neighbour?.name) register(`@${opts.neighbour.name}`, starknetProgramAddress(w.host, peerId));
  register("@contract", starknetProgramAddress(w.host, mainId));

  const prepare = (mod: PivotModule, links: Record<string, string[]> = {}) => {
    const program = compileProgram(mod, { links });
    const word = (v: unknown, t: Type): string => {
      // adresse : déjà un mot (compte nommé), ou constante de 20 octets du programme
      if (t.k === "address") return `0x${String(v).slice(2).toLowerCase().padStart(64, "0")}`;
      if (t.k === "named") {
        const d = mod.types.find((x) => x.name === t.name);
        if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
      }
      return encodeWord(mod, t, v);
    };
    const chain: Chain = {
      label: (a) => names.get(a.toLowerCase()),
      address: (n) => {
        const a = addresses.get(n);
        if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
        return a;
      },
      // même calcul que l'instruction KEY du contrat : keccak-256 des mots mis bout à bout
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        return deriveKey(mod, k, args.map((v, i) => word(v, def.params[i].type)));
      },
    };
    return { mod, word, tr: new Translator(mod, chain), program };
  };
  const peer = opts.neighbour ? prepare(opts.neighbour.m) : undefined;
  const p = prepare(m, linksOf(opts.neighbour));
  const bytes = (program: Program) => Buffer.from(program.code.slice(2), "hex");

  const callOf = async (q: ReturnType<typeof prepare>, id: number, s: Extract<Step, { call: string }>): Promise<StarknetCall> => {
    const entry = q.program.entries.find((e) => e.name === s.call);
    const ep = q.mod.entrypoints.find((e) => e.name === s.call);
    if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    const args: bigint[] = [];
    const lists: bigint[] = [];
    const texts: { index: number; bytes: Uint8Array }[] = [];
    if (!entry.blocked)
      for (const [i, prm] of ep.params.entries()) {
        const v = await q.tr.resolve((s.args ?? {})[prm.name], prm.type);
        const of = listOf(q.mod, prm.type);
        if (of) {
          // une liste : ses éléments suivent, l'argument dit où (début << 16 | longueur)
          const items = (v as unknown[]).map((x) => BigInt(q.word(x, of)));
          args.push((BigInt(lists.length) << 16n) | BigInt(items.length));
          lists.push(...items);
        } else if (isLongText(prm.type, v)) {
          // un texte long accompagne les arguments ; l'interpréteur met son mot à la place
          texts.push({ index: i, bytes: Buffer.from(String(v), "utf8") });
          args.push(0n);
        } else args.push(BigInt(q.word(v, prm.type)));
      }
    const cosigners = [...new Set((s.signers ?? []).filter((x) => x !== s.from))].map((x) => at(`@${x}`));
    return { caller: at(`@${s.from}`), program: id, entry: entry.index, attached: BigInt(s.value ?? 0), args, lists, texts, cosigners };
  };

  // ── la suite de commandes : mise en place, voisin, puis chaque étape suivie des soldes
  const stream: bigint[] = [...CMD.host(opts.fee ?? 0n, OWNER)];
  tokenNames.forEach((_, i) => stream.push(...CMD.token(i + 1)));
  // chaque compte reçoit son solde de départ et autorise l'hôte, pour le natif et pour chaque jeton
  for (const a of accounts) stream.push(...CMD.fund(w.native, at(a), BigInt(sc.accounts[a.slice(1)])));
  for (const t of tokenNames) for (const a of accounts) stream.push(...CMD.fund(at(`$${t}`), at(a), BigInt(sc.tokens![t][a.slice(1)] ?? 0)));
  if (peer) stream.push(...CMD.program(bytes(peer.program)));
  stream.push(...CMD.program(bytes(p.program)));
  const setup = 1 + tokenNames.length + accounts.length * (1 + tokenNames.length) + (peer ? 1 : 0);
  let time = 1;
  let quiet = 0;
  for (const s of opts.neighbour?.steps ?? []) {
    if (!("call" in s)) continue;
    stream.push(...CMD.call(s.at ?? time, await callOf(peer!, peerId, s)));
    quiet++;
  }
  /** soldes relus après chaque étape, dans l'ordre des réponses */
  const probes: bigint[] = [];
  for (const a of accounts) probes.push(...CMD.balance(w.native, at(a)));
  probes.push(...CMD.nativeOf(mainId));
  for (const t of tokenNames) {
    for (const a of accounts) probes.push(...CMD.balance(at(`$${t}`), at(a)));
    probes.push(...CMD.tokenOf(mainId, at(`$${t}`)));
  }
  // solvabilité : ce que l'hôte détient, ce qu'il doit au voisin, les commissions
  probes.push(...CMD.balance(w.native, w.host), ...CMD.nativeOf(peerId), ...CMD.fees());
  for (const t of tokenNames) probes.push(...CMD.balance(at(`$${t}`), w.host), ...CMD.tokenOf(peerId, at(`$${t}`)));

  type Plan = { kind: "call"; step: Extract<Step, { call: string }>; call: StarknetCall } | { kind: "read"; step: Extract<Step, { read: string }>; words: number; absentCheck: boolean };
  const plan: Plan[] = [];
  const calldata: number[] = [];
  for (const s of sc.steps) {
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const lay = p.program.state[s.read];
      if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key = s.key !== undefined && kt ? BigInt(p.word(await p.tr.resolve(s.key, kt), kt)) : 0n;
      const keyed = st.layout !== "value";
      // un enregistrement : sa case de présence d'abord
      if (st.layout === "records") stream.push(...CMD.peek(mainId, lay.index, keyed, key, 0));
      for (const x of lay.words) stream.push(...CMD.peek(mainId, lay.index, keyed, key, x.offset));
      plan.push({ kind: "read", step: s, words: lay.words.length, absentCheck: st.layout === "records" });
    } else {
      if (s.at !== undefined) time = s.at;
      const call = await callOf(p, mainId, s);
      const cmd = CMD.call(time, call);
      calldata.push(cmd.length - 3);
      stream.push(...cmd);
      plan.push({ kind: "call", step: s, call });
    }
    stream.push(...probes);
  }

  const stats: StarknetRunStats = { ms: 0 };
  const replies = replay(stream, stats);
  if (BigInt(replies[0].fields[0]) !== w.host || BigInt(replies[0].fields[1]) !== w.native) throw new Error("interpréteur StarkNet : l'adresse de l'hôte a changé entre deux rejeux");
  const deployed = replies[setup];
  if (Number(deployed.fields[0]) !== mainId || BigInt(deployed.fields[1]) !== at("@contract")) throw new Error(`interpréteur StarkNet : le programme a l'adresse ${deployed.fields[1]}, le pilote attendait ${at("@contract")}`);

  // sélecteurs → noms d'erreurs : ceux de l'hôte (relus dans sa source et vérifiés), puis ceux des programmes
  const codes = new Map<string, string>();
  for (const [name, sel] of hostErrorSelectors()) {
    if (sel !== errorSelector(name)) throw new Error(`starknet-host/src/host.cairo : le sélecteur de ${name} devrait être ${errorSelector(name)}`);
    codes.set(sel, name);
  }
  for (const [sel, name] of Object.entries({ ...(peer?.program.errors ?? {}), ...p.program.errors })) codes.set(sel, name);

  const texts = new Map<string, string>();
  const unword = (x: bigint, t: Type): unknown => {
    const h = hex64(x);
    // adresse sans nom tenant sur 20 octets (constante du programme) : même écriture que la machine de référence
    if (t.k === "address") return names.has(h) || x >> 160n !== 0n ? h : `0x${x.toString(16).padStart(40, "0")}`;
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

  let i = setup + 1 + quiet;
  const next = (kind: string): Reply => {
    const r = replies[i++];
    if (r?.kind !== kind) throw new Error(`interpréteur StarkNet : réponse ${r?.kind ?? "absente"} là où ${kind} était attendue`);
    for (const [k, v] of r.texts) texts.set(k, v);
    return r;
  };
  const amount = () => BigInt(next("B").fields[0]);
  const trace: StepTrace[] = [];
  const calls: StarknetOutcome[] = [];
  let feesAccrued = 0n;
  for (const step of plan) {
    const t: StepTrace = { step: describeStep(step.step), balances: {} };
    if (step.kind === "read") {
      const st = m.state.find((x) => x.name === step.step.read)!;
      const lay = p.program.state[step.step.read];
      const present = step.absentCheck ? BigInt(next("K").fields[0]) !== 0n : true;
      const raw = lay.words.map(() => BigInt(next("K").fields[0]));
      t.read = present ? p.tr.norm(rebuild(lay.words.map((x, n) => ({ path: x.path, value: unword(raw[n], x.type) }))), st.value) : null;
    } else {
      const ep = m.entrypoints.find((e) => e.name === step.step.call)!;
      const x = outcomeOf(next("C"));
      calls.push(x);
      t.ok = x.ok;
      if (!x.ok) t.error = x.selector ? (codes.get(x.selector) ?? `Revert(0x${x.selector})`) : `Revert(${panicText(x.panic)})`;
      else {
        if (ep.returns) t.returned = p.tr.norm(unword(x.result, ep.returns), ep.returns);
        t.events = [];
        // comme la machine de référence : seulement les événements du programme appelé, pas ceux d'un programme qu'il appelle
        for (const e of x.events.filter((y) => y.program === mainId)) {
          const ev = p.program.events[hex64(e.topic)];
          if (!ev) t.events.push({ name: `?${hex64(e.topic)}`, args: [] });
          else t.events.push({ name: ev.name, args: ev.types.map((ty, n): J => p.tr.norm(unword(e.words[n], ty), ty)) });
        }
      }
    }
    const balances: StepTrace["balances"] = { [NATIVE]: {} };
    for (const a of accounts) balances[NATIVE][a] = amount().toString();
    const mine = amount();
    balances[NATIVE]["@contract"] = mine.toString();
    const heldByMain = new Map<string, bigint>();
    for (const tk of tokenNames) {
      balances[`$${tk}`] = {};
      for (const a of accounts) balances[`$${tk}`][a] = amount().toString();
      heldByMain.set(tk, amount());
      balances[`$${tk}`]["@contract"] = heldByMain.get(tk)!.toString();
    }
    // solvabilité : l'hôte détient exactement ce qu'il doit aux programmes, plus les commissions perçues
    const [held, owedPeer, fees] = [amount(), amount(), amount()];
    feesAccrued = fees;
    if (held !== mine + owedPeer + fees) throw new Error(`interpréteur StarkNet : après « ${t.step} » l'hôte détient ${held} en natif mais doit ${mine + owedPeer + fees}`);
    for (const tk of tokenNames) {
      const [h, o] = [amount(), amount()];
      if (h !== heldByMain.get(tk)! + o) throw new Error(`interpréteur StarkNet : après « ${t.step} » l'hôte détient ${h} $${tk} mais doit ${heldByMain.get(tk)! + o}`);
    }
    t.balances = balances;
    trace.push(t);
  }
  const code = bytes(p.program);
  return { trace, program: p.program, feesAccrued, cost: calls.map((c) => Number(c.gas)), calls, deploy: { gas: BigInt(deployed.fields[2]), bytes: code.length, words: Math.ceil(code.length / 31) + 1 }, calldata, stats, world: w };
}
