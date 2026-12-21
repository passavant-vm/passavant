// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Tezos (tezos-host/pivot_host.mligo, CameLIGO compilé en Michelson) : le MÊME programme
// pivot que celui donné aux autres interpréteurs, exécuté par un contrat Michelson dans une chaîne
// Tezos LOCALE tenue par `octez-client --mode mockup` (aucun nœud, aucun réseau : le client applique
// lui-même chaque opération avec le code du protocole, son barème de gaz et ses limites).
//
// Comment un scénario est joué :
// - une chaîne neuve par scénario, dans ~/.cache/pivot-tools/tezos/mockups/<aléa>/ (effacée à la fin) ;
//   un compte « op » y origine le jeton d'essai FA2 (tezos-host/test_fa2.mligo) et l'interpréteur ;
// - chaque compte du scénario a une clé jetable dérivée de son nom. Sur Tezos un compte vide ne peut
//   rien envoyer, et toute opération paie des frais et le loyer de ce qu'elle écrit : chaque compte reçoit
//   donc, EN PLUS de son solde de scénario, une réserve (FLOAT) qui ne sert qu'à cela. Le solde rapporté
//   est : solde réel − réserve + frais et loyers déjà payés (relus dans le reçu de chaque opération).
//   Conséquence : c'est le banc, non la chaîne, qui refuse un montant joint supérieur au solde de
//   scénario (`InsufficientBalance`) — la réserve le couvrirait ;
// - chaque appel est une vraie opération (`transfer … --entrypoint call`), signée par le compte ; un
//   échec (FAILWITH avec le sélecteur) annule tout. Réussite, mot renvoyé (événement `%ret`), événements
//   (`%pivot`) et gaz sont relus dans le reçu ;
// - cosignataires : chacun envoie d'abord son accord (`cosign`), une opération par cosignataire ;
// - l'heure : la chaîne locale ne fabrique pas de blocs, l'heure d'un appel est celle du bloc de tête
//   plus une seconde ; le banc règle l'heure du bloc de tête dans le fichier de la chaîne locale ;
// - soldes et état : relus directement dans le fichier de la chaîne locale (mockup/context.json), où
//   sont les soldes en tez et le contenu des tables (big_map) ; aucune lecture ne passe par le contrat ;
// - à chaque étape on vérifie que le contrat détient exactement ce qu'il doit : en tez, la somme des
//   comptes des programmes plus les commissions ; pour chaque jeton, la somme de ce qu'il doit aux programmes.
//
// Outils : LIGO (`PIVOT_TEZOS_LIGO`) et octez-client (`PIVOT_TEZOS_CLIENT`), par défaut sous
// ~/.cache/pivot-tools/tezos/. Ils sont lancés avec leur propre dossier personnel (`PIVOT_TEZOS_HOME`,
// défaut ~/.cache/pivot-tools/tezos/home), jamais celui de l'utilisateur ; LIGO sans télémétrie.
import { execFile } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { blake2b } from "@noble/hashes/blake2b";
import { decodeBase58, encodeBase58 } from "ethers";
import { compileProgram, decodeWord, deriveKey, encodeWord, errorSelector, isLongText, isTextHandle, listBlob, listOf, textBlob, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";

const HOST_DIR = fileURLToPath(new URL("../tezos-host/", import.meta.url));
const BUILD_DIR = path.join(HOST_DIR, "build");

/** Protocole de la chaîne locale (celui que porte octez-client 26.0). */
export const TEZOS_PROTOCOL = process.env.PIVOT_TEZOS_PROTOCOL ?? "PtUSHuai";
/** Réserve donnée à chaque compte pour ses frais et loyers, en mutez (1 000 tez). */
const FLOAT = 1_000_000_000n;
/** Plafonds demandés pour chaque appel : ceux du protocole (gaz et octets de stockage par opération). */
export const TEZOS_GAS_LIMIT = 1_040_000;
export const TEZOS_STORAGE_LIMIT = 60_000;

const HOST_ERRORS = ["NotPorted", "NotPayable", "RecordMissing", "ArithmeticOverflow", "DivisionByZero", "IncorrectNativeAmount", "MissingAuthorization", "InsufficientBalance", "NativeTransferFailed", "BadProgram", "UnknownProgram", "UnknownEntry", "BadArguments", "FeeRequired", "FeeTooHigh", "NotOwner", "UnknownAddress", "CallTooDeep", "TextTooLong", "IndexOutOfBounds", "BadSignature"];
/** Erreurs standard d'un jeton FA2 (TZIP-12), que la machine de référence nomme autrement. */
const FA2_ERRORS: Record<string, string> = { FA2_INSUFFICIENT_BALANCE: "InsufficientBalance", FA2_NOT_OPERATOR: "MissingAuthorization" };

export interface TezosTools {
  ligo: string;
  client: string;
  home: string;
  mockups: string;
}

/** Où sont les outils, et le dossier personnel qu'on leur donne (jamais celui de l'utilisateur). */
export function tezosTools(): TezosTools {
  const base = path.join(os.homedir(), ".cache", "pivot-tools", "tezos");
  return {
    ligo: process.env.PIVOT_TEZOS_LIGO ?? path.join(base, "dl-ligo", "ligo"),
    client: process.env.PIVOT_TEZOS_CLIENT ?? path.join(base, "dl-octez", "octez-client"),
    home: process.env.PIVOT_TEZOS_HOME ?? path.join(base, "home"),
    mockups: path.join(base, "mockups"),
  };
}

function run(bin: string, args: string[], timeout = 1_800_000): Promise<{ ok: boolean; out: string }> {
  const tools = tezosTools();
  if (!fs.existsSync(bin)) throw new Error(`outil Tezos introuvable : ${bin} (PIVOT_TEZOS_LIGO, PIVOT_TEZOS_CLIENT)`);
  fs.mkdirSync(tools.home, { recursive: true });
  return new Promise((resolve, reject) => {
    // dossier de travail : le dossier personnel des outils (ni le dépôt, ni le dossier d'un binaire téléchargé)
    execFile(bin, args, { cwd: tools.home, env: { ...process.env, HOME: tools.home, LIGO_SKIP_ANALYTICS: "true", NO_COLOR: "1", TEZOS_CLIENT_UNSAFE_DISABLE_DISCLAIMER: "Y" }, maxBuffer: 1 << 28, timeout }, (err, stdout, stderr) => {
      if (err && (err as NodeJS.ErrnoException).code === "ENOENT") return reject(err);
      resolve({ ok: !err, out: `${stdout}\n${stderr}` });
    });
  });
}

// ───────────────────────────── compilation des contrats

export type HostVariant = "host" | "unpartitioned";
export type TokenVariant = "fa2" | "fa2-noview";

const built = new Map<string, Promise<string>>();

/**
 * Compile un contrat LIGO en Michelson (une fois par processus, et seulement si la source a changé).
 * Variantes d'ESSAI, obtenues par une retouche de la source dans tezos-host/build/ :
 * - `unpartitioned` : l'interpréteur SANS cloisonnement (la clé d'un mot d'état est l'emplacement seul),
 *   pour montrer que l'essai du programme hostile détecte bien la faute ;
 * - `fa2-noview` : le jeton d'essai sans sa vue `get_balance`.
 */
export function buildTezos(which: HostVariant | TokenVariant): Promise<string> {
  let p = built.get(which);
  if (!p) {
    p = (async () => {
      const source = path.join(HOST_DIR, which === "host" || which === "unpartitioned" ? "pivot_host.mligo" : "test_fa2.mligo");
      fs.mkdirSync(BUILD_DIR, { recursive: true });
      let input = source;
      if (which === "unpartitioned" || which === "fa2-noview") {
        const text = fs.readFileSync(source, "utf8");
        const [from, to] = which === "unpartitioned" ? ["let cell (id, slot : nat * nat) : nat * nat = (id, slot)", "let cell (id, slot : nat * nat) : nat * nat = (0n * id, slot)"] : ["[@view] let get_balance", "let get_balance"];
        if (!text.includes(from)) throw new Error(`variante ${which} : la ligne à retoucher est introuvable dans ${source}`);
        input = path.join(BUILD_DIR, `${which}.mligo`);
        fs.writeFileSync(input, text.replace(from, to));
      }
      const out = path.join(BUILD_DIR, `${which}.tz`);
      if (fs.existsSync(out) && fs.statSync(out).mtimeMs > fs.statSync(source).mtimeMs && fs.statSync(out).size > 0) return out;
      const tmp = `${out}.${process.pid}.tmp`;
      const r = await run(tezosTools().ligo, ["compile", "contract", input, "--skip-analytics", "--no-color", "--no-warn", "-o", tmp]);
      if (!r.ok || !fs.existsSync(tmp)) throw new Error(`LIGO n'a pas compilé ${input} :\n${r.out.slice(-3000)}`);
      fs.renameSync(tmp, out);
      return out;
    })();
    built.set(which, p);
  }
  return p;
}

// ───────────────────────────── clés, adresses, Micheline

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest();
const b58check = (prefix: string, payload: Uint8Array) => {
  const x = Buffer.concat([Buffer.from(prefix, "hex"), payload]);
  return encodeBase58(Buffer.concat([x, sha256(sha256(x)).subarray(0, 4)]));
};
const hex64 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;

/**
 * Clé de test jetable d'un nom (ed25519), dérivée du nom à chaque fois. Elle n'est écrite que dans le
 * portefeuille de la chaîne locale, sous ~/.cache/pivot-tools/tezos/mockups/, effacé à la fin.
 */
function testKey(name: string): { secret: string; publicKey: string; address: string; binary: string } {
  const seed = sha256(Buffer.from(`pivot-scenario:${name}`));
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const pub = createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
  const hash = Buffer.from(blake2b(pub, { dkLen: 20 }));
  return { secret: b58check("0d0f3a07", seed), publicKey: b58check("0d0f25d9", pub), address: b58check("06a19f", hash), binary: `0000${hash.toString("hex")}` };
}

/** Adresse KT1… → ses 22 octets (hex). */
function contractBinary(kt1: string): string {
  const raw = decodeBase58(kt1).toString(16).padStart(54, "0");
  if (!raw.startsWith("025a79")) throw new Error(`adresse de contrat inattendue : ${kt1}`);
  return `01${raw.slice(6, 46)}00`;
}

/** Mot de la machine d'une adresse Tezos : ses 22 octets, cadrés à droite. */
const addressWord = (binary: string) => `0x${binary.padStart(64, "0")}`;
/** Adresse du programme `id` : 0xFF en tête de 22 octets, puis son numéro (comme `program_base` dans pivot_host.mligo). */
export const tezosProgramAddress = (id: number) => hex64((0xffn << 168n) + BigInt(id));
/** Mot d'un jeton FA2 : `token_id` au-dessus des 22 octets de l'adresse du contrat. */
export const tezosTokenWord = (binary: string, tokenId: number) => hex64((BigInt(tokenId) << 176n) + BigInt(`0x${binary}`));

/** Emplacement d'un état : SHA-256 de (programme sur 4 octets, état, « indexé », clé sur 32 octets) — `slot_of` dans pivot_host.mligo. */
export function tezosSlot(id: number, state: number, keyed: boolean, key: string): bigint {
  const b = Buffer.alloc(38);
  b.writeUInt32BE(id, 0);
  b[4] = state;
  b[5] = keyed ? 1 : 0;
  Buffer.from(key.slice(2).padStart(64, "0"), "hex").copy(b, 6);
  return BigInt(`0x${sha256(b).toString("hex")}`);
}

/** Ce qu'un cosignataire approuve (`cosign_digest` dans pivot_host.mligo). */
export function tezosCosignDigest(id: number, entry: number, callerWord: string, attached: bigint, args: string, blob: string): string {
  return sha256(Buffer.from(Buffer.from("PivotCosign").toString("hex") + hex64(BigInt(id)).slice(2) + hex64(BigInt(entry)).slice(2) + callerWord.slice(2) + hex64(attached).slice(2) + args + blob, "hex")).toString("hex");
}

// Micheline binaire : ce qu'il faut pour calculer la clé d'une entrée de table et lire sa valeur.
function zint(n: bigint): string {
  let v = n < 0n ? -n : n;
  let b = Number(v & 0x3fn) | (n < 0n ? 0x40 : 0);
  v >>= 6n;
  const out: number[] = [];
  while (v > 0n) {
    out.push(b | 0x80);
    b = Number(v & 0x7fn);
    v >>= 7n;
  }
  out.push(b);
  return Buffer.from(out).toString("hex");
}
const mInt = (n: bigint) => `00${zint(n)}`;
const mBytes = (h: string) => `0a${(h.length / 2).toString(16).padStart(8, "0")}${h}`;
const mPair = (a: string, b: string) => `0707${a}${b}`;
/** Clé d'une entrée de table dans le contexte : BLAKE2b-256 de la clé empaquetée (PACK). */
const keyHash = (micheline: string) => Buffer.from(blake2b(Buffer.from(`05${micheline}`, "hex"), { dkLen: 32 })).toString("hex");

/** Feuilles (entiers, octets, textes) d'une valeur Micheline binaire, dans l'ordre. */
function leaves(b: Buffer): (bigint | string)[] {
  const out: (bigint | string)[] = [];
  let p = 0;
  const u32 = () => {
    const n = b.readUInt32BE(p);
    p += 4;
    return n;
  };
  const node = (): void => {
    const tag = b[p++];
    if (tag === 0x00) {
      let byte = b[p++];
      const neg = (byte & 0x40) !== 0;
      let v = BigInt(byte & 0x3f);
      let shift = 6n;
      while (byte & 0x80) {
        byte = b[p++];
        v |= BigInt(byte & 0x7f) << shift;
        shift += 7n;
      }
      out.push(neg ? -v : v);
    } else if (tag === 0x01 || tag === 0x0a) {
      const n = u32();
      out.push(tag === 0x01 ? b.subarray(p, p + n).toString("utf8") : `0x${b.subarray(p, p + n).toString("hex")}`);
      p += n;
    } else if (tag === 0x02) {
      const end = u32() + p;
      while (p < end) node();
    } else if (tag >= 0x03 && tag <= 0x08) {
      p += 1;
      for (let i = 0; i < (tag - 3) >> 1; i++) node();
      if ((tag - 3) & 1) p += u32();
    } else if (tag === 0x09) {
      p += 1;
      const end = u32() + p;
      while (p < end) node();
      p += u32();
    } else throw new Error(`Micheline : étiquette ${tag} inattendue`);
  };
  node();
  return out;
}

/** Entier naturel « zarith » (soldes en mutez dans le contexte). */
function znat(h: string): bigint {
  const b = Buffer.from(h, "hex");
  let v = 0n;
  let shift = 0n;
  for (const byte of b) {
    v |= BigInt(byte & 0x7f) << shift;
    shift += 7n;
    if (!(byte & 0x80)) break;
  }
  return v;
}

const tez = (mutez: bigint) => `${mutez / 1_000_000n}.${(mutez % 1_000_000n).toString().padStart(6, "0")}`;
const mutezOf = (text: string) => {
  const [a, b = ""] = text.split(".");
  return BigInt(a) * 1_000_000n + BigInt(b.padEnd(6, "0").slice(0, 6));
};

// ───────────────────────────── la chaîne locale

type Tree = [string, Tree | string][];

/** Reçu d'une opération, relu dans la sortie d'octez-client. */
interface Receipt {
  ok: boolean;
  /** FAILWITH : la valeur (un entier : sélecteur ; un texte : erreur d'un autre contrat) */
  failed?: string;
  /** gaz consommé, opérations internes comprises */
  gas: number;
  /** mutez payés par l'émetteur en frais et en loyer de stockage */
  cost: bigint;
  /** octets de stockage payés */
  paidBytes: number;
  events: { tag: string; payload: string }[];
  /** contrat originé */
  originated?: string;
  out: string;
}

function receipt(ok: boolean, out: string): Receipt {
  // en cas d'échec la sortie reproduit le script : seul ce qui suit l'importe
  const failAt = out.lastIndexOf("script reached FAILWITH instruction");
  const failed = failAt >= 0 ? /with\s+("[^"]*"|\d+)/.exec(out.slice(failAt))?.[1] : undefined;
  const success = ok && failed === undefined && !/Fatal error|^Error:/m.test(out) && /successfully applied|successfully injected/.test(out);
  // le reçu de l'opération appliquée suit la dernière ligne « Operation hash is »
  const body = out.slice(Math.max(0, out.lastIndexOf("Operation hash is")));
  let cost = 0n;
  for (const x of body.matchAll(/^\s*(?:storage fees|payload fees\(the block proposer\)) \.+ \+ꜩ([0-9.]+)\s*$/gm)) cost += mutezOf(x[1]);
  let gas = 0;
  for (const x of body.matchAll(/Consumed gas: ([0-9.]+)/g)) gas += Number(x[1]);
  let paidBytes = 0;
  for (const x of body.matchAll(/Paid storage size diff: (\d+) bytes/g)) paidBytes += Number(x[1]);
  const events: Receipt["events"] = [];
  for (const x of body.matchAll(/Internal Event:[\s\S]*?Tag: (\w+)\s+Payload: ([\s\S]*?)\s+This event was successfully applied/g)) events.push({ tag: x[1], payload: x[2].replace(/\s+/g, " ") });
  const originated = /New contract (KT1\w+) originated/.exec(out)?.[1];
  return { ok: success, ...(failed !== undefined ? { failed } : {}), gas, cost: success ? cost : 0n, paidBytes: success ? paidBytes : 0, events, ...(originated ? { originated } : {}), out };
}

class Mockup {
  readonly dir: string;
  readonly base: string;
  private tools = tezosTools();
  /** mutez payés par chaque compte en frais et loyers */
  readonly costs = new Map<string, bigint>();
  private tree?: Tree;

  constructor() {
    fs.mkdirSync(this.tools.mockups, { recursive: true, mode: 0o700 });
    this.dir = fs.mkdtempSync(path.join(this.tools.mockups, "run-"));
    this.base = path.join(this.dir, "base");
  }

  async create(accounts: string[]): Promise<void> {
    // un seul compte de départ, « op » : il a de quoi tenir le rôle de boulanger (le protocole en exige un) et financer les autres
    const boot = path.join(this.dir, "boot.json");
    fs.writeFileSync(boot, JSON.stringify([{ name: "op", sk_uri: `unencrypted:${testKey("op").secret}`, amount: "3800000000000" }]), { mode: 0o600 });
    const r = await run(this.tools.client, ["--protocol", TEZOS_PROTOCOL, "--base-dir", this.base, "--mode", "mockup", "create", "mockup", "--bootstrap-accounts", boot]);
    fs.rmSync(boot, { force: true });
    if (!r.ok || !fs.existsSync(this.context)) throw new Error(`octez-client n'a pas créé la chaîne locale (${TEZOS_PROTOCOL})`);
    // le portefeuille : les clés des comptes du scénario, écrites directement
    const add = (file: string, entries: unknown[]) => {
      const f = path.join(this.base, file);
      fs.writeFileSync(f, JSON.stringify([...(JSON.parse(fs.readFileSync(f, "utf8")) as unknown[]), ...entries]), { mode: 0o600 });
    };
    const keys = accounts.map((a) => ({ name: a, k: testKey(a) }));
    add("secret_keys", keys.map(({ name, k }) => ({ name, value: `unencrypted:${k.secret}` })));
    add("public_keys", keys.map(({ name, k }) => ({ name, value: { locator: `unencrypted:${k.publicKey}`, key: k.publicKey } })));
    add("public_key_hashs", keys.map(({ name, k }) => ({ name, value: k.address })));
  }

  private get context(): string {
    return path.join(this.base, "mockup", "context.json");
  }

  destroy(): void {
    fs.rmSync(this.dir, { recursive: true, force: true });
  }

  async client(args: string[]): Promise<{ ok: boolean; out: string }> {
    this.tree = undefined;
    return run(this.tools.client, ["--base-dir", this.base, "--mode", "mockup", ...args]);
  }

  /** Une opération signée par `from` ; son coût (frais, loyer) est noté. `flags` : la façon de dire « sans frais de boulanger ». */
  async operation(from: string, args: string[], flags: string[] = ["--fee", "0"]): Promise<Receipt> {
    const r = await this.client([...args, ...flags, "--force-low-fee", "--burn-cap", "1000"]);
    const x = receipt(r.ok, r.out);
    this.costs.set(from, (this.costs.get(from) ?? 0n) + x.cost);
    return x;
  }

  call(from: string, to: string, mutez: bigint, entrypoint: string, arg: string): Promise<Receipt> {
    // aux plafonds du protocole ; -q : ne pas reproduire le script du contrat quand l'appel échoue
    return this.operation(from, ["transfer", tez(mutez), "from", from, "to", to, "--entrypoint", entrypoint, "--arg", arg, "--gas-limit", String(TEZOS_GAS_LIMIT), "--storage-limit", String(TEZOS_STORAGE_LIMIT), "-q"]);
  }

  async originate(alias: string, script: string, init: string): Promise<{ address: string; receipt: Receipt }> {
    const r = await this.operation("op", ["originate", "contract", alias, "transferring", "0", "from", "op", "running", script, "--init", init, "--force"]);
    if (!r.ok || !r.originated) throw new Error(`origination de ${alias} refusée :\n${r.out.replace(/^[\s\S]*?(?=Fatal error|Error:)/, "").slice(-2000)}`);
    return { address: r.originated, receipt: r };
  }

  /** Heure du prochain appel, en secondes : le bloc de tête est daté une seconde avant. */
  setTime(seconds: number): void {
    const c = JSON.parse(fs.readFileSync(this.context, "utf8")) as { context: { shell_header: { timestamp: string } } };
    const t = new Date((seconds - 1) * 1000).toISOString().replace(/\.\d+Z$/, "Z");
    if (c.context.shell_header.timestamp === t) return;
    c.context.shell_header.timestamp = t;
    fs.writeFileSync(this.context, JSON.stringify(c));
    this.tree = undefined;
  }

  private lookup(pathParts: string[]): Tree | string | undefined {
    this.tree ??= (JSON.parse(fs.readFileSync(this.context, "utf8")) as { context: { context: Tree } }).context.context;
    let cur: Tree | string = this.tree;
    for (const part of pathParts) {
      if (typeof cur === "string") return undefined;
      const hit: [string, Tree | string] | undefined = cur.find((x) => x[0] === part);
      if (!hit) return undefined;
      cur = hit[1];
    }
    return cur;
  }

  /** Solde réel en mutez d'une adresse (22 octets, hex). */
  balance(binary: string): bigint {
    const v = this.lookup(["data", "contracts", "index", binary, "balance"]);
    return typeof v === "string" ? znat(v) : 0n;
  }

  /** Feuilles du stockage d'un contrat (dont les numéros de ses tables). */
  storage(binary: string): (bigint | string)[] {
    const v = this.lookup(["data", "contracts", "index", binary, "data", "storage"]);
    if (typeof v !== "string") throw new Error(`stockage du contrat ${binary} introuvable dans la chaîne locale`);
    return leaves(Buffer.from(v, "hex").subarray(4));
  }

  /** Valeur d'une entrée de table (clé en Micheline binaire) : sa première feuille, ou undefined. */
  bigMap(id: bigint, key: string): bigint | string | undefined {
    const v = this.lookup(["data", "big_maps", "index", id.toString(), "contents", keyHash(key), "data"]);
    return typeof v === "string" ? leaves(Buffer.from(v, "hex"))[0] : undefined;
  }
}

// ───────────────────────────── le scénario

/** Mesures propres à Tezos d'un scénario. */
export interface TezosStats {
  protocol: string;
  /** taille du programme déposé (octets), gaz et octets de stockage payés pour le déposer */
  program: { bytes: number; gas: number; paidBytes: number };
  /** origination de l'interpréteur : gaz, octets de stockage payés, mutez de loyer */
  origination: { gas: number; paidBytes: number; burn: string };
  /** par appel réussi de la trace : gaz, octets de stockage payés, octets d'arguments */
  calls: { step: string; gas: number; paidBytes: number; argBytes: number }[];
  gasMax: number;
  argBytesMax: number;
}

export interface TezosRun {
  trace: StepTrace[];
  program: Program;
  /** commissions perçues par l'hôte à la fin du scénario (mutez) */
  feesAccrued: bigint;
  /** gaz de chaque appel de la trace (réussi ou non : 0 si l'opération n'a pas été appliquée) */
  cost: number[];
  stats: TezosStats;
}

export interface TezosOptions {
  fee?: bigint;
  neighbour?: Neighbour;
  /** ESSAIS : variante de l'interpréteur (voir buildTezos) */
  host?: HostVariant;
  /** ESSAIS : variante du jeton */
  token?: TokenVariant;
  /** ESSAIS : rangs des étapes dont les cosignataires sont cités SANS avoir envoyé leur accord */
  unapproved?: number[];
  /** garder la chaîne locale après le scénario (son dossier est écrit sur la sortie d'erreur) */
  keep?: boolean;
}

export async function runOnTezosHost(m: PivotModule, sc: Scenario, opts: TezosOptions = {}): Promise<TezosRun> {
  const [hostScript, tokenScript] = await Promise.all([buildTezos(opts.host ?? "host"), Object.keys(sc.tokens ?? {}).length ? buildTezos(opts.token ?? "fa2") : Promise.resolve("")]);
  const accounts = Object.keys(sc.accounts);
  const tokens = Object.keys(sc.tokens ?? {});
  const keep = opts.keep || !!process.env.PIVOT_TEZOS_KEEP;
  const chain = new Mockup();
  try {
    await chain.create(accounts);
    const op = testKey("op");
    const must = (what: string, r: Receipt) => {
      if (!r.ok) throw new Error(`interpréteur Tezos : ${what} a échoué${keep ? ` (chaîne locale : ${chain.dir})` : ""}\n${r.out.replace(/^[\s\S]*?(?=Storage limit exceeded|Gas limit exceeded|At line|Fatal error|Error:)/, "").slice(-2000)}`);
      return r;
    };

    // comptes : la réserve, plus le solde du scénario ; puis chacun révèle sa clé (première opération d'un compte Tezos)
    if (accounts.length) {
      const fund = accounts.map((a) => ({ destination: testKey(a).address, amount: tez(FLOAT + BigInt(sc.accounts[a])) }));
      must("le financement des comptes", await chain.operation("op", ["multiple", "transfers", "from", "op", "using", JSON.stringify(fund)], ["--default-fee", "0"]));
    }
    for (const a of accounts) must(`la révélation de la clé de ${a}`, await chain.operation(a, ["reveal", "key", "for", a]));

    // l'interpréteur, et le jeton d'essai (un contrat FA2, un `token_id` par jeton du scénario)
    const host = await chain.originate("host", hostScript, `Pair "${op.address}" 0 0 0 {} {} {} {} {} {}`);
    const hostBin = contractBinary(host.address);
    const [, , , , , storeMap, nativeMap, tokenMap, textMap] = chain.storage(hostBin) as bigint[];
    let fa2Bin = "";
    let ledgerMap = 0n;
    if (tokens.length) {
      const fa2 = await chain.originate("fa2", tokenScript, `Pair "${op.address}" {} {}`);
      fa2Bin = contractBinary(fa2.address);
      ledgerMap = chain.storage(fa2Bin)[1] as bigint;
      const mint = tokens.flatMap((t, id) => Object.entries(sc.tokens![t]).map(([a, amount]) => `Pair "${testKey(a).address}" ${id} ${BigInt(amount)}`));
      if (mint.length) must("la création des jetons", await chain.call("op", "fa2", 0n, "mint", `{ ${mint.join(" ; ")} }`));
      // chaque compte autorise l'interpréteur à déplacer ses jetons (comme un `approve` sur l'EVM)
      for (const a of accounts) must(`l'autorisation de ${a}`, await chain.call(a, "fa2", 0n, "update_operators", `{ ${tokens.map((_, id) => `Left (Pair "${testKey(a).address}" "${host.address}" ${id})`).join(" ; ")} }`));
    }
    if (opts.fee) must("le réglage de la commission", await chain.call("op", "host", 0n, "set_fee", String(opts.fee)));
    const fee = opts.fee ?? 0n;

    // noms ↔ mots de la machine
    const addresses = new Map<string, string>([["@0", hex64(0n)]]);
    const names = new Map<string, string>([[hex64(0n), "@0"]]);
    const register = (name: string, word: string) => {
      addresses.set(name, word);
      names.set(word, name);
    };
    for (const a of accounts) register(`@${a}`, addressWord(testKey(a).binary));
    tokens.forEach((t, id) => register(`$${t}`, tezosTokenWord(fa2Bin, id)));

    const prepare = (mod: PivotModule, id: number, links: Record<string, string[]> = {}) => {
      const program = compileProgram(mod, { links });
      const word = (v: unknown, t: Type): string => {
        // adresse : déjà un mot (compte, jeton ou programme nommé), ou constante de 20 octets du programme
        if (t.k === "address") return `0x${String(v).slice(2).toLowerCase().padStart(64, "0")}`;
        if (t.k === "named") {
          const d = mod.types.find((x) => x.name === t.name);
          if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
        }
        return encodeWord(mod, t, v);
      };
      const ch: Chain = {
        label: (a) => names.get(a.toLowerCase()),
        address: (n) => {
          const a = addresses.get(n);
          if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
          return a;
        },
        // même calcul que l'instruction KEY du contrat : Keccak-256 des mots mis bout à bout
        key: (k, args) => {
          const def = mod.keyFns.find((x) => x.name === k)!;
          return deriveKey(mod, k, args.map((v, i) => word(v, def.params[i].type)));
        },
      };
      return { mod, id, word, tr: new Translator(mod, ch), program };
    };
    // le voisin est déposé d'abord : numéro 1, le programme joué a le suivant
    const peer = opts.neighbour ? prepare(opts.neighbour.m, 1) : undefined;
    if (peer && opts.neighbour!.name) register(`@${opts.neighbour!.name}`, tezosProgramAddress(1));
    const p = prepare(m, peer ? 2 : 1, linksOf(opts.neighbour));
    register("@contract", tezosProgramAddress(p.id));

    let deployed: Receipt | undefined;
    for (const q of peer ? [peer, p] : [p]) {
      deployed = must(`le dépôt du programme ${q.id}`, await chain.call("op", "host", 0n, "deploy", q.program.code));
      const ev = deployed.events.find((e) => e.tag === "deployed");
      if (!ev || !new RegExp(`^\\(?Pair ${q.id} `).test(ev.payload)) throw new Error(`interpréteur Tezos : numéro du programme déposé inattendu (${ev?.payload})`);
    }

    // codes d'erreur → noms
    const codes = new Map<string, string>();
    const addCode = (selector: string, name: string) => {
      const c = BigInt(`0x${selector}`).toString();
      if (codes.has(c) && codes.get(c) !== name) throw new Error(`les erreurs ${codes.get(c)} et ${name} ont le même sélecteur (${selector})`);
      codes.set(c, name);
    };
    for (const e of HOST_ERRORS) addCode(errorSelector(e), e);
    for (const [sel, name] of Object.entries({ ...(peer?.program.errors ?? {}), ...p.program.errors })) addCode(sel, name);
    const errorName = (r: Receipt): string => {
      if (r.failed !== undefined) return r.failed.startsWith('"') ? (FA2_ERRORS[r.failed.slice(1, -1)] ?? `Revert(${r.failed})`) : (codes.get(r.failed) ?? `Revert(0x${BigInt(r.failed).toString(16).padStart(8, "0")})`);
      if (/Gas limit exceeded|gas_exhausted|out of gas|Gas quota exceeded/i.test(r.out)) return "OutOfGas";
      if (/storage limit|Storage quota exceeded|storage_exhausted/i.test(r.out)) return "OutOfStorage";
      if (/Balance of contract \S+ too low|balance_too_low/i.test(r.out)) return "InsufficientBalance";
      return `Revert(${(/(?:Fatal error|Error):\s*([\s\S]{0,300})/.exec(r.out)?.[1] ?? r.out.slice(-300)).replace(/\s+/g, " ").trim()})`;
    };

    // soldes de scénario
    const nativeOf = (a: string) => chain.balance(testKey(a).binary) - FLOAT + (chain.costs.get(a) ?? 0n);
    const word256 = (v: bigint | string | undefined) => (typeof v === "bigint" ? v : 0n);
    const owedNative = (id: number) => word256(chain.bigMap(nativeMap, mInt(BigInt(id))));
    const owedToken = (id: number, token: string) => word256(chain.bigMap(tokenMap, mPair(mInt(BigInt(id)), mInt(BigInt(token)))));
    const ledger = (binary: string, tokenId: number) => word256(chain.bigMap(ledgerMap, mPair(mBytes(binary), mInt(BigInt(tokenId)))));
    const programs = peer ? [1, 2] : [1];
    const feesAccrued = () => chain.storage(hostBin)[2] as bigint;
    const balances = (step: string): StepTrace["balances"] => {
      // solvabilité : le contrat détient exactement ce qu'il doit aux programmes, plus les commissions perçues
      const owed = programs.reduce((s, id) => s + owedNative(id), 0n) + feesAccrued();
      if (chain.balance(hostBin) !== owed) throw new Error(`interpréteur Tezos : après « ${step} » le contrat détient ${chain.balance(hostBin)} mutez mais doit ${owed}`);
      const out: StepTrace["balances"] = { native: Object.fromEntries([...accounts.map((a) => [`@${a}`, nativeOf(a).toString()]), ["@contract", owedNative(p.id).toString()]]) };
      tokens.forEach((t, id) => {
        const word = addresses.get(`$${t}`)!;
        const due = programs.reduce((s, pid) => s + owedToken(pid, word), 0n);
        if (ledger(hostBin, id) !== due) throw new Error(`interpréteur Tezos : après « ${step} » le contrat détient ${ledger(hostBin, id)} ${t} mais doit ${due}`);
        out[`$${t}`] = Object.fromEntries([...accounts.map((a) => [`@${a}`, ledger(testKey(a).binary, id).toString()]), ["@contract", owedToken(p.id, word).toString()]]);
      });
      return out;
    };

    const stats: TezosStats = {
      protocol: TEZOS_PROTOCOL,
      program: { bytes: (p.program.code.length - 2) / 2, gas: deployed!.gas, paidBytes: deployed!.paidBytes },
      origination: { gas: host.receipt.gas, paidBytes: host.receipt.paidBytes, burn: tez(host.receipt.cost) },
      calls: [],
      gasMax: 0,
      argBytesMax: 0,
    };

    /** Joue un appel ; `undefined` si le banc le refuse lui-même (montant joint au-dessus du solde de scénario). */
    const call = async (q: ReturnType<typeof prepare>, s: Extract<Step, { call: string }>, approve = true): Promise<{ r?: Receipt; argBytes: number }> => {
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
      let blob = textBlob(long) + listBlob(lists);
      const value = BigInt(s.value ?? 0);
      if (s.at !== undefined) chain.setTime(s.at);
      // sur la chaîne, la réserve couvrirait un montant que le compte du scénario n'a pas : le banc refuse
      if (value + fee > nativeOf(s.from)) return { argBytes: (args.length + blob.length) / 2 };
      const cosigners = [...new Set((s.signers ?? []).filter((x) => x !== s.from))];
      if (cosigners.length) {
        // chaque cosignataire approuve d'abord cet appel précis, par sa propre opération
        const digest = tezosCosignDigest(q.id, entry.index, addresses.get(`@${s.from}`)!, value, args, blob);
        if (approve) for (const c of cosigners) must(`l'accord de ${c}`, await chain.call(c, "host", 0n, "cosign", `Pair 0x${digest} True`));
        blob += cosigners.map((c) => `ff${addresses.get(`@${c}`)!.slice(2)}`).join("");
      }
      return { r: await chain.call(s.from, "host", value + fee, "call", `Pair ${q.id} ${entry.index} 0x${args} 0x${blob}`), argBytes: (args.length + blob.length) / 2 };
    };

    // le voisin d'abord ; ses appels ne sont pas dans la trace, et son heure n'est pas celle du scénario
    for (const s of opts.neighbour?.steps ?? []) if ("call" in s) await call(peer!, s);
    chain.setTime(1);

    const unword = (word: bigint, t: Type): unknown => {
      const h = hex64(word);
      // adresse sans nom tenant sur 20 octets (constante du programme) : même écriture que la machine de référence
      if (t.k === "address") return names.has(h) || word >> 160n !== 0n ? h : `0x${word.toString(16).padStart(40, "0")}`;
      const texts = new Map<string, string>();
      if (t.k === "string" && isTextHandle(h)) {
        // texte long : ses octets sont dans la table `texts` de l'interpréteur
        const bytes = chain.bigMap(textMap, mInt(word));
        if (typeof bytes !== "string") throw new Error(`interpréteur Tezos : texte long ${h} jamais rangé`);
        texts.set(h, Buffer.from(bytes.slice(2), "hex").toString("utf8"));
      }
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
    const natOf = (text: string) => {
      if (!/^\d+$/.test(text)) throw new Error(`interpréteur Tezos : entier attendu dans un événement, lu « ${text} »`);
      return BigInt(text);
    };

    const trace: StepTrace[] = [];
    const cost: number[] = [];
    for (const [index, s] of sc.steps.entries()) {
      const t: StepTrace = { step: describeStep(s), balances: {} };
      if ("read" in s) {
        const st = m.state.find((x) => x.name === s.read);
        const lay = p.program.state[s.read];
        if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
        const kt = keyType(m, s.read);
        const key = s.key !== undefined && kt ? p.word(await p.tr.resolve(s.key, kt), kt) : hex64(0n);
        const base = tezosSlot(p.id, lay.index, st.layout !== "value", key);
        const peek = (offset: number) => word256(chain.bigMap(storeMap, mPair(mInt(BigInt(p.id)), mInt((base + BigInt(offset)) % (1n << 256n)))));
        if (st.layout === "records" && peek(0) === 0n) t.read = null;
        else t.read = p.tr.norm(rebuild(lay.words.map((x) => ({ path: x.path, value: unword(peek(x.offset), x.type) }))), st.value);
      } else {
        const ep = m.entrypoints.find((e) => e.name === s.call)!;
        const { r, argBytes } = await call(p, s, !opts.unapproved?.includes(index));
        t.ok = r?.ok ?? false;
        cost.push(r?.gas ?? 0);
        if (!r) t.error = "InsufficientBalance";
        else if (!r.ok) t.error = errorName(r);
        else {
          stats.calls.push({ step: t.step, gas: r.gas, paidBytes: r.paidBytes, argBytes });
          stats.gasMax = Math.max(stats.gasMax, r.gas);
          stats.argBytesMax = Math.max(stats.argBytesMax, argBytes);
          if (ep.returns) {
            const ret = r.events.find((e) => e.tag === "ret");
            if (!ret) throw new Error(`interpréteur Tezos : « ${t.step} » n'a pas émis sa valeur de retour`);
            t.returned = p.tr.norm(unword(natOf(ret.payload), ep.returns), ep.returns);
          }
          t.events = [];
          for (const e of r.events.filter((x) => x.tag === "pivot")) {
            // (Pair programme (Pair sujet { mots })) — comme la machine de référence : seulement les événements du programme appelé
            const x = /^\(?Pair (\d+) \(?(?:Pair )?(\d+) \{([^}]*)\}\)*$/.exec(e.payload);
            if (!x) throw new Error(`interpréteur Tezos : événement illisible « ${e.payload} »`);
            if (Number(x[1]) !== p.id) continue;
            const words = x[3].split(";").map((y) => y.trim()).filter(Boolean).map(natOf);
            const ev = p.program.events[hex64(natOf(x[2]))];
            if (!ev) t.events.push({ name: `?${hex64(natOf(x[2]))}`, args: [] });
            else t.events.push({ name: ev.name, args: ev.types.map((ty, n) => p.tr.norm(unword(words[n], ty), ty) as J) });
          }
        }
      }
      t.balances = balances(t.step);
      trace.push(t);
    }
    return { trace, program: p.program, feesAccrued: feesAccrued(), cost, stats };
  } finally {
    if (keep) process.stderr.write(`chaîne locale Tezos gardée : ${chain.dir}\n`);
    else chain.destroy();
  }
}
