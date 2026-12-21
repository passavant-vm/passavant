// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Pivot hors chaîne avec comité de signataires.
//
// Les programmes pivot ne sont plus exécutés par les chaînes : un moteur hors chaîne (`Ledger`)
// les exécute avec la machine de référence. Les chaînes ne gardent que l'argent et une empreinte
// de l'état, dans un petit contrat « ancre » (examples/ancre) qui n'accepte un point de contrôle
// que cosigné par un nombre suffisant de membres du comité.
//
//   dépôt      : sur la chaîne, à l'ancre, au nom d'un compte hors chaîne ;
//   lot        : le proposant ordonne les dépôts vus et les transactions signées des utilisateurs ;
//   contrôle   : chaque membre REJOUE tout depuis l'origine sur sa propre copie et compare ;
//   point de contrôle : (époque, empreinte, dépôts pris en compte, retraits à payer) — un membre
//                ne le cosigne sur la chaîne que si son propre calcul donne exactement le même.
//
// Garantie : tant que moins de `seuil` membres trichent ensemble, aucun retrait indu ne passe.
// Ce n'est PAS une garantie sans confiance : un comité malhonnête à la majorité requise peut voler
// les dépôts, et personne ne peut le contester sur la chaîne (ce serait l'étape suivante).
import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import type { Entrypoint, PivotModule, Type } from "./ir.ts";
import { PivotVM, type Value } from "./vm.ts";
import { hashWords, OTS_CHAINS, otsPublicKey, otsSign, otsVerify } from "./wots.ts";

const sha = (text: string): string => createHash("sha256").update(text).digest("hex");
/** JSON canonique : clés triées, entiers en décimal. */
export function canon(v: unknown): string {
  if (typeof v === "bigint") return JSON.stringify(v.toString());
  if (Array.isArray(v)) return `[${v.map(canon).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(",")}}`;
  return JSON.stringify(v ?? null);
}

// ── mots de 32 octets : tout ce qui doit être recalculé par une chaîne est fait de mots et de SHA-256

export const ZERO32 = `0x${"00".repeat(32)}`;
export const word = (n: bigint | string | number): string => `0x${BigInt(n).toString(16).padStart(64, "0")}`;
const shaWord = (text: string): string => `0x${sha(text)}`;
export const chainWord = (chain: string): string => shaWord(`pivot-chain:${chain}`);
/** Adresse d'un programme dans le monde hors chaîne. */
export const programAddress = (name: string): string => `0x${sha(`pivot-program:${name}`).slice(24)}`;
export const TAG = { call: 1n, withdraw: 2n, deposit: 3n, opaque: 4n, seen: 5n, bind: 6n, mark: 7n } as const;

const isWordType = (t: Type): boolean => t.k === "uint" || t.k === "bool" || t.k === "bytes32" || t.k === "address";
/** Valeur d'un type « mot » sous forme d'entier ; `undefined` si le type n'en est pas un. */
export function toWord(v: unknown, t: Type): bigint | undefined {
  try {
    if (t.k === "uint") return typeof v === "bigint" || typeof v === "number" || (typeof v === "string" && /^[0-9]+$/.test(v)) ? BigInt(v) : undefined;
    if (t.k === "bool") return typeof v === "boolean" ? (v ? 1n : 0n) : v === "true" ? 1n : v === "false" ? 0n : undefined;
    if (t.k === "bytes32") return typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v) ? BigInt(v) : undefined;
    if (t.k === "address") return typeof v === "string" && /^0x[0-9a-fA-F]{1,40}$/.test(v) ? BigInt(v) : undefined;
  } catch {
    /* pas un mot */
  }
  return undefined;
}
/** Points d'entrée qu'une chaîne peut rejouer : arguments faits de mots, douze au plus. */
export const replayable = (ep: Entrypoint): boolean => ep.params.length <= 12 && ep.params.every((p) => isWordType(p.type));

/**
 * Empreinte d'une transaction : SHA-256(compte, rang, corps). C'est elle que le compte signe, et
 * c'est elle qu'une chaîne recalcule lors d'une contestation (voir src/court.ts).
 */
export function txHash(tx: Tx, genesis: Genesis): string {
  const { body } = txBody(tx, genesis);
  if (!/^[0-9a-f]{64}$/.test(tx.from) || !Number.isSafeInteger(tx.nonce) || tx.nonce < 0) return body;
  return hashWords([`0x${tx.from}`, word(tx.nonce), body]);
}
/** Corps d'une transaction (ce que couvre l'empreinte, hors compte et rang). `digest` : transaction sans effet possible, seul son condensé existe. */
export function txBody(tx: Tx, genesis: Genesis): { body: string; digest?: string } {
  const opaque = (): { body: string; digest: string } => ({ body: hashWords([word(TAG.opaque), shaWord(canon(tx))]), digest: shaWord(canon(tx)) });
  if (tx.kind === "withdraw") return /^[0-9]+$/.test(tx.amount) && BigInt(tx.amount) < 1n << 256n ? { body: hashWords([word(TAG.withdraw), chainWord(tx.chain), word(tx.amount), toWordOf(tx.to)]) } : opaque();
  const p = genesis.programs.findIndex((x) => x.name === tx.program);
  const e = p < 0 ? -1 : genesis.programs[p].module.entrypoints.findIndex((x) => x.name === tx.entry);
  if (e < 0 || !/^[0-9]+$/.test(tx.value ?? "0")) return opaque();
  const ep = genesis.programs[p].module.entrypoints[e];
  const args = ep.params.map((q) => toWord(tx.args[q.name], q.type));
  if (!replayable(ep) || args.some((x) => x === undefined) || Object.keys(tx.args).length !== ep.params.length) return opaque();
  const body = hashWords([word(TAG.call), word(p), word(e), word(tx.value ?? "0"), ...args.map((x) => word(x!))]);
  if (tx.seen === undefined) return { body };
  // une lecture n'a de sens qu'en séquestre par chaîne, sur une chaîne de l'origine
  if (!genesis.coins || !genesis.chains.includes(tx.seen.chain) || !/^0x[0-9a-f]{64}$/.test(tx.seen.acc)) return opaque();
  return { body: hashWords([word(TAG.seen), body, chainWord(tx.seen.chain), tx.seen.acc]) };
}
/** Mot qui représente l'adresse de destination d'un retrait dans son empreinte. */
export const toWordOf = (to: string): string => shaWord(`pivot-to:${to}`);

// ── comptes hors chaîne : un arbre de clés à usage unique (signatures à base de hachage,
//    résistantes au quantique, et vérifiables par un programme pivot sur toutes les chaînes).
//    La transaction de rang n est signée par la clé n ; l'identité du compte est la racine de l'arbre.

export interface Account {
  /** racine de l'arbre de clés (32 octets, hexadécimal) */
  publicKey: string;
  /** identifiant de dépôt : la racine (bytes32) */
  id: string;
  /** adresse dans les programmes : les 20 derniers octets de la racine */
  address: string;
  /** nombre de transactions que ce compte peut signer (2^hauteur, moins les clés réservées aux adresses de sortie) */
  capacity: number;
  /**
   * Désigne l'adresse de ce compte sur une chaîne : celle qui y a fait le dépôt n° `seq` à son nom
   * (ou, avec `mark`, l'annonce n° `seq` : sans rien déposer, et même quand l'ancre est à l'arrêt).
   * `slot` : laquelle des clés réservées signe. NE JAMAIS signer deux désignations différentes avec la même.
   */
  bind(chain: string, seq: number, slot: number, mark?: boolean): Binding;
  /** Signe la transaction avec la clé de son rang. NE JAMAIS signer deux transactions différentes au même rang. */
  sign(tx: Tx, genesis: Genesis): SignedTx;
}
export const addressOf = (publicKey: string): string => `0x${publicKey.slice(24)}`;
export const depositIdOf = (publicKey: string): string => `0x${publicKey}`;
function treeLevels(leaves: string[]): string[][] {
  const out = [leaves];
  while (out.at(-1)!.length > 1) {
    const cur = out.at(-1)!;
    const next: string[] = [];
    for (let i = 0; i < cur.length; i += 2) next.push(hashWords([cur[i], cur[i + 1] ?? cur[i]]));
    out.push(next);
  }
  return out;
}
function treePath(all: string[][], index: number): string[] {
  const path: string[] = [];
  let i = index;
  for (const level of all.slice(0, -1)) {
    path.push(level[i ^ 1] ?? level[i]);
    i >>= 1;
  }
  return path;
}
/** Racine obtenue en remontant de `leaf`, au rang `index`, par le chemin `path`. */
export function treeRoot(leaf: string, index: number, path: string[]): string {
  let h = leaf;
  let i = index;
  for (const sibling of path) {
    h = i % 2 === 0 ? hashWords([h, sibling]) : hashWords([sibling, h]);
    i >>= 1;
  }
  return h;
}
/** Hauteur par défaut de l'arbre de clés d'un compte : 2^10 = 1 024 transactions (deux secondes de calcul à la création). C'est un paramètre : 16 donne 65 536 transactions. */
export const KEY_HEIGHT = 10;
/** Compte tiré d'une graine (32 octets en hexadécimal). La graine est le secret. */
export function accountFromSeed(seed: string, height: number = KEY_HEIGHT): Account {
  const leafSeed = (n: number): string => hashWords([word(`0x${seed.replace(/^0x/, "")}`), word(n)]);
  const all = treeLevels(Array.from({ length: 1 << height }, (_, n) => otsPublicKey(leafSeed(n))));
  const publicKey = all.at(-1)![0].slice(2);
  return {
    publicKey,
    id: depositIdOf(publicKey),
    address: addressOf(publicKey),
    capacity: txCapacity(height),
    bind: (chain, seq, slot, mark = false) => {
      if (!Number.isInteger(slot) || slot < 0 || slot >= bindSlots(height)) throw new Error(`clé réservée ${slot} : ce compte en a ${bindSlots(height)}`);
      const n = (1 << height) - 1 - slot;
      return { account: `0x${publicKey}`, seq, mark, slot, key: all[0][n], sig: otsSign(leafSeed(n), bindMessage(chain, seq, mark)), path: treePath(all, n) };
    },
    sign: (tx, genesis) => {
      if (tx.nonce >= txCapacity(height)) throw new Error("ce compte a épuisé ses clés à usage unique");
      const parts = [all[0][tx.nonce], ...otsSign(leafSeed(tx.nonce), txHash(tx, genesis)), ...treePath(all, tx.nonce)];
      return { tx, sig: parts.map((x) => x.slice(2)).join("") };
    },
  };
}
// ── adresses de sortie : sur chaque chaîne, l'adresse qui agit pour un compte hors chaîne (elle reçoit
//    ses retraits, elle sort son solde en mode secours). Elle n'est PAS « le premier qui dépose pour ce
//    compte » — n'importe qui pourrait alors la prendre avant le titulaire, sur une chaîne où il n'a
//    encore rien déposé, et recevoir ses gains. C'est le compte qui la désigne, par une signature que
//    l'ancre vérifie (`bind`) : « mon adresse sur cette chaîne est celle qui a fait le dépôt n° N ».
//    (Une adresse ne se hache pas de la même façon d'une chaîne à l'autre ; un numéro de dépôt, si, et
//    l'ancre a noté qui l'a fait.) Les dernières clés à usage unique du compte sont réservées à cela.
/** Nombre de clés réservées à la désignation des adresses de sortie (une par désignation ; au moins une par chaîne). */
export const bindSlots = (height: number): number => Math.min(8, Math.max(1, (1 << height) >> 3));
/** Nombre de transactions qu'un compte peut signer : ses clés, moins celles réservées. */
export const txCapacity = (height: number): number => (1 << height) - bindSlots(height);
/** `mark` : le numéro est celui d'une annonce (`announce`, sans dépôt, possible même à l'arrêt) et non d'un dépôt. */
export const bindMessage = (chain: string, seq: number, mark = false): string => hashWords([word(mark ? TAG.mark : TAG.bind), chainWord(chain), word(seq)]);
/** Une désignation signée : arguments de `bind` sur l'ancre de la chaîne (n'importe qui peut l'y porter). */
export type Binding = {
  account: string;
  seq: number;
  mark: boolean;
  slot: number;
  key: string;
  sig: string[];
  path: string[];
};
/** Ce qu'une signature de transaction contient : la clé à usage unique, ses 67 mots, le chemin jusqu'à la racine. */
export function signatureParts(sig: string): { key: string; sig: string[]; path: string[] } | undefined {
  if (!/^([0-9a-f]{64})+$/.test(sig)) return undefined;
  const words = sig.match(/.{64}/g)!.map((x) => `0x${x}`);
  if (words.length < 1 + OTS_CHAINS) return undefined;
  return { key: words[0], sig: words.slice(1, 1 + OTS_CHAINS), path: words.slice(1 + OTS_CHAINS) };
}
export function verifyTx({ tx, sig }: SignedTx, genesis: Genesis): boolean {
  const s = signatureParts(sig);
  if (!s || !/^[0-9a-f]{64}$/.test(tx.from) || !Number.isSafeInteger(tx.nonce) || tx.nonce < 0 || tx.nonce >= 2 ** s.path.length) return false;
  return otsVerify(s.key, txHash(tx, genesis), s.sig) && treeRoot(s.key, tx.nonce, s.path) === `0x${tx.from}`;
}

// ── clé d'un membre du comité (ed25519) : elle signe ses approbations entre membres

export interface MemberKey {
  publicKey: string;
  sign(text: string): string;
}
const rawPublic = (key: KeyObject): string => key.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
export function memberKey(seed: string): MemberKey {
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed.replace(/^0x/, "").padStart(64, "0"), "hex")]), format: "der", type: "pkcs8" });
  return { publicKey: rawPublic(createPublicKey(priv)), sign: (text) => edSign(null, Buffer.from(text), priv).toString("hex") };
}
export function memberVerify(publicKey: string, text: string, sig: string): boolean {
  try {
    const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(publicKey, "hex")]);
    return edVerify(null, Buffer.from(text), createPublicKey({ key: der, format: "der", type: "spki" }), Buffer.from(sig, "hex"));
  } catch {
    return false;
  }
}

// ── transactions

export type Tx =
  | { kind: "call"; from: string; nonce: number; program: string; entry: string; args: Record<string, unknown>; value?: string; seen?: Reading }
  /** sortie vers une chaîne : `to` est une adresse de cette chaîne */
  | { kind: "withdraw"; from: string; nonce: number; chain: string; to: string; amount: string };
/**
 * Lecture d'une chaîne par celui qui signe (séquestre par chaîne) : « j'ai lu moi-même les dépôts de
 * cette chaîne ; leur empreinte cumulée est `acc` ». La transaction ne s'exécute que si le registre
 * a pris en compte exactement ces dépôts-là, ni plus ni moins : toute la monnaie de cette chaîne
 * qui circule dans le registre est alors couverte par des dépôts que le signataire a vus.
 */
export interface Reading {
  chain: string;
  acc: string;
}
/** Empreinte d'un dépôt : celle de son étape dans un lot. */
export const depositHash = (d: Deposit): string => hashWords([d.account, word(d.seq), hashWords([word(TAG.deposit), chainWord(d.chain), word(d.amount)])]);
/** Empreinte cumulée des dépôts d'une chaîne, dans l'ordre : ce qu'on obtient en lisant la chaîne soi-même. */
export const readingOf = (deposits: Deposit[], from: string = ZERO32): string => deposits.reduce((acc, d) => hashWords([acc, depositHash(d)]), from);
export interface SignedTx {
  tx: Tx;
  sig: string;
}
export interface Deposit {
  chain: string;
  /** rang du dépôt dans l'ancre de cette chaîne (1, 2, 3…) */
  seq: number;
  /** identifiant du compte crédité (bytes32) */
  account: string;
  amount: string;
}
export interface Batch {
  /** heure du lot, en secondes : celle que voient les programmes */
  time: number;
  deposits: Deposit[];
  txs: SignedTx[];
}
/** Ce que l'ancre d'une chaîne doit enregistrer et payer. */
export interface Checkpoint {
  chain: string;
  epoch: number;
  /** empreinte de tout l'état hors chaîne après le lot (bytes32) */
  root: string;
  /** nombre de dépôts de cette chaîne pris en compte */
  depositsSeen: number;
  payTo: string[];
  payAmount: string[];
  /** racine de l'arbre des soldes des comptes déposants : permet la sortie de secours sans le comité */
  exitRoot: string;
  /** heure du lot (celle que voient les programmes) */
  time: number;
  /** nombre d'étapes du lot (dépôts puis transactions) et racine de l'arbre de leurs feuilles */
  steps: number;
  /** rang de la première étape de dépôt de CETTE chaîne, et nombre d'étapes de dépôt, toutes chaînes confondues */
  depositOffset: number;
  depositSteps: number;
  traceRoot: string;
  /** empreinte des cellules de l'état après la dernière étape */
  finalRoot: string;
}

// ── empreinte « par cellules » : celle qu'une chaîne sait recalculer lors d'une contestation.
//    Une cellule = (espace, clé, valeur non nulle). Les cellules sont rangées en casiers : toutes
//    celles d'un même programme (ou du registre : soldes et rangs) qui ont la même clé partagent un
//    casier. L'empreinte d'un casier est la chaîne de hachage de ses cellules triées ; l'empreinte
//    de l'état est la racine d'un arbre de hachage sur tous les casiers. Pour rejouer une
//    transaction, une chaîne n'a donc besoin que des casiers qu'elle touche.
export const TREE_DEPTH = 16;
export const SPACE = { balance: 1_000_000n, nonce: 1_000_001n, reading: 1_000_002n, program: (p: number, s: number): bigint => BigInt(p * 1000 + s + 1) } as const;
export const GROUP_LEDGER = 999_999n;
/** groupe d'un espace : le programme, ou le registre */
export const groupOf = (space: bigint): bigint => (space >= 1_000_000n ? GROUP_LEDGER : (space - 1n) / 1000n);
export const bucketOf = (space: bigint, key: bigint): number => Number(BigInt(hashWords([word(groupOf(space)), word(key)])) & BigInt((1 << TREE_DEPTH) - 1));
export interface Cell {
  space: bigint;
  key: bigint;
  value: bigint;
}
export type CellRef = Omit<Cell, "value">;
export const byCell = (a: CellRef, b: CellRef): number => (a.space !== b.space ? (a.space < b.space ? -1 : 1) : a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
/** Empreinte d'un casier : chaîne de hachage de ses cellules non nulles, triées. Casier vide : zéro. */
export function bucketLeaf(cells: Cell[]): string {
  let h = ZERO32;
  for (const c of [...cells].filter((x) => x.value !== 0n).sort(byCell)) h = hashWords([h, word(c.space), word(c.key), word(c.value)]);
  return h;
}
const EMPTY: string[] = [ZERO32];
for (let d = 0; d < TREE_DEPTH; d++) EMPTY.push(hashWords([EMPTY[d], EMPTY[d]]));
/** Arbre de hachage creux sur les 2^16 casiers. */
export class StateTree {
  private nodes = new Map<string, string>();
  constructor(cells: Cell[] = []) {
    const buckets = new Map<number, Cell[]>();
    for (const c of cells) if (c.value !== 0n) buckets.set(bucketOf(c.space, c.key), [...(buckets.get(bucketOf(c.space, c.key)) ?? []), c]);
    for (const [bucket, list] of buckets) this.set(bucket, bucketLeaf(list));
  }
  private node(level: number, index: number): string {
    return this.nodes.get(`${level}:${index}`) ?? EMPTY[level];
  }
  leaf(bucket: number): string {
    return this.node(0, bucket);
  }
  set(bucket: number, leaf: string): void {
    this.nodes.set(`0:${bucket}`, leaf);
    let i = bucket;
    for (let level = 0; level < TREE_DEPTH; level++) {
      i >>= 1;
      this.nodes.set(`${level + 1}:${i}`, hashWords([this.node(level, i * 2), this.node(level, i * 2 + 1)]));
    }
  }
  get root(): string {
    return this.node(TREE_DEPTH, 0);
  }
  path(bucket: number): string[] {
    const out: string[] = [];
    let i = bucket;
    for (let level = 0; level < TREE_DEPTH; level++) {
      out.push(this.node(level, i ^ 1));
      i >>= 1;
    }
    return out;
  }
}
export const cellsRoot = (cells: Cell[]): string => new StateTree(cells).root;

/** Ce qu'il faut apporter à une chaîne pour rejouer une étape : les casiers touchés, avant et après. */
export interface Witness {
  /** à charger : cellules non nulles de chaque casier (triées) et chemin du casier dans l'arbre d'avant */
  loads: { bucket: number; cells: Cell[]; path: string[] }[];
  /** à solder après le rejeu, dans cet ordre : cellules du casier (triées) et chemin dans l'arbre en cours de mise à jour */
  settles: { bucket: number; cells: CellRef[]; path: string[] }[];
}
export function witness(before: Cell[], after: Cell[], accessed: CellRef[]): Witness {
  const buckets = [...new Set(accessed.map((c) => bucketOf(c.space, c.key)))].sort((a, b) => a - b);
  const inBucket = <T extends CellRef>(list: T[], bucket: number): T[] => list.filter((c) => bucketOf(c.space, c.key) === bucket);
  const tree = new StateTree(before);
  const loads = buckets.map((bucket) => ({ bucket, cells: inBucket(before, bucket).filter((c) => c.value !== 0n).sort(byCell), path: tree.path(bucket) }));
  const settles = buckets.map((bucket) => {
    const seen = new Map<string, CellRef>();
    for (const c of [...inBucket(before, bucket).filter((x) => x.value !== 0n), ...inBucket(accessed, bucket)]) seen.set(`${c.space}:${c.key}`, { space: c.space, key: c.key });
    const path = tree.path(bucket);
    tree.set(bucket, bucketLeaf(inBucket(after, bucket)));
    return { bucket, cells: [...seen.values()].sort(byCell), path };
  });
  return { loads, settles };
}
/** Feuille de l'arbre des étapes : rang, empreinte de la transaction, réussite, empreinte de l'état après. */
export const stepLeaf = (k: number, tx: string, ok: boolean, root: string): string => hashWords([word(k), tx, word(ok ? 1 : 0), root]);
export interface Step {
  /** empreinte de la transaction (ou du dépôt) */
  tx: string;
  ok: boolean;
  /** empreinte des cellules après l'étape */
  root: string;
  /** cellules avant et après l'étape */
  before: Cell[];
  after: Cell[];
  /** cellules lues ou écrites par l'étape : elles désignent les casiers à apporter pour la rejouer */
  accessed: CellRef[];
  /** étape de dépôt : la chaîne où il a été fait */
  deposit?: string;
}
/** Arbre des étapes d'un lot : sa racine et le chemin de chaque feuille. */
export function stepTree(steps: { tx: string; ok: boolean; root: string }[]): { root: string; proof(k: number): string[] } {
  if (!steps.length) return { root: ZERO32, proof: () => [] };
  const all = treeLevels(steps.map((s, i) => stepLeaf(i, s.tx, s.ok, s.root)));
  return { root: all.at(-1)![0], proof: (k) => treePath(all, k) };
}
export interface StepProof {
  k: number;
  tx: string;
  ok: boolean;
  root: string;
  proof: string[];
  before: Cell[];
  after: Cell[];
  accessed: CellRef[];
}

// ── arbre de sortie : feuille = SHA-256(0, compte, solde) ; nœud = SHA-256(gauche, droite) ;
//    un niveau impair répète son dernier élément. Mêmes calculs que `exit` dans l'ancre.
export const exitLeaf = (account: string, amount: bigint | string): string => hashWords([word(0n), account, word(amount)]);
const levels = treeLevels;
export interface ExitProof {
  account: string;
  amount: string;
  index: number;
  proof: string[];
}
export interface Receipt {
  ok: boolean;
  error?: string;
  returned?: string;
}
/**
 * Ce qu'un programme garde pour le compte d'un joueur (une mise en cours de partie) : pour chaque
 * clé des tables citées, tant que `while.state` vaut l'une des valeurs `while.in`, `amount` de la
 * monnaie `coin` appartient à `owner`. Sert à la sortie de secours : si le comité disparaît en
 * pleine partie, chacun reprend ce qu'il a mis.
 */
export interface EscrowRule {
  coin: string;
  owner: string;
  amount: string;
  while: { state: string; in: number[] };
}
export interface Genesis {
  programs: { name: string; module: PivotModule; escrow?: EscrowRule[] }[];
  chains: string[];
  /**
   * Séquestre par chaîne : chaque chaîne a sa propre monnaie hors chaîne (`coinOf`). Un dépôt sur
   * une chaîne crédite la monnaie de cette chaîne, un retrait vers une chaîne la débite : l'ancre
   * d'une chaîne ne paie jamais que ce qui y a été déposé. Sans cette option, tous les dépôts
   * créditent une même unité — à réserver à une seule chaîne (le tribunal ne connaît que ce mode).
   */
  coins?: boolean;
}
/** Identifiant (une adresse) de la monnaie d'une chaîne dans le monde hors chaîne. */
export const coinOf = (chain: string): string => `0x${chainWord(chain).slice(26)}`;
/**
 * Clé de la cellule « solde de `account` dans l'actif `asset` ». Quand l'actif et le compte sont
 * des adresses, c'est SHA-256(actif, compte) : une chaîne sait la recalculer (voir src/court.ts).
 */
export const balanceKey = (asset: string, account: string): bigint => (/^0x[0-9a-fA-F]{1,40}$/.test(asset) && /^0x[0-9a-fA-F]{1,40}$/.test(account) ? BigInt(hashWords([word(asset), word(account)])) : BigInt(shaWord(`${asset}:${account}`)));

/** Lot invalide : un membre honnête le refuse en entier. */
export class Invalid extends Error {}

/** Le moteur : déterministe, sans horloge ni hasard. Même origine + mêmes lots = même empreinte. */
export class Ledger {
  readonly programs = new Map<string, PivotVM>();
  private nonces = new Map<string, number>();
  private seen = new Map<string, number>();
  /** séquestre par chaîne : empreinte cumulée des dépôts pris en compte, par chaîne */
  private readings = new Map<string, string>();
  private epochs = new Map<string, number>();
  private pending = new Map<string, { to: string; amount: bigint }[]>();
  private time = 0;
  private first: PivotVM;
  /** adresse hors chaîne → identifiant de dépôt (comptes qui ont déposé : eux seuls ont une sortie de secours) */
  private ids = new Map<string, string>();
  private genesis: Genesis;
  /** étapes depuis le dernier point de contrôle, puis celles du dernier point de contrôle clos */
  private trace: Step[] = [];
  private closed: { steps: Step[]; cells: Cell[] } = { steps: [], cells: [] };

  constructor(genesis: Genesis) {
    if (!genesis.programs.length) throw new Error("au moins un programme");
    this.genesis = genesis;
    for (const p of genesis.programs) {
      const vm = new PivotVM(p.module, { self: programAddress(p.name) });
      const index = this.programs.size;
      vm.onAccess = (state, key) => {
        const s = p.module.state.findIndex((x) => x.name === state);
        const st = p.module.state[s];
        const k = key === undefined ? 0n : (toWord(key, st.key ?? st.value) ?? BigInt(shaWord(canon(key))));
        this.accessed.push({ space: SPACE.program(index, s), key: k });
      };
      if (this.programs.size) [...this.programs.values()][0].link(vm);
      this.programs.set(p.name, vm);
    }
    this.first = [...this.programs.values()][0];
    for (const c of genesis.chains) {
      this.seen.set(c, 0);
      this.epochs.set(c, 0);
      this.pending.set(c, []);
    }
  }

  /** Monnaie hors chaîne d'une chaîne : la sienne en séquestre par chaîne, l'unité commune sinon. */
  private asset(chain: string): string | undefined {
    return this.genesis.coins ? coinOf(chain) : undefined;
  }
  /** Solde d'un compte ; `chain` : dans la monnaie de cette chaîne (séquestre par chaîne). */
  balanceOf(address: string, chain?: string): bigint {
    return this.first.balanceOf(address, chain === undefined ? undefined : this.asset(chain));
  }
  /** Séquestre par chaîne : empreinte cumulée des dépôts de cette chaîne que le registre a pris en compte. */
  reading(chain: string): string {
    return this.readings.get(chain) ?? ZERO32;
  }
  /** Rang de la prochaine transaction attendue de ce compte. */
  nonceOf(address: string): number {
    return this.nonces.get(address) ?? 0;
  }
  /** Lecture d'un état d'un programme (pour afficher). */
  read(program: string, state: string, key?: Value): Value | undefined {
    return this.programs.get(program)?.get(state, key);
  }

  /** Empreinte de tout l'état : programmes, soldes, compteurs, retraits en attente. */
  root(): string {
    return `0x${sha(
      canon({
        programs: [...this.programs].map(([name, vm]) => [name, vm.snapshot()]),
        balances: this.first.allBalances(),
        nonces: [...this.nonces].sort(([a], [b]) => (a < b ? -1 : 1)),
        seen: [...this.seen],
        ...(this.genesis.coins ? { readings: [...this.readings] } : {}),
        epochs: [...this.epochs],
        pending: [...this.pending].map(([c, list]) => [c, list.map((w) => [w.to, w.amount])]),
        ids: [...this.ids].sort(([a], [b]) => (a < b ? -1 : 1)),
        time: this.time,
      }),
    )}`;
  }

  /** Applique un lot. Lève `Invalid` s'il est mal formé ; une transaction qui échoue reste dans le lot (son rang est consommé). */
  apply(batch: Batch): Receipt[] {
    if (!Number.isSafeInteger(batch.time) || batch.time < this.time) throw new Invalid("l'heure du lot recule");
    // séquestre par chaîne : les dépôts d'un lot sont rangés par chaîne, dans l'ordre de l'origine
    // (le tribunal de chaque chaîne retrouve ainsi les siens à un rang connu)
    if (this.genesis.coins && batch.deposits.some((d, i) => i > 0 && this.genesis.chains.indexOf(d.chain) < this.genesis.chains.indexOf(batch.deposits[i - 1].chain))) throw new Invalid("dépôts non rangés par chaîne");
    // les étapes d'un lot clos (par un point de contrôle, sur une ou plusieurs chaînes) laissent la place aux suivantes
    if (this.sealed) {
      this.trace = [];
      this.sealed = false;
    }
    this.time = batch.time;
    for (const vm of this.programs.values()) vm.time = BigInt(batch.time);
    for (const d of batch.deposits) {
      const seen = this.seen.get(d.chain);
      if (seen === undefined) throw new Invalid(`chaîne inconnue : ${d.chain}`);
      if (d.seq !== seen + 1) throw new Invalid(`dépôt ${d.chain} n° ${d.seq} : le n° ${seen + 1} est attendu`);
      if (!/^0x[0-9a-f]{64}$/.test(d.account) || !/^[0-9]+$/.test(d.amount)) throw new Invalid("dépôt mal formé");
      const before = this.cells();
      this.seen.set(d.chain, d.seq);
      this.first.fund(`0x${d.account.slice(26)}`, BigInt(d.amount), this.asset(d.chain));
      this.ids.set(`0x${d.account.slice(26)}`, d.account);
      if (this.genesis.coins) this.readings.set(d.chain, readingOf([d], this.readings.get(d.chain)));
      const after = this.cells();
      const coin = this.asset(d.chain);
      const who = `0x${d.account.slice(26)}`;
      this.trace.push({ tx: depositHash(d), ok: true, root: cellsRoot(after), before, after, accessed: [{ space: SPACE.balance, key: coin ? balanceKey(coin, who) : BigInt(who) }, ...(coin ? [{ space: SPACE.reading, key: BigInt(coin) }] : [])], deposit: d.chain });
    }
    return batch.txs.map((s) => {
      const before = this.cells();
      this.accessed = [];
      const r = this.run(s);
      const after = this.cells();
      // une étape en échec ne touche que le rang du compte
      // (et, si elle portait une lecture, l'empreinte lue : de quoi montrer pourquoi elle échoue)
      const read = s.tx.kind === "call" && s.tx.seen && this.genesis.coins && this.genesis.chains.includes(s.tx.seen.chain) ? [{ space: SPACE.reading, key: BigInt(coinOf(s.tx.seen.chain)) }] : [];
      const accessed = r.ok ? this.accessed : [{ space: SPACE.nonce, key: BigInt(addressOf(s.tx.from)) }, ...read];
      this.trace.push({ tx: txHash(s.tx, this.genesis), ok: r.ok, root: cellsRoot(after), before, after, accessed });
      return r;
    });
  }
  private accessed: CellRef[] = [];
  private sealed = false;

  /** Toutes les cellules non nulles : états des programmes, soldes, rangs des comptes. */
  cells(): Cell[] {
    const out: Cell[] = [];
    const fold = (v: unknown, t: Type): bigint => toWord(v, t) ?? BigInt(shaWord(canon(v)));
    [...this.programs.values()].forEach((vm, p) => {
      const snap = vm.snapshot();
      vm.m.state.forEach((st, s) => {
        const space = SPACE.program(p, s);
        if (st.layout === "value") out.push({ space, key: 0n, value: fold(snap[st.name], st.value) });
        else for (const [k, v] of snap[st.name] as [unknown, unknown][]) out.push({ space, key: fold(k, st.key ?? st.value), value: fold(v, st.value) });
      });
    });
    for (const [asset, account, amount] of this.first.allBalances()) out.push({ space: SPACE.balance, key: asset === this.nativeAsset ? BigInt(account) : balanceKey(asset, account), value: BigInt(amount) });
    for (const [address, n] of this.nonces) out.push({ space: SPACE.nonce, key: BigInt(address), value: BigInt(n) });
    for (const [chain, acc] of this.readings) out.push({ space: SPACE.reading, key: BigInt(coinOf(chain)), value: BigInt(acc) });
    return out.filter((c) => c.value !== 0n);
  }
  private nativeAsset = "native";
  cellsRoot(): string {
    return cellsRoot(this.cells());
  }
  /** Une étape du dernier point de contrôle clos, avec sa preuve et les cellules d'avant : de quoi la contester. */
  stepProof(k: number): StepProof {
    const { steps } = this.closed;
    if (k < 0 || k >= steps.length) throw new Error(`étape ${k} inconnue`);
    const all = treeLevels(steps.map((s, i) => stepLeaf(i, s.tx, s.ok, s.root)));
    return { k, tx: steps[k].tx, ok: steps[k].ok, root: steps[k].root, proof: treePath(all, k), before: steps[k].before, after: steps[k].after, accessed: steps[k].accessed };
  }
  /** Nombre d'étapes jouées depuis le dernier point de contrôle. */
  get pendingSteps(): number {
    return this.sealed ? 0 : this.trace.length;
  }
  /** Toutes les étapes du dernier point de contrôle clos. */
  closedSteps(): Step[] {
    return this.closed.steps;
  }
  /** Cellules de l'état au dernier point de contrôle clos. */
  closedCells(): Cell[] {
    return this.closed.cells;
  }

  private run({ tx, sig }: SignedTx): Receipt {
    if (!verifyTx({ tx, sig }, this.genesis)) throw new Invalid("signature d'une transaction invalide");
    const from = addressOf(tx.from);
    const ledgerCell = (address: string): void => void this.accessed.push({ space: SPACE.balance, key: BigInt(address) }, { space: SPACE.nonce, key: BigInt(address) });
    ledgerCell(from);
    if (tx.nonce !== (this.nonces.get(from) ?? 0)) throw new Invalid(`rang de transaction ${tx.nonce} : ${this.nonces.get(from) ?? 0} attendu`);
    this.nonces.set(from, tx.nonce + 1);
    if (tx.kind === "withdraw") {
      const queue = this.pending.get(tx.chain);
      if (!queue) return { ok: false, error: "UnknownChain" };
      if (!/^[0-9]+$/.test(tx.amount) || BigInt(tx.amount) === 0n) return { ok: false, error: "BadAmount" };
      const coin = this.asset(tx.chain);
      if (coin) this.accessed.push({ space: SPACE.balance, key: balanceKey(coin, from) });
      if (!this.first.burn(from, BigInt(tx.amount), coin)) return { ok: false, error: "InsufficientBalance" };
      queue.push({ to: tx.to, amount: BigInt(tx.amount) });
      return { ok: true };
    }
    const vm = this.programs.get(tx.program);
    const ep = vm?.m.entrypoints.find((e) => e.name === tx.entry);
    if (!vm || !ep) return { ok: false, error: "UnknownEntry" };
    if (tx.seen !== undefined) {
      // la lecture du signataire : le registre doit avoir pris en compte exactement les dépôts qu'il a lus sur cette chaîne
      if (!this.genesis.coins || !this.genesis.chains.includes(tx.seen.chain)) return { ok: false, error: "NoReading" };
      this.accessed.push({ space: SPACE.reading, key: BigInt(coinOf(tx.seen.chain)) });
      if (this.reading(tx.seen.chain) !== tx.seen.acc) return { ok: false, error: "StaleReading" };
    }
    try {
      const args: Record<string, Value> = {};
      for (const p of ep.params) args[p.name] = vm.coerce(tx.args[p.name], p.type);
      const r = vm.call(tx.entry, args, { caller: from, value: BigInt(tx.value ?? "0") });
      // soldes touchés : le programme, et chaque partie d'un paiement
      ledgerCell(programAddress(tx.program));
      if (r.ok)
        for (const t of r.transfers ?? [])
          for (const who of [t.from, t.to]) {
            if (!/^0x[0-9a-fA-F]+$/.test(who)) continue;
            if (t.asset === this.nativeAsset) ledgerCell(who);
            else this.accessed.push({ space: SPACE.balance, key: balanceKey(t.asset, who) });
          }
      return r.ok ? { ok: true, ...(r.returned !== undefined ? { returned: canon(r.returned) } : {}) } : { ok: false, error: r.error };
    } catch (e) {
      return { ok: false, error: `BadArguments: ${e instanceof Error ? e.message : String(e)}` };
    }
  }

  /** Clôt l'époque d'une chaîne : les retraits en attente partent dans le point de contrôle. */
  checkpoint(chain: string): Checkpoint {
    const queue = this.pending.get(chain);
    if (!queue) throw new Invalid(`chaîne inconnue : ${chain}`);
    const epoch = this.epochs.get(chain)! + 1;
    this.epochs.set(chain, epoch);
    this.pending.set(chain, []);
    const steps = this.trace;
    this.sealed = true;
    this.closed = { steps, cells: this.cells() };
    const deposits = steps.filter((x) => x.deposit !== undefined);
    const own = deposits.findIndex((x) => x.deposit === chain);
    // sans dépôt de cette chaîne dans le lot : le rang où ils auraient été (après ceux des chaînes d'avant)
    const depositOffset = !this.genesis.coins ? 0 : own >= 0 ? own : deposits.filter((x) => this.genesis.chains.indexOf(x.deposit!) < this.genesis.chains.indexOf(chain)).length;
    const traceRoot = steps.length ? treeLevels(steps.map((s, i) => stepLeaf(i, s.tx, s.ok, s.root))).at(-1)![0] : ZERO32;
    return { chain, epoch, root: this.root(), depositsSeen: this.seen.get(chain)!, payTo: queue.map((w) => w.to), payAmount: queue.map((w) => w.amount.toString()), exitRoot: this.exitRoot(chain), time: this.time, steps: steps.length, depositOffset, depositSteps: deposits.length, traceRoot, finalRoot: this.cellsRoot() };
  }

  /** Soldes des comptes déposants, triés par identifiant : les feuilles de l'arbre de sortie. */
  /** Ce que les programmes gardent pour chaque compte dans la monnaie d'une chaîne (séquestre par chaîne seulement). */
  private escrowed(chain?: string): Map<string, bigint> {
    const out = new Map<string, bigint>();
    const coin = chain === undefined ? undefined : this.asset(chain);
    if (coin === undefined) return out;
    for (const p of this.genesis.programs) {
      const vm = this.programs.get(p.name)!;
      const snap = vm.snapshot();
      const table = (state: string): Map<string, unknown> => new Map((snap[state] as [unknown, unknown][]).map(([k, v]) => [canon(k), v]));
      for (const rule of p.escrow ?? []) {
        const [coins, owners, amounts] = [table(rule.coin), table(rule.owner), table(rule.amount)];
        for (const [key, phase] of table(rule.while.state)) {
          if (!rule.while.in.includes(Number(phase)) || String(coins.get(key)).toLowerCase() !== coin) continue;
          const owner = String(owners.get(key)).toLowerCase();
          out.set(owner, (out.get(owner) ?? 0n) + BigInt(String(amounts.get(key) ?? 0)));
        }
      }
    }
    return out;
  }
  private exitLeaves(chain?: string): { account: string; amount: bigint }[] {
    const escrowed = this.escrowed(chain);
    return [...this.ids]
      .map(([address, account]) => ({ account, amount: this.balanceOf(address, chain) + (escrowed.get(address) ?? 0n) }))
      .filter((l) => l.amount > 0n)
      .sort((a, b) => (a.account < b.account ? -1 : 1));
  }
  exitRoot(chain?: string): string {
    const leaves = this.exitLeaves(chain).map((l) => exitLeaf(l.account, l.amount));
    return leaves.length ? levels(leaves).at(-1)![0] : ZERO32;
  }
  /** Preuve qu'un compte figure dans l'arbre de sortie avec ce solde (à garder par son titulaire). */
  exitProof(account: string, chain?: string): ExitProof | undefined {
    const leaves = this.exitLeaves(chain);
    const index = leaves.findIndex((l) => l.account === account);
    if (index < 0) return undefined;
    const proof: string[] = [];
    let i = index;
    for (const level of levels(leaves.map((l) => exitLeaf(l.account, l.amount))).slice(0, -1)) {
      proof.push(level[i ^ 1] ?? level[i]);
      i >>= 1;
    }
    return { account, amount: leaves[index].amount.toString(), index, proof };
  }
}

/** Ce qu'un membre voit de l'ancre d'une chaîne : le dépôt de rang `seq`, s'il existe. */
export type ChainView = (chain: string, seq: number) => { account: string; amount: string } | undefined;

export interface Proposal {
  batch: Batch;
  /** un point de contrôle par chaîne clôturée, dans cet ordre */
  checkpoints: Checkpoint[];
}
export type Verdict = { approve: true } | { approve: false; reason: string };

/** Un membre du comité : sa propre copie de l'histoire, sa propre vue des chaînes. */
export class Member {
  readonly name: string;
  private genesis: Genesis;
  private view: ChainView;
  private history: Proposal[] = [];

  constructor(name: string, genesis: Genesis, view: ChainView) {
    this.name = name;
    this.genesis = genesis;
    this.view = view;
  }

  /** Rejoue toute l'histoire acceptée, puis ce lot, sur une copie neuve. */
  private replay(extra?: Proposal): { ledger: Ledger; receipts: Receipt[]; checkpoints: Checkpoint[] } {
    const ledger = new Ledger(this.genesis);
    let receipts: Receipt[] = [];
    let checkpoints: Checkpoint[] = [];
    for (const p of extra ? [...this.history, extra] : this.history) {
      receipts = ledger.apply(p.batch);
      checkpoints = p.checkpoints.map((c) => ledger.checkpoint(c.chain));
    }
    return { ledger, receipts, checkpoints };
  }
  ledger(): Ledger {
    return this.replay().ledger;
  }

  /** Propose un lot : l'exécute et calcule les points de contrôle des chaînes à clôturer. */
  propose(batch: Batch, chains: string[]): Proposal & { receipts: Receipt[] } {
    const draft: Proposal = { batch, checkpoints: chains.map((chain) => ({ chain, epoch: 0, root: "", depositsSeen: 0, payTo: [], payAmount: [], exitRoot: "", time: 0, steps: 0, depositOffset: 0, depositSteps: 0, traceRoot: "", finalRoot: "" })) };
    const { receipts, checkpoints } = this.replay(draft);
    return { batch, checkpoints, receipts };
  }

  /** Cosigner ou non : le membre ne se fie qu'à son propre calcul et à sa propre vue des chaînes. */
  review(p: Proposal): Verdict {
    for (const d of p.batch.deposits) {
      const real = this.view(d.chain, d.seq);
      if (!real || real.account !== d.account || real.amount !== d.amount) return { approve: false, reason: `dépôt ${d.chain} n° ${d.seq} : absent de la chaîne ou différent` };
    }
    let mine: Checkpoint[];
    try {
      mine = this.replay(p).checkpoints;
    } catch (e) {
      if (e instanceof Invalid) return { approve: false, reason: e.message };
      throw e;
    }
    if (canon(mine) !== canon(p.checkpoints)) return { approve: false, reason: "mon calcul ne donne pas ce point de contrôle" };
    return { approve: true };
  }
  /** Le lot a été accepté par le comité (point de contrôle inscrit sur la chaîne). */
  accept(p: Proposal): void {
    this.history.push({ batch: p.batch, checkpoints: p.checkpoints });
  }
}
