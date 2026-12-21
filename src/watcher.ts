// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Le veilleur : il relit chaque point de contrôle publié par le comité, rejoue le lot sur sa
// propre copie, et s'il trouve une étape fausse, prépare les appels à l'ancre-tribunal
// (src/court.ts) qui le prouvent. Il sait aussi répondre à une accusation ou à une demande de
// publication (c'est ce que fait un membre honnête du comité).
//
// Il ne parle à aucune chaîne : il rend une liste d'appels, dans l'ordre, à soumettre à l'ancre.
import { replayEntry } from "./court.ts";
import { addressOf, cellsRoot, chainWord, Invalid, Ledger, TAG, signatureParts, SPACE, stepTree, toWordOf, txBody, txHash, verifyTx, witness, word, ZERO32, type Batch, type Cell, type CellRef, type ChainView, type Checkpoint, type Genesis, type SignedTx } from "./offchain.ts";
import type { Arg } from "./scenario.ts";
import { hashWords } from "./wots.ts";

export interface Leaf {
  tx: string;
  ok: boolean;
  root: string;
}
/** Ce que le comité publie avec un point de contrôle : le lot, et la feuille de chaque étape. */
export interface Publication {
  checkpoint: Checkpoint;
  leaves: Leaf[];
  batch: Batch;
}
export interface Action {
  call: string;
  args: Record<string, Arg>;
  /** montant joint (caution) */
  value?: number;
  /** pourquoi cet appel */
  why: string;
}
/** Cellules par appel de chargement : au-delà, un programme Solana manque de mémoire. */
export const CHUNK = 8;

const noSig = { x_key: ZERO32, x_sig: [] as string[], x_path: [] as string[] };
const sigArgs = (s: SignedTx): Record<string, Arg> => {
  const p = signatureParts(s.sig);
  return p ? { x_key: p.key, x_sig: p.sig, x_path: p.path } : noSig;
};
const cut = <T>(list: T[]): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < list.length || !out.length; i += CHUNK) out.push(list.slice(i, i + CHUNK));
  return out;
};

export class Watcher {
  private genesis: Genesis;
  private chain: string;
  private view: ChainView;
  readonly bond: number;
  private history: Batch[] = [];

  constructor(genesis: Genesis, opts: { chain: string; view: ChainView; bond: number }) {
    this.genesis = genesis;
    this.chain = opts.chain;
    this.view = opts.view;
    this.bond = opts.bond;
  }

  /** L'état après les lots acceptés ; `before` : seulement ceux d'avant cette époque. */
  private replay(before?: number): Ledger {
    const ledger = new Ledger(this.genesis);
    for (const b of before === undefined ? this.history : this.history.slice(0, before - 1)) {
      ledger.apply(b);
      ledger.checkpoint(this.chain);
    }
    return ledger;
  }
  /** Le lot est honnête et son point de contrôle est inscrit : il entre dans l'histoire du veilleur. */
  accept(pub: Publication): void {
    this.history.push(pub.batch);
  }
  /** Séquestre par chaîne ? Et la chaîne que ce veilleur surveille. */
  get coins(): boolean {
    return this.genesis.coins === true;
  }
  get watched(): string {
    return this.chain;
  }
  /** Nombre de lots acceptés : la dernière époque que le veilleur a contrôlée. */
  get checked(): number {
    return this.history.length;
  }

  // ── les appels élémentaires

  private caseNew(pub: Publication, k: number, preRoot: string, tell: boolean, why: string): Action {
    const tree = stepTree(pub.leaves);
    const l = pub.leaves[k];
    const prev = k ? pub.leaves[k - 1] : undefined;
    return { call: "case_new", why, args: { e: pub.checkpoint.epoch, k, tx: l.tx, ok: l.ok, post: l.root, proof: tree.proof(k), pre_tx: prev?.tx ?? ZERO32, pre_ok: prev?.ok ?? false, pre: prev?.root ?? preRoot, pre_proof: prev ? tree.proof(k - 1) : [], tell } };
  }
  private loads(id: number, before: Cell[], after: Cell[], accessed: CellRef[]): { loads: Action[]; settles: Action[] } {
    const w = witness(before, after, accessed);
    const text = (x: bigint): string => x.toString();
    return {
      loads: w.loads.flatMap((l) => cut(l.cells).map((part, i, all) => ({ call: "load", why: `casier ${l.bucket} de l'état de départ`, args: { id, bucket: l.bucket, spaces: part.map((c) => text(c.space)), keys: part.map((c) => text(c.key)), values: part.map((c) => text(c.value)), path: i === all.length - 1 ? l.path : [] } }))),
      settles: w.settles.flatMap((l) => cut(l.cells).map((part, i, all) => ({ call: "settle", why: `casier ${l.bucket} après le rejeu`, args: { id, bucket: l.bucket, spaces: part.map((c) => text(c.space)), keys: part.map((c) => text(c.key)), path: i === all.length - 1 ? l.path : [] } }))),
    };
  }
  /** L'appel qui rejoue (ou seulement publie) la transaction `s`. */
  private runTx(id: number, s: SignedTx, sig: Record<string, Arg>): Action {
    const { tx } = s;
    const headArgs = { x_case: id, x_from: `0x${tx.from}`, x_nonce: tx.nonce };
    const { digest } = txBody(tx, this.genesis);
    if (digest) return { call: "tell_opaque", why: "transaction sans effet possible : son condensé", args: { ...headArgs, x_digest: digest } };
    if (tx.kind === "withdraw") return { call: "run_withdraw", why: "le retrait", args: { ...headArgs, ...(this.genesis.coins ? { x_chain: chainWord(tx.chain) } : {}), x_amount: tx.amount, x_to: toWordOf(tx.to), ...sig } };
    return { call: replayEntry(tx.program, tx.entry), why: `${tx.program}.${tx.entry}`, args: { ...headArgs, x_value: tx.value ?? "0", ...(tx.args as Record<string, Arg>), ...(this.genesis.coins ? { x_seen_chain: tx.seen ? chainWord(tx.seen.chain) : ZERO32, x_seen_acc: tx.seen?.acc ?? ZERO32 } : {}), ...sig } };
  }
  /** L'appel qui rejoue l'étape de dépôt `d` : vérifié par l'ancre s'il est de sa chaîne, simple crédit d'une autre monnaie sinon. */
  private runDeposit(id: number, d: Batch["deposits"][number]): Action {
    if (!this.genesis.coins || d.chain === this.chain) return { call: "run_deposit", why: "l'ancre compare au dépôt reçu", args: { x_case: id } };
    return { call: "run_foreign", why: `dépôt fait sur ${d.chain} : crédit d'une monnaie que cette ancre ne paie pas`, args: { x_case: id, x_account: d.account, x_seq: d.seq, x_chain: chainWord(d.chain), x_amount: d.amount } };
  }
  private failedTx(id: number, s: SignedTx): Action {
    return { call: "failed", why: "étape annoncée en échec : seul le rang du compte doit avancer", args: { x_case: id, x_from: `0x${s.tx.from}`, x_nonce: s.tx.nonce, x_body: txBody(s.tx, this.genesis).body } };
  }
  private direct(pub: Publication, k: number, id: number, pre: string, step: { before: Cell[]; after: Cell[]; accessed: CellRef[] }, middle: Action, why: string): Action[] {
    const { loads, settles } = this.loads(id, step.before, step.after, step.accessed);
    return [this.caseNew(pub, k, pre, false, why), ...loads, middle, ...settles, { call: "verdict", why: "comparer la racine recalculée à l'annonce", args: { id } }];
  }

  /**
   * Examine un point de contrôle publié. Rend la liste des appels qui établissent la fraude,
   * ou une liste vide s'il n'y a rien à redire. `id` : numéro du prochain dossier de l'ancre.
   */
  inspect(pub: Publication, id: number): Action[] {
    const e = pub.checkpoint.epoch;
    const ledger = this.replay(e);
    const pre = ledger.cellsRoot();
    const nDep = pub.batch.deposits.length;
    const demand = (k: number, why: string): Action => ({ call: "demand", why, value: this.bond, args: { e, k } });
    const accuse = (k: number, why: string): Action => ({ call: "accuse", why, value: this.bond, args: { e, k, tx: pub.leaves[k].tx, ok: pub.leaves[k].ok, post: pub.leaves[k].root, proof: stepTree(pub.leaves).proof(k) } });
    // ce qui est publié doit être ce sur quoi le comité s'est engagé
    if (pub.leaves.length !== pub.checkpoint.steps || stepTree(pub.leaves).root !== pub.checkpoint.traceRoot || pub.leaves.length !== nDep + pub.batch.txs.length) {
      return Array.from({ length: Math.max(0, pub.checkpoint.steps - nDep) }, (_, i) => demand(nDep + i, "les feuilles publiées ne sont pas celles du point de contrôle"));
    }
    // séquestre par chaîne : chaque rang est annoncé « dépôt de cette chaîne », « dépôt d'une autre » ou « transaction » ;
    // une étape annoncée pour ce qu'elle n'est pas ne peut pas être justifiée devant l'ancre
    if (this.genesis.coins) {
      const seenBefore = this.history.slice(0, e - 1).reduce((sum, b) => sum + b.deposits.filter((d) => d.chain === this.chain).length, 0);
      const { depositOffset: off, depositSteps: all } = pub.checkpoint;
      const own = pub.checkpoint.depositsSeen - seenBefore;
      const declared = (k: number): string => (k >= off && k < off + own ? "own" : k < all ? "foreign" : "tx");
      const real = (k: number): string => (k >= nDep ? "tx" : pub.batch.deposits[k].chain === this.chain ? "own" : "foreign");
      for (let k = 0; k < pub.leaves.length; k++) {
        if (declared(k) === real(k)) continue;
        if (declared(k) === "own") return [this.caseNew(pub, k, pre, false, "étape annoncée comme un dépôt de cette chaîne, qui n'en est pas un"), { call: "run_deposit", why: "l'ancre compare au dépôt reçu", args: { x_case: id } }];
        return [declared(k) === "foreign" ? demand(k, "étape annoncée comme un dépôt d'une autre chaîne, qui n'en est pas un") : accuse(k, "dépôt annoncé comme une transaction")];
      }
    }
    // dépôts : l'ancre connaît les vrais (ceux de sa chaîne ; ceux des autres chaînes sont l'affaire de leur tribunal)
    const real$: Batch["deposits"] = [];
    const depositHash = (d: Batch["deposits"][number]): string => hashWords([d.account, word(d.seq), hashWords([word(TAG.deposit), chainWord(d.chain), word(d.amount)])]);
    for (const [i, d] of pub.batch.deposits.entries()) {
      if (this.genesis.coins && d.chain !== this.chain) {
        // la feuille doit être celle de ce dépôt, réussi : sinon l'ancre le constate (échec annoncé) ou exige la publication
        if (!pub.leaves[i].ok) return [this.caseNew(pub, i, pre, false, "dépôt annoncé en échec"), this.runDeposit(id, d)];
        if (pub.leaves[i].tx !== depositHash(d)) return [demand(i, "le dépôt publié n'est pas celui de la feuille")];
        continue;
      }
      const real = this.view(d.chain, d.seq);
      // la feuille n'est pas celle du dépôt que l'ancre a reçu à ce rang : elle le constate seule
      if (d.chain !== this.chain || !real || pub.leaves[i].tx !== depositHash({ ...d, account: real.account, amount: real.amount })) return [this.caseNew(pub, i, pre, false, "dépôt absent de la chaîne ou différent"), { call: "run_deposit", why: "l'ancre compare au dépôt reçu", args: { x_case: id } }];
      // la feuille est la bonne mais le lot publié dit autre chose : c'est le vrai dépôt que le veilleur rejoue
      real$.push({ ...d, account: real.account, amount: real.amount });
    }
    const played: Batch = { ...pub.batch, deposits: pub.batch.deposits.map((d) => real$.find((r) => r.chain === d.chain && r.seq === d.seq) ?? d) };
    // transactions : signature et rang, dans l'ordre
    const rank = new Map<string, number>();
    for (const [i, s] of pub.batch.txs.entries()) {
      const k = nDep + i;
      if (pub.leaves[k].tx !== txHash(s.tx, this.genesis)) return [demand(k, "la transaction publiée n'est pas celle de la feuille")];
      if (!verifyTx(s, this.genesis)) return [accuse(k, "transaction non signée par son compte")];
      void rank;
    }
    try {
      ledger.apply(played);
    } catch (err) {
      if (!(err instanceof Invalid)) throw err;
      // une transaction hors de son rang : la chaîne le constate en ouvrant le rejeu
      const k = ledger.pendingSteps;
      const s = pub.batch.txs[k - nDep];
      if (!s) return [];
      const who = BigInt(addressOf(s.tx.from));
      const cells = ledger.cells();
      const { loads } = this.loads(id, cells, cells, [{ space: SPACE.nonce, key: who }]);
      return [this.caseNew(pub, k, pre, false, `lot invalide : ${err.message}`), ...loads, this.runTx(id, s, noSig)];
    }
    ledger.checkpoint(this.chain);
    const mine = ledger.closedSteps();
    for (let k = 0; k < mine.length; k++) {
      const [l, m] = [pub.leaves[k], mine[k]];
      if (l.ok === m.ok && l.root === m.root) continue;
      if (k < nDep) return this.direct(pub, k, id, pre, m, this.runDeposit(id, pub.batch.deposits[k]), "dépôt mal crédité");
      const s = pub.batch.txs[k - nDep];
      if (l.ok && !m.ok) return [accuse(k, "transaction annoncée réussie, qui échoue")];
      if (m.ok) return this.direct(pub, k, id, pre, m, this.runTx(id, s, noSig), l.ok ? "résultat annoncé faux" : "transaction annoncée en échec, qui réussit");
      return this.direct(pub, k, id, pre, m, this.failedTx(id, s), "échec annoncé avec un état qui a trop changé");
    }
    if (mine.length && pub.checkpoint.finalRoot !== mine.at(-1)!.root) {
      const k = mine.length - 1;
      return [{ call: "prove_final", why: "la racine finale n'est pas celle de la dernière étape", args: { e, tx: pub.leaves[k].tx, ok: pub.leaves[k].ok, post: pub.leaves[k].root, proof: stepTree(pub.leaves).proof(k) } }];
    }
    return [];
  }

  /** Fait rejouer par la chaîne l'étape `k` telle que le veilleur la connaît, sans signature : vérification directe. */
  challenge(pub: Publication, k: number, id: number): Action[] {
    const ledger = this.replay(pub.checkpoint.epoch);
    const pre = ledger.cellsRoot();
    ledger.apply(pub.batch);
    ledger.checkpoint(this.chain);
    const step = ledger.closedSteps()[k];
    const nDep = pub.batch.deposits.length;
    const middle: Action = k < nDep ? this.runDeposit(id, pub.batch.deposits[k]) : step.ok ? this.runTx(id, pub.batch.txs[k - nDep], noSig) : this.failedTx(id, pub.batch.txs[k - nDep]);
    return this.direct(pub, k, id, pre, step, middle, "vérification directe");
  }
  /** Cellules que toucherait un lot joué après l'histoire acceptée (pour savoir quels casiers apporter). */
  trial(batch: Batch): CellRef[] {
    const ledger = this.replay();
    ledger.apply(batch);
    ledger.checkpoint(this.chain);
    return ledger.closedSteps().flatMap((s) => s.accessed);
  }
  private rescued = new Set<number>();
  /** Mode secours : les appels qui apportent à l'ancre (dossier 0) les casiers de ces cellules, pris dans le dernier état accepté. */
  rescue(refs: CellRef[]): Action[] {
    const cells = this.replay().cells();
    return witness(cells, cells, refs)
      .loads.filter((l) => !this.rescued.has(l.bucket))
      .map((l) => {
        this.rescued.add(l.bucket);
        return { call: "load", why: `secours : casier ${l.bucket}`, args: { id: 0, bucket: l.bucket, spaces: l.cells.map((c) => c.space.toString()), keys: l.cells.map((c) => c.key.toString()), values: l.cells.map((c) => c.value.toString()), path: l.path } };
      });
  }

  /**
   * Répond pour une étape honnête : à une accusation (rejouer avec la signature du compte) ou à
   * une demande de publication (rendre public le contenu de la transaction).
   */
  defend(pub: Publication, k: number, id: number, against: "accuse" | "demand"): Action[] {
    const ledger = this.replay(pub.checkpoint.epoch);
    const pre = ledger.cellsRoot();
    ledger.apply(pub.batch);
    ledger.checkpoint(this.chain);
    const step = ledger.closedSteps()[k];
    const s = pub.batch.txs[k - pub.batch.deposits.length];
    // un dépôt d'une autre chaîne dont on exige la publication : son contenu suffit
    const d = pub.batch.deposits[k];
    if (step && d && this.genesis.coins && d.chain !== this.chain && against === "demand") return [this.caseNew(pub, k, pre, true, "publication du dépôt"), this.runDeposit(id, d)];
    if (!step || !s) throw new Error(`étape ${k} : pas une transaction du lot`);
    if (against === "demand") return [this.caseNew(pub, k, pre, true, "publication de l'étape"), this.runTx(id, s, sigArgs(s))];
    if (!step.ok) return [{ call: "answer_failed", why: "la transaction en échec est bien signée", args: { e: pub.checkpoint.epoch, k, x_from: `0x${s.tx.from}`, x_nonce: s.tx.nonce, x_body: txBody(s.tx, this.genesis).body, ...sigArgs(s) } }];
    return this.direct(pub, k, id, pre, step, this.runTx(id, s, sigArgs(s)), "réponse à l'accusation : rejeu avec la signature");
  }
}

/**
 * Le ménage d'un dossier clos : les appels `sweep` qui effacent de l'ancre les cellules apportées
 * et écrites par ces appels (ceux d'une contestation : load, rejeu, settle).
 */
export function sweepOf(actions: Action[]): Action[] {
  const buckets = new Map<number, Map<string, { space: string; key: string }>>();
  let id: Arg = 0;
  for (const a of actions) {
    if (a.call !== "load" && a.call !== "settle") continue;
    id = a.args.id;
    const cells = buckets.get(Number(a.args.bucket)) ?? new Map<string, { space: string; key: string }>();
    buckets.set(Number(a.args.bucket), cells);
    (a.args.spaces as string[]).forEach((space, i) => cells.set(`${space}:${(a.args.keys as string[])[i]}`, { space, key: (a.args.keys as string[])[i] }));
  }
  return [...buckets].flatMap(([bucket, cells]) => cut([...cells.values()]).map((part) => ({ call: "sweep", why: `ménage du casier ${bucket}`, args: { id, bucket, spaces: part.map((c) => c.space), keys: part.map((c) => c.key) } })));
}

/** Ce qu'un comité honnête publie pour un lot : son point de contrôle et les feuilles. */
export function publish(ledger: Ledger, batch: Batch, chain: string): Publication {
  ledger.apply(batch);
  const checkpoint = ledger.checkpoint(chain);
  return { checkpoint, leaves: ledger.closedSteps().map((s) => ({ tx: s.tx, ok: s.ok, root: s.root })), batch };
}
/** Arguments de l'appel `checkpoint` de l'ancre-tribunal. */
export const checkpointArgs = (c: Checkpoint, signers: number[], coins = false): Record<string, Arg> => ({ next_epoch: c.epoch, trace: c.traceRoot, steps: c.steps, final_root: c.finalRoot, batch_time: c.time, deposits_seen: c.depositsSeen, ...(coins ? { deposit_offset: c.depositOffset, deposit_steps: c.depositSteps } : {}), signer_ix: signers });
/** Racine de l'état avant tout lot. */
export const GENESIS_ROOT = cellsRoot([]);

// ── le veilleur devant une vraie ancre

export interface Sent {
  ok: boolean;
  error?: string;
  returned?: unknown;
  gas?: bigint;
}
/** Ce qu'il faut d'une chaîne : lire l'état de l'ancre, et l'appeler. */
export interface AnchorPort {
  read(state: string, key?: unknown): Promise<unknown>;
  send(call: string, args: Record<string, unknown>, value?: number | bigint): Promise<Sent>;
  now(): Promise<number>;
}
/** Le numéro de dossier est celui que l'ancre a rendu à `case_new`, pas celui qu'on avait prévu (un autre a pu en ouvrir un entre-temps). */
function withCase(actions: Action[], from: number, real: number): void {
  // `id` est le dossier pour load, settle et verdict ; ailleurs c'est `x_case` (et `id` peut être un argument du programme rejoué)
  for (const a of actions.slice(from)) a.args[["load", "settle", "verdict", "sweep"].includes(a.call) ? "id" : "x_case"] = real;
}
export interface Report {
  epoch: number;
  /** rien à redire ; fraude établie ; en attente d'une échéance ; point de contrôle introuvable hors chaîne */
  outcome: "ok" | "fraud" | "waiting" | "unpublished";
  why?: string;
  calls: { call: string; result: Sent }[];
}
const stepKey = (e: number, k: number): string => hashWords([word(e), word(k)]);

/**
 * Une ronde du veilleur : pour chaque époque inscrite qu'il n'a pas encore contrôlée, il prend le
 * lot publié (`fetch`), vérifie que c'est bien celui que l'ancre a inscrit, le contrôle, et
 * soumet lui-même les appels qui prouvent une fraude. Il relance aussi ses accusations et ses
 * demandes restées sans réponse une fois leur échéance passée.
 */
export async function patrol(w: Watcher, anchor: AnchorPort, fetch: (epoch: number) => Promise<Publication | undefined>, waiting: { call: "convict" | "convict_silent"; e: number; k: number }[] = []): Promise<Report[]> {
  const reports: Report[] = [];
  const submit = async (actions: Action[], report: Report): Promise<void> => {
    for (const [i, a] of actions.entries()) {
      const result = await anchor.send(a.call, a.args, a.value ?? 0);
      report.calls.push({ call: a.call, result });
      if (!result.ok && result.error !== "AlreadyDone") break;
      if (a.call === "case_new" && result.returned !== undefined) withCase(actions, i + 1, Number(result.returned));
      if (a.call === "accuse") waiting.push({ call: "convict", e: Number(a.args.e), k: Number(a.args.k) });
      if (a.call === "demand") waiting.push({ call: "convict_silent", e: Number(a.args.e), k: Number(a.args.k) });
    }
  };
  // échéances passées : l'accusé n'a pas répondu
  for (const item of [...waiting]) {
    const result = await anchor.send(item.call, { e: item.e, k: item.k });
    if (result.ok) reports.push({ epoch: item.e, outcome: "fraud", why: "pas de réponse avant l'échéance", calls: [{ call: item.call, result }] });
    if (result.ok || result.error !== "TooEarly") waiting.splice(waiting.indexOf(item), 1);
  }
  if (await anchor.read("fraud")) return reports;
  const head = Number(await anchor.read("head"));
  for (let e = w.checked + 1; e <= head; e++) {
    const report: Report = { epoch: e, outcome: "ok", calls: [] };
    reports.push(report);
    const [trace, steps, finalRoot, time, seen, seenBefore] = [String(await anchor.read("cp_trace", e)), Number(await anchor.read("cp_steps", e)), String(await anchor.read("cp_final", e)), Number(await anchor.read("cp_time", e)), Number(await anchor.read("cp_seen", e)), Number(await anchor.read("cp_seen", e - 1))];
    const pub = await fetch(e);
    // séquestre par chaîne : l'ancre a aussi inscrit où sont ses dépôts parmi ceux du lot
    const [off, dsteps] = w.coins ? [Number(await anchor.read("cp_off", e)), Number(await anchor.read("cp_dsteps", e))] : [0, seen - seenBefore];
    const own = (k: number): boolean => k >= off && k < off + (seen - seenBefore);
    const mine = pub ? (w.coins ? pub.batch.deposits.filter((d) => d.chain === w.watched).length : pub.batch.deposits.length) : 0;
    const same = pub && pub.leaves.length === steps && (steps === 0 || stepTree(pub.leaves).root === trace) && mine === seen - seenBefore && pub.batch.time === time;
    if (!pub || !same) {
      // l'ancre a inscrit un lot que personne ne publie : exiger chaque étape (sauf ses propres dépôts, qu'elle connaît)
      report.outcome = "unpublished";
      report.why = pub ? "le lot publié n'est pas celui que l'ancre a inscrit" : "aucun lot publié pour cette époque";
      const open = waiting.filter((x) => x.e === e).map((x) => x.k);
      await submit(Array.from({ length: steps }, (_, k) => k).filter((k) => !own(k) && !open.includes(k)).map((k) => ({ call: "demand", why: report.why!, value: w.bond, args: { e, k } })), report);
      break;
    }
    // ce que l'ancre a inscrit fait foi, pas ce que le comité dit avoir inscrit
    const actions = w.inspect({ ...pub, checkpoint: { ...pub.checkpoint, epoch: e, steps, traceRoot: trace, finalRoot, time, depositsSeen: seen, depositOffset: off, depositSteps: dsteps } }, Number(await anchor.read("cases")) + 1);
    if (!actions.length) {
      w.accept(pub);
      continue;
    }
    report.why = actions[0].why;
    if (waiting.some((x) => x.e === e)) {
      report.outcome = "waiting";
      break;
    }
    await submit(actions, report);
    report.outcome = (await anchor.read("fraud")) ? "fraud" : "waiting";
    break;
  }
  return reports;
}

/**
 * Le travail d'un lecteur (lecture entre chaînes) : rapporter à l'ancre `to` ce qu'il lit sur
 * l'ancre `from`, celle de la chaîne `chain` — les époques qui y sont scellées, et son arrêt s'il a
 * eu lieu. `send` soumet l'appel à `to`, cosigné par assez de lecteurs.
 */
export async function relay(chain: string, from: AnchorPort, to: AnchorPort, send: (call: string, args: Record<string, Arg>) => Promise<Sent>): Promise<{ call: string; epoch: number; result: Sent }[]> {
  const out: { call: string; epoch: number; result: Sent }[] = [];
  const where = chainWord(chain);
  const [sealed, done] = [Number(await from.read("sealed")), Number(await to.read("finalized"))];
  for (let e = done + 1; e <= sealed; e++) {
    if (await to.read("rd_has", hashWords([where, word(e)]))) continue;
    out.push({ call: "read_sealed", epoch: e, result: await send("read_sealed", { chain: where, e, root: String(await from.read("cp_final", e)) }) });
  }
  if (await from.read("halted")) {
    // arrêtée, l'ancre lue n'inscrira plus rien après sa dernière époque : l'autre s'arrête au même point
    const upto = Number(await from.read("head"));
    if (!(await to.read("cut")) || Number(await to.read("head")) > upto) out.push({ call: "read_halted", epoch: upto, result: await send("read_halted", { chain: where, upto }) });
  }
  return out;
}

/**
 * Le rôle inverse, celui d'un membre honnête du comité : répondre aux accusations et aux demandes
 * de publication qui visent les époques en attente. `pubs` : les lots de ces époques.
 */
export async function guard(w: Watcher, anchor: AnchorPort, pubs: (epoch: number) => Publication | undefined): Promise<{ epoch: number; k: number; against: "accuse" | "demand"; calls: { call: string; result: Sent }[] }[]> {
  const out: { epoch: number; k: number; against: "accuse" | "demand"; calls: { call: string; result: Sent }[] }[] = [];
  const [finalized, head] = [Number(await anchor.read("finalized")), Number(await anchor.read("head"))];
  for (let e = finalized + 1; e <= head; e++) {
    if (Number(await anchor.read("blocks", e)) === 0) continue;
    const pub = pubs(e);
    if (!pub) continue;
    for (let k = 0; k < pub.leaves.length; k++) {
      // un dépôt ne se demande que s'il vient d'une autre chaîne (séquestre par chaîne)
      if (k < pub.batch.deposits.length && !(w.coins && pub.batch.deposits[k].chain !== w.watched)) continue;
      for (const [state, against] of [["dem_open", "demand"], ["acc_open", "accuse"]] as const) {
        if (!(await anchor.read(state, stepKey(e, k)))) continue;
        const calls: { call: string; result: Sent }[] = [];
        const actions = w.defend(pub, k, Number(await anchor.read("cases")) + 1, against);
        // le dossier jugé, on efface ce qu'il a fait écrire à l'ancre
        actions.push(...sweepOf(actions));
        for (const [i, a] of actions.entries()) {
          const result = await anchor.send(a.call, a.args, a.value ?? 0);
          calls.push({ call: a.call, result });
          if (!result.ok) break;
          if (a.call === "case_new" && result.returned !== undefined) withCase(actions, i + 1, Number(result.returned));
        }
        out.push({ epoch: e, k, against, calls });
      }
    }
  }
  return out;
}
