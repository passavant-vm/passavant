#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Un membre du comité comme processus : `node src/offchain-node.ts config.json`
//
// Chaque membre écoute en HTTP (localhost par défaut) et parle aux autres par le réseau.
//   POST /tx        un utilisateur dépose une transaction signée (file d'attente du proposant)
//   POST /propose   ce membre propose un lot : il le fait contrôler par les autres, et si le
//                   seuil approuve, le diffuse comme accepté. Réponse : le lot, les points de
//                   contrôle et les approbations signées.
//   POST /review    un autre membre demande : cosignerais-tu ? Réponse signée, ou le refus motivé.
//   POST /accept    un lot approuvé par le seuil (approbations signées à l'appui) entre dans l'histoire.
//   GET  /pending   le lot que ce membre sait à moitié inscrit (proposé ou cosigné par lui)
//   POST /resume    termine un lot resté inscrit sur une ancre et pas sur une autre (fait aussi tout
//                   seul avant chaque proposition)
//   GET  /status    nom, clé publique, empreinte courante, nombre de lots.
//   POST /catchup   rattrape les lots manqués auprès des autres membres (fait aussi tout seul avant
//                   chaque contrôle) : chaque lot est vérifié comme s'il arrivait par /accept.
//   GET  /publication?n=1   le lot accepté de rang n, ses points de contrôle et la feuille de chaque
//                   étape : ce qu'il faut à un veilleur (src/watcher.ts) pour le contrôler.
//
// Personne n'est cru sur parole : un lot est rejoué avant d'être approuvé ou accepté, et une
// approbation ne compte que si sa signature est celle d'un membre connu.
// La vue de la chaîne (les dépôts à l'ancre) est soit un fichier JSON par membre, soit — avec
// `anchor` dans la configuration — l'ancre-tribunal d'un nœud EVM : les dépôts y sont relus, le
// point de contrôle d'un lot approuvé y est inscrit (cosigné par les membres, POST /cosign), et
// un lot n'entre dans l'histoire d'un membre que si l'ancre l'a bien inscrit.
import fs from "node:fs";
import http from "node:http";
import type { PivotModule } from "./ir.ts";
import { courtAnchor, type CourtOptions } from "./court.ts";
import { CasperAnchor } from "./casper-anchor.ts";
import { EvmAnchor } from "./evm-anchor.ts";
import { SolanaAnchor } from "./solana-anchor.ts";
import { Keypair } from "@solana/web3.js";
import { checkpointArgs } from "./watcher.ts";
import { canon, Member, memberKey, memberVerify, type Batch, type ChainView, type Checkpoint, type Deposit, type EscrowRule, type Genesis, type Proposal, type Receipt, type SignedTx } from "./offchain.ts";

export interface NodeConfig {
  name: string;
  /** graine de la clé du membre (32 octets en hexadécimal) : le secret du membre */
  seed: string;
  port: number;
  host?: string;
  /** tous les membres, celui-ci compris : nom, adresse, clé publique */
  members: { name: string; url: string; publicKey: string }[];
  threshold: number;
  chains: string[];
  /** programmes de l'origine : fichiers au format pivot (JSON) */
  programs: { name: string; file: string; escrow?: EscrowRule[] }[];
  /** séquestre par chaîne : chaque chaîne a sa monnaie hors chaîne (voir `Genesis.coins`) */
  coins?: boolean;
  /** séquestre par chaîne : une ancre-tribunal par chaîne (à la place de `anchor`) ; un lot est inscrit sur chacune */
  anchors?: NonNullable<NodeConfig["anchor"]>[];
  /**
   * Dossier où ce membre garde, d'un redémarrage à l'autre : les lots entrés dans son histoire
   * (`history.jsonl`, avec leurs approbations) et le lot en cours d'inscription qu'il a proposé ou
   * cosigné (`pending.json`). Sans lui, tout est en mémoire.
   */
  store?: string;
  /** vue de la chaîne de ce membre : fichier JSON `[{chain, seq, account, amount}]` (inutile avec `anchor`) */
  deposits?: string;
  /**
   * L'ancre-tribunal sur un nœud EVM. Le comité inscrit à l'ancre doit être dans l'ordre de
   * `members`. La clé du compte de ce membre sur la chaîne n'est jamais dans ce fichier : `keyEnv`
   * nomme la variable d'environnement qui la contient.
   */
  anchor?: {
    kind?: "evm" | "solana" | "casper";
    rpc: string;
    host: string;
    id: string | number;
    chain: string;
    /** Casper : la variable nomme le FICHIER de la clé (PEM), pas la clé */
    keyEnv: string;
    court?: Omit<CourtOptions, "programs" | "chain">;
    /** Casper : nom de la chaîne, flux d'événements du nœud, binaire du pilote */
    casper?: { chainName: string; events: string; driver: string };
  };
}
export interface Approval {
  member: string;
  /** signature ed25519 de l'approbation par la clé du membre */
  sig: string;
}
/** Ce qu'un membre signe quand il approuve : les points de contrôle, et le lot dont ils viennent. */
export const approvalText = (p: Proposal): string => canon({ approve: "pivot-checkpoint", batch: p.batch, checkpoints: p.checkpoints });

function verifyApproval(p: Proposal, a: Approval, members: NodeConfig["members"]): boolean {
  const m = members.find((x) => x.name === a.member);
  if (!m) return false;
  return memberVerify(m.publicKey, approvalText(p), a.sig);
}
/** Approbations valides de membres distincts. */
export function countApprovals(p: Proposal, approvals: Approval[], members: NodeConfig["members"]): number {
  return new Set(approvals.filter((a) => verifyApproval(p, a, members)).map((a) => a.member)).size;
}

export interface ProposeResult {
  accepted: boolean;
  proposal: Proposal;
  receipts: Receipt[];
  approvals: Approval[];
  refusals: { member: string; reason: string }[];
  /** un lot resté à moitié inscrit a d'abord été repris (ou, si `accepted` est faux, n'a pas pu l'être) */
  resumed?: boolean;
}

export function startNode(cfg: NodeConfig): Promise<http.Server> {
  const key = memberKey(cfg.seed);
  const self = cfg.members.find((m) => m.name === cfg.name);
  if (!self || self.publicKey !== key.publicKey) throw new Error(`${cfg.name} : sa clé publique ne figure pas dans la liste des membres`);
  const genesis: Genesis = { programs: cfg.programs.map((p) => ({ name: p.name, module: JSON.parse(fs.readFileSync(p.file, "utf8")) as PivotModule, ...(p.escrow ? { escrow: p.escrow } : {}) })), chains: cfg.chains, ...(cfg.coins ? { coins: true } : {}) };
  type Client = EvmAnchor | SolanaAnchor | CasperAnchor;
  const connect = (a: NonNullable<NodeConfig["anchor"]>): Client => {
    const chainKey = process.env[a.keyEnv];
    if (!chainKey) throw new Error(`${cfg.name} : la variable ${a.keyEnv} (clé du compte sur la chaîne) est vide`);
    const court = courtAnchor({ ...a.court, programs: genesis.programs, chain: a.chain, ...(cfg.coins ? { coins: true } : {}) });
    if (a.kind === "casper") {
      if (!a.casper) throw new Error(`${cfg.name} : anchor.casper manque`);
      return new CasperAnchor({ node: a.rpc, ...a.casper, secretKeyPath: chainKey }, { host: a.host, id: Number(a.id) }, court);
    }
    // Solana : la clé est une graine de 32 octets en hexadécimal
    return a.kind === "solana" ? new SolanaAnchor({ ...a, id: Number(a.id) }, court, Keypair.fromSeed(Buffer.from(chainKey.replace(/^0x/, ""), "hex"))) : new EvmAnchor({ ...a, id: String(a.id) }, court, chainKey);
  };
  /** les ancres, dans l'ordre des chaînes de l'origine */
  const anchors = new Map<string, Client>([...(cfg.anchors ?? []), ...(cfg.anchor ? [cfg.anchor] : [])].sort((a, b) => cfg.chains.indexOf(a.chain) - cfg.chains.indexOf(b.chain)).map((a) => [a.chain, connect(a)]));
  const order = (a: Deposit, b: Deposit): number => (a.chain === b.chain ? a.seq - b.seq : cfg.coins ? cfg.chains.indexOf(a.chain) - cfg.chains.indexOf(b.chain) : a.chain < b.chain ? -1 : 1);
  // la vue des chaînes est relue à chaque contrôle : elles avancent
  let onChain: Deposit[] = [];
  const refresh = async (): Promise<Deposit[]> => (onChain = anchors.size ? (await Promise.all([...anchors].map(([chain, a]) => a.deposits(chain)))).flat() : (JSON.parse(fs.readFileSync(cfg.deposits!, "utf8")) as Deposit[]));
  const view: ChainView = (chain, seq) => onChain.find((d) => d.chain === chain && d.seq === seq);
  /** les points de contrôle d'un lot qui vont à une ancre */
  const anchored = (p: Proposal): [Client, Checkpoint][] => [...anchors].flatMap(([chain, a]): [Client, Checkpoint][] => p.checkpoints.filter((c) => c.chain === chain).map((c) => [a, c]));
  /** L'ancre a-t-elle inscrit ce point de contrôle ? */
  const inscribed = async (a: Client, c: Checkpoint): Promise<boolean> => String(await a.read("cp_trace", c.epoch)) === c.traceRoot && String(await a.read("cp_final", c.epoch)) === c.finalRoot && Number(await a.read("head")) >= c.epoch;
  const cpArgs = (c: Checkpoint, signer_ix: number[]) => checkpointArgs(c, signer_ix, cfg.coins === true);
  const member = new Member(cfg.name, genesis, view);
  const queue: SignedTx[] = [];
  let batches = 0;
  const published: { batch: Batch; checkpoints: Checkpoint[]; checkpoint: Checkpoint; leaves: { tx: string; ok: boolean; root: string }[]; approvals: Approval[] }[] = [];
  let credited = new Map<string, number>(cfg.chains.map((c) => [c, 0]));
  /** lot que ce membre a proposé et qui n'est inscrit que sur une partie des ancres */
  let stuck: Proposal | undefined;
  /** dernier lot dont ce membre a cosigné l'inscription */
  let cosigned: Proposal | undefined;
  /** dernière époque de chaque chaîne entrée dans l'histoire de ce membre */
  const epochs = new Map<string, number>();
  // ── ce qui survit à un redémarrage
  const files = cfg.store ? { history: `${cfg.store}/history.jsonl`, pending: `${cfg.store}/pending.json` } : undefined;
  if (cfg.store) fs.mkdirSync(cfg.store, { recursive: true });
  let loading = false;
  /** Note sur disque le lot en cours (écrit à côté puis renommé : jamais de fichier à moitié écrit). */
  const keep = (): void => {
    if (!files) return;
    fs.writeFileSync(`${files.pending}.tmp`, JSON.stringify({ stuck, cosigned }));
    fs.renameSync(`${files.pending}.tmp`, files.pending);
  };
  const approve = (p: Proposal): Approval => ({ member: cfg.name, sig: key.sign(approvalText(p)) });

  const post = async (url: string, body: unknown): Promise<unknown> => {
    const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(20_000) });
    return r.json();
  };

  type Refusal = { member: string; reason: string };
  /** Fait contrôler un lot par les autres membres : les approbations signées (la sienne comprise) et les refus. */
  async function collect(proposal: Proposal): Promise<{ approvals: Approval[]; refusals: Refusal[] }> {
    const approvals: Approval[] = [approve(proposal)];
    const refusals: Refusal[] = [];
    await Promise.all(
      cfg.members
        .filter((m) => m.name !== cfg.name)
        .map(async (m) => {
          try {
            const r = (await post(`${m.url}/review`, proposal)) as { approve: boolean; reason?: string; approval?: Approval };
            if (r.approve && r.approval && verifyApproval(proposal, r.approval, cfg.members)) approvals.push(r.approval);
            else refusals.push({ member: m.name, reason: r.reason ?? "approbation invalide" });
          } catch (e) {
            refusals.push({ member: m.name, reason: `injoignable (${e instanceof Error ? e.message : String(e)})` });
          }
        }),
    );
    return { approvals, refusals };
  }
  /**
   * Inscrit un lot approuvé à chaque ancre : ce membre appelle, d'autres approbateurs cosignent jusqu'au
   * seuil. Une ancre qui a déjà ce point de contrôle est passée : c'est ce qui permet de reprendre une
   * inscription restée à moitié faite. Rend le nombre d'ancres qui portent le lot, et ce qui a manqué.
   */
  async function inscribe(proposal: Proposal, approvals: Approval[]): Promise<{ done: number; refusals: Refusal[] }> {
    const refusals: Refusal[] = [];
    let done = 0;
    for (const [anchor, cp] of anchored(proposal)) {
      try {
        if (await inscribed(anchor, cp)) {
          done++;
          continue;
        }
        const ix = (name: string): number => cfg.members.findIndex((m) => m.name === name);
        const others = approvals.map((a) => a.member).filter((n) => n !== cfg.name).slice(0, cfg.threshold - 1);
        const signer_ix = [cfg.name, ...others].map(ix).sort((a, b) => a - b);
        const args = cpArgs(cp, signer_ix);
        const records: string[] = [];
        const cosigners: string[] = [];
        for (const name of others) cosigners.push(String(await anchor.read("member", ix(name))));
        const request = await anchor.cosignRequest("checkpoint", args, cosigners);
        for (const name of others) {
          const r = (await post(`${cfg.members[ix(name)].url}/cosign`, { proposal, request, signer_ix, chain: cp.chain }).catch((e: unknown) => ({ reason: String(e) }))) as { record?: string; reason?: string };
          if (r.record) records.push(r.record);
          else refusals.push({ member: name, reason: `cosignature refusée : ${r.reason ?? "?"}` });
        }
        const sent = records.length === others.length ? await anchor.sendCosigned("checkpoint", args, request, records) : { ok: false, error: "cosignatures manquantes" };
        if (sent.ok) done++;
        else refusals.push({ member: `ancre ${cp.chain}`, reason: sent.error ?? "refus" });
      } catch (e) {
        // nœud de la chaîne injoignable, compte sans de quoi payer : l'ancre reste à faire
        refusals.push({ member: `ancre ${cp.chain}`, reason: e instanceof Error ? e.message : String(e) });
      }
    }
    return { done, refusals };
  }
  const settle = async (proposal: Proposal, approvals: Approval[]): Promise<void> => {
    accept(proposal, approvals);
    // les membres injoignables ou en désaccord recevront le lot quand ils reviendront (non fait ici)
    await Promise.all(cfg.members.filter((m) => m.name !== cfg.name).map((m) => post(`${m.url}/accept`, { proposal, approvals }).catch(() => undefined)));
  };
  const same = (a: Proposal, b: Proposal): boolean => canon({ batch: a.batch, checkpoints: a.checkpoints }) === canon({ batch: b.batch, checkpoints: b.checkpoints });
  /** Ce lot est-il déjà inscrit à au moins une ancre, à la place du prochain lot de l'histoire ? */
  const begun = async (p: Proposal): Promise<boolean> => {
    for (const [a, c] of anchored(p)) if (c.epoch === (epochs.get(c.chain) ?? 0) + 1 && (await inscribed(a, c))) return true;
    return false;
  };
  /**
   * Reprise. Un lot peut être resté inscrit sur une ancre et pas sur une autre (nœud d'une chaîne en
   * panne, membre arrêté en cours de route) : tant qu'il n'est pas terminé, aucun autre lot ne peut
   * suivre, puisque l'ancre servie attend la suite de CE lot. N'importe quel membre le termine : celui
   * qui l'a proposé le garde, ceux qui l'ont cosigné aussi ; il le fait recontrôler, l'inscrit là où il
   * manque, puis le fait entrer dans l'histoire de tous.
   */
  async function resume(): Promise<{ ok: boolean; resumed?: Proposal; refusals: Refusal[] }> {
    await refresh();
    await catchUp();
    let ahead = false;
    for (const [chain, a] of anchors) if (Number(await a.read("head")) > (epochs.get(chain) ?? 0)) ahead = true;
    if (!ahead) {
      // rien d'inscrit nulle part : un lot simplement refusé, ses transactions attendent le suivant
      if (stuck) queue.unshift(...stuck.batch.txs);
      stuck = undefined;
      keep();
      return { ok: true, refusals: [] };
    }
    // le lot en cours : le sien, celui qu'il a cosigné, ou celui qu'un autre membre a gardé
    const candidates: Proposal[] = [stuck, cosigned].filter((p): p is Proposal => p !== undefined);
    for (const m of cfg.members.filter((x) => x.name !== cfg.name)) {
      try {
        const r = await fetch(`${m.url}/pending`, { signal: AbortSignal.timeout(5_000) });
        if (r.ok) candidates.push((await r.json()) as Proposal);
      } catch {
        /* membre injoignable : au suivant */
      }
    }
    let proposal: Proposal | undefined;
    for (const p of candidates) if (await begun(p)) proposal = p;
    if (!proposal) return { ok: false, refusals: [{ member: "ancre", reason: "une ancre porte un lot qu'aucun membre joignable ne connaît" }] };
    const { approvals, refusals } = await collect(proposal);
    if (countApprovals(proposal, approvals, cfg.members) < cfg.threshold) return { ok: false, resumed: proposal, refusals };
    const r = await inscribe(proposal, approvals);
    if (r.done < anchored(proposal).length) return { ok: false, resumed: proposal, refusals: [...refusals, ...r.refusals] };
    await settle(proposal, approvals);
    if (stuck && !same(stuck, proposal)) queue.unshift(...stuck.batch.txs);
    stuck = undefined;
    keep();
    return { ok: true, resumed: proposal, refusals: [] };
  }

  async function propose(time: number | undefined, chains: string[]): Promise<ProposeResult> {
    // d'abord terminer un lot resté à moitié inscrit : rien ne peut le suivre avant
    const before = await resume();
    if (!before.ok) return { accepted: false, proposal: before.resumed ?? { batch: { time: 0, deposits: [], txs: [] }, checkpoints: [] }, receipts: [], approvals: [], refusals: before.refusals, resumed: before.resumed !== undefined };
    // dépôts que ce membre voit sur la chaîne et qui ne sont pas encore crédités
    const all = await refresh();
    // sans heure donnée : celle de la chaîne (l'ancre refuse une heure en avance sur la sienne)
    // (avec plusieurs ancres : la plus en retard des horloges)
    time ??= anchors.size ? Math.min(...(await Promise.all([...anchors.values()].map((a) => a.now())))) : Math.floor(Date.now() / 1000);
    const deposits = all.filter((d) => d.seq > (credited.get(d.chain) ?? 0)).sort(order);
    const batch: Batch = { time, deposits, txs: queue.splice(0) };
    const { checkpoints, receipts } = member.propose(batch, chains);
    const proposal: Proposal = { batch, checkpoints };
    const { approvals, refusals } = await collect(proposal);
    let accepted = countApprovals(proposal, approvals, cfg.members) >= cfg.threshold;
    let done = 0;
    if (accepted) {
      const r = await inscribe(proposal, approvals);
      done = r.done;
      refusals.push(...r.refusals);
      accepted = r.done === anchored(proposal).length;
    }
    if (accepted) await settle(proposal, approvals);
    // inscrit sur une ancre mais pas sur toutes : le lot reste à terminer, ses transactions ne sont pas rejouées ailleurs
    else if (done > 0) {
      stuck = proposal;
      keep();
    }
    else queue.unshift(...batch.txs); // lot refusé : les transactions attendent le suivant
    return { accepted, proposal, receipts, approvals, refusals, ...(before.resumed ? { resumed: true } : {}) };
  }
  /** Contrôle un lot reçu d'un autre membre comme s'il était proposé, puis l'accepte. */
  async function receive(proposal: Proposal, approvals: Approval[]): Promise<{ accepted: boolean; reason?: string }> {
    // déjà dans l'histoire : rien à refaire
    if (published.some((x) => canon({ batch: x.batch, checkpoints: x.checkpoints }) === canon({ batch: proposal.batch, checkpoints: proposal.checkpoints }))) return { accepted: true };
    // ni le nombre annoncé ni l'expéditeur ne sont crus : signatures comptées, lot rejoué
    if (countApprovals(proposal, approvals, cfg.members) < cfg.threshold) return { accepted: false, reason: "pas assez d'approbations valides" };
    await refresh();
    const v = member.review(proposal);
    if (!v.approve) return { accepted: false, reason: v.reason };
    for (const [a, c] of anchored(proposal)) if (!(await inscribed(a, c))) return { accepted: false, reason: `l'ancre ${c.chain} n'a pas inscrit ce point de contrôle` };
    accept(proposal, approvals);
    return { accepted: true };
  }
  /** Rattrape les lots manqués : demande aux autres membres le lot suivant, tant qu'il y en a un de valable. */
  async function catchUp(): Promise<number> {
    for (let again = true; again; ) {
      again = false;
      for (const m of cfg.members.filter((x) => x.name !== cfg.name)) {
        try {
          const r = await fetch(`${m.url}/publication?n=${batches + 1}`, { signal: AbortSignal.timeout(5_000) });
          if (!r.ok) continue;
          const pub = (await r.json()) as { batch: Batch; checkpoints: Checkpoint[]; approvals: Approval[] };
          if ((await receive({ batch: pub.batch, checkpoints: pub.checkpoints }, pub.approvals ?? [])).accepted) {
            again = true;
            break;
          }
        } catch {
          /* membre injoignable : au suivant */
        }
      }
    }
    return batches;
  }
  function accept(p: Proposal, approvals: Approval[]): void {
    member.accept(p);
    batches++;
    published.push({ batch: p.batch, checkpoints: p.checkpoints, checkpoint: p.checkpoints[0], approvals, leaves: member.ledger().closedSteps().map((s) => ({ tx: s.tx, ok: s.ok, root: s.root })) });
    for (const d of p.batch.deposits) credited.set(d.chain, d.seq);
    for (const c of p.checkpoints) epochs.set(c.chain, c.epoch);
    if (files && !loading) fs.appendFileSync(files.history, `${JSON.stringify({ proposal: p, approvals })}\n`);
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://local");
    const reply = (code: number, body: unknown): void => {
      res.writeHead(code, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(body));
    };
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 8 << 20) req.destroy();
      else chunks.push(c);
    });
    req.on("end", () => {
      void (async () => {
        try {
          const body = chunks.length ? (JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown) : undefined;
          if (req.method === "GET" && url.pathname === "/status") reply(200, { name: cfg.name, publicKey: key.publicKey, root: member.ledger().root(), batches, queued: queue.length });
          else if (req.method === "GET" && url.pathname === "/publication") {
            // `chain` : le point de contrôle de cette chaîne (un veilleur par chaîne)
            const pub = published[Number(url.searchParams.get("n") ?? "0") - 1];
            const mine = pub?.checkpoints.find((c) => c.chain === url.searchParams.get("chain"));
            reply(pub ? 200 : 404, pub ? { ...pub, ...(mine ? { checkpoint: mine } : {}) } : { error: "lot inconnu" });
          } else if (req.method === "GET" && url.pathname === "/pending") {
            // le lot que ce membre sait en cours d'inscription (proposé ou cosigné par lui), s'il n'est pas déjà dans l'histoire
            const p = [stuck, cosigned].find((x) => x !== undefined && !published.some((y) => same(x, { batch: y.batch, checkpoints: y.checkpoints })));
            reply(p ? 200 : 404, p ?? { error: "aucun lot en cours" });
          } else if (req.method === "POST" && url.pathname === "/resume") {
            const r = await resume();
            reply(200, { ok: r.ok, resumed: r.resumed !== undefined, refusals: r.refusals });
          } else if (req.method === "POST" && url.pathname === "/tx") {
            queue.push(body as SignedTx);
            reply(200, { queued: queue.length });
          } else if (req.method === "POST" && url.pathname === "/propose") {
            const b = (body ?? {}) as { time?: number; chains?: string[] };
            reply(200, await propose(b.time, b.chains ?? cfg.chains));
          } else if (req.method === "POST" && url.pathname === "/cosign") {
            // cosigner l'inscription d'un lot à l'ancre : seulement si ce membre l'approuve lui-même
            const { proposal, request, signer_ix, chain } = body as { proposal: Proposal; request: string; signer_ix: number[]; chain?: string };
            const [anchor, c] = anchored(proposal).find(([, x]) => chain === undefined || x.chain === chain) ?? [];
            if (!anchor || !c) return reply(200, { reason: "pas d'ancre" });
            await refresh();
            const v = member.review(proposal);
            if (!v.approve) return reply(200, { reason: v.reason });
            // noté avant de signer : si ce membre s'arrête juste après, il saura encore quel lot l'ancre attend
            cosigned = proposal;
            keep();
            reply(200, { record: await anchor.cosignAnswer("checkpoint", cpArgs(c, signer_ix), request) });
          } else if (req.method === "POST" && url.pathname === "/review") {
            const p = body as Proposal;
            await refresh();
            await catchUp();
            const v = member.review(p);
            reply(200, v.approve ? { approve: true, approval: approve(p) } : v);
          } else if (req.method === "POST" && url.pathname === "/accept") {
            const { proposal, approvals } = body as { proposal: Proposal; approvals: Approval[] };
            reply(200, await receive(proposal, approvals));
          } else if (req.method === "POST" && url.pathname === "/catchup") {
            reply(200, { batches: await catchUp() });
          } else reply(404, { error: "inconnu" });
        } catch (e) {
          reply(400, { error: e instanceof Error ? e.message : String(e) });
        }
      })();
    });
  });
  /** Au démarrage : relit son histoire (chaque lot est recontrôlé comme s'il arrivait d'un autre membre) et le lot en cours. */
  const restore = async (): Promise<void> => {
    if (!files) return;
    if (fs.existsSync(files.history)) {
      loading = true;
      try {
        for (const [i, line] of fs.readFileSync(files.history, "utf8").split("\n").filter(Boolean).entries()) {
          const { proposal, approvals } = JSON.parse(line) as { proposal: Proposal; approvals: Approval[] };
          const r = await receive(proposal, approvals);
          if (!r.accepted) throw new Error(`${cfg.name} : le lot ${i + 1} gardé sur disque n'est plus valable (${r.reason})`);
        }
      } finally {
        loading = false;
      }
    }
    if (fs.existsSync(files.pending)) ({ stuck, cosigned } = JSON.parse(fs.readFileSync(files.pending, "utf8")) as { stuck?: Proposal; cosigned?: Proposal });
  };
  return restore().then(() => new Promise((ok) => server.listen(cfg.port, cfg.host ?? "127.0.0.1", () => ok(server))));
}

export type { Checkpoint };

if (import.meta.url === `file://${process.argv[1]}`) {
  const cfg = JSON.parse(fs.readFileSync(process.argv[2], "utf8")) as NodeConfig;
  void startNode(cfg).then(() => console.log(`membre ${cfg.name} prêt sur ${cfg.host ?? "127.0.0.1"}:${cfg.port}`));
}
