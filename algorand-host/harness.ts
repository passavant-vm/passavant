// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Banc d'essai local de l'interpréteur Algorand (pivot_host.teal) : assemble le contrat, le dépose
// sur le réseau privé de ./node.ts, et expose ses appels et ses lectures. Ce fichier ne connaît que
// des mots de 256 bits : la traduction d'un scénario pivot est faite par src/run-algorand.ts.
//
// Un appel à l'hôte est un groupe atomique. Ce banc le prépare comme le ferait un client :
// 1. il SIMULE le groupe sur le nœud (budget et références libres) pour apprendre ce que l'appel
//    touche : boîtes, comptes, jetons, budget consommé, solde minimal à couvrir ;
// 2. il construit le vrai groupe — références déclarées, relances de budget, transactions « x »
//    de remplissage, dépôt de stockage exact — le signe et l'envoie ; c'est le résultat de CET
//    envoi (accepté ou refusé par algod) qui est rapporté, pas celui de la simulation.
//
// Frais : toutes les transactions des comptes d'un scénario ont des frais nuls ; un compte de
// travail (`bank`) ouvre chaque groupe par un paiement à l'hôte qui porte les frais du groupe
// (mise en commun des frais) et le dépôt de stockage. Les soldes des comptes du scénario ne
// bougent donc que par ce que le programme décide.
//
// Les dépendances Algorand sont installées ici (algorand-host/node_modules), pas à la racine du dépôt.
import { createHash } from "node:crypto";
import fs from "node:fs";
import algosdk from "algosdk";
import { AlgoNode } from "./node.ts";

const SOURCE = new URL("./pivot_host.teal", import.meta.url).pathname;
const CLEAR = new URL("./clear.teal", import.meta.url).pathname;
/** Les binaires assemblés, gardés à côté des sources (voir `assembleHost`). */
const TOK = `${SOURCE}.tok`;
const CLEAR_TOK = `${CLEAR}.tok`;

/** Paramètres du protocole essayé (`goal protocols`, go-algorand 5.1.1, version courante du consensus). */
export const PROTOCOL = {
  /** budget d'un appel d'application ; mis en commun dans le groupe (MaxAppProgramCost, EnableAppCostPooling) */
  budgetPerCall: 700,
  /** transactions d'un groupe (MaxTxGroupSize) */
  groupSize: 16,
  /** transactions internes par transaction du groupe, mises en commun (MaxInnerTransactions) */
  innerPerTxn: 16,
  /** références par transaction, champs classiques (MaxAppTotalTxnReferences) */
  refsPerTxn: 8,
  /** octets lus ou écrits par référence de boîte (BytesPerBoxReference) */
  bytesPerBoxRef: 2048,
  /** octets des arguments d'une transaction (MaxAppTotalArgLen) */
  argBytes: 2048,
  /** taille d'une boîte (MaxBoxSize) */
  boxSize: 32768,
  /** octets d'une page de programme (MaxAppProgramLen) et pages en plus (MaxExtraAppProgramPages) */
  programPage: 2048,
  extraPages: 3,
  minFee: 1000,
  /** solde minimal d'un compte, d'une boîte (fixe + par octet de nom et de contenu) */
  minBalance: 100_000,
  boxFlat: 2500,
  boxByte: 400,
} as const;

/** Budget que la simulation accorde en plus (le maximum d'algod : 20 000 par transaction de groupe). */
const SIM_EXTRA = 320_000;
/** Dépôt de stockage prêté à la simulation : elle dit combien il en reste. */
const SIM_DEPOSIT = 50_000_000n;
/** Coût d'une relance de budget dans le contrat (boucle `op_loop` + le programme vide) : mesuré (25 à 26 par relance). */
const OPUP_COST = 26;

/** Erreurs de l'hôte, lues dans la source du contrat : nom → sélecteur (8 chiffres hexadécimaux). */
export function hostErrorSelectors(): Map<string, string> {
  const out = new Map<string, string>();
  for (const x of fs.readFileSync(SOURCE, "utf8").matchAll(/^e_\w+: int 0x([0-9a-f]{8}); b fail \/\/ (\w+)$/gm)) out.set(x[2], x[1]);
  return out;
}

let assembled: { approval: Uint8Array; clear: Uint8Array } | undefined;
/**
 * Assemble le contrat avec l'assembleur du nœud (`goal clerk compile`). Le binaire gardé dans le dépôt
 * (pivot_host.teal.tok) doit être celui de la source : sinon on le dit (PIVOT_ALGORAND_WRITE=1 le réécrit).
 */
export function assembleHost(): { approval: Uint8Array; clear: Uint8Array } {
  if (assembled) return assembled;
  const approval = AlgoNode.assemble(SOURCE);
  const clear = AlgoNode.assemble(CLEAR);
  for (const [file, bytes] of [[TOK, approval], [CLEAR_TOK, clear]] as const) {
    const kept = fs.existsSync(file) ? fs.readFileSync(file) : undefined;
    if (kept && Buffer.compare(kept, bytes) === 0) continue;
    if (process.env.PIVOT_ALGORAND_WRITE === "1" || !kept) fs.writeFileSync(file, bytes);
    else throw new Error(`${file} n'est pas le binaire de sa source : relancer avec PIVOT_ALGORAND_WRITE=1`);
  }
  if (approval.length + clear.length > PROTOCOL.programPage * (1 + PROTOCOL.extraPages)) throw new Error(`le contrat fait ${approval.length} octets : ${PROTOCOL.programPage * (1 + PROTOCOL.extraPages)} au plus`);
  return (assembled = { approval, clear });
}

const u64 = (n: number | bigint) => algosdk.encodeUint64(n);
const u32 = (n: number) => u64(n).subarray(4);
const cat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts));
const ascii = (s: string) => new TextEncoder().encode(s);
export const word32 = (w: bigint) => new Uint8Array(Buffer.from(w.toString(16).padStart(64, "0"), "hex"));
const toBig = (b: Uint8Array) => (b.length ? BigInt(`0x${Buffer.from(b).toString("hex")}`) : 0n);

/** Emplacement d'un état, comme le calcule le contrat : SHA-256(programme sur 4 octets, état, « indexé », clé). */
export function slotOf(id: number, state: number, keyed: boolean, key: bigint): bigint {
  return toBig(createHash("sha256").update(cat(u32(id), Uint8Array.of(state, keyed ? 1 : 0), word32(key))).digest());
}

/** Hachage de mots, tel que le calcule l'instruction de clé dérivée (SHA-256 des mots bout à bout). */
export function hashWords256(words: bigint[]): bigint {
  return toBig(createHash("sha256").update(cat(...words.map(word32))).digest());
}

type Spec =
  | { t: "pay"; from: algosdk.Account; amount: bigint }
  | { t: "axfer"; from: algosdk.Account; asset: number; amount: bigint }
  | { t: "app"; from: algosdk.Account; args: Uint8Array[]; /** appel « i » : ses arguments selon le nombre de relances de budget */ invoke?: (opups: number) => Uint8Array[] };

interface Refs {
  boxes: Uint8Array[];
  /** références vides : seulement du volume de lecture et d'écriture */
  extra: number;
  accounts: string[];
  assets: number[];
}

/** Ce qu'un groupe a donné. */
export interface GroupOutcome {
  ok: boolean;
  /** message d'algod en cas de refus */
  message?: string;
  /** sélecteur de l'erreur pivot (8 chiffres hexadécimaux), si le refus en porte un */
  selector?: string;
  /** rang, dans les transactions demandées, de celle qu'algod a refusée */
  failedAt?: number;
  /** journaux de chaque transaction demandée (groupe accepté) */
  logs: Uint8Array[][];
  /** budget consommé par les appels d'application du groupe (simulation) */
  budget: number;
  /** ce que le groupe a demandé : transactions, relances, références, dépôt, frais */
  shape: { txns: number; fillers: number; opups: number; inner: number; boxes: number; extraBoxRefs: number; accounts: number; assets: number; deposit: bigint; fees: bigint };
}

export interface AlgoCall {
  /** nom du compte appelant (créé par `account`) */
  from: string;
  program: number;
  entry: number;
  attached: bigint;
  args: bigint[];
  /** textes longs et listes, au format de src/bytecode.ts (`textBlob`, `listBlob`) */
  blob: Uint8Array;
  /** noms des comptes qui cosignent (un appel « c » chacun, dans le groupe) */
  cosigners: string[];
}

export interface AlgoOutcome extends GroupOutcome {
  /** l'appelant n'a pas pu payer le montant joint : algod a refusé SON paiement */
  unpaid: boolean;
  /** mot renvoyé (appel réussi) */
  result: bigint;
  events: { program: number; topic: bigint; words: bigint[] }[];
  /** octets des journaux de l'appel (1 024 au plus) */
  logBytes: number;
}

export class AlgoHost {
  readonly node: AlgoNode;
  appId = 0;
  appAddress = "";
  /** origine de l'heure de cet hôte : son programme lit (heure du dernier bloc − origine) */
  epoch = 0;
  fee = 0n;
  owner!: algosdk.Account;
  private accounts = new Map<string, algosdk.Account>();
  private assets: number[] = [];
  private serial = 0;

  private constructor(node: AlgoNode) {
    this.node = node;
  }

  get algod(): algosdk.Algodv2 {
    return this.node.algod;
  }

  /** Dépose l'interpréteur ; l'heure que liront les programmes part de 1. */
  static async create(node: AlgoNode, opts: { fee?: bigint } = {}): Promise<AlgoHost> {
    const h = new AlgoHost(node);
    const { approval, clear } = assembleHost();
    h.fee = opts.fee ?? 0n;
    h.owner = algosdk.generateAccount();
    await h.sponsored([{ t: "fund", to: h.owner.addr.toString(), amount: 1_000_000n }]);
    h.epoch = (await node.time()) - 1;
    const txn = algosdk.makeApplicationCreateTxnFromObject({
      sender: h.owner.addr,
      approvalProgram: approval,
      clearProgram: clear,
      numGlobalInts: 5,
      numGlobalByteSlices: 1,
      numLocalInts: 0,
      numLocalByteSlices: 0,
      extraPages: Math.ceil((approval.length + clear.length) / PROTOCOL.programPage) - 1,
      onComplete: algosdk.OnApplicationComplete.NoOpOC,
      appArgs: [u64(h.fee), u64(h.epoch)],
      suggestedParams: await node.params(),
    });
    const [r] = await node.submit([txn.signTxn(h.owner.sk)]);
    h.appId = Number(r.applicationIndex);
    h.appAddress = algosdk.getApplicationAddress(h.appId).toString();
    return h;
  }

  /** Mot d'un compte : sa clé publique. */
  static wordOf(a: algosdk.Account | string): bigint {
    return toBig(algosdk.decodeAddress(typeof a === "string" ? a : a.addr.toString()).publicKey);
  }

  /** Adresse d'un programme : 24 premiers octets de l'adresse de l'application, puis son numéro sur 8 octets. */
  programWord(id: number): bigint {
    return toBig(cat(algosdk.decodeAddress(this.appAddress).publicKey.subarray(0, 24), u64(id)));
  }

  private note(): Uint8Array {
    return u64(++this.serial);
  }

  /** Transactions du compte de travail et d'autres comptes, frais portés par le compte de travail. */
  private async sponsored(steps: ({ t: "fund"; to: string; amount: bigint } | { t: "raw"; make: (sp: algosdk.SuggestedParams) => algosdk.Transaction; signer: algosdk.Account })[]): Promise<algosdk.modelsv2.PendingTransactionResponse[]> {
    const bank = this.node.bank;
    const free = await this.node.params(0);
    const paying = await this.node.params(PROTOCOL.minFee * (steps.length + 1));
    const txns: algosdk.Transaction[] = [algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: bank.addr, receiver: bank.addr, amount: 0, note: this.note(), suggestedParams: paying })];
    const signers: algosdk.Account[] = [bank];
    for (const s of steps) {
      if (s.t === "fund") {
        txns.push(algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: bank.addr, receiver: s.to, amount: s.amount, note: this.note(), suggestedParams: free }));
        signers.push(bank);
      } else {
        txns.push(s.make({ ...free }));
        signers.push(s.signer);
      }
    }
    algosdk.assignGroupID(txns);
    return this.node.submit(txns.map((t, i) => t.signTxn(signers[i].sk)));
  }

  /**
   * Crée le compte `name`. Son solde est : solde minimal (0,1 algo, plus 0,1 par jeton auquel il
   * s'inscrit) + `balance`. Ce qu'il peut dépenser est donc exactement `balance`, et c'est algod
   * lui-même qui refuse un paiement qui dépasse.
   */
  async account(name: string, balance: bigint): Promise<bigint> {
    const a = algosdk.generateAccount();
    this.accounts.set(name, a);
    await this.sponsored([{ t: "fund", to: a.addr.toString(), amount: BigInt(PROTOCOL.minBalance) + balance }]);
    return AlgoHost.wordOf(a);
  }

  private who(name: string): algosdk.Account {
    const a = this.accounts.get(name);
    if (!a) throw new Error(`compte ${name} inconnu du banc`);
    return a;
  }

  /**
   * Crée un jeton (ASA, sans décimales), y inscrit l'hôte et tous les comptes déjà créés (un compte
   * non inscrit ne peut rien recevoir sur Algorand), puis sert les détenteurs. Renvoie son identifiant.
   */
  async token(name: string, holders: [string, bigint][]): Promise<number> {
    const bank = this.node.bank;
    const [made] = await this.node.submit([
      algosdk.makeAssetCreateTxnWithSuggestedParamsFromObject({ sender: bank.addr, total: 0xffff_ffff_ffff_ffffn, decimals: 0, defaultFrozen: false, unitName: name.replace(/\W/g, "").slice(0, 8), assetName: name.slice(0, 32), note: this.note(), suggestedParams: await this.node.params() }).signTxn(bank.sk),
    ]);
    const asset = Number(made.assetIndex);
    this.assets.push(asset);
    const optin = await this.exec([{ t: "app", from: bank, args: [ascii("a"), u64(asset)] }]);
    if (!optin.ok) throw new Error(`inscription de l'hôte au jeton ${name} refusée : ${optin.message}`);
    for (const [n, a] of this.accounts) {
      const amount = holders.find(([h]) => h === n)?.[1] ?? 0n;
      await this.sponsored([
        { t: "fund", to: a.addr.toString(), amount: BigInt(PROTOCOL.minBalance) },
        { t: "raw", signer: a, make: (sp) => algosdk.makeAssetTransferTxnWithSuggestedParamsFromObject({ sender: a.addr, receiver: a.addr, assetIndex: asset, amount: 0, note: this.note(), suggestedParams: sp }) },
        ...(amount > 0n ? [{ t: "raw" as const, signer: bank, make: (sp: algosdk.SuggestedParams) => algosdk.makeAssetTransferTxnWithSuggestedParamsFromObject({ sender: bank.addr, receiver: a.addr, assetIndex: asset, amount, note: this.note(), suggestedParams: sp }) }] : []),
      ]);
    }
    return asset;
  }

  // ───────────────────────────── groupes : simuler, compléter, envoyer

  private build(specs: Spec[], plan: { deposit: bigint; fees: bigint; opups: number; fillers: number; refs: Refs }, sp: algosdk.SuggestedParams): { txns: algosdk.Transaction[]; signers: algosdk.Account[]; refsUsed: number } {
    const bank = this.node.bank;
    const free = { ...sp, fee: 0 };
    const all: Spec[] = [...specs];
    for (let i = 0; i < plan.fillers; i++) all.push({ t: "app", from: bank, args: [ascii("x"), new Uint8Array()] });
    // répartition des références : comptes et jetons dans le premier appel d'application qui a la place, boîtes ensuite
    const slots = all.map((s) => (s.t === "app" ? { boxes: [] as algosdk.BoxReference[], accounts: [] as string[], assets: [] as number[], left: PROTOCOL.refsPerTxn as number } : undefined));
    const apps = slots.filter((s) => s !== undefined);
    // comptes et jetons ensemble dans une même transaction : l'avoir d'un compte auprès d'un jeton est alors lisible
    const first = apps.find((s) => s.left >= plan.refs.accounts.length + plan.refs.assets.length) ?? apps[0];
    let refsUsed = 0;
    if (first) {
      for (const a of plan.refs.accounts) {
        if (first.left <= 0) break;
        first.accounts.push(a);
        first.left--;
        refsUsed++;
      }
      for (const a of plan.refs.assets) {
        if (first.left <= 0) break;
        first.assets.push(a);
        first.left--;
        refsUsed++;
      }
    }
    const boxes: algosdk.BoxReference[] = [...plan.refs.boxes.map((name) => ({ appIndex: this.appId, name })), ...Array.from({ length: plan.refs.extra }, () => ({ appIndex: 0, name: new Uint8Array() }))];
    for (const b of boxes) {
      const s = apps.find((x) => x.left > 0);
      if (!s) break;
      s.boxes.push(b);
      s.left--;
      refsUsed++;
    }
    const txns: algosdk.Transaction[] = [algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: bank.addr, receiver: this.appAddress, amount: plan.deposit, note: this.note(), suggestedParams: { ...sp, fee: plan.fees } })];
    const signers: algosdk.Account[] = [bank];
    all.forEach((s, i) => {
      signers.push(s.from);
      if (s.t === "pay") txns.push(algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: s.from.addr, receiver: this.appAddress, amount: s.amount, note: this.note(), suggestedParams: free }));
      else if (s.t === "axfer") txns.push(algosdk.makeAssetTransferTxnWithSuggestedParamsFromObject({ sender: s.from.addr, receiver: this.appAddress, assetIndex: s.asset, amount: s.amount, note: this.note(), suggestedParams: free }));
      else {
        const r = slots[i]!;
        txns.push(algosdk.makeApplicationNoOpTxnFromObject({ sender: s.from.addr, appIndex: this.appId, appArgs: s.invoke ? s.invoke(plan.opups) : s.args, accounts: r.accounts, foreignAssets: r.assets, boxes: r.boxes, note: this.note(), suggestedParams: free }));
      }
    });
    algosdk.assignGroupID(txns);
    return { txns, signers, refsUsed };
  }

  /** Sélecteur porté par un refus d'algod (« extraction start 2^32+sélecteur is beyond length: 0 »). */
  static selectorOf(message: string): string | undefined {
    const m = /extraction start (\d+) is beyond length: 0/.exec(message);
    if (!m) return undefined;
    const n = BigInt(m[1]) - (1n << 32n);
    return n >= 0n && n < 1n << 32n ? n.toString(16).padStart(8, "0") : undefined;
  }

  /**
   * Joue un groupe : [dépôt et frais du compte de travail], les transactions demandées, puis des « x »
   * de remplissage. Simulation d'abord (pour savoir quoi déclarer), envoi réel ensuite.
   */
  async exec(specs: Spec[], force: { /** dépôt de stockage imposé (essais) au lieu de celui que la simulation demande */ deposit?: bigint } = {}): Promise<GroupOutcome> {
    if (1 + specs.length > PROTOCOL.groupSize) {
      const shape = { txns: 1 + specs.length, fillers: 0, opups: 0, inner: 0, boxes: 0, extraBoxRefs: 0, accounts: 0, assets: 0, deposit: 0n, fees: 0n };
      return { ok: false, message: `groupe de ${1 + specs.length} transactions : ${PROTOCOL.groupSize} au plus`, logs: [], budget: 0, shape };
    }
    const sp = await this.node.params(0);
    const none: Refs = { boxes: [], extra: 0, accounts: [], assets: [] };
    const sim = this.build(specs, { deposit: SIM_DEPOSIT, fees: BigInt(PROTOCOL.minFee * (PROTOCOL.groupSize + PROTOCOL.groupSize * PROTOCOL.innerPerTxn)), opups: 0, fillers: 0, refs: none }, sp);
    const req = new algosdk.modelsv2.SimulateRequest({
      txnGroups: [new algosdk.modelsv2.SimulateRequestTransactionGroup({ txns: sim.txns.map((txn) => new algosdk.SignedTransaction({ txn })) })],
      allowEmptySignatures: true,
      allowUnnamedResources: true,
      extraOpcodeBudget: SIM_EXTRA,
    });
    const g = (await this.algod.simulateTransactions(req).do()).txnGroups[0];
    const budget = Number(g.appBudgetConsumed ?? 0);
    // ce que la simulation a touché sans que ce soit déclaré
    const refs: Refs = { boxes: [], extra: 0, accounts: [], assets: [] };
    const senders = new Set(sim.txns.map((t) => t.sender.toString()));
    const take = (u: algosdk.modelsv2.SimulateUnnamedResourcesAccessed | undefined) => {
      if (!u) return;
      for (const b of u.boxes ?? []) if (!refs.boxes.some((x) => Buffer.compare(x, b.name) === 0)) refs.boxes.push(b.name);
      refs.extra += Number(u.extraBoxRefs ?? 0);
      const account = (a: unknown) => {
        const s = String(a);
        if (s !== this.appAddress && !senders.has(s) && !refs.accounts.includes(s)) refs.accounts.push(s);
      };
      const asset = (a: unknown) => {
        if (!refs.assets.includes(Number(a))) refs.assets.push(Number(a));
      };
      for (const a of u.accounts ?? []) account(a);
      for (const a of u.assets ?? []) asset(a);
      for (const h of u.assetHoldings ?? []) {
        account(h.account);
        asset(h.asset);
      }
    };
    take(g.unnamedResourcesAccessed);
    for (const r of g.txnResults) take(r.unnamedResourcesAccessed);
    const countInner = (p: algosdk.modelsv2.PendingTransactionResponse): number => (p.innerTxns ?? []).reduce((n, x) => n + 1 + countInner(x), 0);
    const inner = g.txnResults.reduce((n, r) => n + countInner(r.txnResult), 0);
    // dépôt de stockage : chaque appel à l'hôte finit son journal par l'excédent de l'hôte (8 octets)
    let least: bigint | undefined;
    sim.txns.forEach((t, i) => {
      if (t.type !== algosdk.TransactionType.appl) return;
      const logs = g.txnResults[i]?.txnResult.logs ?? [];
      const last = logs[logs.length - 1];
      const arg0 = Buffer.from(t.applicationCall?.appArgs[0] ?? []).toString();
      if (!last || last.length < 8 || arg0 === "x" || arg0 === "c") return;
      const s = toBig(last.subarray(last.length - 8));
      if (least === undefined || s < least) least = s;
    });
    const deposit = force.deposit ?? (least === undefined || least >= SIM_DEPOSIT ? 0n : SIM_DEPOSIT - least);

    // le vrai groupe : assez d'appels d'application pour le budget, les transactions internes et les références
    const hasInvoke = specs.some((s) => s.t === "app" && s.invoke);
    const appCalls = specs.filter((s) => s.t === "app").length;
    const fixedRefs = refs.accounts.length + refs.assets.length;
    let fillers = 0;
    let opups = 0;
    for (;;) {
      const outer = 1 + specs.length + fillers;
      const have = PROTOCOL.budgetPerCall * (appCalls + fillers);
      const need = budget + 20 * fillers + 60;
      opups = hasInvoke && need > have ? Math.ceil((need - have) / (PROTOCOL.budgetPerCall - OPUP_COST)) : 0;
      const full = outer >= PROTOCOL.groupSize;
      if (!hasInvoke && need > have && !full) fillers++;
      else if (opups + inner > PROTOCOL.innerPerTxn * outer && !full) fillers++;
      else if (fixedRefs + refs.boxes.length + refs.extra > PROTOCOL.refsPerTxn * (appCalls + fillers) && !full) fillers++;
      else {
        // au plafond du groupe : on envoie ce qui tient, algod dira ce qui manque
        opups = Math.max(0, Math.min(opups, PROTOCOL.innerPerTxn * outer - inner));
        break;
      }
    }
    const outer = 1 + specs.length + fillers;
    const fees = BigInt(PROTOCOL.minFee) * BigInt(outer + inner + opups);
    const real = this.build(specs, { deposit, fees, opups, fillers, refs }, sp);
    const shape = { txns: outer, fillers, opups, inner: inner + opups, boxes: refs.boxes.length, extraBoxRefs: refs.extra, accounts: refs.accounts.length, assets: refs.assets.length, deposit, fees };
    const simFailed = g.failureMessage !== undefined && g.failureMessage !== "";
    try {
      const done = await this.node.submit(real.txns.map((t, i) => t.signTxn(real.signers[i].sk)));
      if (simFailed) throw new Error(`la simulation refusait le groupe (${g.failureMessage}) mais algod l'a accepté`);
      return { ok: true, logs: specs.map((_, i) => done[i + 1].logs ?? []), budget, shape };
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      if (message.startsWith("la simulation refusait")) throw e;
      const txid = /transaction ([A-Z2-7]{52})/.exec(message)?.[1];
      const at = real.txns.findIndex((t) => t.txID() === txid);
      return { ok: false, message, ...(AlgoHost.selectorOf(message) ? { selector: AlgoHost.selectorOf(message)! } : {}), ...(at >= 1 && at <= specs.length ? { failedAt: at - 1 } : {}), logs: [], budget, shape };
    }
  }

  // ───────────────────────────── programmes

  /** Dépose un programme pivot compilé (immuable) : un groupe [« p »][« x » par tranche de code]. */
  async deploy(code: Uint8Array): Promise<{ id: number; address: bigint; budget: number; txns: number; deposit: bigint }> {
    const r = await this.tryDeploy(code);
    if (!r.ok) throw new Error(`dépôt du programme refusé : ${r.selector ?? r.message}`);
    const id = Number(toBig(r.logs[0][0]));
    return { id, address: this.programWord(id), budget: r.budget, txns: r.shape.txns, deposit: r.shape.deposit };
  }

  /** Octets de code par transaction « x » d'un dépôt (les arguments d'une transaction, moins l'octet « x »). */
  static readonly DEPLOY_CHUNK = PROTOCOL.argBytes - 1;

  /** Dépôt d'un programme, sans lever d'erreur : pour essayer un code refusé. */
  async tryDeploy(code: Uint8Array): Promise<GroupOutcome> {
    const bank = this.node.bank;
    const chunk = AlgoHost.DEPLOY_CHUNK;
    const specs: Spec[] = [{ t: "app", from: bank, args: [ascii("p"), u64(code.length)] }];
    for (let at = 0; at < code.length || at === 0; at += chunk) specs.push({ t: "app", from: bank, args: [ascii("x"), code.subarray(at, at + chunk)] });
    return this.exec(specs);
  }

  /**
   * Appelle un point d'entrée. Le groupe, dans l'ordre : pour chaque jeton que l'appelant détient,
   * son dépôt chez l'hôte (transfert + « d ») ; le paiement (commission + montant joint) ; l'appel
   * « i » ; la suite des arguments (« x ») ; un « c » par cosignataire ; puis le retrait (« w ») de
   * ce que le programme n'a pas pris. Tout est signé par l'appelant, sauf les « x » et les « c ».
   */
  async call(c: AlgoCall, force: { deposit?: bigint } = {}): Promise<AlgoOutcome> {
    const from = this.who(c.from);
    const bank = this.node.bank;
    const specs: Spec[] = [];
    const held: number[] = [];
    if (this.assets.length) {
      const info = await this.algod.accountInformation(from.addr).do();
      for (const a of info.assets ?? []) if (this.assets.includes(Number(a.assetId)) && a.amount > 0n) {
        held.push(Number(a.assetId));
        specs.push({ t: "axfer", from, asset: Number(a.assetId), amount: a.amount }, { t: "app", from, args: [ascii("d")] });
      }
    }
    const payAt = specs.length;
    specs.push({ t: "pay", from, amount: this.fee + c.attached });
    const invokeAt = specs.length;
    const words = cat(...c.args.map(word32));
    const room = PROTOCOL.argBytes - 1 - 7 - words.length;
    if (room < 0) throw new Error(`appel : ${c.args.length} arguments ne tiennent pas dans les ${PROTOCOL.argBytes} octets d'une transaction`);
    specs.push({ t: "app", from, args: [], invoke: (opups) => [ascii("i"), cat(u32(c.program), Uint8Array.of(c.entry, opups >> 8, opups & 0xff)), words, c.blob.subarray(0, room)] });
    for (let at = room; at < c.blob.length; at += PROTOCOL.argBytes - 1) specs.push({ t: "app", from: bank, args: [ascii("x"), c.blob.subarray(at, at + PROTOCOL.argBytes - 1)] });
    for (const s of c.cosigners) specs.push({ t: "app", from: this.who(s), args: [ascii("c")] });
    for (const a of held) specs.push({ t: "app", from, args: [ascii("w"), u64(a)] });
    const r = await this.exec(specs, force);
    const logs = r.ok ? r.logs[invokeAt] : [];
    const last = logs[logs.length - 1];
    const events = logs.slice(0, -1).map((l) => ({ program: Number(toBig(l.subarray(0, 4))), topic: toBig(l.subarray(4, 36)), words: Array.from({ length: (l.length - 36) / 32 }, (_, i) => toBig(l.subarray(36 + 32 * i, 68 + 32 * i))) }));
    return { ...r, unpaid: !r.ok && r.failedAt === payAt, result: last ? toBig(last.subarray(0, 32)) : 0n, events, logBytes: logs.reduce((n, l) => n + l.length, 0) };
  }

  // ───────────────────────────── lectures (hors chaîne : boîtes et état global de l'application)

  private async box(name: Uint8Array): Promise<Uint8Array | undefined> {
    try {
      return (await this.algod.getApplicationBoxByName(this.appId, name).do()).value;
    } catch (e) {
      if (/box not found|404/.test(e instanceof Error ? e.message : String(e))) return undefined;
      throw e;
    }
  }

  private async global(key: string): Promise<bigint> {
    const app = await this.algod.getApplicationByID(this.appId).do();
    const kv = (app.params?.globalState ?? []).find((x) => Buffer.from(x.key).toString() === key);
    return kv ? BigInt(kv.value.uint) : 0n;
  }

  /** Lecture brute d'un mot de l'état d'un programme. */
  async peek(id: number, state: number, keyed: boolean, key: bigint, offset: number): Promise<bigint> {
    const slot = (slotOf(id, state, keyed, key) + BigInt(offset)) & ((1n << 256n) - 1n);
    return toBig((await this.box(cat(ascii("s"), u32(id), word32(slot)))) ?? new Uint8Array());
  }

  /** Lecture brute à un emplacement donné (pour les essais de cloisonnement). */
  async peekSlot(id: number, slot: bigint): Promise<bigint> {
    return toBig((await this.box(cat(ascii("s"), u32(id), word32(slot)))) ?? new Uint8Array());
  }

  /** Octets d'un texte long, par son mot. */
  async text(word: bigint): Promise<Buffer | undefined> {
    const b = await this.box(cat(ascii("t"), word32(word)));
    return b ? Buffer.from(b) : undefined;
  }

  /** Monnaie native détenue par un programme (microalgos, dans les comptes de l'hôte). */
  async nativeBalance(id: number): Promise<bigint> {
    return toBig((await this.box(cat(ascii("n"), u32(id)))) ?? new Uint8Array());
  }

  /** Jetons détenus par un programme (dans les comptes de l'hôte). */
  async tokenBalance(id: number, asset: number): Promise<bigint> {
    return toBig((await this.box(cat(ascii("k"), u32(id), u64(asset)))) ?? new Uint8Array());
  }

  /** Bourse d'un compte auprès d'un jeton : ce qu'il a déposé chez l'hôte et pas repris. */
  async purse(name: string, asset: number): Promise<bigint> {
    return toBig((await this.box(cat(ascii("u"), u64(asset), algosdk.decodeAddress(this.who(name).addr.toString()).publicKey))) ?? new Uint8Array());
  }

  feesAccrued(): Promise<bigint> {
    return this.global("a");
  }

  /** Ce que l'hôte doit : monnaie native des programmes et commissions perçues. */
  owed(): Promise<bigint> {
    return this.global("d");
  }

  programCount(): Promise<bigint> {
    return this.global("n");
  }

  /** Solde réel du compte de l'application, son solde minimal, et les jetons qu'il détient. */
  async hostAccount(): Promise<{ amount: bigint; min: bigint; assets: Map<number, bigint> }> {
    const info = await this.algod.accountInformation(this.appAddress).do();
    return { amount: info.amount, min: info.minBalance, assets: new Map((info.assets ?? []).map((a) => [Number(a.assetId), a.amount])) };
  }

  /** Ce qu'un compte du scénario peut dépenser (solde − solde minimal) et ses jetons. */
  async balanceOf(name: string): Promise<{ native: bigint; assets: Map<number, bigint> }> {
    const info = await this.algod.accountInformation(this.who(name).addr).do();
    return { native: info.amount - info.minBalance, assets: new Map((info.assets ?? []).map((a) => [Number(a.assetId), a.amount])) };
  }

  /** Règle l'heure que liront les programmes (elle ne recule pas). */
  async setTime(seconds: number): Promise<void> {
    const now = (await this.node.time()) - this.epoch;
    if (seconds < now) throw new Error(`interpréteur Algorand : l'heure d'un bloc ne peut pas reculer (${now} puis ${seconds})`);
    await this.node.advance(seconds - now);
  }

  /** Appels de l'exploitant : nouvelle commission (« f ») ou versement des commissions (« t »), par `as` (l'exploitant par défaut). */
  async admin(method: "f" | "t", arg?: bigint, as?: string): Promise<GroupOutcome> {
    return this.exec([{ t: "app", from: as ? this.who(as) : this.owner, args: [ascii(method), ...(arg !== undefined ? [u64(arg)] : [])] }]);
  }
}
