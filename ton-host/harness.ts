// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Banc d'essai local de l'interpréteur TON (pivot_host.fc) : compile le contrat FunC, le
// dépose dans l'émulateur TVM `@ton/sandbox` (aucun nœud, aucun réseau), et expose ses
// messages et ses lectures. Ce fichier ne connaît que des mots de 256 bits : la traduction
// d'un scénario pivot est faite par src/run-ton.ts.
//
// Les dépendances TON sont installées ici (ton-host/node_modules), pas à la racine du dépôt.
import fs from "node:fs";
import { Address, beginCell, Cell, contractAddress, Dictionary, type Builder, type Slice, type TupleItem } from "@ton/core";
import { Blockchain, loadConfig, updateConfig, type BlockchainTransaction, type SandboxContract, type TreasuryContract } from "@ton/sandbox";
import { compileFunc } from "@ton-community/func-js";

const SOURCE = new URL("./pivot_host.fc", import.meta.url);

export const OP = { deploy: 0x50560001, call: 0x50560002, approve: 0x50560003, withdrawFees: 0x50560004, setFee: 0x50560005, deployed: 0x50561001, result: 0x50561002, approved: 0x50561003, event: 0x50564556 } as const;
/** Le programme est rangé par tranches de CHUNK octets prises tous les STRIDE octets (même valeur que dans le contrat). */
export const CHUNK = 120;
export const STRIDE = 80;
/** Octets de données par cellule d'un texte long (une cellule tient 1 023 bits). */
export const TEXT_CELL_BYTES = 127;

/** Erreurs de l'hôte, lues dans la source du contrat : nom → code de sortie TVM. */
export function hostErrorCodes(): Map<string, number> {
  const out = new Map<string, number>();
  for (const x of fs.readFileSync(SOURCE, "utf8").matchAll(/^const int ERR_\w+ = (\d+); ;; (\w+)$/gm)) out.set(x[2], Number(x[1]));
  return out;
}

let compiled: Promise<Cell> | undefined;
/** Compile le contrat (une fois par exécution) avec le compilateur FunC en WebAssembly. */
export function compileHost(): Promise<Cell> {
  return (compiled ??= (async () => {
    const r = await compileFunc({ targets: ["pivot_host.fc"], sources: { "pivot_host.fc": fs.readFileSync(SOURCE, "utf8") } });
    if (r.status === "error") throw new Error(`compilation FunC en échec :\n${r.message}`);
    return Cell.fromBase64(r.codeBoc);
  })());
}

/** Mots de 256 bits en chaîne de cellules, 3 par cellule. */
export function wordsCell(words: bigint[]): Cell | null {
  let cell: Cell | null = null;
  for (let i = Math.floor((words.length - 1) / 3) * 3; i >= 0; i -= 3) {
    const b = beginCell();
    for (const w of words.slice(i, i + 3)) b.storeUint(w, 256);
    if (cell) b.storeRef(cell);
    cell = b.endCell();
  }
  return cell;
}

/** Octets en chaîne de cellules de 127 octets. */
export function bytesCell(bytes: Uint8Array): Cell {
  let cell: Cell | null = null;
  const n = Math.max(1, Math.ceil(bytes.length / TEXT_CELL_BYTES));
  for (let i = n - 1; i >= 0; i--) {
    const b = beginCell().storeBuffer(Buffer.from(bytes.subarray(i * TEXT_CELL_BYTES, (i + 1) * TEXT_CELL_BYTES)));
    if (cell) b.storeRef(cell);
    cell = b.endCell();
  }
  return cell!;
}

function bytesOfCell(cell: Cell | null, length: number): Buffer {
  const parts: Buffer[] = [];
  for (let c = cell; c; ) {
    const s = c.beginParse();
    parts.push(s.loadBuffer(s.remainingBits / 8));
    c = s.remainingRefs ? s.loadRef() : null;
  }
  return Buffer.concat(parts).subarray(0, length);
}

const wordOf = (a: Address): bigint => BigInt(`0x${a.hash.toString("hex")}`);
const addressOf = (word: bigint): Address => new Address(0, Buffer.from(word.toString(16).padStart(64, "0"), "hex"));
const int = (value: bigint | number): TupleItem => ({ type: "int", value: BigInt(value) });

export interface TonCall {
  /** nom du compte appelant (créé par `account`) */
  from: string;
  program: number;
  entry: number;
  /** montant joint, en nanotons */
  attached: bigint;
  /** un mot par paramètre ; pour une liste : (début << 16) | longueur dans `lists` */
  args: bigint[];
  /** éléments de toutes les listes, bout à bout */
  lists?: bigint[];
  /** textes de plus de 31 octets : rang du paramètre, octets */
  texts?: { index: number; bytes: Uint8Array }[];
  /** comptes (par nom) qui donnent d'abord leur accord à cet appel */
  cosigners?: string[];
  /** vrai : les accords ne sont pas envoyés (ils sont censés l'avoir déjà été) */
  preapproved?: boolean;
}

export interface TonOutcome {
  /** faux : le portefeuille de l'appelant n'a pas pu émettre le message (fonds insuffisants) */
  sent: boolean;
  ok: boolean;
  /** code de sortie de la phase de calcul (0 ou 1 : réussite) */
  exitCode: number;
  /** code de la phase d'actions (0 : réussite), si elle a eu lieu */
  actionCode?: number;
  gasUsed: bigint;
  /** frais de la transaction de l'hôte (nanotons) */
  fees: bigint;
  /** messages sortants de la transaction de l'hôte (paiements, événements, réponse) */
  outMessages: number;
  /** cellules et bits du message d'appel (corps compris) */
  messageCells: number;
  messageBits: number;
  hasReturn: boolean;
  result: bigint;
  events: { topic: bigint; program: number; words: bigint[] }[];
  /** paiements en monnaie native sortis de l'hôte pendant l'appel (mot d'adresse du destinataire, montant) */
  payouts: { to: bigint; amount: bigint }[];
  /** journal de la TVM pour la transaction de l'hôte (vide sauf si `blockchain.verbosity` le demande) */
  vmLogs?: string;
}

export interface TonHostOptions {
  /** commission de l'hôte par appel (nanotons) */
  fee?: bigint;
  /**
   * "zero" (défaut) : prix du gaz et de l'acheminement mis à zéro dans la configuration de
   * l'émulateur, pour que les soldes se comparent à l'unité près ; le gaz reste compté et plafonné.
   * "real" : configuration par défaut de l'émulateur.
   */
  fees?: "zero" | "real";
  /**
   * Fonds de roulement donnés à chaque compte et à l'hôte, en plus des soldes du scénario : la TVM
   * n'exécute rien pour un compte dont le solde est nul. Jamais entamés quand les prix sont nuls ;
   * en mode "real" ils paient le gaz. Défaut : 1 TON ("zero"), 10 TON ("real").
   */
  gasMoney?: bigint;
  /**
   * Pour MESURER seulement : remplace la limite de gaz par transaction de la configuration (1 000 000
   * sur la chaîne de base). Aucun réseau TON n'accepte une telle transaction ; sert à savoir combien
   * de gaz demanderait un appel qui dépasse la limite. Seulement avec les prix à zéro.
   */
  gasLimit?: bigint;
}

export class TonHost {
  readonly blockchain: Blockchain;
  readonly address: Address;
  readonly real: boolean;
  readonly gasMoney: bigint;
  /** provision de gaz exigée par appel (0 quand les prix sont nuls) */
  readonly minGas: bigint;
  /** limites lues dans la configuration de l'émulateur */
  readonly limits: { gasLimit: bigint; gasPrice65536: bigint; maxMsgCells: number; maxMsgBits: number; maxAccStateCells: number; globalVersion: number };
  private accounts = new Map<string, SandboxContract<TreasuryContract>>();
  /**
   * Ce que chaque compte possède d'après les mouvements observés (montants joints gardés par l'hôte,
   * commissions, paiements reçus), frais de la chaîne mis à part. Quand les prix sont nuls c'est son
   * solde réel ; avec les prix réels c'est ce qui dit s'il a de quoi joindre un montant.
   */
  private nominal = new Map<string, bigint>();
  private nameOf = new Map<bigint, string>();
  private query = 0n;
  private fee: bigint;

  private constructor(blockchain: Blockchain, address: Address, o: { real: boolean; gasMoney: bigint; minGas: bigint; fee: bigint; limits: TonHost["limits"] }) {
    this.blockchain = blockchain;
    this.address = address;
    this.real = o.real;
    this.gasMoney = o.gasMoney;
    this.minGas = o.minGas;
    this.fee = o.fee;
    this.limits = o.limits;
  }

  static async create(opts: TonHostOptions = {}): Promise<TonHost> {
    const real = opts.fees === "real";
    const blockchain = await Blockchain.create();
    blockchain.now = 1;
    const cfg = loadConfig(blockchain.config);
    const gas = cfg[21].anon0;
    const inner = gas.kind === "GasLimitsPrices_gas_flat_pfx" ? gas.other : gas;
    if (inner.kind === "GasLimitsPrices_gas_flat_pfx") throw new Error("configuration du gaz inattendue");
    // paramètre 43 (limites de taille) : les types générés de l'émulateur le rangent sous un autre numéro
    const size = (cfg as unknown as Record<number, { anon0: { max_msg_bits: number; max_msg_cells: number; max_acc_state_cells?: number } }>)[43].anon0;
    const limits = {
      gasLimit: BigInt(inner.gas_limit),
      gasPrice65536: BigInt(inner.gas_price),
      maxMsgCells: Number(size.max_msg_cells),
      maxMsgBits: Number(size.max_msg_bits),
      maxAccStateCells: Number(size.max_acc_state_cells ?? 0),
      globalVersion: Number(cfg[8].anon0.version),
    };
    if (opts.gasLimit !== undefined && real) throw new Error("gasLimit : seulement avec les prix à zéro (mesure)");
    if (!real) {
      const lifted = opts.gasLimit !== undefined ? { gas_limit: opts.gasLimit, ...("special_gas_limit" in inner ? { special_gas_limit: opts.gasLimit } : {}), block_gas_limit: opts.gasLimit * 10n } : {};
      const zeroGas = gas.kind === "GasLimitsPrices_gas_flat_pfx" ? { ...gas, flat_gas_price: 0n, other: { ...inner, ...lifted, gas_price: 0n } } : { ...inner, ...lifted, gas_price: 0n };
      // le loyer de stockage aussi : sinon le solde de l'hôte baisse avec le temps du scénario
      const rent = cfg[18].anon0;
      for (const [k, v] of rent) rent.set(k, { ...v, bit_price_ps: 0n, _cell_price_ps: 0n, mc_bit_price_ps: 0n, mc_cell_price_ps: 0n });
      blockchain.setConfig(updateConfig(blockchain.config, cfg[18], { ...cfg[21], anon0: zeroGas }, { ...cfg[25], anon0: { ...cfg[25].anon0, lump_price: 0n, bit_price: 0n, _cell_price: 0n } }));
    }
    const gasMoney = opts.gasMoney ?? (real ? 10_000_000_000n : 1_000_000_000n);
    // provision : de quoi payer la limite de gaz entière, plus une marge pour l'acheminement des messages sortants
    const minGas = real ? (limits.gasLimit * limits.gasPrice65536) / 65536n + 20_000_000n : 0n;
    const code = await compileHost();
    const owner = await blockchain.treasury("pivot-host-owner", { balance: 2n * gasMoney, resetBalanceIfZero: false });
    const empty3 = () => beginCell().storeDict(null).storeDict(null).storeDict(null).endCell();
    const data = beginCell().storeUint(wordOf(owner.address), 256).storeCoins(opts.fee ?? 0n).storeCoins(minGas).storeCoins(0n).storeUint(0, 32).storeRef(empty3()).storeRef(empty3()).endCell();
    const address = contractAddress(0, { code, data });
    const host = new TonHost(blockchain, address, { real, gasMoney, minGas, fee: opts.fee ?? 0n, limits });
    // dépôt du contrat : un simple versement (corps vide) avec son code et ses données de départ
    await owner.send({ to: address, value: gasMoney, init: { code, data }, bounce: false });
    host.accounts.set("@owner", owner);
    if ((await blockchain.getContract(address)).accountState?.type !== "active") throw new Error("le contrat hôte n'a pas été déposé");
    return host;
  }

  /** Crée un compte (portefeuille de l'émulateur) avec ce solde ; rend son mot d'adresse. */
  async account(name: string, balance: bigint): Promise<bigint> {
    const t = await this.blockchain.treasury(`pivot:${name}`, { balance: balance + this.gasMoney, resetBalanceIfZero: false });
    this.accounts.set(name, t);
    this.nominal.set(name, balance);
    this.nameOf.set(wordOf(t.address), name);
    return wordOf(t.address);
  }

  private wallet(name: string): SandboxContract<TreasuryContract> {
    const t = this.accounts.get(name);
    if (!t) throw new Error(`compte ${name} inconnu`);
    return t;
  }

  /** Solde réel d'un compte, fonds de roulement déduits. */
  async balanceOf(name: string): Promise<bigint> {
    return (await this.blockchain.getContract(this.wallet(name).address)).balance - this.gasMoney;
  }

  /** Solde réel du contrat hôte, fonds de roulement déduits (négatif : il a été entamé par les frais). */
  async hostBalance(): Promise<bigint> {
    return (await this.blockchain.getContract(this.address)).balance - this.gasMoney;
  }

  private hostTx(txs: BlockchainTransaction[]): BlockchainTransaction | undefined {
    return txs.find((t) => t.inMessage?.info.type === "internal" && t.inMessage.info.dest.equals(this.address));
  }

  /** Dépose un programme PV1 ; rend son identifiant et son adresse de programme. */
  async deploy(code: Uint8Array, from = "@owner"): Promise<{ id: number; address: bigint; gasUsed: bigint; cells: number }> {
    // tranches qui se recouvrent, chacune complétée par des zéros : l'interpréteur ne change de tranche que
    // dans la zone de recouvrement, et ne lit jamais au-delà de la longueur déclarée d'un programme bien formé
    const chunks = Dictionary.empty(Dictionary.Keys.Uint(16), { serialize: (src: Buffer, b: Builder) => void b.storeBuffer(src), parse: (s: Slice) => s.loadBuffer(s.remainingBits / 8) });
    for (let i = 0; i * STRIDE < code.length; i++) chunks.set(i, Buffer.concat([code.subarray(i * STRIDE, i * STRIDE + CHUNK), Buffer.alloc(CHUNK)]).subarray(0, CHUNK));
    const body = beginCell().storeUint(OP.deploy, 32).storeUint(++this.query, 64).storeUint(code.length, 16).storeDict(chunks).endCell();
    const r = await this.wallet(from).send({ to: this.address, value: this.minGas, body, bounce: true });
    const tx = this.hostTx(r.transactions);
    const d = tx?.description;
    if (!tx || d?.type !== "generic" || d.computePhase.type !== "vm" || !d.computePhase.success) throw new Error(`dépôt du programme refusé (code ${d?.type === "generic" && d.computePhase.type === "vm" ? d.computePhase.exitCode : "?"})`);
    for (const m of tx.outMessages.values()) {
      const s = m.body.beginParse();
      if (m.info.type === "internal" && s.remainingBits >= 32 && s.loadUint(32) === OP.deployed) {
        s.loadUintBig(64);
        return { id: s.loadUint(32), address: s.loadUintBig(256), gasUsed: d.computePhase.gasUsed, cells: countCells(body).cells };
      }
    }
    throw new Error("dépôt du programme : pas de réponse");
  }

  /** Cellule « appel » : c'est son empreinte que les cosignataires approuvent. */
  callCell(c: TonCall): Cell {
    let texts: Cell | null = null;
    for (const t of [...(c.texts ?? [])].reverse()) texts = beginCell().storeUint(t.index, 8).storeRef(bytesCell(t.bytes)).storeMaybeRef(texts).endCell();
    return beginCell().storeUint(c.program, 32).storeUint(c.entry, 8).storeCoins(c.attached).storeMaybeRef(wordsCell(c.args)).storeMaybeRef(wordsCell(c.lists ?? [])).storeMaybeRef(texts).endCell();
  }

  /** Accord d'un cosignataire pour un appel précis de `caller` (un message, avant l'appel). */
  async approve(signer: string, call: Cell, caller: string): Promise<void> {
    const body = beginCell().storeUint(OP.approve, 32).storeUint(++this.query, 64).storeBuffer(call.hash()).storeUint(wordOf(this.wallet(caller).address), 256).endCell();
    const r = await this.wallet(signer).send({ to: this.address, value: this.minGas, body, bounce: true });
    const d = this.hostTx(r.transactions)?.description;
    if (d?.type !== "generic" || d.computePhase.type !== "vm" || !d.computePhase.success) throw new Error(`accord de ${signer} refusé`);
  }

  /** Appelle un point d'entrée : un message interne du portefeuille de l'appelant vers l'hôte. */
  async call(c: TonCall): Promise<TonOutcome> {
    const call = this.callCell(c);
    const cosigners = c.cosigners ?? [];
    if (!c.preapproved) for (const s of cosigners) await this.approve(s, call, c.from);
    const body = beginCell().storeUint(OP.call, 32).storeUint(++this.query, 64).storeRef(call).storeMaybeRef(wordsCell(cosigners.map((s) => wordOf(this.wallet(s).address)))).endCell();
    const size = countCells(body);
    const out: TonOutcome = { sent: false, ok: false, exitCode: -1, gasUsed: 0n, fees: 0n, outMessages: 0, messageCells: size.cells, messageBits: size.bits, hasReturn: false, result: 0n, events: [], payouts: [] };
    // Le compte n'a pas la somme à joindre : son portefeuille ne pourrait pas émettre le message. Ici
    // il le pourrait (il a reçu un fonds de roulement), donc le banc d'essai ne l'émet pas.
    if (c.attached > (this.real ? (this.nominal.get(c.from) ?? 0n) : await this.balanceOf(c.from))) return out;
    const r = await this.wallet(c.from).send({ to: this.address, value: c.attached + this.fee + this.minGas, body, bounce: true });
    const tx = this.hostTx(r.transactions);
    if (!tx) return out;
    out.sent = true;
    out.vmLogs = tx.vmLogs;
    out.fees = tx.totalFees.coins;
    const d = tx.description;
    if (d.type !== "generic" || d.computePhase.type !== "vm") return out;
    out.exitCode = d.computePhase.exitCode;
    out.gasUsed = d.computePhase.gasUsed;
    out.actionCode = d.actionPhase?.resultCode;
    out.ok = d.computePhase.success && (d.actionPhase?.success ?? false);
    if (!out.ok) return out;
    out.outMessages = tx.outMessagesCount;
    this.nominal.set(c.from, (this.nominal.get(c.from) ?? 0n) - c.attached - this.fee);
    for (const m of tx.outMessages.values()) {
      const s = m.body.beginParse();
      if (s.remainingBits < 32) {
        // corps vide : un paiement du programme à un compte
        if (m.info.type !== "internal") continue;
        const to = wordOf(m.info.dest);
        out.payouts.push({ to, amount: m.info.value.coins });
        const name = this.nameOf.get(to);
        if (name) this.nominal.set(name, (this.nominal.get(name) ?? 0n) + m.info.value.coins);
        continue;
      }
      const op = s.loadUint(32);
      if (m.info.type === "internal" && op !== OP.result) throw new Error("message sortant inattendu");
      if (m.info.type === "internal" && op === OP.result) {
        s.loadUintBig(64);
        out.hasReturn = s.loadUint(8) === 1;
        out.result = s.loadUintBig(256);
      } else if (m.info.type === "external-out" && op === OP.event) {
        const topic = s.loadUintBig(256);
        const program = s.loadUint(32);
        const n = s.loadUint(8);
        const words: bigint[] = [];
        for (let w = n ? s.loadRef().beginParse() : undefined; w && words.length < n; ) {
          while (w.remainingBits >= 256) words.push(w.loadUintBig(256));
          w = w.remainingRefs ? w.loadRef().beginParse() : undefined;
        }
        out.events.push({ topic, program, words });
      }
    }
    return out;
  }

  private async get(method: string, ...args: (bigint | number)[]) {
    return (await this.blockchain.runGetMethod(this.address, method, args.map(int))).stackReader;
  }

  /** Mot d'état d'un programme (lecture hors transaction). */
  async peek(program: number, state: number, keyed: boolean, key: bigint, offset: number): Promise<bigint> {
    return (await this.get("peek_word", program, state, keyed ? 1 : 0, key, offset)).readBigNumber();
  }

  /** Monnaie native détenue par un programme, selon les comptes de l'hôte. */
  async nativeBalance(program: number): Promise<bigint> {
    return (await this.get("native_balance", program)).readBigNumber();
  }

  async programAddress(program: number): Promise<bigint> {
    return (await this.get("program_address", program)).readBigNumber();
  }

  async feesAccrued(): Promise<bigint> {
    return (await this.get("fees_accrued")).readBigNumber();
  }

  /** Octets d'un texte long, par son mot (undefined s'il est inconnu). */
  async text(handle: bigint): Promise<Buffer | undefined> {
    const r = await this.get("text_bytes", handle);
    const n = r.readNumber();
    const cell = r.readCellOpt();
    return cell ? bytesOfCell(cell, n) : undefined;
  }

  /** Retire les commissions perçues (exploitant seulement) ; rend le code de sortie. */
  async withdrawFees(from = "@owner"): Promise<number> {
    const body = beginCell().storeUint(OP.withdrawFees, 32).storeUint(++this.query, 64).endCell();
    const r = await this.wallet(from).send({ to: this.address, value: this.minGas, body, bounce: true });
    const d = this.hostTx(r.transactions)?.description;
    return d?.type === "generic" && d.computePhase.type === "vm" ? d.computePhase.exitCode : -1;
  }
}

/** Nombre de cellules distinctes et de bits d'un arbre de cellules. */
export function countCells(root: Cell): { cells: number; bits: number } {
  const seen = new Set<string>();
  let bits = 0;
  const visit = (c: Cell) => {
    const h = c.hash().toString("hex");
    if (seen.has(h)) return;
    seen.add(h);
    bits += c.bits.length;
    for (const r of c.refs) visit(r);
  };
  visit(root);
  return { cells: seen.size, bits };
}
