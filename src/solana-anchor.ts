// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre-tribunal sur un vrai nœud Solana, par son interface réseau.
//
// Pendant de src/evm-anchor.ts : l'ancre est déposée dans l'interpréteur Solana (solana-host/),
// et chaque appel est une transaction signée. Ce qui est propre à Solana :
//   - une transaction porte 1 232 octets : des arguments plus longs (une signature à usage unique,
//     un casier et son chemin) sont d'abord déposés par morceaux dans le tampon de l'appelant
//     (instruction 6), puis l'appel les y lit (instruction 7) ;
//   - tout compte que l'ancre paie doit être cité dans la transaction ;
//   - les cosignataires signent la transaction elle-même ;
//   - une adresse est une clé publique de 32 octets.
//
// Essayé contre un validateur local (solana-test-validator). Rien n'a été déployé ailleurs.
import { ComputeBudgetProgram, Connection, Keypair, Message, PublicKey, sendAndConfirmTransaction, SystemProgram, SYSVAR_CLOCK_PUBKEY, Transaction, TransactionInstruction } from "@solana/web3.js";
import { keccak256 } from "ethers";
import { compileProgram, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import type { Deposit } from "./offchain.ts";
import type { AnchorPort, Sent } from "./watcher.ts";
import { hashWords } from "./wots.ts";

const TOKEN = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
/** place laissée aux arguments dans une transaction d'appel direct, et taille d'un morceau déposé */
const PACKET = 1232;
const CHUNK = 850;
const hex = (b: Uint8Array): string => `0x${Buffer.from(b).toString("hex")}`;
const unhex = (h: string): Buffer => Buffer.from(h.replace(/^0x/, ""), "hex");
/** Adresse Solana (base58 ou 32 octets en hexadécimal) → mot. */
export const addressWord = (a: string): string => (/^0x[0-9a-fA-F]{64}$/.test(a) ? a.toLowerCase() : hex(new PublicKey(a).toBytes()));
const u32le = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const u64le = (n: bigint): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(n);
  return b;
};

function encodeWord(t: Type, v: unknown): string {
  if (t.k === "address") return addressWord(String(v));
  if (t.k === "bool") return `0x${(v ? 1n : 0n).toString(16).padStart(64, "0")}`;
  if (t.k === "bytes32") return String(v).toLowerCase();
  if (t.k === "uint") return `0x${BigInt(v as string | number | bigint).toString(16).padStart(64, "0")}`;
  throw new Error(`type ${t.k} : non pris en charge par ce client`);
}
function decodeWord(t: Type, w: string): unknown {
  if (t.k === "bool") return BigInt(w) !== 0n;
  if (t.k === "uint") return BigInt(w);
  return w;
}

export interface SolanaAnchorAddress {
  /** adresse du nœud, par exemple http://127.0.0.1:8899 */
  rpc: string;
  /** adresse du programme interpréteur */
  host: string;
  /** numéro du programme (l'ancre) dans l'interpréteur */
  id: number;
}
const pda = (host: PublicKey, ...seeds: (string | Buffer)[]): PublicKey => PublicKey.findProgramAddressSync(seeds.map((s) => (typeof s === "string" ? Buffer.from(s) : s)), host)[0];
const commitment = "confirmed" as const;

/** Prépare l'interpréteur (une fois) puis y dépose l'ancre. L'interpréteur lui-même doit déjà être sur le nœud. */
export async function deploySolanaAnchor(rpc: string, hostAddress: string, payer: Keypair, module: PivotModule): Promise<SolanaAnchorAddress> {
  const c = new Connection(rpc, commitment);
  const host = new PublicKey(hostAddress);
  const config = pda(host, "config");
  const run = (ix: TransactionInstruction): Promise<string> => sendAndConfirmTransaction(c, new Transaction().add(ix), [payer], { commitment });
  if (!(await c.getAccountInfo(config))) {
    await run(new TransactionInstruction({ programId: host, keys: [{ pubkey: config, isSigner: false, isWritable: true }, { pubkey: payer.publicKey, isSigner: true, isWritable: true }, { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }], data: Buffer.concat([Buffer.from([0]), u64le(0n)]) }));
  }
  const id = (await c.getAccountInfo(config))!.data.readUInt32LE(49) + 1;
  const code = pda(host, "program", u32le(id));
  const state = pda(host, "state", u32le(id));
  const bytes = unhex(compileProgram(module).code);
  const first = bytes.subarray(0, 700);
  await run(
    new TransactionInstruction({
      programId: host,
      keys: [config, code, state].map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })).concat([{ pubkey: payer.publicKey, isSigner: true, isWritable: true }, { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }]),
      data: Buffer.concat([Buffer.from([1, bytes.length >> 8, bytes.length & 255]), first]),
    }),
  );
  for (let at = first.length; at < bytes.length; at += 900) {
    await run(new TransactionInstruction({ programId: host, keys: [{ pubkey: code, isSigner: false, isWritable: true }, { pubkey: payer.publicKey, isSigner: true, isWritable: true }, { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }], data: Buffer.concat([Buffer.from([5]), bytes.subarray(at, at + 900)]) }));
  }
  return { rpc, host: hostAddress, id };
}

/** Une ancre déposée, vue par un compte de la chaîne. */
export class SolanaAnchor implements AnchorPort {
  readonly connection: Connection;
  readonly where: SolanaAnchorAddress;
  readonly key: Keypair;
  private program: Program;
  private module: PivotModule;
  private host: PublicKey;
  private config: PublicKey;
  private code: PublicKey;
  private state: PublicKey;
  // départ au hasard : deux clients du même compte qui envoient le même appel coup sur coup ne fabriquent pas la même transaction
  private sent = Math.floor(Math.random() * 1000);

  constructor(where: SolanaAnchorAddress, module: PivotModule, key: Keypair) {
    this.where = where;
    this.module = module;
    this.key = key;
    this.program = compileProgram(module);
    this.connection = new Connection(where.rpc, commitment);
    this.host = new PublicKey(where.host);
    this.config = pda(this.host, "config");
    this.code = pda(this.host, "program", u32le(where.id));
    this.state = pda(this.host, "state", u32le(where.id));
  }
  /** L'adresse de ce compte, telle que l'ancre la voit (32 octets). */
  get address(): string {
    return hex(this.key.publicKey.toBytes());
  }
  /** L'heure que voient les programmes. */
  async now(): Promise<number> {
    return Number((await this.connection.getAccountInfo(SYSVAR_CLOCK_PUBKEY))!.data.readBigInt64LE(32));
  }
  /** Solde (lamports) d'une adresse. */
  async balance(address: string): Promise<bigint> {
    return BigInt(await this.connection.getBalance(new PublicKey(unhex(addressWord(address)))));
  }

  /** Nombre de mots non nuls que l'ancre occupe dans son compte d'état. */
  async stateWords(): Promise<number> {
    return (await this.connection.getAccountInfo(this.state))!.data.readUInt32LE(16);
  }
  /** Lit une variable d'état de l'ancre (ou un élément de table) : recherche dans la table triée du compte d'état. */
  async read(state: string, key?: unknown): Promise<unknown> {
    const st = this.module.state.find((x) => x.name === state);
    const lay = this.program.state[state];
    if (!st || !lay) throw new Error(`état ${state} inconnu`);
    const keyed = st.layout !== "value";
    const k = st.key ? encodeWord(st.key, key) : `0x${"00".repeat(32)}`;
    const idBe = Buffer.from(u32le(this.where.id)).reverse();
    const logical = unhex(keccak256(Buffer.concat([idBe, Buffer.from([lay.index, keyed ? 1 : 0]), unhex(k)])));
    // la case réelle mêle une seconde fois l'identifiant du programme (cell_of dans l'interpréteur)
    const slot = unhex(keccak256(Buffer.concat([idBe, logical])));
    const d = (await this.connection.getAccountInfo(this.state))!.data;
    let [lo, hi] = [0, d.readUInt32LE(16)];
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const at = 24 + mid * 64;
      const c = Buffer.compare(d.subarray(at, at + 32), slot);
      if (c === 0) return decodeWord(st.value, hex(d.subarray(at + 32, at + 64)));
      if (c < 0) lo = mid + 1;
      else hi = mid;
    }
    return decodeWord(st.value, `0x${"00".repeat(32)}`);
  }

  private entry(call: string) {
    const entry = this.program.entries.find((e) => e.name === call);
    const ep = this.module.entrypoints.find((e) => e.name === call);
    if (!entry || !ep || entry.blocked) throw new Error(`point d'entrée ${call} inconnu`);
    return { entry, ep };
  }
  /** Arguments d'un appel : nombre, un mot chacun, puis les listes. */
  private encode(call: string, args: Record<string, unknown>): Buffer {
    const { ep } = this.entry(call);
    const words: Buffer[] = [];
    const lists: Buffer[] = [];
    for (const [index, p] of ep.params.entries()) {
      const v = args[p.name];
      if (v === undefined) throw new Error(`${call} : argument ${p.name} manquant`);
      if (p.type.k === "array") {
        const of = p.type.of;
        const items = v as unknown[];
        lists.push(Buffer.from([0xfe, index, items.length >> 8, items.length & 255]), ...items.map((x) => unhex(encodeWord(of, x))));
        words.push(Buffer.alloc(32));
      } else words.push(unhex(encodeWord(p.type, v)));
    }
    return Buffer.concat([Buffer.from([ep.params.length]), ...words, ...lists]);
  }
  /** Comptes que l'ancre paiera pendant cet appel, autres que l'appelant. */
  private async paid(call: string, args: Record<string, unknown>): Promise<string[]> {
    const stepKey = (): string => hashWords([`0x${BigInt(args.e as number).toString(16).padStart(64, "0")}`, `0x${BigInt(args.k as number).toString(16).padStart(64, "0")}`]);
    // l'ancre simple paie les retraits dans le point de contrôle même
    if (call === "checkpoint" && Array.isArray(args.pay_to)) return args.pay_to.map(String);
    if (call === "claim") return [String(await this.read("exit_of", args.from))];
    if (call === "convict") return [String(await this.read("acc_by", stepKey()))];
    if (call === "convict_silent") return [String(await this.read("dem_by", stepKey()))];
    return [];
  }

  /**
   * Appelle l'ancre. L'appel est d'abord simulé : s'il serait refusé, il n'est pas envoyé et le
   * nom de l'erreur est rendu. `signers` : cosignataires ; `accounts` : comptes cités en plus.
   */
  async send(call: string, args: Record<string, unknown>, value: number | bigint = 0, opts: { signers?: Keypair[]; accounts?: string[] } = {}): Promise<Sent> {
    const { entry, ep } = this.entry(call);
    const me = this.key.publicKey;
    const cosigners = (opts.signers ?? []).filter((k) => !k.publicKey.equals(me));
    const cited = [...new Set([...(await this.paid(call, args)), ...(opts.accounts ?? [])].map(addressWord))].map((w) => new PublicKey(unhex(w))).filter((k) => !k.equals(me) && !cosigners.some((s) => s.publicKey.equals(k)) && !k.equals(PublicKey.default));
    const keys = [
      { pubkey: this.config, isSigner: false, isWritable: true },
      { pubkey: this.code, isSigner: false, isWritable: false },
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: me, isSigner: true, isWritable: true },
      { pubkey: me, isSigner: true, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: TOKEN, isSigner: false, isWritable: false },
      { pubkey: pda(this.host, "authority"), isSigner: false, isWritable: false },
      ...cosigners.map((k) => ({ pubkey: k.publicKey, isSigner: true, isWritable: true })),
      ...cited.map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })),
    ];
    const head = Buffer.concat([Buffer.from([entry.index]), u64le(BigInt(value))]);
    const data = this.encode(call, args);
    // deux appels identiques à la suite (même entrée, arguments dans le tampon) donneraient la même
    // transaction, que le nœud refuserait comme déjà traitée : le plafond de calcul les distingue
    const budget = ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 - (this.sent++ % 1000) });
    const build = async (ix: TransactionInstruction): Promise<Transaction> => {
      const tx = new Transaction().add(budget, ix);
      tx.feePayer = me;
      tx.recentBlockhash = (await this.connection.getLatestBlockhash()).blockhash;
      return tx;
    };
    let tx = await build(new TransactionInstruction({ programId: this.host, keys, data: Buffer.concat([Buffer.from([2]), head, data]) }));
    // taille de la transaction : signatures (64 octets chacune) et message
    // (estimée : la bibliothèque refuse de sérialiser au-delà de la limite) signatures, en-tête, clés, instructions
    const unique = new Set([...keys.map((k) => k.pubkey.toBase58()), this.host.toBase58(), ComputeBudgetProgram.programId.toBase58()]).size;
    const size = 1 + 64 * (1 + cosigners.length) + 4 + 32 * unique + 32 + 1 + 9 + (5 + keys.length + 10 + data.length);
    if (size > PACKET - 8) {
      // trop long pour une transaction : déposer les arguments dans le tampon, puis appeler
      const buffer = pda(this.host, "args", me.toBuffer());
      for (let at = 0; at < data.length; at += CHUNK) {
        const stage = new TransactionInstruction({ programId: this.host, keys: [{ pubkey: buffer, isSigner: false, isWritable: true }, { pubkey: me, isSigner: true, isWritable: true }, { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }], data: Buffer.concat([Buffer.from([6, at === 0 ? 1 : 0]), data.subarray(at, at + CHUNK)]) });
        await sendAndConfirmTransaction(this.connection, new Transaction().add(ComputeBudgetProgram.setComputeUnitLimit({ units: 200_000 - (this.sent++ % 1000) }), stage), [this.key], { commitment });
      }
      tx = await build(new TransactionInstruction({ programId: this.host, keys: [{ pubkey: buffer, isSigner: false, isWritable: true }, ...keys], data: Buffer.concat([Buffer.from([7]), head]) }));
    }
    tx.sign(this.key, ...cosigners);
    return this.deliver(tx, ep.returns, () => sendAndConfirmTransaction(this.connection, tx, [this.key, ...cosigners], { commitment }));
  }

  // ── cosignature entre processus : chaque membre signe la transaction, sans que sa clé quitte son processus

  private mainKeys(): PublicKey[] {
    return [this.config, this.code, this.state];
  }
  /** Ce que l'appelant envoie aux cosignataires : le message de la transaction à signer. */
  async cosignRequest(call: string, args: Record<string, unknown>, cosigners: string[]): Promise<string> {
    const { entry } = this.entry(call);
    const me = this.key.publicKey;
    const keys = [
      ...this.mainKeys().map((pubkey, i) => ({ pubkey, isSigner: false, isWritable: i !== 1 })),
      { pubkey: me, isSigner: true, isWritable: true },
      { pubkey: me, isSigner: true, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: TOKEN, isSigner: false, isWritable: false },
      { pubkey: pda(this.host, "authority"), isSigner: false, isWritable: false },
      ...cosigners.map((a) => ({ pubkey: new PublicKey(unhex(addressWord(a))), isSigner: true, isWritable: false })),
    ];
    const tx = new Transaction().add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 - (this.sent++ % 1000) }), new TransactionInstruction({ programId: this.host, keys, data: Buffer.concat([Buffer.from([2, entry.index]), u64le(0n), this.encode(call, args)]) }));
    tx.feePayer = me;
    tx.recentBlockhash = (await this.connection.getLatestBlockhash()).blockhash;
    return tx.serializeMessage().toString("base64");
  }
  /**
   * La signature d'un cosignataire. Il ne signe que si le message est exactement l'appel attendu
   * à cette ancre — et rien d'autre : une instruction de plus pourrait dépenser son compte.
   */
  cosignAnswer(call: string, args: Record<string, unknown>, request: string): string {
    const message = Message.from(Buffer.from(request, "base64"));
    const { entry } = this.entry(call);
    const want = Buffer.concat([Buffer.from([2, entry.index]), u64le(0n), this.encode(call, args)]);
    const ixs = message.compiledInstructions ?? [];
    const programOf = (i: number): PublicKey => message.accountKeys[ixs[i].programIdIndex];
    const ok =
      ixs.length === 2 &&
      programOf(0).equals(ComputeBudgetProgram.programId) &&
      programOf(1).equals(this.host) &&
      Buffer.from(ixs[1].data).equals(want) &&
      this.mainKeys().every((k, i) => message.accountKeys[ixs[1].accountKeyIndexes[i]]?.equals(k)) &&
      // son propre compte n'y figure qu'en lecture : il atteste, il ne paie pas
      !message.isAccountWritable(message.accountKeys.findIndex((k) => k.equals(this.key.publicKey)));
    if (!ok) throw new Error("le message à cosigner n'est pas l'appel attendu");
    const tx = Transaction.populate(message);
    tx.partialSign(this.key);
    const mine = tx.signatures.find((x) => x.publicKey.equals(this.key.publicKey));
    if (!mine?.signature) throw new Error("ce compte n'est pas cosignataire de ce message");
    return JSON.stringify({ key: this.key.publicKey.toBase58(), sig: mine.signature.toString("base64") });
  }
  /** L'appelant réunit les signatures et envoie. */
  async sendCosigned(call: string, _args: Record<string, unknown>, request: string, answers: string[]): Promise<Sent> {
    const { ep } = this.entry(call);
    const tx = Transaction.populate(Message.from(Buffer.from(request, "base64")));
    tx.partialSign(this.key);
    for (const a of answers) {
      const { key, sig } = JSON.parse(a) as { key: string; sig: string };
      tx.addSignature(new PublicKey(key), Buffer.from(sig, "base64"));
    }
    return this.deliver(tx, ep.returns, () => this.connection.sendRawTransaction(tx.serialize()).then((id) => this.connection.confirmTransaction(id, commitment)));
  }
  /** Simule ; si l'appel serait refusé, rend le nom de l'erreur sans rien envoyer. */
  private async deliver(tx: Transaction, returns: Type | undefined, post: () => Promise<unknown>): Promise<Sent> {
    const sim = (await this.connection.simulateTransaction(tx)).value;
    if (sim.err) {
      const custom = (sim.err as { InstructionError?: [number, { Custom?: number } | string] }).InstructionError?.[1];
      const code = typeof custom === "object" ? custom.Custom : undefined;
      const name = code === undefined ? undefined : this.program.errors[code.toString(16).padStart(8, "0")];
      return { ok: false, error: name ?? `Refus(${JSON.stringify(sim.err)}${(sim.logs ?? []).some((l) => /memory|out of/i.test(l)) ? " mémoire" : ""})` };
    }
    await post();
    const ret = sim.returnData?.data?.[0] ? hex(Buffer.from(sim.returnData.data[0], "base64")).padEnd(66, "0") : `0x${"00".repeat(32)}`;
    return { ok: true, gas: BigInt(sim.unitsConsumed ?? 0), ...(returns ? { returned: decodeWord(returns, ret) } : {}) };
  }

  /** Les dépôts reçus par l'ancre, relus sur la chaîne. */
  async deposits(chain: string): Promise<Deposit[]> {
    const n = Number(await this.read("deposits"));
    const out: Deposit[] = [];
    for (let seq = 1; seq <= n; seq++) out.push({ chain, seq, account: String(await this.read("dep_account", seq)), amount: String(await this.read("dep_amount", seq)) });
    return out;
  }
}
