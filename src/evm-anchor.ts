// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre-tribunal sur une vraie chaîne EVM, par son interface réseau (JSON-RPC).
//
// Jusqu'ici l'ancre n'était jouée que dans une machine EVM en mémoire (src/run-evm.ts). Ici elle
// est déposée dans l'interpréteur PivotHost d'un nœud, et chaque appel est une transaction signée.
// Sert au veilleur (src/watcher.ts : `patrol`, `guard`) et aux membres du comité (offchain-node).
//
// Essayé contre un nœud local (anvil). Rien ici ne choisit un réseau : c'est l'adresse du nœud
// qui le fait, et rien n'a été déployé ailleurs que sur un nœud local.
import { AbiCoder, getBytes, hashMessage, Interface, JsonRpcProvider, Wallet } from "ethers";
import { compileProgram, decodeWord, encodeWord, listBlob, listOf, type Program } from "./bytecode.ts";
import type { PivotModule } from "./ir.ts";
import type { ChainView, Deposit } from "./offchain.ts";
import { compileSolidity, decodeError, hostSources } from "./run-evm.ts";
import type { AnchorPort, Sent } from "./watcher.ts";

const coder = AbiCoder.defaultAbiCoder();
let compiled: ReturnType<typeof compileSolidity> | undefined;
const hostContract = () => (compiled ??= compileSolidity(hostSources())).PivotHost;

export interface AnchorAddress {
  /** adresse du nœud, par exemple http://127.0.0.1:8545 */
  rpc: string;
  /** adresse du contrat interpréteur */
  host: string;
  /** numéro du programme (l'ancre) dans l'interpréteur */
  id: string;
}

/** Dépose l'interpréteur puis l'ancre sur le nœud. `key` : clé de celui qui paie le dépôt. */
export async function deployAnchor(rpc: string, key: string, module: PivotModule): Promise<AnchorAddress> {
  const provider = new JsonRpcProvider(rpc, undefined, { cacheTimeout: -1 });
  const wallet = new Wallet(key, provider);
  const c = hostContract();
  const abi = new Interface(c.abi);
  const created = await (await wallet.sendTransaction({ data: `0x${c.bytecode}${coder.encode(["uint256"], [0n]).slice(2)}` })).wait();
  if (!created?.contractAddress) throw new Error("interpréteur : déploiement refusé");
  const host = created.contractAddress;
  const data = abi.encodeFunctionData("deploy", [compileProgram(module).code]);
  const id = abi.decodeFunctionResult("deploy", await provider.call({ from: wallet.address, to: host, data }))[0] as bigint;
  await (await wallet.sendTransaction({ to: host, data })).wait();
  provider.destroy();
  return { rpc, host, id: id.toString() };
}

/** Une ancre déposée, vue par un compte de la chaîne (ou en lecture seule, sans clé). */
export class EvmAnchor implements AnchorPort {
  readonly provider: JsonRpcProvider;
  readonly wallet?: Wallet;
  private abi = new Interface(hostContract().abi);
  private program: Program;
  private module: PivotModule;
  readonly where: AnchorAddress;
  private cosignNonce = BigInt(Date.now()) * 1000n;

  constructor(where: AnchorAddress, module: PivotModule, key?: string) {
    this.where = where;
    this.module = module;
    this.program = compileProgram(module);
    this.provider = new JsonRpcProvider(where.rpc, undefined, { cacheTimeout: -1 });
    if (key) this.wallet = new Wallet(key, this.provider);
  }
  close(): void {
    this.provider.destroy();
  }
  get address(): string {
    if (!this.wallet) throw new Error("ancre ouverte en lecture seule");
    return this.wallet.address;
  }
  /** Heure du dernier bloc. */
  async now(): Promise<number> {
    return (await this.provider.getBlock("latest"))!.timestamp;
  }

  private entry(call: string) {
    const entry = this.program.entries.find((e) => e.name === call);
    const ep = this.module.entrypoints.find((e) => e.name === call);
    if (!entry || !ep || entry.blocked) throw new Error(`point d'entrée ${call} inconnu`);
    return { entry, ep };
  }
  /** Arguments d'un appel, encodés comme l'interpréteur les attend. */
  encode(call: string, args: Record<string, unknown>): string {
    const { ep } = this.entry(call);
    let out = "0x";
    const lists: { index: number; words: string[] }[] = [];
    for (const [index, p] of ep.params.entries()) {
      const v = args[p.name];
      if (v === undefined) throw new Error(`${call} : argument ${p.name} manquant`);
      const of = listOf(this.module, p.type);
      if (of) lists.push({ index, words: (v as unknown[]).map((x) => encodeWord(this.module, of, x)) });
      out += of ? "00".repeat(32) : encodeWord(this.module, p.type, v).slice(2);
    }
    return out + listBlob(lists);
  }
  private async view(f: string, args: unknown[]): Promise<unknown> {
    return this.abi.decodeFunctionResult(f, await this.provider.call({ to: this.where.host, data: this.abi.encodeFunctionData(f, args) }))[0];
  }
  /** Lit une variable d'état de l'ancre (ou un élément de table). */
  async read(state: string, key?: unknown): Promise<unknown> {
    const st = this.module.state.find((x) => x.name === state);
    const lay = this.program.state[state];
    if (!st || !lay) throw new Error(`état ${state} inconnu`);
    const k = st.key ? encodeWord(this.module, st.key, key) : coder.encode(["uint256"], [0]);
    const w = coder.encode(["uint256"], [await this.view("peek", [this.where.id, lay.index, st.layout !== "value", k, 0])]);
    return decodeWord(this.module, st.value, w);
  }

  /**
   * Cosignature d'un appel par ce compte : l'enregistrement à joindre par l'appelant.
   * Le cosignataire recalcule lui-même ce qu'il signe à partir des arguments.
   */
  async cosign(call: string, args: Record<string, unknown>, caller: string, value = 0n, nonce?: bigint): Promise<string> {
    if (!this.wallet) throw new Error("ancre ouverte en lecture seule");
    const n = nonce ?? ++this.cosignNonce;
    const digest = String(await this.view("cosignDigest", [this.where.id, this.entry(call).entry.index, this.encode(call, args), caller, value, n]));
    const sig = this.wallet.signingKey.sign(hashMessage(getBytes(digest)));
    return "ff0061" + n.toString(16).padStart(64, "0") + sig.r.slice(2) + sig.s.slice(2) + sig.v.toString(16).padStart(2, "0");
  }

  /**
   * Appelle l'ancre. L'appel est d'abord simulé : s'il serait refusé, rien n'est envoyé et le
   * nom de l'erreur est rendu. `cosignatures` : enregistrements rendus par `cosign`.
   */
  async send(call: string, args: Record<string, unknown>, value: number | bigint = 0, cosignatures: string[] = []): Promise<Sent> {
    if (!this.wallet) throw new Error("ancre ouverte en lecture seule");
    const { entry, ep } = this.entry(call);
    const data = this.abi.encodeFunctionData("call", [this.where.id, entry.index, this.encode(call, args) + cosignatures.join("")]);
    const tx = { from: this.wallet.address, to: this.where.host, data, value: BigInt(value) };
    let result: string;
    try {
      result = await this.provider.call(tx);
    } catch (e) {
      const raw = (e as { data?: string; info?: { error?: { data?: string } } }).data ?? (e as { info?: { error?: { data?: string } } }).info?.error?.data;
      if (typeof raw !== "string") return { ok: false, error: /insufficient funds/i.test(String(e)) ? "InsufficientBalance" : `Refus(${e instanceof Error ? e.message.slice(0, 80) : String(e)})` };
      return { ok: false, error: decodeError(raw, [this.abi], this.program.errors, false) };
    }
    // marge sur l'estimation du nœud : un réseau public peut plafonner un bloc plus bas qu'un nœud local
    const gasLimit = await this.provider.estimateGas(tx).then((g) => (g * 13n) / 10n, () => 25_000_000n);
    const receipt = await (await this.wallet.sendTransaction({ ...tx, gasLimit })).wait();
    if (!receipt || receipt.status !== 1) return { ok: false, error: "Refus(après simulation)" };
    const word = this.abi.decodeFunctionResult("call", result)[0] as bigint;
    return { ok: true, gas: receipt.gasUsed, ...(ep.returns ? { returned: decodeWord(this.module, ep.returns, coder.encode(["uint256"], [word])) } : {}) };
  }

  // ── cosignature entre processus (mêmes trois opérations que le client Solana)

  /** Ce que l'appelant envoie aux cosignataires : ici, son adresse (elle entre dans ce qu'ils signent). */
  async cosignRequest(_call: string, _args: Record<string, unknown>, _cosigners: string[]): Promise<string> {
    return this.address;
  }
  cosignAnswer(call: string, args: Record<string, unknown>, request: string): Promise<string> {
    return this.cosign(call, args, request);
  }
  sendCosigned(call: string, args: Record<string, unknown>, _request: string, answers: string[]): Promise<Sent> {
    return this.send(call, args, 0, answers);
  }

  /** Les dépôts reçus par l'ancre, relus sur la chaîne. */
  async deposits(chain: string): Promise<Deposit[]> {
    const n = Number(await this.read("deposits"));
    const out: Deposit[] = [];
    for (let seq = 1; seq <= n; seq++) out.push({ chain, seq, account: String(await this.read("dep_account", seq)), amount: String(await this.read("dep_amount", seq)) });
    return out;
  }
}

/** Vue de la chaîne faite d'une liste de dépôts relue. */
export const viewOf = (deposits: Deposit[]): ChainView => (chain, seq) => deposits.find((d) => d.chain === chain && d.seq === seq);
