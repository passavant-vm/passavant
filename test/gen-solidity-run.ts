// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario sur le contrat Solidity PRODUIT par gen-solidity, dans une EVM en mémoire, et rend
// une trace comparable à celle de la machine de référence (src/scenario.ts, `compare`).
//
// Même principe que `runOnEvm` (src/run-evm.ts), avec ce que les constructions nouvellement traduites
// demandent en plus :
//   - `signers` d'une étape : chaque cosignataire signe l'appel (EIP-191 sur `pivotCosignDigest`) et
//     les signatures suivent les arguments (voir COSIGN_SUPPORT dans gen-solidity.ts) ;
//   - `neighbour` : un autre module, traduit et déployé lui aussi, que le premier appelle (`xcall`).
import { createHash } from "node:crypto";
import { Block } from "@ethereumjs/block";
import { Chain as EthChain, Common, Hardfork } from "@ethereumjs/common";
import { LegacyTransaction } from "@ethereumjs/tx";
import { Account, Address, bytesToHex, hexToBytes } from "@ethereumjs/util";
import { VM } from "@ethereumjs/vm";
import { getBytes, hashMessage, Interface, keccak256, toUtf8Bytes, Wallet } from "ethers";
import { camel, errorNames, generateSolidity, pascal, stateGetters } from "../src/gen-solidity.ts";
import type { PivotModule } from "../src/ir.ts";
import { compileSolidity, decodeError, MOCK_TOKEN } from "../src/run-evm.ts";
import { describeStep, keyType, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "../src/scenario.ts";

export interface GeneratedRun {
  trace: StepTrace[];
  /** le source Solidity produit pour le module principal */
  source: string;
}

export interface GeneratedOptions {
  neighbour?: Neighbour;
  /** voit et peut remplacer les cosignatures jointes à chaque appel (rang de l'appel, enregistrements de 97 octets en hexadécimal) */
  cosign?: (call: number, records: string[]) => string[];
}

/** Marque de fin d'appel quand des cosignatures sont jointes (PIVOT_COSIGN_MARK du contrat produit). */
export const COSIGN_MARK = keccak256(toUtf8Bytes("PivotCosign.v1")).slice(2);

export async function runGenerated(m: PivotModule, sc: Scenario, opts: GeneratedOptions = {}): Promise<GeneratedRun> {
  const source = generateSolidity(m);
  const sources: Record<string, string> = { [`${m.name}.sol`]: source, "MockToken.sol": MOCK_TOKEN };
  if (opts.neighbour) sources[`neighbour_${opts.neighbour.m.name}.sol`] = generateSolidity(opts.neighbour.m, { contractName: "NeighbourContract" });
  const compiled = compileSolidity(sources);
  const mainName = Object.keys(compiled).find((n) => n !== "MockToken" && n !== "NeighbourContract" && compiled[n].bytecode.length > 0);
  if (!mainName) throw new Error("aucun contrat compilé");
  const abi = new Interface(compiled[mainName].abi);
  const tokenAbi = new Interface(compiled.MockToken.abi);
  const common = new Common({ chain: EthChain.Mainnet, hardfork: Hardfork.Cancun });
  const vm = await VM.create({ common });
  const wallets = new Map<string, Wallet>();
  const wallet = (name: string) => {
    let w = wallets.get(name);
    if (!w) wallets.set(name, (w = new Wallet(`0x${createHash("sha256").update(`pivot-scenario:${name}`).digest("hex")}`)));
    return w;
  };
  const names = new Map<string, string>();
  const addresses = new Map<string, string>();
  const register = (name: string, address: string) => {
    addresses.set(name, address);
    names.set(address.toLowerCase(), name);
  };
  const address = (n: string) => {
    const a = addresses.get(n);
    if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
    return a;
  };
  register("@0", `0x${"00".repeat(20)}`);
  for (const a of Object.keys(sc.accounts)) register(`@${a}`, wallet(a).address);

  const clock = { now: 1n, height: 1n };
  const send = async (from: string, to: string | undefined, data: string, value = 0n) => {
    const sender = Address.fromString(wallet(from).address);
    const nonce = (await vm.stateManager.getAccount(sender))?.nonce ?? 0n;
    const tx = LegacyTransaction.fromTxData({ nonce, gasPrice: 0n, gasLimit: 25_000_000n, to: to ? Address.fromString(to) : undefined, value, data: hexToBytes(data as `0x${string}`) }, { common }).sign(hexToBytes(wallet(from).privateKey as `0x${string}`));
    const block = Block.fromBlockData({ header: { number: clock.height++, timestamp: clock.now, gasLimit: 30_000_000n, baseFeePerGas: 0n } }, { common, skipConsensusFormatValidation: true });
    try {
      const r = await vm.runTx({ tx, block, skipBlockGasLimitValidation: true, skipHardForkValidation: true });
      return { failed: r.execResult.exceptionError !== undefined, data: bytesToHex(r.execResult.returnValue), created: r.createdAddress?.toString(), logs: r.execResult.logs ?? [], outOfFunds: false };
    } catch (e) {
      if (/sender doesn't have enough funds|insufficient/i.test(String(e))) return { failed: true, data: "0x", created: undefined, logs: [], outOfFunds: true };
      throw e;
    }
  };
  const deploy = async (bytecode: string) => {
    const r = await send("__deployer", undefined, `0x${bytecode}`);
    if (r.failed || !r.created) throw new Error("déploiement refusé");
    return r.created;
  };
  const staticCall = async (to: string, data: string) => {
    const r = await vm.evm.runCall({ to: Address.fromString(to), caller: Address.fromString(wallet("__deployer").address), data: hexToBytes(data as `0x${string}`), isStatic: true, gasLimit: 10_000_000n });
    if (r.execResult.exceptionError) throw new Error(`lecture refusée : ${r.execResult.exceptionError.error}`);
    return bytesToHex(r.execResult.returnValue);
  };

  const contract = await deploy(compiled[mainName].bytecode);
  register("@contract", contract);
  let peer: { address: string; abi: Interface } | undefined;
  if (opts.neighbour) {
    peer = { address: await deploy(compiled.NeighbourContract.bytecode), abi: new Interface(compiled.NeighbourContract.abi) };
    register(`@${opts.neighbour.name ?? "neighbour"}`, peer.address);
  }
  for (const [a, amount] of Object.entries(sc.accounts)) await vm.stateManager.putAccount(Address.fromString(wallet(a).address), new Account(0n, BigInt(amount)));
  const tokens: string[] = [];
  for (const [tok, holders] of Object.entries(sc.tokens ?? {})) {
    const addr = await deploy(compiled.MockToken.bytecode);
    register(`$${tok}`, addr);
    tokens.push(`$${tok}`);
    for (const [a, amount] of Object.entries(holders)) await send("__deployer", addr, tokenAbi.encodeFunctionData("mint", [wallet(a).address, BigInt(amount)]));
  }
  const nativeOf = async (a: string) => (await vm.stateManager.getAccount(Address.fromString(a)))?.balance ?? 0n;
  const tokenOf = async (token: string, a: string) => tokenAbi.decodeFunctionResult("balanceOf", await staticCall(token, tokenAbi.encodeFunctionData("balanceOf", [a])))[0] as bigint;
  // autorisation de débiter un compte en jetons : seulement pour l'appelant de l'étape
  const allowed = new Map<string, boolean>();
  const authorize = async (spender: string, who: Set<string>) => {
    for (const tok of tokens)
      for (const a of Object.keys(sc.accounts)) {
        const want = who.has(a);
        if ((allowed.get(`${tok}:${a}`) ?? false) === want) continue;
        allowed.set(`${tok}:${a}`, want);
        await send(a, address(tok), tokenAbi.encodeFunctionData("approve", [spender, want ? (1n << 256n) - 1n : 0n]));
      }
  };

  const fnOf = (iface: Interface, name: string) => {
    const c = camel(name);
    const f = iface.getFunction(c) ?? iface.getFunction(`${c}_`);
    if (!f) throw new Error(`fonction ${c} absente du contrat Solidity`);
    return f;
  };
  const chainOf = (iface: Interface, at: string): Chain => ({
    label: (a) => names.get(a.toLowerCase()),
    address,
    key: async (k, args) => {
      const f = fnOf(iface, `derive_${k}_key`);
      return iface.decodeFunctionResult(f, await staticCall(at, iface.encodeFunctionData(f, args)))[0] as string;
    },
  });
  let cosignNonce = 0;
  let calls = 0;
  /** Un appel signé par `s.from` ; les `signers` cosignent, leurs signatures suivent les arguments. */
  const invoke = async (mod: PivotModule, iface: Interface, at: string, tr: Translator, s: Extract<Step, { call: string }>, hook: boolean) => {
    const ep = mod.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.at !== undefined) clock.now = BigInt(s.at);
    const f = fnOf(iface, s.call);
    const args = [];
    for (const p of ep.params) {
      const v = await tr.resolve((s.args ?? {})[p.name], p.type);
      // un variant d'enum est nommé dans le scénario, numéroté dans l'ABI
      const d = p.type.k === "named" ? mod.types.find((x) => x.name === (p.type as { name: string }).name) : undefined;
      args.push(d?.kind === "enum" && typeof v === "string" ? BigInt((d.variants ?? []).indexOf(v)) : v);
    }
    await authorize(at, new Set([s.from]));
    const value = BigInt(s.value ?? 0);
    const data = iface.encodeFunctionData(f, args);
    let records: string[] = [];
    for (const name of (s.signers ?? []).filter((x) => x !== s.from)) {
      const nonce = ++cosignNonce;
      const digest = iface.decodeFunctionResult("pivotCosignDigest", await staticCall(at, iface.encodeFunctionData("pivotCosignDigest", [data, address(`@${s.from}`), value, nonce])))[0] as string;
      const sig = wallet(name).signingKey.sign(hashMessage(getBytes(digest)));
      records.push(nonce.toString(16).padStart(64, "0") + sig.r.slice(2) + sig.s.slice(2) + sig.v.toString(16).padStart(2, "0"));
    }
    if (hook && opts.cosign) records = opts.cosign(calls++, records);
    const trailer = records.length ? records.join("") + records.length.toString(16).padStart(2, "0") + COSIGN_MARK : "";
    return { r: await send(s.from, at, data + trailer, value), ep, f, value };
  };

  // le voisin est joué d'abord, sans trace
  if (opts.neighbour && peer) {
    const ptr = new Translator(opts.neighbour.m, chainOf(peer.abi, peer.address));
    for (const s of opts.neighbour.steps) if ("call" in s) await invoke(opts.neighbour.m, peer.abi, peer.address, ptr, s, false);
  }
  const tr = new Translator(m, chainOf(abi, contract));
  const accounts = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  const balances = async () => {
    const out: Record<string, Record<string, string>> = { native: {} };
    for (const a of accounts) out.native[a] = (await nativeOf(address(a))).toString();
    for (const tok of tokens) {
      out[tok] = {};
      for (const a of accounts) out[tok][a] = (await tokenOf(address(tok), address(a))).toString();
    }
    return out;
  };
  const errorIfaces = [abi, ...(peer ? [peer.abi] : []), tokenAbi];
  const PANICS: Record<string, string> = { "17": "ArithmeticOverflow", "18": "DivisionByZero", "50": "IndexOutOfBounds" };
  const ERC20: Record<string, string> = { ERC20InsufficientBalance: "InsufficientBalance", ERC20InsufficientAllowance: "MissingAuthorization" };
  // une erreur que le générateur a dû renommer (son nom était pris dans le contrat, voir errorNames) : la trace reprend le nom du pivot
  const renamed = new Map<string, string>();
  if (opts.neighbour) for (const [pivot, sol] of errorNames(opts.neighbour.m, { contractName: "NeighbourContract" })) if (sol !== pivot) renamed.set(sol, pivot);
  for (const [pivot, sol] of errorNames(m)) if (sol !== pivot) renamed.set(sol, pivot);

  const trace: StepTrace[] = [];
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      if (!st) throw new Error(`état ${s.read} inconnu`);
      // la lecture ajoutée par le générateur : `get<Nom>`, ou `get<Nom>State` quand un point d'entrée porte déjà ce nom
      const f = abi.getFunction(stateGetters(m).get(s.read)!);
      if (!f) throw new Error(`lecture de ${s.read} absente du contrat Solidity`);
      let key = s.key !== undefined ? await tr.resolve(s.key, keyType(m, s.read)) : undefined;
      // enregistrement rangé sous une adresse (`cast` adresse → bytes32 dans le pivot) : la clé est l'adresse sur 32 octets, comme l'écrit le générateur
      if (st.layout === "records" && typeof key === "string" && /^0x[0-9a-fA-F]{40}$/.test(key)) key = `0x${key.slice(2).toLowerCase().padStart(64, "0")}`;
      const args = key !== undefined ? [key] : [];
      const v = abi.decodeFunctionResult(f, await staticCall(contract, abi.encodeFunctionData(f, args)))[0] as unknown;
      const absent = st.layout === "records" && Array.isArray(v) && v[v.length - 1] === false;
      t.read = absent ? null : tr.norm(v, st.value);
    } else {
      const { r, ep, f, value } = await invoke(m, abi, contract, tr, s, true);
      t.ok = !r.failed;
      if (r.failed) {
        // une panique de l'EVM (débordement, division par zéro, indice hors bornes) : ethers la reconnaît dans toute
        // interface sous le nom « Panic » ; son code est traduit ici, avant de chercher une erreur déclarée
        const panic = r.data.startsWith("0x4e487b71") ? PANICS[BigInt(`0x${r.data.slice(10)}`).toString()] : undefined;
        const e = r.outOfFunds ? "InsufficientBalance" : (panic ?? decodeError(r.data, errorIfaces, {}, value > 0n && !f.payable));
        t.error = ERC20[e] ?? renamed.get(e) ?? e;
      } else {
        if (ep.returns && f.outputs.length) t.returned = tr.norm(abi.decodeFunctionResult(f, r.data)[0], ep.returns);
        t.events = [];
        for (const log of r.logs) {
          if (bytesToHex(log[0]).toLowerCase() !== contract.toLowerCase()) continue;
          const parsed = abi.parseLog({ topics: log[1].map((x) => bytesToHex(x)), data: bytesToHex(log[2]) });
          if (!parsed) continue;
          // le générateur écrit le nom d'un événement en PascalCase (`counted` → `Counted`) : la trace reprend le nom du pivot
          const def = m.events.find((x) => x.name === parsed.name) ?? m.events.find((x) => pascal(x.name) === parsed.name);
          t.events.push({ name: def?.name ?? parsed.name, args: [...parsed.args].map((v, i) => tr.norm(v as unknown, def?.fields[i]?.type) as J) });
        }
      }
    }
    t.balances = await balances();
    trace.push(t);
  }
  return { trace, source };
}
