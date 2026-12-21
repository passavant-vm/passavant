// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (src/scenario.ts) sur une vraie EVM locale : le module pivot est
// passé au générateur Solidity, compilé par solc, déployé dans @ethereumjs/vm, puis
// chaque étape est une vraie transaction. La trace produite a la même forme que celle
// de la machine de référence, pour être comparée.
//
// Dépendances de développement : solc, ethers, @ethereumjs/vm, @openzeppelin/contracts.
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { Block } from "@ethereumjs/block";
import { Chain as EthChain, Common, Hardfork } from "@ethereumjs/common";
import { LegacyTransaction } from "@ethereumjs/tx";
import { Account, Address, bytesToHex, hexToBytes } from "@ethereumjs/util";
import { VM } from "@ethereumjs/vm";
import { AbiCoder, getAddress, getBytes, hashMessage, Interface, Wallet, type InterfaceAbi } from "ethers";
import { compileProgram, deriveKey, decodeWord, encodeWord, isLongText, isTextHandle, listBlob, listOf, TEXT_STATE, textBlob, textFromWords, wordAbiType, wordText, type Program } from "./bytecode.ts";
import { camel, generateSolidity, stateGetters } from "./gen-solidity.ts";
import type { PivotModule, Type } from "./ir.ts";
import { describeStep, keyType, linksOf, Translator, type Chain, type J, type Neighbour, type Scenario, type Step, type StepTrace } from "./scenario.ts";

const require = createRequire(import.meta.url);
const solc = require("solc") as { compile(input: string, cb: { import(p: string): { contents: string } | { error: string } }): string };

export const MOCK_TOKEN = fs.readFileSync(new URL("../contracts/MockToken.sol", import.meta.url), "utf8");

/** Erreurs propres à l'EVM → nom de la machine de référence. */
const ERROR_NAMES: Record<string, string> = {
  ERC20InsufficientBalance: "InsufficientBalance",
  ERC20InsufficientAllowance: "MissingAuthorization",
};
const PANICS: Record<string, string> = { "17": "ArithmeticOverflow", "18": "DivisionByZero", "50": "IndexOutOfBounds" };

interface Compiled {
  abi: InterfaceAbi;
  bytecode: string;
  /** taille du code une fois déployé, en octets (limite des chaînes EVM : 24 576) */
  deployedSize: number;
}

/**
 * Chaînes de la famille EVM : le même contrat interpréteur, sans changement.
 * `evmVersion` : jeu d'instructions visé à la compilation ; `hardfork` : règles de la machine locale.
 * Hors Ethereum on vise « paris » (aucune instruction postérieure), le plus petit dénominateur
 * commun de ces chaînes : un binaire « paris » s'exécute aussi sur une chaîne plus récente.
 */
export const EVM_CHAINS = {
  ethereum: { label: "Ethereum", chainId: 1, evmVersion: "cancun", hardfork: Hardfork.Cancun },
  avalanche: { label: "Avalanche C-Chain", chainId: 43114, evmVersion: "paris", hardfork: Hardfork.Paris },
  polygon: { label: "Polygon PoS", chainId: 137, evmVersion: "paris", hardfork: Hardfork.Paris },
  xrplevm: { label: "XRPL EVM Sidechain", chainId: 1440000, evmVersion: "paris", hardfork: Hardfork.Paris },
  rootstock: { label: "Rootstock (Bitcoin)", chainId: 30, evmVersion: "paris", hardfork: Hardfork.Paris },
  bnb: { label: "BNB Smart Chain", chainId: 56, evmVersion: "paris", hardfork: Hardfork.Paris },
  hedera: { label: "Hedera", chainId: 295, evmVersion: "paris", hardfork: Hardfork.Paris },
  telcoin: { label: "Telcoin Network (Adiri)", chainId: 2017, evmVersion: "paris", hardfork: Hardfork.Paris },
  // Tron : machine proche de l'EVM. Ici, seulement le même binaire « paris » sous les règles Ethereum locales :
  // ni le compilateur de Tron, ni son énergie, ni ses adresses (préfixe 0x41, base58) ne sont essayés.
  tron: { label: "Tron (TVM)", chainId: 728126428, evmVersion: "paris", hardfork: Hardfork.Paris },
} as const;
export type EvmChain = keyof typeof EVM_CHAINS;

export function compileSolidity(sources: Record<string, string>, evmVersion = "cancun", viaIR = false): Record<string, Compiled> {
  const input = { language: "Solidity", sources: Object.fromEntries(Object.entries(sources).map(([f, content]) => [f, { content }])), settings: { optimizer: { enabled: true, runs: 200 }, ...(viaIR ? { viaIR: true } : {}), evmVersion, outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] } } } };
  const out = JSON.parse(
    solc.compile(JSON.stringify(input), {
      import: (p) => {
        try {
          return { contents: fs.readFileSync(require.resolve(p), "utf8") };
        } catch {
          return { error: `introuvable : ${p}` };
        }
      },
    }),
  ) as { errors?: { severity: string; formattedMessage: string }[]; contracts: Record<string, Record<string, { abi: InterfaceAbi; evm: { bytecode: { object: string }; deployedBytecode?: { object: string } } }>> };
  const errors = (out.errors ?? []).filter((e) => e.severity === "error");
  // trop de variables locales pour le générateur de code classique : second essai par la représentation intermédiaire
  if (!viaIR && errors.some((e) => /Stack too deep/.test(e.formattedMessage))) return compileSolidity(sources, evmVersion, true);
  if (errors.length) throw new Error(`solc : ${errors.map((e) => e.formattedMessage).join("\n")}`);
  const res: Record<string, Compiled> = {};
  for (const f of Object.keys(sources)) for (const [name, c] of Object.entries(out.contracts[f] ?? {})) res[name] = { abi: c.abi, bytecode: c.evm.bytecode.object, deployedSize: (c.evm.deployedBytecode?.object.length ?? 0) / 2 };
  return res;
}

/** EVM locale prête pour un scénario : comptes financés, jetons de test déployés. */
async function makeEvm(sc: Scenario, sources: Record<string, string>, chain: EvmChain = "ethereum") {
  const profile = EVM_CHAINS[chain];
  const compiled = compileSolidity({ ...sources, "MockToken.sol": MOCK_TOKEN }, profile.evmVersion);
  const tokenAbi = new Interface(compiled.MockToken.abi);
  const common = chain === "ethereum" ? new Common({ chain: EthChain.Mainnet, hardfork: profile.hardfork }) : Common.custom({ chainId: profile.chainId, name: chain }, { baseChain: EthChain.Mainnet, hardfork: profile.hardfork });
  const vm = await VM.create({ common });
  const wallets = new Map<string, Wallet>();
  const wallet = (name: string) => {
    let w = wallets.get(name);
    if (!w) wallets.set(name, (w = new Wallet(`0x${createHash("sha256").update(`pivot-scenario:${name}`).digest("hex")}`)));
    return w;
  };
  const names = new Map<string, string>(); // adresse (minuscules) → nom
  const addresses = new Map<string, string>();
  const register = (name: string, address: string) => {
    addresses.set(name, address);
    names.set(address.toLowerCase(), name);
  };
  register("@0", `0x${"00".repeat(20)}`);
  for (const a of Object.keys(sc.accounts)) register(`@${a}`, wallet(a).address);

  const clock = { now: 1n, height: 1n };
  /** Envoie une transaction signée ; renvoie les données de retour ou l'erreur. */
  const send = async (from: string, to: string | undefined, data: string, value = 0n) => {
    const sender = Address.fromString(wallet(from).address);
    const nonce = (await vm.stateManager.getAccount(sender))?.nonce ?? 0n;
    const tx = LegacyTransaction.fromTxData({ nonce, gasPrice: 0n, gasLimit: 25_000_000n, to: to ? Address.fromString(to) : undefined, value, data: hexToBytes(data as `0x${string}`) }, { common }).sign(hexToBytes(wallet(from).privateKey as `0x${string}`));
    const block = Block.fromBlockData({ header: { number: clock.height++, timestamp: clock.now, gasLimit: 30_000_000n, baseFeePerGas: 0n } }, { common, skipConsensusFormatValidation: true });
    try {
      const r = await vm.runTx({ tx, block, skipBlockGasLimitValidation: true, skipHardForkValidation: true });
      const failed = r.execResult.exceptionError !== undefined;
      return { failed, data: bytesToHex(r.execResult.returnValue), created: r.createdAddress?.toString(), logs: r.execResult.logs ?? [], outOfFunds: false, gas: r.totalGasSpent };
    } catch (e) {
      // la transaction n'a même pas pu démarrer (solde natif insuffisant pour le montant joint)
      if (/sender doesn't have enough funds|insufficient/i.test(String(e))) return { failed: true, data: "0x", created: undefined, logs: [], outOfFunds: true, gas: 0n };
      throw e;
    }
  };
  const deploy = async (c: Compiled, ctorArgs = "") => {
    const r = await send("__deployer", undefined, `0x${c.bytecode}${ctorArgs}`);
    if (r.failed || !r.created) throw new Error("déploiement refusé");
    return r.created;
  };
  const staticCall = async (to: string, data: string) => {
    const r = await vm.evm.runCall({ to: Address.fromString(to), caller: Address.fromString(wallet("__deployer").address), data: hexToBytes(data as `0x${string}`), isStatic: true, gasLimit: 10_000_000n });
    if (r.execResult.exceptionError) throw new Error(`lecture refusée : ${r.execResult.exceptionError.error}`);
    return bytesToHex(r.execResult.returnValue);
  };
  const fund = async () => {
    for (const [a, amount] of Object.entries(sc.accounts)) await vm.stateManager.putAccount(Address.fromString(wallet(a).address), new Account(0n, BigInt(amount)));
  };
  const tokens: string[] = [];
  const deployTokens = async () => {
    for (const [tok, holders] of Object.entries(sc.tokens ?? {})) {
      const addr = await deploy(compiled.MockToken);
      register(`$${tok}`, addr);
      tokens.push(`$${tok}`);
      for (const [a, amount] of Object.entries(holders)) await send("__deployer", addr, tokenAbi.encodeFunctionData("mint", [wallet(a).address, BigInt(amount)]));
    }
  };
  const nativeOf = async (address: string) => (await vm.stateManager.getAccount(Address.fromString(address)))?.balance ?? 0n;
  const tokenOf = async (token: string, address: string) => tokenAbi.decodeFunctionResult("balanceOf", await staticCall(token, tokenAbi.encodeFunctionData("balanceOf", [address])))[0] as bigint;
  // autorisation de débiter un compte en jetons : seulement pour l'appelant et les signataires de l'étape
  const allowed = new Map<string, boolean>();
  const authorize = async (spender: string, who: Set<string>) => {
    for (const tok of tokens)
      for (const a of Object.keys(sc.accounts)) {
        const want = who.has(a);
        if ((allowed.get(`${tok}:${a}`) ?? false) === want) continue;
        allowed.set(`${tok}:${a}`, want);
        await send(a, addresses.get(tok)!, tokenAbi.encodeFunctionData("approve", [spender, want ? (1n << 256n) - 1n : 0n]));
      }
  };
  const address = (n: string) => {
    const a = addresses.get(n);
    if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
    return a;
  };
  return { compiled, tokenAbi, wallet, names, addresses, register, clock, send, deploy, staticCall, fund, deployTokens, tokens, nativeOf, tokenOf, authorize, address };
}

export function decodeError(data: string, ifaces: Interface[], extra: Record<string, string>, nonPayableWithValue: boolean): string {
  if (data === "0x") return nonPayableWithValue ? "NotPayable" : "Revert";
  if (data.length === 10 && extra[data.slice(2)]) return extra[data.slice(2)];
  for (const [i, iface] of ifaces.entries()) {
    try {
      const e = iface.parseError(data);
      // la première interface est celle du contrat joué : ses erreurs gardent leur nom
      // (un contrat peut lui-même être un jeton ERC-20) ; les alias valent pour les jetons de test
      if (e) return i === 0 ? e.name : (ERROR_NAMES[e.name] ?? e.name);
    } catch {
      /* autre interface */
    }
  }
  if (data.startsWith("0x4e487b71")) return PANICS[BigInt(`0x${data.slice(10)}`).toString()] ?? "Panic";
  if (data.startsWith("0x08c379a0")) return Interface.from(["function Error(string)"]).decodeFunctionData("Error", data)[0] as string;
  return `Revert(${data.slice(0, 10)})`;
}

/** Sources Solidity de l'interpréteur (base commune et ses deux variantes de rangement). */
export const hostSources = () => Object.fromEntries(["PivotHost.sol", "PivotHostBase.sol", "PivotHostStorage.sol"].map((f) => [f, fs.readFileSync(new URL(`../contracts/${f}`, import.meta.url), "utf8")]));

/** Chemin « traduction » : le pivot est traduit en Solidity, compilé et déployé comme un contrat ordinaire. */
export async function runOnEvm(m: PivotModule, sc: Scenario): Promise<StepTrace[]> {
  const evm = await makeEvm(sc, { [`${m.name}.sol`]: generateSolidity(m) });
  const contractName = Object.keys(evm.compiled).find((n) => n !== "MockToken" && evm.compiled[n].bytecode.length > 0);
  if (!contractName) throw new Error("aucun contrat compilé");
  const abi = new Interface(evm.compiled[contractName].abi);
  const contract = await evm.deploy(evm.compiled[contractName]);
  evm.register("@contract", contract);
  await evm.fund();
  await evm.deployTokens();

  const fn = (name: string) => {
    const c = camel(name);
    const f = abi.getFunction(c) ?? abi.getFunction(`${c}_`);
    if (!f) throw new Error(`fonction ${c} absente du contrat Solidity`);
    return f;
  };
  const chain: Chain = {
    label: (a) => evm.names.get(a.toLowerCase()),
    address: evm.address,
    key: async (k, args) => {
      const f = fn(`derive_${k}_key`);
      return abi.decodeFunctionResult(f, await evm.staticCall(contract, abi.encodeFunctionData(f, args)))[0] as string;
    },
  };
  const tr = new Translator(m, chain);
  const accounts = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  const balances = async () => {
    const out: Record<string, Record<string, string>> = { native: {} };
    for (const a of accounts) out.native[a] = (await evm.nativeOf(evm.address(a))).toString();
    for (const tok of evm.tokens) {
      out[tok] = {};
      for (const a of accounts) out[tok][a] = (await evm.tokenOf(evm.address(tok), evm.address(a))).toString();
    }
    return out;
  };

  const trace: StepTrace[] = [];
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      if (!st) throw new Error(`état ${s.read} inconnu`);
      // le lecteur d'état peut avoir été renommé (un point d'entrée porte déjà son nom)
      const f = abi.getFunction(stateGetters(m).get(s.read)!) ?? fn(`get_${s.read}`);
      const args = s.key !== undefined ? [await tr.resolve(s.key, keyType(m, s.read))] : [];
      const v = abi.decodeFunctionResult(f, await evm.staticCall(contract, abi.encodeFunctionData(f, args)))[0] as unknown;
      // un enregistrement supprimé ou jamais créé : son drapeau `_exists` (dernier champ) est faux
      const absent = st.layout === "records" && Array.isArray(v) && v[v.length - 1] === false;
      t.read = absent ? null : tr.norm(v, st.value);
    } else {
      const ep = m.entrypoints.find((e) => e.name === s.call);
      if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
      if (s.at !== undefined) evm.clock.now = BigInt(s.at);
      const f = fn(s.call);
      const args = [];
      for (const p of ep.params) args.push(await tr.resolve((s.args ?? {})[p.name], p.type));
      await evm.authorize(contract, new Set([s.from, ...(s.signers ?? [])]));
      const value = BigInt(s.value ?? 0);
      const r = await evm.send(s.from, contract, abi.encodeFunctionData(f, args), value);
      t.ok = !r.failed;
      if (r.failed) t.error = r.outOfFunds ? "InsufficientBalance" : decodeError(r.data, [abi, evm.tokenAbi], {}, value > 0n && !f.payable);
      else {
        if (ep.returns && f.outputs.length) t.returned = tr.norm(abi.decodeFunctionResult(f, r.data)[0], ep.returns);
        t.events = [];
        for (const log of r.logs) {
          if (bytesToHex(log[0]).toLowerCase() !== contract.toLowerCase()) continue;
          const parsed = abi.parseLog({ topics: log[1].map((x) => bytesToHex(x)), data: bytesToHex(log[2]) });
          if (!parsed) continue;
          const def = m.events.find((x) => x.name === parsed.name);
          t.events.push({ name: parsed.name, args: [...parsed.args].map((v, i) => tr.norm(v as unknown, def?.fields[i]?.type) as J) });
        }
      }
    }
    t.balances = await balances();
    trace.push(t);
  }
  return trace;
}

/**
 * Chemin « original » : le contrat Solidity d'ORIGINE, compilé tel quel et déployé. Sert de juge
 * indépendant : si le lecteur a mal compris le contrat, la machine de référence s'en écarte ici.
 * Le scénario doit commencer par `init` (c'est le déploiement, fait par ce compte) et ne pas lire
 * l'état directement (le contrat d'origine n'a que ses propres fonctions de lecture).
 */
export async function runOriginal(m: PivotModule, sc: Scenario, original: { sources: Record<string, string>; contract: string }): Promise<StepTrace[]> {
  const evm = await makeEvm(sc, original.sources);
  const compiled = evm.compiled[original.contract];
  if (!compiled?.bytecode) throw new Error(`contrat ${original.contract} absent des sources compilées`);
  const abi = new Interface(compiled.abi);
  await evm.fund();
  await evm.deployTokens();
  let contract: string | undefined;
  if (!m.entrypoints.some((e) => e.name === "init")) {
    // contrat sans constructeur : déployé d'emblée
    contract = await evm.deploy(compiled);
    evm.register("@contract", contract);
  }
  const chain: Chain = {
    label: (a) => evm.names.get(a.toLowerCase()),
    address: evm.address,
    key: () => {
      throw new Error("clé dérivée : sans objet sur le contrat d'origine");
    },
  };
  const tr = new Translator(m, chain);
  const accounts = [...Object.keys(sc.accounts).map((a) => `@${a}`), "@contract"];
  const balances = async () => {
    const out: Record<string, Record<string, string>> = { native: {} };
    for (const a of accounts) out.native[a] = a === "@contract" && !contract ? "0" : (await evm.nativeOf(evm.address(a))).toString();
    for (const tok of evm.tokens) {
      out[tok] = {};
      for (const a of accounts) out[tok][a] = a === "@contract" && !contract ? "0" : (await evm.tokenOf(evm.address(tok), evm.address(a))).toString();
    }
    return out;
  };
  const trace: StepTrace[] = [];
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) throw new Error("lecture directe de l'état : impossible sur le contrat d'origine (utiliser ses fonctions de lecture)");
    const ep = m.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.at !== undefined) evm.clock.now = BigInt(s.at);
    const args = [];
    for (const p of ep.params) args.push(await tr.resolve((s.args ?? {})[p.name], p.type));
    const value = BigInt(s.value ?? 0);
    let r: Awaited<ReturnType<typeof evm.send>>;
    let f: ReturnType<Interface["getFunction"]> = null;
    if (s.call === "init") {
      if (contract) throw new Error("le scénario ne peut déployer le contrat d'origine qu'une fois");
      r = await evm.send(s.from, undefined, `0x${compiled.bytecode}${abi.encodeDeploy(args).slice(2)}`, value);
      if (!r.failed && r.created) {
        contract = r.created;
        evm.register("@contract", contract);
      }
    } else {
      if (!contract) throw new Error("le scénario doit commencer par `init`");
      const name = (ep.origin ?? "").split(" ")[0];
      f = abi.fragments.find((x) => x.type === "function" && (x as { name: string }).name === name && x.inputs.length === ep.params.length) as typeof f;
      if (!f) throw new Error(`fonction ${name} absente du contrat d'origine`);
      await evm.authorize(contract, new Set([s.from, ...(s.signers ?? [])]));
      r = await evm.send(s.from, contract, abi.encodeFunctionData(f, args), value);
    }
    t.ok = !r.failed;
    if (r.failed) {
      const e = r.outOfFunds ? "InsufficientBalance" : decodeError(r.data, [abi, evm.tokenAbi], {}, value > 0n && !(f?.payable ?? true));
      // require(…, "message") : le lecteur en a fait un nom d'erreur
      t.error = m.errors.find((x) => x.message === e)?.name ?? e;
    } else {
      if (f && ep.returns && f.outputs.length) t.returned = tr.norm(abi.decodeFunctionResult(f, r.data)[0], ep.returns);
      t.events = [];
      for (const log of r.logs) {
        if (bytesToHex(log[0]).toLowerCase() !== contract!.toLowerCase()) continue;
        const parsed = abi.parseLog({ topics: log[1].map((x) => bytesToHex(x)), data: bytesToHex(log[2]) });
        if (!parsed) continue;
        const def = m.events.find((x) => x.name === parsed.name);
        t.events.push({ name: parsed.name, args: [...parsed.args].map((v, i) => tr.norm(v as unknown, def?.fields[i]?.type) as J) });
      }
    }
    t.balances = await balances();
    trace.push(t);
  }
  return trace;
}

export interface HostRun {
  trace: StepTrace[];
  program: Program;
  /** gaz consommé par chaque appel réussi ou refusé (0 si la transaction n'a pas pu partir) */
  gas: bigint[];
  /** commissions perçues par l'hôte à la fin du scénario */
  feesAccrued: bigint;
}

/**
 * Chemin « machine virtuelle » : le pivot est compilé en programme (src/bytecode.ts), déposé
 * dans l'interpréteur PivotHost, et chaque étape est un appel `host.call(id, entrée, arguments)`.
 * `fee` : commission par appel (0 pour comparer les soldes à la machine de référence).
 */
export async function runOnHost(
  m: PivotModule,
  sc: Scenario,
  /** `cosign` (tests) : voit et peut remplacer les cosignatures jointes à chaque appel (rang de l'appel, enregistrements en hexadécimal) */
  opts: { fee?: bigint; neighbour?: Neighbour; chain?: EvmChain; cosign?: (call: number, records: string[]) => string[] } = {},
): Promise<HostRun> {
  const fee = opts.fee ?? 0n;
  const evm = await makeEvm(sc, hostSources(), opts.chain);
  const abi = new Interface(evm.compiled.PivotHost.abi);
  const coder = AbiCoder.defaultAbiCoder();
  const host = await evm.deploy(evm.compiled.PivotHost, coder.encode(["uint256"], [fee]).slice(2));
  evm.register("@contract", host);
  await evm.fund();
  await evm.deployTokens();
  const view = async (f: string, args: unknown[]) => abi.decodeFunctionResult(f, await evm.staticCall(host, abi.encodeFunctionData(f, args)))[0] as bigint;

  /** Dépose un module dans l'hôte et prépare de quoi l'appeler. */
  let cosignNonce = 0;
  let calls = 0;
  const attach = async (mod: PivotModule, links: Record<string, string[]> = {}) => {
    const program = compileProgram(mod, { links });
    const dep = await evm.send("__deployer", host, abi.encodeFunctionData("deploy", [program.code]));
    if (dep.failed) throw new Error("programme refusé par l'hôte");
    const id = abi.decodeFunctionResult("deploy", dep.data)[0] as bigint;
    /** Valeur (résolue) → mot de 32 octets, selon son type pivot. */
    const word = (v: unknown, t: Type): string => {
      if (t.k === "named") {
        const d = mod.types.find((x) => x.name === t.name);
        if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
      }
      return encodeWord(mod, t, v);
    };
    const chain: Chain = {
      label: (a) => evm.names.get(a.toLowerCase()),
      address: evm.address,
      key: (k, args) => {
        const def = mod.keyFns.find((x) => x.name === k)!;
        return deriveKey(mod, k, args.map((v, i) => word(v, def.params[i].type)));
      },
    };
    const tr = new Translator(mod, chain);
    const invoke = async (s: Extract<Step, { call: string }>) => {
      const entry = program.entries.find((e) => e.name === s.call);
      const ep = mod.entrypoints.find((e) => e.name === s.call);
      if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
      if (s.at !== undefined) evm.clock.now = BigInt(s.at);
      let args = "0x";
      const long: { index: number; text: string }[] = [];
      const lists: { index: number; words: string[] }[] = [];
      if (!entry.blocked)
        for (const [index, p] of ep.params.entries()) {
          const v = await tr.resolve((s.args ?? {})[p.name], p.type);
          // un texte long suit les mots des arguments ; l'interpréteur met son mot à sa place
          if (isLongText(p.type, v)) long.push({ index, text: String(v) });
          // une liste aussi : ses éléments suivent, l'interpréteur met sa désignation à la place
          const of = listOf(mod, p.type);
          if (of) lists.push({ index, words: (v as unknown[]).map((x) => word(x, of)) });
          args += isLongText(p.type, v) || of ? "00".repeat(32) : word(v, p.type).slice(2);
        }
      args += textBlob(long) + listBlob(lists);
      await evm.authorize(host, new Set([s.from, ...(s.signers ?? [])]));
      // cosignataires : chacun signe l'appel (EIP-191) ; les signatures suivent les arguments
      let records: string[] = [];
      for (const name of entry.blocked ? [] : (s.signers ?? []).filter((x) => x !== s.from)) {
        const nonce = ++cosignNonce;
        const digest = String(await view("cosignDigest", [id, entry.index, args, evm.address(`@${s.from}`), BigInt(s.value ?? 0), nonce]));
        const sig = evm.wallet(name).signingKey.sign(hashMessage(getBytes(digest)));
        records.push("ff0061" + nonce.toString(16).padStart(64, "0") + sig.r.slice(2) + sig.s.slice(2) + sig.v.toString(16).padStart(2, "0"));
      }
      if (opts.cosign) records = opts.cosign(calls++, records);
      const r = await evm.send(s.from, host, abi.encodeFunctionData("call", [id, entry.index, args + records.join("")]), BigInt(s.value ?? 0) + fee);
      return { r, ep };
    };
    return { program, id, word, tr, invoke };
  };

  // un autre programme, hébergé par le même hôte, joué d'abord (cloisonnement, appels entre programmes)
  let peerErrors: Record<string, string> = {};
  if (opts.neighbour) {
    const n = await attach(opts.neighbour.m);
    if (opts.neighbour.name) evm.register(`@${opts.neighbour.name}`, getAddress((await view("programAddress", [n.id])) as unknown as string));
    for (const s of opts.neighbour.steps) if ("call" in s) await n.invoke(s);
    // une erreur du programme appelé remonte telle quelle : il faut aussi connaître ses noms
    peerErrors = n.program.errors;
  }
  const { program, id, word, tr, invoke } = await attach(m, linksOf(opts.neighbour));
  // « le contrat » vu par le programme et par les autres : son adresse de programme
  evm.register("@contract", getAddress((await view("programAddress", [id])) as unknown as string));
  // textes longs : leur contenu est relu dans l'état commun de l'interpréteur (programme 0, état TEXT_STATE)
  const texts = new Map<string, string>();
  const learn = async (w: string, t: Type): Promise<string> => {
    const key = w.toLowerCase();
    if (t.k === "string" && isTextHandle(w) && !texts.has(key)) {
      const at = async (offset: number) => coder.encode(["uint256"], [await view("peek", [0, TEXT_STATE, true, w, offset])]);
      const words = [await at(0)];
      for (let i = 0; i * 32 < Number(BigInt(words[0])); i++) words.push(await at(1 + i));
      texts.set(key, textFromWords(words));
    }
    return w;
  };
  const unword = (w: string, t: Type): unknown => decodeWord(m, t, w, texts);
  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  // « le contrat » = le programme : ses soldes sont ceux que l'hôte lui attribue
  const balances = async () => {
    const out: Record<string, Record<string, string>> = { native: {} };
    for (const a of accounts) out.native[a] = (await evm.nativeOf(evm.address(a))).toString();
    out.native["@contract"] = (await view("nativeBalance", [id])).toString();
    for (const tok of evm.tokens) {
      out[tok] = {};
      for (const a of accounts) out[tok][a] = (await evm.tokenOf(evm.address(tok), evm.address(a))).toString();
      out[tok]["@contract"] = (await view("tokenBalance", [id, evm.address(tok)])).toString();
    }
    return out;
  };
  const peek = async (state: number, keyed: boolean, key: string, offset: number) => coder.encode(["uint256"], [await view("peek", [id, state, keyed, key, offset])]);
  /** Reconstruit une valeur (mot ou struct) à partir des mots lus dans l'état. */
  const rebuild = (words: { path: string; value: unknown }[]): unknown => {
    if (words.length === 1 && words[0].path === "") return words[0].value;
    const o: Record<string, unknown> = {};
    for (const w of words) {
      const parts = w.path.split(".");
      let cur = o;
      for (const p of parts.slice(0, -1)) cur = (cur[p] ??= {}) as Record<string, unknown>;
      cur[parts[parts.length - 1]] = w.value;
    }
    return o;
  };

  const trace: StepTrace[] = [];
  const gas: bigint[] = [];
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      const st = m.state.find((x) => x.name === s.read);
      const lay = program.state[s.read];
      if (!st || !lay) throw new Error(`état ${s.read} inconnu`);
      const kt = keyType(m, s.read);
      const key = s.key !== undefined && kt ? word(await tr.resolve(s.key, kt), kt) : coder.encode(["uint256"], [0]);
      const keyed = st.layout !== "value";
      if (st.layout === "records" && BigInt(await peek(lay.index, keyed, key, 0)) === 0n) t.read = null;
      else {
        const words = [];
        for (const w of lay.words) words.push({ path: w.path, value: unword(await learn(await peek(lay.index, keyed, key, w.offset), w.type), w.type) });
        t.read = tr.norm(rebuild(words), st.value);
      }
    } else {
      const { r, ep } = await invoke(s);
      gas.push(r.gas);
      t.ok = !r.failed;
      if (r.failed) t.error = r.outOfFunds ? "InsufficientBalance" : decodeError(r.data, [abi, evm.tokenAbi], { ...peerErrors, ...program.errors }, false);
      else {
        if (ep.returns) t.returned = tr.norm(unword(await learn(r.data, ep.returns), ep.returns), ep.returns);
        t.events = [];
        for (const log of r.logs) {
          if (bytesToHex(log[0]).toLowerCase() !== host.toLowerCase()) continue;
          const ev = program.events[bytesToHex(log[1][0])];
          if (!ev || log[1].length !== 2 || BigInt(bytesToHex(log[1][1])) !== id) continue;
          const vals = ev.types.length ? coder.decode(ev.types.map((x) => wordAbiType(m, x)), bytesToHex(log[2])) : [];
          for (const [i, x] of ev.types.entries()) if (x.k === "string") await learn(String(vals[i]), x);
          t.events.push({ name: ev.name, args: ev.types.map((x, i) => tr.norm(x.k === "string" ? unword(String(vals[i]), x) : (vals[i] as unknown), x) as J) });
        }
      }
    }
    t.balances = await balances();
    trace.push(t);
  }
  return { trace, program, gas, feesAccrued: await view("feesAccrued", []) };
}

/** Utilitaire : chemin d'un fichier de scénario → objet. */
export function loadScenario(file: string): Scenario {
  return JSON.parse(fs.readFileSync(path.resolve(file), "utf8")) as Scenario;
}
