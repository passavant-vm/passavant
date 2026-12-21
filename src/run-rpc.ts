// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario sur un VRAI nœud, par son interface RPC de type Ethereum : le contrat
// interpréteur y est déployé, puis chaque étape est une transaction signée.
// Sert pour Polkadot (nœud Asset Hub local + passerelle eth-rpc, contrat compilé en PolkaVM
// par resolc), et pourra servir tel quel pour un réseau de test EVM.
//
// Un vrai nœud impose trois différences avec les machines de test :
// - l'heure est celle des blocs : on ne peut pas l'imposer. Le scénario ne doit pas contenir
//   de date (`at`) ; on relève l'heure de chaque appel pour rejouer la machine de référence
//   à la même heure (`times`) ;
// - chaque transaction coûte du gaz : les soldes natifs des comptes ne sont pas comparables
//   (comparer avec `skipAccountNative`) ; ceux des jetons et du contrat le sont ;
// - les comptes doivent avoir de quoi payer le gaz : le déployeur les approvisionne.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AbiCoder, ContractFactory, Interface, JsonRpcProvider, NonceManager, Wallet } from "ethers";
import { compileProgram, deriveKey, decodeWord, encodeWord, wordAbiType, wordText, type Program } from "./bytecode.ts";
import type { PivotModule, Type } from "./ir.ts";
import { compileSolidity, decodeError, hostSources, MOCK_TOKEN } from "./run-evm.ts";
import { describeStep, keyType, Translator, type Chain, type J, type Scenario, type StepTrace } from "./scenario.ts";

export interface RpcTarget {
  url: string;
  /** code à déployer (hexadécimal, sans 0x) pour l'interpréteur et pour le jeton de test */
  hostBytecode: string;
  tokenBytecode: string;
  /** nom du contrat interpréteur dans les sources (pour son ABI) */
  hostContract: "PivotHost" | "PivotHostStorage";
  /** de quoi payer le gaz, versé à chaque compte du scénario (en plus petite unité) */
  gasMoney: bigint;
}

export interface RpcRun {
  trace: StepTrace[];
  program: Program;
  /** heure (secondes) vue par chaque étape d'appel, dans l'ordre des étapes ; `undefined` pour une lecture */
  times: (number | undefined)[];
  gas: bigint[];
}

/** Compile l'interpréteur (variante à stockage) et le jeton de test en PolkaVM, avec resolc. */
export function compileForPolkaVM(): { hostBytecode: string; tokenBytecode: string } {
  const resolc = process.env.PIVOT_RESOLC;
  const solc = process.env.PIVOT_SOLC;
  if (!resolc || !solc) throw new Error("PIVOT_RESOLC et PIVOT_SOLC doivent pointer vers les binaires resolc et solc");
  const root = new URL("../", import.meta.url).pathname;
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-pvm-"));
  // -O z, sans hash de métadonnées. En -O 3 le binaire fait ~263 Ko : sa création
  // ne tient pas dans un bloc (transaction refusée, ou gaz épuisé). En -O z il fait
  // ~123 Ko et le constructeur passe. Ne pas gonfler le gasLimit au-delà de l'estimation :
  // une marge de 10 % dépasse le poids du bloc et la transaction n'est jamais incluse.
  const r = spawnSync(resolc, ["--solc", solc, "--bin", "-O", "z", "--metadata-hash", "none", "--base-path", ".", "--include-path", "node_modules", "--overwrite", "-o", out, "contracts/PivotHostStorage.sol", "contracts/MockToken.sol"], { cwd: root, encoding: "utf8", maxBuffer: 1 << 26 });
  const read = (file: string, name: string) => {
    const f = path.join(out, "contracts", `${file}:${name}.pvm`);
    if (!fs.existsSync(f)) throw new Error(`resolc n'a pas produit ${name} :\n${(r.stderr ?? "").slice(-2000)}`);
    return fs.readFileSync(f).toString("hex");
  };
  return { hostBytecode: read("PivotHostStorage.sol", "PivotHostStorage"), tokenBytecode: read("MockToken.sol", "MockToken") };
}

export async function runOnRpc(m: PivotModule, sc: Scenario, target: RpcTarget): Promise<RpcRun> {
  const compiled = compileSolidity({ ...hostSources(), "MockToken.sol": MOCK_TOKEN });
  const abi = new Interface(compiled[target.hostContract].abi);
  const tokenAbi = new Interface(compiled.MockToken.abi);
  const coder = AbiCoder.defaultAbiCoder();
  const provider = new JsonRpcProvider(target.url, undefined, { cacheTimeout: -1, pollingInterval: 150 });
  const wallets = new Map<string, NonceManager>();
  const addresses = new Map<string, string>([["@0", `0x${"00".repeat(20)}`]]);
  const names = new Map<string, string>([[`0x${"00".repeat(20)}`, "@0"]]);
  const register = (name: string, address: string) => {
    addresses.set(name, address);
    names.set(address.toLowerCase(), name);
  };
  // un jeu de comptes neuf à chaque exécution : le nœud garde son état d'une exécution à l'autre
  const salt = createHash("sha256").update(`${Date.now()}:${Math.random()}`).digest("hex").slice(0, 16);
  const wallet = (name: string, fresh = true) => {
    let w = wallets.get(name);
    if (!w) {
      const key = `0x${createHash("sha256").update(fresh ? `pivot-scenario:${salt}:${name}` : `pivot-scenario:${name}`).digest("hex")}`;
      wallets.set(name, (w = new NonceManager(new Wallet(key, provider))));
    }
    return w;
  };
  const deployer = wallet("__deployer", false);
  const send = async (from: NonceManager, to: string, data: string, value = 0n) => {
    const tx = await from.sendTransaction({ to, data, value });
    const receipt = await tx.wait();
    if (!receipt || receipt.status !== 1) throw new Error("transaction refusée après une simulation réussie");
    return receipt;
  };
  const deploy = async (iface: Interface, bytecode: string, args: unknown[]) => {
    const c = await new ContractFactory(iface, `0x${bytecode}`, deployer).deploy(...args);
    await c.deploymentTransaction()!.wait();
    return await c.getAddress();
  };
  const view = async (to: string, iface: Interface, f: string, args: unknown[]) => iface.decodeFunctionResult(f, await provider.call({ to, data: iface.encodeFunctionData(f, args) }))[0] as bigint;

  for (const a of Object.keys(sc.accounts)) {
    register(`@${a}`, await wallet(a).getAddress());
    await (await deployer.sendTransaction({ to: addresses.get(`@${a}`)!, value: target.gasMoney })).wait();
  }
  const host = await deploy(abi, target.hostBytecode, [0n]);
  register("@contract", host);
  const tokens: string[] = [];
  for (const [tok, holders] of Object.entries(sc.tokens ?? {})) {
    const addr = await deploy(tokenAbi, target.tokenBytecode, []);
    register(`$${tok}`, addr);
    tokens.push(`$${tok}`);
    for (const [a, amount] of Object.entries(holders)) await send(deployer, addr, tokenAbi.encodeFunctionData("mint", [addresses.get(`@${a}`)!, BigInt(amount)]));
  }
  const program = compileProgram(m);
  const dep = await send(deployer, host, abi.encodeFunctionData("deploy", [program.code]));
  const id = BigInt(dep.logs.map((l) => abi.parseLog(l)).find((l) => l?.name === "ProgramDeployed")!.args[0]);

  const word = (v: unknown, t: Type): string => {
    if (t.k === "named") {
      const d = m.types.find((x) => x.name === t.name);
      if (d?.kind === "enum" && typeof v === "string") v = BigInt((d.variants ?? []).indexOf(v));
    }
    return encodeWord(m, t, v);
  };
  const unword = (w: string, t: Type): unknown => decodeWord(m, t, w);
  const address = (n: string) => {
    const a = addresses.get(n);
    if (!a) throw new Error(`nom ${n} inconnu dans le scénario`);
    return a;
  };
  const chain: Chain = {
    label: (a) => names.get(a.toLowerCase()),
    address,
    key: (k, args) => {
      const def = m.keyFns.find((x) => x.name === k)!;
      return deriveKey(m, k, args.map((v, i) => word(v, def.params[i].type)));
    },
  };
  const tr = new Translator(m, chain);
  const accounts = Object.keys(sc.accounts).map((a) => `@${a}`);
  const balances = async () => {
    const out: Record<string, Record<string, string>> = { native: {} };
    for (const a of accounts) out.native[a] = "non comparable (gaz)";
    out.native["@contract"] = (await view(host, abi, "nativeBalance", [id])).toString();
    for (const tok of tokens) {
      out[tok] = {};
      for (const a of accounts) out[tok][a] = (await view(address(tok), tokenAbi, "balanceOf", [address(a)])).toString();
      out[tok]["@contract"] = (await view(host, abi, "tokenBalance", [id, address(tok)])).toString();
    }
    return out;
  };
  const allowed = new Map<string, boolean>();
  const authorize = async (who: Set<string>) => {
    for (const tok of tokens)
      for (const a of Object.keys(sc.accounts)) {
        const want = who.has(a);
        if ((allowed.get(`${tok}:${a}`) ?? false) === want) continue;
        allowed.set(`${tok}:${a}`, want);
        await send(wallet(a), address(tok), tokenAbi.encodeFunctionData("approve", [host, want ? (1n << 256n) - 1n : 0n]));
      }
  };
  const peek = async (state: number, keyed: boolean, key: string, offset: number) => coder.encode(["uint256"], [await view(host, abi, "peek", [id, state, keyed, key, offset])]);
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
  const times: (number | undefined)[] = [];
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
        for (const w of lay.words) words.push({ path: w.path, value: unword(await peek(lay.index, keyed, key, w.offset), w.type) });
        t.read = tr.norm(rebuild(words), st.value);
      }
      times.push(undefined);
    } else {
      if (s.at !== undefined) throw new Error("un scénario joué sur un vrai nœud ne peut pas imposer de date (`at`)");
      const entry = program.entries.find((e) => e.name === s.call);
      const ep = m.entrypoints.find((e) => e.name === s.call);
      if (!entry || !ep) throw new Error(`point d'entrée ${s.call} inconnu`);
      let args = "0x";
      if (!entry.blocked) for (const p of ep.params) args += word(await tr.resolve((s.args ?? {})[p.name], p.type), p.type).slice(2);
      await authorize(new Set([s.from, ...(s.signers ?? [])]));
      const from = wallet(s.from);
      const data = abi.encodeFunctionData("call", [id, entry.index, args]);
      const value = BigInt(s.value ?? 0);
      // simulation d'abord : elle donne la valeur renvoyée, ou la raison du refus
      let returned: string | undefined;
      let failure: string | undefined;
      try {
        returned = await provider.call({ from: await from.getAddress(), to: host, data, value });
      } catch (e) {
        const d = (e as { data?: string }).data;
        failure = typeof d === "string" ? decodeError(d, [abi, tokenAbi], program.errors, false) : `Revert(${String((e as Error).message).slice(0, 200)})`;
      }
      t.ok = failure === undefined;
      if (failure !== undefined) {
        t.error = failure;
        times.push((await provider.getBlock("latest"))!.timestamp);
      } else {
        const receipt = await send(from, host, data, value);
        gas.push(receipt.gasUsed);
        times.push((await provider.getBlock(receipt.blockNumber))!.timestamp);
        if (ep.returns) t.returned = tr.norm(unword(abi.decodeFunctionResult("call", returned!)[0] === undefined ? returned! : coder.encode(["uint256"], [abi.decodeFunctionResult("call", returned!)[0]]), ep.returns), ep.returns);
        t.events = [];
        for (const log of receipt.logs) {
          if (log.address.toLowerCase() !== host.toLowerCase()) continue;
          const ev = program.events[log.topics[0]];
          if (!ev || log.topics.length !== 2 || BigInt(log.topics[1]) !== id) continue;
          const vals = ev.types.length ? coder.decode(ev.types.map((x) => wordAbiType(m, x)), log.data) : [];
          t.events.push({ name: ev.name, args: ev.types.map((x, i) => tr.norm(x.k === "string" ? wordText(String(vals[i])) : (vals[i] as unknown), x) as J) });
        }
      }
    }
    t.balances = await balances();
    trace.push(t);
  }
  provider.destroy();
  return { trace, program, times, gas };
}
