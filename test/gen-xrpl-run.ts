// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario sur le Hook PRODUIT par gen-xrpl, compilé (zig) et installé sur un nœud Xahau
// local, et rend une trace comparable à celle de la machine de référence (src/scenario.ts).
//
// Ce qu'un Hook laisse observer, et donc ce qui se compare :
//   - la réussite ou l'erreur de chaque appel (texte de `rollback` = nom de l'erreur du programme) ;
//   - la valeur renvoyée quand c'est un entier ou un booléen (code de `accept`) ;
//   - les lectures d'état (`read`), relues dans l'état du Hook et décodées d'après son manifeste.
// Ce qui ne se compare pas : les events (`trace`, hors registre) et les soldes (chaque transaction
// paie des frais, un paiement émis arrive un registre plus tard). Ils sont laissés vides.
//
// Les étapes datées (`at`) ne sont rejouables que si la date est celle du nœud à deux minutes près :
// l'heure d'un nœud ne se règle pas.
import { createHash } from "node:crypto";
import { decodeAccountID, Wallet, type ECDSA } from "xrpl";
import { COSIGN_DEPOSIT, generateXrpl, type XrplOutput } from "../src/gen-xrpl.ts";
import type { PivotModule, Type } from "../src/ir.ts";
import { describeStep, keyType, Translator, type Chain, type J, type Scenario, type StepTrace } from "../src/scenario.ts";
import { buildHook, cosignature, cosignDigest, encodeHookCall, hookParam, registerCosignKeyTx, setHookTx, xahauClient, type HookManifest } from "../src/xahau-hook.ts";

const RIPPLE_EPOCH = 946684800;
const half = (b: Uint8Array): Buffer => createHash("sha512").update(b).digest().subarray(0, 32);

interface StateEntry {
  name: string;
  index: number;
  layout: "value" | "map" | "records";
  bytes: number | null;
  fields: { name: string; offset: number; bytes: number }[];
}
type Manifest = HookManifest & { state: StateEntry[]; entrypoints: (HookManifest["entrypoints"][number] & { ported: boolean })[] };

export interface HookRun {
  trace: StepTrace[];
  project: XrplOutput;
  /** points d'entrée que le générateur a bloqués (`NotPorted`) */
  blocked: string[];
  /** taille du binaire installé, en octets */
  wasmBytes: number;
}

/** Nombre d'octets d'une valeur simple dans l'état, une clé ou un paramètre (même règle que gen-xrpl). */
function width(m: PivotModule, t: Type): number {
  switch (t.k) {
    case "uint":
    case "int":
      return t.bits <= 8 ? 1 : t.bits <= 16 ? 2 : t.bits <= 32 ? 4 : t.bits <= 64 ? 8 : t.bits / 8;
    case "bool":
      return 1;
    case "address":
      return 20;
    case "bytes32":
      return 32;
    case "named":
      if (m.types.find((x) => x.name === t.name)?.kind === "enum") return 1;
  }
  throw new Error(`type ${JSON.stringify(t)} sans largeur fixe`);
}

/** Valeur simple → octets (gros-boutiste), comme le Hook l'écrit. */
function encode(m: PivotModule, t: Type, v: unknown): Buffer {
  const n = width(m, t);
  if (t.k === "address" || t.k === "bytes32") return Buffer.from(String(v).replace(/^0x/, "").padStart(n * 2, "0"), "hex");
  if (t.k === "bool") return Buffer.from([v ? 1 : 0]);
  let x = BigInt(v as never);
  if (x < 0n) x += 1n << BigInt(n * 8);
  return Buffer.from(x.toString(16).padStart(n * 2, "0"), "hex");
}

/** Octets de l'état → valeur brute (bigint, booléen, hexadécimal), à normaliser par `Translator.norm`. */
function decode(m: PivotModule, t: Type, b: Buffer): unknown {
  if (t.k === "address") return b.toString("hex");
  if (t.k === "bytes32") return `0x${b.toString("hex")}`;
  if (t.k === "bool") return b[0] !== 0;
  let x = BigInt(`0x${b.toString("hex") || "0"}`);
  if (t.k === "int" && x >> BigInt(b.length * 8 - 1)) x -= 1n << BigInt(b.length * 8);
  return x;
}

export async function runOnXahau(m: PivotModule, sc: Scenario, o: { rpc: string; zig?: string }): Promise<HookRun> {
  const node = await xahauClient(o.rpc);
  const origin = Wallet.fromSeed("snoPBrXtMeMyMHUVTgbuqAfg1SUTb", { algorithm: "ecdsa-secp256k1" as ECDSA });
  // comptes neufs à chaque passage : le scénario se rejoue sur un registre déjà utilisé
  const run = `${Date.now()}:${Math.random()}`;
  const wallets = new Map<string, Wallet>();
  const names = new Map<string, string>();
  const wallet = (name: string): Wallet => {
    let w = wallets.get(name);
    if (!w) {
      w = Wallet.fromEntropy(createHash("sha256").update(`${name}:${run}`).digest().subarray(0, 16), { algorithm: "ecdsa-secp256k1" as ECDSA });
      wallets.set(name, w);
      names.set(Buffer.from(decodeAccountID(w.classicAddress)).toString("hex"), name);
    }
    return w;
  };
  const id20 = (name: string): string => (name === "@0" ? "00".repeat(20) : Buffer.from(decodeAccountID(wallet(name).classicAddress)).toString("hex"));
  // Le compte d'origine du nœud sert à tous les essais, qui tournent parfois en même temps (un fichier de tests
  // par processus) : deux envois peuvent prendre le même numéro. On n'y puise donc qu'une fois, en réessayant,
  // pour doter un compte propre à ce passage qui approvisionne les autres.
  for (let tries = 0; ; tries++) {
    const r = await node.send(origin, { TransactionType: "Payment", Destination: wallet("@banque").classicAddress, Amount: "100000000000" });
    if (r.result === "tesSUCCESS") break;
    if (tries >= 10 || !/^(tefPAST_SEQ|terPRE_SEQ|tefALREADY|terQUEUED)$/.test(r.result)) throw new Error(`approvisionnement depuis le compte d'origine : ${r.result}`);
  }
  const fund = async (name: string, drops: string) => {
    const r = await node.send(wallet("@banque"), { TransactionType: "Payment", Destination: wallet(name).classicAddress, Amount: drops });
    if (r.result !== "tesSUCCESS") throw new Error(`approvisionnement de ${name} : ${r.result}`);
  };
  await fund("@contract", "20000000000"); // le compte du Hook paie la réserve de chaque entrée d'état
  for (const a of Object.keys(sc.accounts)) await fund(`@${a}`, "1000000000");

  const project = generateXrpl(m);
  const manifest = JSON.parse(project.files[`${m.name}.hook.json`]) as Manifest;
  const wasm = buildHook(project.files[`${m.name}.hook.c`], o.zig);
  const namespace = "00".repeat(32);
  const set = await node.send(wallet("@contract"), setHookTx(wasm, namespace));
  if (set.result !== "tesSUCCESS") throw new Error(`le nœud refuse le Hook de ${m.name} (${wasm.length} octets) : ${set.result}`);

  const keyOf = (fn: string, args: unknown[]): string => {
    const kf = m.keyFns.find((x) => x.name === fn)!;
    const parts = kf.parts.map((p) => {
      if (p.k === "lit") return Buffer.concat([Buffer.from(p.value), Buffer.alloc(32)]).subarray(0, 32);
      const i = kf.params.findIndex((x) => x.name === p.name);
      return encode(m, kf.params[i].type, args[i]);
    });
    return `0x${half(Buffer.concat(parts)).toString("hex")}`;
  };
  const chain: Chain = {
    label: (a) => (/^0+$/.test(a.replace(/^0x/, "")) && a.replace(/^0x/, "").length === 40 ? "@0" : names.get(a.toLowerCase())),
    address: (n) => id20(n),
    key: keyOf,
  };
  const tr = new Translator(m, chain);

  /** Lit une entrée de l'état du Hook ; `undefined` si elle n'existe pas. */
  const entry = async (key: Buffer): Promise<Buffer | undefined> => {
    const r = await node.rpc("ledger_entry", { hook_state: { account: wallet("@contract").classicAddress, key: key.toString("hex").toUpperCase(), namespace_id: namespace } });
    return r.node?.HookStateData !== undefined ? Buffer.from(r.node.HookStateData, "hex") : undefined;
  };
  const read = async (state: string, key: unknown): Promise<J> => {
    const st = m.state.find((x) => x.name === state)!;
    const info = manifest.state.find((x) => x.name === state)!;
    if (info.bytes === null) throw new Error(`état ${state} non représenté dans le Hook`);
    const sk = st.layout === "value" ? Buffer.concat([Buffer.from([0xff, info.index]), Buffer.alloc(30)]) : half(Buffer.concat([Buffer.from([info.index]), st.layout === "records" ? encode(m, { k: "bytes32" }, key) : encode(m, st.key!, key)]));
    let data = await entry(sk);
    if (!data) {
      if (st.layout === "records") return null; // enregistrement absent
      data = Buffer.alloc(info.bytes); // valeur ou élément de table jamais écrit : zéro
    }
    const td = st.value.k === "named" ? m.types.find((x) => x.name === (st.value as { name: string }).name) : undefined;
    if (td?.kind === "struct") {
      const o: Record<string, unknown> = {};
      for (const f of info.fields) o[f.name] = decode(m, td.fields!.find((x) => x.name === f.name)!.type, data.subarray(f.offset, f.offset + f.bytes));
      return tr.norm(o, st.value);
    }
    return tr.norm(decode(m, st.value, data), st.value);
  };

  const registered = new Set<string>();
  const now = async (): Promise<number> => Number((await node.rpc("ledger", { ledger_index: "validated" })).ledger.close_time) + RIPPLE_EPOCH;
  const trace: StepTrace[] = [];
  for (const s of sc.steps) {
    const t: StepTrace = { step: describeStep(s), balances: {} };
    if ("read" in s) {
      t.read = await read(s.read, s.key !== undefined ? await tr.resolve(s.key, keyType(m, s.read)) : undefined);
      trace.push(t);
      continue;
    }
    const ep = m.entrypoints.find((e) => e.name === s.call);
    if (!ep) throw new Error(`point d'entrée ${s.call} inconnu`);
    if (s.at !== undefined && Math.abs(s.at - (await now())) > 120) throw new Error(`étape datée (${s.at}) : l'heure d'un nœud ne se règle pas`);
    const args: Record<string, unknown> = {};
    for (const p of ep.params) {
      const v = await tr.resolve((s.args ?? {})[p.name], p.type);
      const td = p.type.k === "named" ? m.types.find((x) => x.name === (p.type as { name: string }).name) : undefined;
      args[p.name] = td?.kind === "enum" ? td.variants!.indexOf(String(v)) : v;
    }
    if (project.stats.blockedNames.includes(s.call)) {
      // point d'entrée bloqué : le Hook répond `NotPorted` avant de lire ses paramètres (certains n'ont pas de forme à envoyer)
      const r = await node.send(wallet(`@${s.from}`), { TransactionType: "Invoke", Destination: wallet("@contract").classicAddress, HookParameters: [hookParam("EP", manifest.entrypoints.find((e) => e.name === s.call)!.ep.toString(16).padStart(2, "0"))] });
      t.ok = r.result === "tesSUCCESS";
      if (!t.ok) t.error = r.text || r.result;
      trace.push(t);
      continue;
    }
    const c = await encodeHookCall(manifest, s.call, args);
    const from = wallet(`@${s.from}`);
    const value = BigInt(s.value ?? 0);
    const sigs = [];
    for (const [j, name] of (s.signers ?? []).entries()) {
      const w = wallet(`@${name}`);
      if (!registered.has(name)) {
        // un cosignataire enregistre d'abord sa clé (une fois), par un paiement de dépôt au Hook
        const r = await node.send(w, registerCosignKeyTx(wallet("@contract").classicAddress, { deposit: COSIGN_DEPOSIT }));
        if (r.text !== "cosign_key") throw new Error(`enregistrement de la clé de ${name} : ${r.result} ${r.text ?? ""}`);
        registered.add(name);
      }
      const digest = cosignDigest({ hook: id20("@contract"), caller: id20(`@${s.from}`), sequence: (await node.account(from.classicAddress)).sequence, ep: c.ep, value, params: c.raw });
      sigs.push(hookParam(`S${j}`, await cosignature(digest, w)));
    }
    const r = await node.send(from, { TransactionType: value > 0n ? "Payment" : "Invoke", Destination: wallet("@contract").classicAddress, ...(value > 0n ? { Amount: String(value) } : {}), HookParameters: [...c.parameters, ...sigs] });
    t.ok = r.result === "tesSUCCESS";
    if (!t.ok) t.error = r.text || r.result;
    else if (ep.returns && r.code !== undefined) t.returned = ep.returns.k === "bool" ? r.code !== 0 : tr.norm(BigInt(r.code), ep.returns);
    trace.push(t);
  }
  return { trace, project, blocked: project.stats.blockedNames, wasmBytes: wasm.length };
}

/**
 * Ne garde d'une trace que ce qu'un Hook laisse observer (réussite, erreur, valeur entière ou
 * booléenne renvoyée, lectures), et seulement jusqu'au premier appel à un point d'entrée bloqué
 * qui modifie l'état : après lui, l'état du Hook n'a plus de raison d'être celui de la référence.
 * Les appels à une lecture bloquée (`view`) sont retirés, le reste continue.
 */
export function observable(m: PivotModule, sc: Scenario, trace: StepTrace[], blocked: string[]): { trace: StepTrace[]; compared: number; skipped: number; cutAt?: string } {
  const out: StepTrace[] = [];
  let skipped = 0;
  for (const [i, s] of sc.steps.entries()) {
    if ("call" in s && blocked.includes(s.call)) {
      const ep = m.entrypoints.find((e) => e.name === s.call)!;
      if (!ep.view) return { trace: out, compared: out.length, skipped, cutAt: s.call };
      skipped++;
      continue;
    }
    const t = trace[i];
    if (!t) break;
    const ep = "call" in s ? m.entrypoints.find((e) => e.name === s.call) : undefined;
    const intLike = ep?.returns && (ep.returns.k === "uint" || ep.returns.k === "int" || ep.returns.k === "bool" || (ep.returns.k === "named" && m.types.find((x) => x.name === (ep.returns as { name: string }).name)?.kind === "enum"));
    out.push({ step: t.step, ...(t.ok !== undefined ? { ok: t.ok } : {}), ...(t.error !== undefined ? { error: t.error } : {}), ...(t.returned !== undefined && intLike ? { returned: t.returned } : {}), ...(t.read !== undefined ? { read: t.read } : {}), balances: {} });
  }
  return { trace: out, compared: out.length, skipped };
}
