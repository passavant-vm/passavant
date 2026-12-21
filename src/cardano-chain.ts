// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'interpréteur Cardano en vraies transactions (dépôt d'un programme, appels).
//
// Le validateur (cardano-host/validators/pivot_host.ak) dit si une transaction est acceptable ;
// ici on CONSTRUIT cette transaction. Comme le validateur exige l'état exact d'après l'appel,
// celui qui appelle doit le calculer d'avance : on exécute la même machine (pivot_host/vm) hors
// chaîne, par `aiken check`, puis on écrit la sortie attendue.
//
//   sortie d'état : jeton d'état + donnée (empreinte du programme, réserve, état)   → dépensée et recréée
//   sortie de code : les octets du programme                                        → citée en référence
//
// Essayé dans l'émulateur de @lucid-evolution/lucid (mêmes règles qu'un nœud : taille de la
// transaction, budget d'exécution, validateur réellement évalué). Rien n'a été envoyé à un réseau.
import { blake2b } from "@noble/hashes/blake2b";
import { applyParamsToScript, Constr, credentialToAddress, Data, mintingPolicyToId, paymentCredentialOf, validatorToAddress, type LucidEvolution, type Script, type UTxO } from "@lucid-evolution/lucid";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { aikenCheck } from "./run-cardano.ts";

const DIR = new URL("../cardano-host/", import.meta.url).pathname;
const TOKEN = Buffer.from("pivot").toString("hex");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** Le validateur compilé (plutus.json), reconstruit si besoin. */
function blueprint(): string {
  const file = path.join(DIR, "plutus.json");
  // le validateur contient la machine : il est périmé dès que l'un des deux fichiers change
  const sources = [path.join(DIR, "validators", "pivot_host.ak"), path.join(DIR, "lib", "pivot_host", "vm.ak")];
  if (!fs.existsSync(file) || sources.some((source) => fs.statSync(file).mtimeMs < fs.statSync(source).mtimeMs)) {
    const r = spawnSync(process.env.PIVOT_AIKEN_BIN ?? "aiken", ["build"], { cwd: DIR, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`aiken build a échoué :\n${(r.stdout + r.stderr).slice(-2000)}`);
  }
  const j = JSON.parse(fs.readFileSync(file, "utf8")) as { validators: { title: string; compiledCode: string }[] };
  return j.validators.find((v) => v.title.endsWith(".spend"))!.compiledCode;
}

export interface CardanoProgram {
  script: Script;
  /** hash du validateur : identifiant de politique du jeton d'état, et adresse du programme vue par lui-même */
  hash: string;
  address: string;
  /** la sortie de code, citée par chaque appel */
  code: { txHash: string; outputIndex: number };
  /** la sortie qui porte le validateur lui-même (script de référence) : un appel ne le recopie pas */
  validator: { txHash: string; outputIndex: number };
  operator: string;
  fee: bigint;
}
export interface Predicted {
  ok: boolean;
  /** code d'erreur de la machine si l'appel est refusé */
  code?: bigint;
  returned?: bigint;
  store: [bigint, bigint][];
  delta: [string, bigint][];
  pays: { to: bigint; unit: string; amount: bigint }[];
  units: { mem: number; cpu: number };
}
export interface CardanoEnv {
  caller: bigint;
  self: bigint;
  attached: bigint;
  now: number;
  held: [string, bigint][];
  wallet: [string, bigint][];
}

const pairs = (xs: [string, bigint][]): string => `[${xs.map(([u, q]) => `Pair(#"${u}", ${q})`).join(", ")}]`;
const unitOf = (shown: string): string => (shown === "0" ? "" : BigInt(shown).toString(16).padStart(56, "0"));
let counter = 0;

/** Exécute la machine hors chaîne : l'état et les mouvements que le validateur exigera. */
export function predict(code: string, store: [bigint, bigint][], env: CardanoEnv, entry: number, args: bigint[]): Predicted {
  const st = `[${store.map(([k, v]) => `Pair(${k}, ${v})`).join(", ")}]`;
  const source = `// Fichier généré par src/cardano-chain.ts ; supprimé après exécution.
use pivot_host/show.{next_store, show, show_store}
use pivot_host/vm.{Env, exec}

test predict() {
  let before: Pairs<Int, Int> = ${st}
  let o = exec(#"${code.replace(/^0x/, "")}", before, Env { caller: ${env.caller}, this: ${env.self}, attached: ${env.attached}, now: ${env.now}, held: ${pairs(env.held)}, wallet: ${pairs(env.wallet)}, signers: [${env.caller}], lists: [] }, ${entry}, [${args.join(", ")}], [], [])
  trace show(o)
  trace show_store(next_store(o, before))
  True
}
`;
  const [t] = aikenCheck(`predict_${process.pid}_${++counter}`, source);
  const shown = t.traces.find((x) => x.startsWith("C|"))!.split("|");
  const after = t.traces.find((x) => x.startsWith("S|"))!.slice(2);
  const parsed: [bigint, bigint][] = after ? after.split(",").map((p) => p.split("=").map(BigInt) as [bigint, bigint]) : [];
  if (shown[1] !== "ok") return { ok: false, code: BigInt(shown[2]), store: parsed, delta: [], pays: [], units: t.execution_units };
  return {
    ok: true,
    returned: BigInt(shown[2]),
    store: parsed,
    delta: shown[4] ? shown[4].split(";").map((d) => [unitOf(d.split("=")[0]), BigInt(d.split("=")[1])]) : [],
    pays: shown[5] ? shown[5].split(";").map((p) => ({ to: BigInt(p.split("=")[0]), unit: unitOf(p.split("=")[1]), amount: BigInt(p.split("=")[2]) })) : [],
    units: t.execution_units,
  };
}

const datumOf = (programHash: string, reserve: bigint, store: [bigint, bigint][]): string => Data.to(new Constr(0, [programHash, reserve, new Map(store)]));

/** L'adresse du compte du portefeuille, telle que les programmes la voient (hash de clé, 28 octets). */
export async function callerOf(lucid: LucidEvolution): Promise<string> {
  return paymentCredentialOf(await lucid.wallet().address()).hash;
}

/**
 * Dépose un programme en trois transactions : jeton et sortie d'état (vide), sortie de code,
 * sortie du validateur.
 * `reserve` : lovelaces immobilisés dans la sortie d'état (elle doit couvrir le dépôt minimal
 * que Cardano exige pour la donnée, qui grandit avec l'état).
 */
export async function depositProgram(lucid: LucidEvolution, code: string, opts: { operator?: string; fee?: bigint; reserve?: bigint } = {}): Promise<CardanoProgram> {
  const bytes = code.replace(/^0x/, "");
  const [seed] = await lucid.wallet().getUtxos();
  if (!seed) throw new Error("portefeuille vide");
  const operator = opts.operator ?? (await callerOf(lucid));
  const fee = opts.fee ?? 0n;
  const reserve = opts.reserve ?? 20_000_000n;
  const script: Script = { type: "PlutusV3", script: applyParamsToScript(blueprint(), [new Constr(0, [seed.txHash, BigInt(seed.outputIndex)]), operator, fee]) };
  const network = lucid.config().network!;
  const hash = mintingPolicyToId(script);
  const address = validatorToAddress(network, script);
  const programHash = hex(blake2b(Buffer.from(bytes, "hex"), { dkLen: 32 }));
  const tx = await lucid
    .newTx()
    .collectFrom([seed])
    .mintAssets({ [hash + TOKEN]: 1n }, Data.void())
    .attach.MintingPolicy(script)
    .pay.ToContract(address, { kind: "inline", value: datumOf(programHash, reserve, []) }, { lovelace: reserve, [hash + TOKEN]: 1n })
    .complete();
  const signed = await tx.sign.withWallet().complete();
  const txHash = await signed.submit();
  await lucid.awaitTx(txHash);
  // le code, dans sa propre transaction (limite : une donnée d'environ 15 000 octets)
  const codeTx = await (await lucid.newTx().pay.ToContract(address, { kind: "inline", value: Data.to(bytes) }).complete()).sign.withWallet().complete();
  const codeHash = await codeTx.submit();
  await lucid.awaitTx(codeHash);
  const codeOut = (await lucid.utxosByOutRef([0, 1].map((outputIndex) => ({ txHash: codeHash, outputIndex })))).find((u) => u.address === address && u.datum);
  if (!codeOut) throw new Error("sortie de code introuvable");
  // le validateur, dans une sortie à part (jamais dépensable) : les appels le citeront au lieu de le porter
  const pub = await (await lucid.newTx().pay.ToContract(address, { kind: "inline", value: Data.void() }, undefined, script).complete()).sign.withWallet().complete();
  const pubHash = await pub.submit();
  await lucid.awaitTx(pubHash);
  const pubOut = (await lucid.utxosByOutRef([0, 1].map((outputIndex) => ({ txHash: pubHash, outputIndex })))).find((u) => u.scriptRef);
  if (!pubOut) throw new Error("sortie du validateur introuvable");
  return { script, hash, address, code: { txHash: codeHash, outputIndex: codeOut.outputIndex }, validator: { txHash: pubHash, outputIndex: pubOut.outputIndex }, operator, fee };
}

export interface CardanoCall {
  ok: boolean;
  /** refus : code d'erreur de la machine (rien n'est envoyé), ou message du nœud */
  error?: string;
  returned?: bigint;
  txHash?: string;
  /** taille de la transaction, en octets (limite du réseau : 16 384) */
  size?: number;
  /** coût du calcul hors chaîne (avec ses traces : il surestime ce que le validateur dépensera) */
  units?: { mem: number; cpu: number };
}

/** L'état d'un programme, relu sur la chaîne. */
export async function stateOf(lucid: LucidEvolution, p: CardanoProgram): Promise<{ utxo: UTxO; reserve: bigint; store: [bigint, bigint][]; programHash: string }> {
  const [utxo] = await lucid.utxosAtWithUnit(p.address, p.hash + TOKEN);
  if (!utxo?.datum) throw new Error("sortie d'état introuvable");
  const d = Data.from(utxo.datum) as Constr<unknown>;
  return { utxo, programHash: d.fields[0] as string, reserve: d.fields[1] as bigint, store: [...(d.fields[2] as Map<bigint, bigint>).entries()] };
}

/**
 * Appelle le point d'entrée `entry`. `tamper` (essais) : modifie l'état écrit dans la sortie,
 * pour vérifier que le validateur refuse une transaction qui ne correspond pas au calcul.
 */
export async function callProgram(lucid: LucidEvolution, p: CardanoProgram, entry: number, args: bigint[], attached = 0n, opts: { now?: number; tamper?: (store: [bigint, bigint][]) => [bigint, bigint][] } = {}): Promise<CardanoCall> {
  const network = lucid.config().network!;
  const caller = await callerOf(lucid);
  const state = await stateOf(lucid, p);
  const [codeRef] = await lucid.utxosByOutRef([p.code]);
  const [scriptRef] = await lucid.utxosByOutRef([p.validator]);
  const code = Data.from(codeRef.datum!) as string;
  const mine = await lucid.wallet().getUtxos();
  const sum = (utxos: UTxO[], minusLovelace = 0n): [string, bigint][] => {
    const total = new Map<string, bigint>();
    for (const u of utxos)
      for (const [unit, q] of Object.entries(u.assets)) {
        if (unit === "lovelace") total.set("", (total.get("") ?? 0n) + q);
        else if (unit.length === 56 && unit !== p.hash) total.set(unit, (total.get(unit) ?? 0n) + q);
      }
    if (total.has("")) total.set("", total.get("")! - minusLovelace);
    return [...total.entries()];
  };
  // l'heure vue par le programme : la borne basse de validité, arrondie au créneau
  // (début du créneau : on recule jusqu'au changement de créneau, sans supposer l'origine des temps)
  let lo = opts.now ?? Date.now();
  const slot = lucid.unixTimeToSlot(lo);
  for (let step = 512; step >= 1; step >>= 1) if (lucid.unixTimeToSlot(lo - step) === slot) lo -= step;
  const env: CardanoEnv = { caller: BigInt(`0x${caller}`), self: BigInt(`0x${p.hash}`), attached, now: Math.floor(lo / 1000), held: sum([state.utxo], state.reserve), wallet: sum(mine) };
  const out = predict(code, state.store, env, entry, args);
  if (!out.ok) return { ok: false, error: `machine:${out.code}`, units: out.units };
  const value: Record<string, bigint> = { ...state.utxo.assets };
  for (const [unit, by] of out.delta) {
    const k = unit === "" ? "lovelace" : unit;
    value[k] = (value[k] ?? 0n) + by;
    if (value[k] === 0n) delete value[k];
  }
  const store = opts.tamper ? opts.tamper(out.store) : out.store;
  let tx = lucid
    .newTx()
    .collectFrom([state.utxo], Data.to(new Constr(0, [caller, attached, BigInt(entry), args])))
    .collectFrom(mine)
    .readFrom([codeRef, scriptRef])
    .addSignerKey(caller)
    .validFrom(lo)
    .validTo(lo + 300_000)
    .pay.ToContract(p.address, { kind: "inline", value: datumOf(state.programHash, state.reserve, store) }, value);
  const owed = [...out.pays, ...(p.fee > 0n ? [{ to: BigInt(`0x${p.operator}`), unit: "", amount: p.fee }] : [])];
  for (const pay of owed) tx = tx.pay.ToAddress(credentialToAddress(network, { type: "Key", hash: pay.to.toString(16).padStart(56, "0") }), { [pay.unit === "" ? "lovelace" : pay.unit]: pay.amount });
  try {
    const signed = await (await tx.complete()).sign.withWallet().complete();
    const size = signed.toCBOR().length / 2;
    const txHash = await signed.submit();
    await lucid.awaitTx(txHash);
    return { ok: true, returned: out.returned, txHash, size, units: out.units };
  } catch (e) {
    return { ok: false, error: String(e instanceof Error ? e.message : JSON.stringify(e)).slice(0, 400), units: out.units };
  }
}
