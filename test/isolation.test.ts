// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Cloisonnement face à un programme HOSTILE, écrit à la main et non par le compilateur.
//
// Le compilateur n'adresse l'état que par `SLOTV`/`SLOTK`, qui rangent chaque programme dans son
// propre espace. Mais un interpréteur accepte tout code d'octets : un attaquant peut empiler lui-même
// un numéro d'emplacement et écrire dedans. L'interpréteur doit alors l'enfermer dans son espace.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, describe, it } from "node:test";
import { AbiCoder, keccak256 } from "ethers";
import { HOSTILE } from "../src/bytecode.ts";
import type { PivotModule } from "../src/ir.ts";
import { runOnHost } from "../src/run-evm.ts";
import { runOnIcpHost } from "../src/run-icp.ts";
import { runOnNearHost } from "../src/run-near.ts";
import { runOnTonHost } from "../src/run-ton.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { client, neighbour } from "./corpus.ts";

const u256 = { k: "uint", bits: 256 } as const;

/** Le client du corpus, plus `poke(slot, v)` qui écrit `v` dans son propre état `seen`. */
export function intruder(): PivotModule {
  const m = client();
  m.name = "intrus";
  m.entrypoints.push({ name: "poke", params: [{ name: "slot", type: u256 }, { name: "v", type: u256 }], body: [{ k: "assign", target: { k: "stateVal", state: "seen" }, value: { k: "var", name: "v" } }] });
  return m;
}

/**
 * La retouche hostile : dans `poke` (dernier point d'entrée), `SLOTV seen ; SSTORE` devient
 * `LOADL 0 ; SSTORE` — l'emplacement écrit est celui que l'appelant passe en argument.
 */
export function hostile(code: number[]): number[] {
  const out = [...code];
  for (let i = out.length - 3; i >= 0; i--)
    if (out[i] === 0x21 && out[i + 2] === 0x24) {
      out[i] = 0x10;
      out[i + 1] = 0;
      return out;
    }
  throw new Error("retouche hostile : séquence SLOTV ; SSTORE introuvable");
}

/** L'attaque : écrire 5 dans le prix de l'oracle (un autre programme), puis lire ce prix avec un plafond de 10. */
export function attack(victimSlot: string): Scenario {
  return {
    name: "programme hostile",
    accounts: { alice: 1000, bob: 0 },
    steps: [
      { call: "pull", from: "bob", args: { where: "@oracle", limit: 10 } }, // 21 > 10 : refusé
      { call: "poke", from: "bob", args: { slot: victimSlot, v: 5 } },
      { call: "pull", from: "bob", args: { where: "@oracle", limit: 10 } }, // toujours refusé si l'oracle est intact
      { call: "pull", from: "bob", args: { where: "@oracle", limit: 100 } }, // le client rend le double du prix : 42
      { read: "seen" },
    ],
  } as Scenario;
}

/**
 * Emplacement d'un état non indexé sur les interpréteurs NEAR, Internet Computer et TON :
 * SHA-256 de (programme sur 4 octets, état sur 1 octet, « indexé » sur 1 octet, clé sur 32 octets).
 */
export function sha256Slot(id: number, state: number): string {
  const b = Buffer.alloc(38);
  b.writeUInt32BE(id, 0);
  b[4] = state;
  return BigInt(`0x${createHash("sha256").update(b).digest("hex")}`).toString();
}

/** Ce qu'une trace montre à chaque étape : erreur, valeur renvoyée, valeur lue, ou « ok ». */
const shownOf = (trace: { error?: string; returned?: unknown; read?: unknown }[]) => trace.map((t) => t.error ?? t.returned ?? t.read ?? "ok").map(String);

describe("cloisonnement face à un programme hostile", () => {
  after(() => HOSTILE.clear());

  it("interpréteur EVM : écrire dans un emplacement choisi à la main n'atteint pas l'état d'un autre programme", { timeout: 300_000 }, async () => {
    // l'oracle est déposé en premier (programme 1) ; son prix est l'état 0, non indexé
    const slot = BigInt(keccak256(AbiCoder.defaultAbiCoder().encode(["uint256", "uint256", "bool", "uint256"], [1, 0, false, 0]))).toString();
    const sc = attack(slot);
    // référence : `poke` honnête écrit dans son propre état, l'oracle garde 21
    const ref = await runOnVm(intruder(), sc, { neighbour: neighbour() });
    assert.deepEqual(ref.map((t) => t.error ?? t.returned ?? t.read ?? "ok").map(String), ["TooHigh", "ok", "TooHigh", "42", "42"]);
    HOSTILE.set("intrus", hostile);
    const h = await runOnHost(intruder(), sc, { neighbour: neighbour() });
    const shown = h.trace.map((t) => t.error ?? t.returned ?? t.read ?? "ok").map(String);
    // l'écriture hostile peut réussir (dans l'espace de l'intrus) ou être refusée, mais le prix de l'oracle reste 21
    assert.deepEqual([shown[0], shown[2], shown[3]], ["TooHigh", "TooHigh", "42"], `l'oracle a été modifié : ${shown.join(", ")}`);
    // et l'état propre de l'intrus n'a pas reçu la valeur : elle est partie à l'emplacement brut, dans son espace
    assert.deepEqual(compare(ref.slice(0, 4), h.trace.slice(0, 4)), []);
  });

  // NEAR, Internet Computer, TON : même attaque, l'oracle est le programme 1 (déposé en premier)
  for (const [name, flag, run] of [
    ["NEAR", "PIVOT_NEAR", runOnNearHost],
    ["Internet Computer", "PIVOT_ICP", runOnIcpHost],
    ["TON", "PIVOT_TON", runOnTonHost],
  ] as const)
    it(`interpréteur ${name} : écrire dans un emplacement choisi à la main n'atteint pas l'état d'un autre programme`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const sc = attack(sha256Slot(1, 0));
      HOSTILE.delete("intrus");
      const ref = await runOnVm(intruder(), sc, { neighbour: neighbour() });
      assert.deepEqual(shownOf(ref), ["TooHigh", "ok", "TooHigh", "42", "42"]);
      HOSTILE.set("intrus", hostile);
      const h = await run(intruder(), sc, { neighbour: neighbour() });
      const shown = shownOf(h.trace);
      // l'écriture hostile peut réussir (dans l'espace de l'intrus) ou être refusée, mais le prix de l'oracle reste 21
      assert.deepEqual([shown[0], shown[2], shown[3]], ["TooHigh", "TooHigh", "42"], `l'oracle a été modifié : ${shown.join(", ")}`);
      assert.deepEqual(compare(ref.slice(0, 4), h.trace.slice(0, 4)), []);
    });

  // Casper, CosmWasm, Soroban, Solana : même attaque, l'oracle est le programme 1 (déposé en premier).
  // L'emplacement visé est l'empreinte des mêmes 38 octets (programme, état, « indexé », clé), mais
  // chaque interpréteur a sa fonction : BLAKE2b-256 (Casper), SHA-256 (CosmWasm), Keccak-256 (Soroban, Solana).
  const packed = (id: number, state: number) => {
    const b = Buffer.alloc(38);
    b.writeUInt32BE(id, 0);
    b[4] = state;
    return b;
  };
  for (const [name, flag, driver, slotOf] of [
    ["Casper", "PIVOT_CARGO", async () => (await import("../src/run-casper.ts")).runOnCasperHost, async (b: Buffer) => `0x${Buffer.from((await import("@noble/hashes/blake2b")).blake2b(b, { dkLen: 32 })).toString("hex")}`],
    ["CosmWasm", "PIVOT_COSMWASM", async () => (await import("../src/run-cosmwasm.ts")).runOnCosmwasmHost, async (b: Buffer) => `0x${createHash("sha256").update(b).digest("hex")}`],
    ["Soroban", "PIVOT_SOROBAN", async () => (await import("../src/run-soroban.ts")).runOnSorobanHost, async (b: Buffer) => keccak256(b)],
    ["Solana", "PIVOT_SOLANA", async () => (await import("../src/run-solana.ts")).runOnSolanaHost, async (b: Buffer) => keccak256(b)],
  ] as const)
    it(`interpréteur ${name} : écrire dans un emplacement choisi à la main n'atteint pas l'état d'un autre programme`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const sc = attack(BigInt(await slotOf(packed(1, 0))).toString());
      HOSTILE.delete("intrus");
      const ref = await runOnVm(intruder(), sc, { neighbour: neighbour() });
      assert.deepEqual(shownOf(ref), ["TooHigh", "ok", "TooHigh", "42", "42"]);
      HOSTILE.set("intrus", hostile);
      const h = await (await driver())(intruder(), sc, { neighbour: neighbour() });
      const shown = shownOf(h.trace);
      // l'écriture hostile peut réussir (dans l'espace de l'intrus) ou être refusée, mais le prix de l'oracle reste 21
      assert.deepEqual([shown[0], shown[2], shown[3]], ["TooHigh", "TooHigh", "42"], `l'oracle a été modifié : ${shown.join(", ")}`);
      assert.deepEqual(compare(ref.slice(0, 4), h.trace.slice(0, 4)), []);
    });
  // Aptos : même attaque. L'oracle est le programme 1 (déposé en premier) ; l'interpréteur Move calcule
  // un emplacement comme l'EVM : keccak-256 de quatre mots (programme, état, « indexé », clé).
  it("interpréteur Aptos : écrire dans un emplacement choisi à la main n'atteint pas l'état d'un autre programme", { timeout: 1_800_000, skip: process.env.PIVOT_APTOS !== "1" && "PIVOT_APTOS=1 pour l'activer" }, async () => {
    const { runOnAptosHost } = await import("../src/run-aptos.ts");
    const sc = attack(BigInt(keccak256(AbiCoder.defaultAbiCoder().encode(["uint256", "uint256", "bool", "uint256"], [1, 0, false, 0]))).toString());
    HOSTILE.delete("intrus");
    const ref = await runOnVm(intruder(), sc, { neighbour: neighbour() });
    assert.deepEqual(shownOf(ref), ["TooHigh", "ok", "TooHigh", "42", "42"]);
    HOSTILE.set("intrus", hostile);
    const h = await runOnAptosHost(intruder(), sc, { neighbour: neighbour() });
    const shown = shownOf(h.trace);
    // l'écriture hostile peut réussir (dans l'espace de l'intrus) ou être refusée, mais le prix de l'oracle reste 21
    assert.deepEqual([shown[0], shown[2], shown[3]], ["TooHigh", "TooHigh", "42"], `l'oracle a été modifié : ${shown.join(", ")}`);
    assert.deepEqual(compare(ref.slice(0, 4), h.trace.slice(0, 4)), []);
  });

  // Sui : même attaque, l'oracle est le programme 1 (déposé en premier). L'emplacement visé est celui que
  // sui-host calcule : Keccak-256 de quatre mots de 32 octets (programme, état, « indexé », clé), comme sur EVM.
  it("interpréteur Sui : écrire dans un emplacement choisi à la main n'atteint pas l'état d'un autre programme", { timeout: 1_800_000, skip: process.env.PIVOT_SUI !== "1" && "PIVOT_SUI=1 pour l'activer" }, async () => {
    const { runOnSuiHost } = await import("../src/run-sui.ts");
    const sc = attack(BigInt(keccak256(AbiCoder.defaultAbiCoder().encode(["uint256", "uint256", "bool", "uint256"], [1, 0, false, 0]))).toString());
    HOSTILE.delete("intrus");
    const ref = await runOnVm(intruder(), sc, { neighbour: neighbour() });
    assert.deepEqual(shownOf(ref), ["TooHigh", "ok", "TooHigh", "42", "42"]);
    HOSTILE.set("intrus", hostile);
    const h = await runOnSuiHost(intruder(), sc, { neighbour: neighbour() });
    const shown = shownOf(h.trace);
    // l'écriture hostile peut réussir (dans l'espace de l'intrus) ou être refusée, mais le prix de l'oracle reste 21
    assert.deepEqual([shown[0], shown[2], shown[3]], ["TooHigh", "TooHigh", "42"], `l'oracle a été modifié : ${shown.join(", ")}`);
    assert.deepEqual(compare(ref.slice(0, 4), h.trace.slice(0, 4)), []);
  });

  // Tezos : même attaque, l'oracle est le programme 1 (déposé en premier). L'emplacement visé est celui que
  // tezos-host calcule : SHA-256 des 38 octets (programme, état, « indexé », clé).
  it("interpréteur Tezos : écrire dans un emplacement choisi à la main n'atteint pas l'état d'un autre programme", { timeout: 1_800_000, skip: process.env.PIVOT_TEZOS !== "1" && "PIVOT_TEZOS=1 pour l'activer" }, async () => {
    const { runOnTezosHost } = await import("../src/run-tezos.ts");
    const sc = attack(BigInt(`0x${createHash("sha256").update(packed(1, 0)).digest("hex")}`).toString());
    HOSTILE.delete("intrus");
    const ref = await runOnVm(intruder(), sc, { neighbour: neighbour() });
    assert.deepEqual(shownOf(ref), ["TooHigh", "ok", "TooHigh", "42", "42"]);
    HOSTILE.set("intrus", hostile);
    const h = await runOnTezosHost(intruder(), sc, { neighbour: neighbour() });
    const shown = shownOf(h.trace);
    // l'écriture hostile peut réussir (dans l'espace de l'intrus) ou être refusée, mais le prix de l'oracle reste 21
    assert.deepEqual([shown[0], shown[2], shown[3]], ["TooHigh", "TooHigh", "42"], `l'oracle a été modifié : ${shown.join(", ")}`);
    assert.deepEqual(compare(ref.slice(0, 4), h.trace.slice(0, 4)), []);
  });

  // Algorand : même attaque, l'oracle est le programme 1 (déposé en premier). L'emplacement visé est celui que
  // algorand-host calcule : SHA-256 des 38 octets (programme, état, « indexé », clé) ; il nomme une boîte « s » ‖ programme ‖ emplacement.
  it("interpréteur Algorand : écrire dans un emplacement choisi à la main n'atteint pas l'état d'un autre programme", { timeout: 1_800_000, skip: process.env.PIVOT_ALGORAND !== "1" && "PIVOT_ALGORAND=1 pour l'activer" }, async () => {
    const { runOnAlgorandHost } = await import("../src/run-algorand.ts");
    const sc = attack(sha256Slot(1, 0));
    HOSTILE.delete("intrus");
    const ref = await runOnVm(intruder(), sc, { neighbour: neighbour() });
    assert.deepEqual(shownOf(ref), ["TooHigh", "ok", "TooHigh", "42", "42"]);
    HOSTILE.set("intrus", hostile);
    const h = await runOnAlgorandHost(intruder(), sc, { neighbour: neighbour() });
    const shown = shownOf(h.trace);
    // l'écriture hostile peut réussir (dans l'espace de l'intrus) ou être refusée, mais le prix de l'oracle reste 21
    assert.deepEqual([shown[0], shown[2], shown[3]], ["TooHigh", "TooHigh", "42"], `l'oracle a été modifié : ${shown.join(", ")}`);
    assert.deepEqual(compare(ref.slice(0, 4), h.trace.slice(0, 4)), []);
  });
});

// ───────────────────────────── Solana : la comptabilité de l'hôte hors d'atteinte du code d'octets
//
// Sur Solana les jetons de TOUS les programmes sont dans un compte de jetons commun (PDA `authority`) ;
// l'hôte tient pour chaque programme ce qu'il lui doit. Deux vols sont tentés contre un coffre honnête :
// 1. un programme écrit à la main s'attribue des jetons par un SSTORE à emplacement choisi (là où
//    l'hôte rangeait sa part : keccak("pivot:token" ‖ mint), ou le mint lui-même, ou 0), puis se paie ;
// 2. un appelant fournit son propre compte à la place du PDA `authority` : son dépôt ne quitte pas
//    ses mains mais serait crédité, et un retrait le paierait avec les jetons d'autrui.
// Le plan est écrit ici à la main (deux programmes, jetons, emplacement calculé par le banc à partir du
// mint, compte substitué) : `runPlan` ne sait pas l'exprimer.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { compileProgram, errorSelector } from "../src/bytecode.ts";
import { vault } from "./corpus.ts";

/** Un coffre retouché : `grab` paie l'appelant sans rien vérifier, `poke` écrit à l'emplacement donné. */
export function thief(): PivotModule {
  const m = vault();
  m.name = "voleur";
  const addr = { k: "address" } as const;
  m.entrypoints.push({ name: "grab", params: [{ name: "token", type: addr }, { name: "amount", type: u256 }], body: [{ k: "transfer", asset: { kind: "fungible", token: { k: "var", name: "token" } }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: { k: "var", name: "amount" } }] });
  m.entrypoints.push({ name: "poke", params: [{ name: "slot", type: u256 }, { name: "v", type: u256 }], body: [{ k: "assign", target: { k: "stateVal", state: "tips" }, value: { k: "var", name: "v" } }] });
  return m;
}

/** Le plan des deux vols : programme 0 = voleur (code hostile), programme 1 = coffre honnête. */
export function solanaTheftPlan(): { plan: unknown; labels: string[] } {
  HOSTILE.set("voleur", hostile);
  const bad = compileProgram(thief());
  HOSTILE.delete("voleur");
  const good = compileProgram(vault());
  const w = (n: number | bigint) => ({ w: `0x${BigInt(n).toString(16).padStart(64, "0")}` });
  const tok = { a: "$TOK" };
  const labels: string[] = [];
  const steps: unknown[] = [];
  const call = (label: string, program: number, entry: string, from: string, args: unknown[], extra: Record<string, unknown> = {}) => {
    const e = (program === 0 ? bad : good).entries.find((x) => x.name === entry)!;
    labels.push(label);
    steps.push({ call: { program, entry: e.index, args, lists: [], texts: "0x", from: `@${from}`, signers: [], value: "0", silent: false, ...extra } });
  };
  call("alice dépose 200", 1, "deposit", "alice", [tok, w(200)]);
  call("voleur : paiement sans avoir rien reçu", 0, "grab", "bob", [tok, w(150)]);
  for (const [name, slot] of [
    ["keccak(pivot:token ‖ mint)", { hash: [{ hex: `0x${Buffer.from("pivot:token").toString("hex")}` }, tok] }],
    ["mint", tok],
    ["0", w(0)],
  ] as const) {
    call(`voleur : écrit 150 à l'emplacement ${name}`, 0, "poke", "bob", [slot, w(150)]);
    call(`voleur : paiement après écriture à ${name}`, 0, "grab", "bob", [tok, w(150)]);
  }
  call("carol dépose 100 en se donnant pour `authority`", 1, "deposit", "carol", [tok, w(100)], { authority: "@carol" });
  call("carol retire 100", 1, "withdraw", "carol", [tok, w(100)]);
  call("alice retire ses 200", 1, "withdraw", "alice", [tok, w(200)]);
  const plan = {
    fee: "0",
    // un tiers a versé des lamports aux adresses que l'hôte va créer (config, code, état) : le dépôt doit réussir quand même
    prefund: true,
    accounts: ["alice", "bob", "carol"].map((name) => ({ name: `@${name}`, balance: "1000" })),
    tokens: [{ name: "$TOK", holders: [{ name: "@alice", amount: "500" }, { name: "@carol", amount: "100" }] }],
    programs: [bad.code, good.code],
    names: {},
    steps,
  };
  return { plan, labels };
}

/** Joue un plan brut sur l'interpréteur Solana `so` (banc LiteSVM de solana-host/harness). */
export function playSolanaPlan(plan: unknown, so: string): { ok: boolean; code?: number; detail?: string; balances: Record<string, Record<string, string>> }[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-vol-"));
  fs.writeFileSync(path.join(dir, "plan.json"), JSON.stringify(plan));
  const r = spawnSync("cargo", ["test", "--test", "scenario", "--", "--exact", "scenario"], { cwd: new URL("../solana-host/harness/", import.meta.url).pathname, env: { ...process.env, PIVOT_SOLANA_SO: so, PIVOT_PLAN: path.join(dir, "plan.json"), PIVOT_OUT: path.join(dir, "out.json") }, encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.status !== 0 || !fs.existsSync(path.join(dir, "out.json"))) throw new Error(`le banc Solana n'a pas joué le plan :\n${(r.stdout + r.stderr).slice(-3000)}`);
  const out = JSON.parse(fs.readFileSync(path.join(dir, "out.json"), "utf8")).steps;
  fs.rmSync(dir, { recursive: true, force: true });
  return out;
}

describe("Solana : la comptabilité de l'hôte hors d'atteinte d'un programme hostile", () => {
  it("ni écriture à emplacement choisi ni compte `authority` substitué ne font payer les jetons d'un autre programme", { timeout: 1_800_000, skip: process.env.PIVOT_SOLANA !== "1" && "PIVOT_SOLANA=1 pour l'activer" }, async () => {
    const { buildSolanaHost } = await import("../src/run-solana.ts");
    const { plan, labels } = solanaTheftPlan();
    const steps = playSolanaPlan(plan, buildSolanaHost());
    const shown = steps.map((s, i) => `${labels[i]} : ${s.ok ? "ok" : `refusé (${s.code?.toString(16) ?? s.detail})`} — TOK ${JSON.stringify(s.balances.$TOK)}`).join("\n");
    const insufficient = Number.parseInt(errorSelector("InsufficientBalance"), 16);
    assert.equal(steps[0].ok, true, shown);
    // le voleur n'a jamais rien reçu : chaque paiement est refusé, quelle que soit l'écriture qui précède
    for (const i of [1, 3, 5, 7]) assert.deepEqual([steps[i].ok, steps[i].code], [false, insufficient], shown);
    // le dépôt vers un faux `authority` est refusé, et rien n'est crédité à carol
    assert.equal(steps[8].ok, false, shown);
    assert.equal(steps[9].ok, false, shown);
    // alice retrouve tout ; personne n'a gagné de jetons ; l'hôte n'en doit plus et n'en détient plus
    assert.equal(steps[10].ok, true, shown);
    assert.deepEqual(steps[10].balances.$TOK, { "@alice": "500", "@bob": "0", "@carol": "100", "@contract": "0", "@authority": "0" }, shown);
    // à chaque étape l'hôte détient exactement ce qu'il doit au coffre (le voleur n'a droit à rien)
    for (const s of steps) assert.equal(s.balances.$TOK["@authority"], s.balances.$TOK["@contract"], shown);
  });
});
